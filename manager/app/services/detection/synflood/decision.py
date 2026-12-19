"""Máy trạng thái hữu hạn (FSM) cho vòng đời phát hiện/phòng thủ SYN flood.

Port gần nguyên văn từ dự án nghiên cứu zeek-rf-synflood-defense
(src/ddosrf/decision.py). Hệ thống đang ở chế độ Bán tự động, nên hành động
ENABLE_DEFENSE ở đây KHÔNG tự thực thi: nó chỉ là tín hiệu để Manager tạo sự cố
kèm gợi ý syn_protect cho phân tích viên phê duyệt.

FSM thuần, không phụ thuộc scikit-learn hay DB — dễ kiểm thử và dễ tắt.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class DefenseState(str, Enum):
    NORMAL = "NORMAL"
    SUSPECT = "SUSPECT"
    DEFENDING = "DEFENDING"
    COOLDOWN = "COOLDOWN"


@dataclass
class DecisionOutcome:
    state: DefenseState
    previous_state: DefenseState
    action: Optional[str]  # "ENABLE_DEFENSE" | "DISABLE_DEFENSE" | None
    reason: str
    consecutive_attacks: int
    is_attack_window: bool


class DetectionStateMachine:
    """FSM tường minh: NORMAL -> SUSPECT -> DEFENDING -> COOLDOWN -> NORMAL.

    Gồm trễ (hysteresis: enter_threshold > exit_threshold), xác nhận N cửa sổ,
    thời gian hồi (cooldown) sau tấn công, và chốt an toàn fail-open theo
    max_defense_seconds.
    """

    def __init__(
        self,
        enter_threshold: float = 0.70,
        exit_threshold: float = 0.40,
        confirm_windows: int = 2,
        cooldown_seconds: int = 60,
        max_defense_seconds: int = 600,
        min_attack_flows: int = 10,
    ):
        self.enter_threshold = enter_threshold
        self.exit_threshold = exit_threshold
        self.confirm_windows = confirm_windows
        self.cooldown_seconds = cooldown_seconds
        self.max_defense_seconds = max_defense_seconds
        self.min_attack_flows = min_attack_flows

        self.state = DefenseState.NORMAL
        self.consecutive_attacks = 0
        self.defense_started_at: Optional[float] = None
        self.cooldown_started_at: Optional[float] = None
        self.last_attack_at: Optional[float] = None

    def step(
        self,
        prob_attack: float,
        now_ts: float,
        pred_label: Optional[int] = None,
        total_connections: Optional[int] = None,
    ) -> DecisionOutcome:
        prev = self.state
        action: Optional[str] = None
        reason = "steady"

        if pred_label is not None:
            raw_high = (pred_label == 1) and (prob_attack >= self.enter_threshold)
        else:
            raw_high = prob_attack >= self.enter_threshold

        below_min_volume = total_connections is not None and total_connections < self.min_attack_flows
        if below_min_volume:
            is_high = False
            is_low = True
        else:
            is_high = raw_high
            is_low = prob_attack < self.exit_threshold

        # Chốt an toàn fail-open nếu phòng thủ kéo dài quá max_defense_seconds.
        if self.state in (DefenseState.DEFENDING, DefenseState.COOLDOWN) and self.defense_started_at is not None:
            if (now_ts - self.defense_started_at) >= self.max_defense_seconds:
                self.state = DefenseState.NORMAL
                self.consecutive_attacks = 0
                self.defense_started_at = None
                self.cooldown_started_at = None
                return DecisionOutcome(
                    state=self.state,
                    previous_state=prev,
                    action="DISABLE_DEFENSE",
                    reason="fail_open_max_defense_duration",
                    consecutive_attacks=self.consecutive_attacks,
                    is_attack_window=is_high,
                )

        if self.state == DefenseState.NORMAL:
            if is_high:
                self.consecutive_attacks += 1
                self.last_attack_at = now_ts
                if self.consecutive_attacks >= self.confirm_windows:
                    self.state = DefenseState.DEFENDING
                    self.defense_started_at = now_ts
                    action = "ENABLE_DEFENSE"
                    reason = "confirmed_attack_from_normal"
                else:
                    self.state = DefenseState.SUSPECT
                    reason = "initial_suspect_window"
            else:
                self.consecutive_attacks = 0

        elif self.state == DefenseState.SUSPECT:
            if is_high:
                self.consecutive_attacks += 1
                self.last_attack_at = now_ts
                if self.consecutive_attacks >= self.confirm_windows:
                    self.state = DefenseState.DEFENDING
                    self.defense_started_at = now_ts
                    action = "ENABLE_DEFENSE"
                    reason = "confirmed_attack_consecutive"
            elif is_low:
                self.consecutive_attacks = max(0, self.consecutive_attacks - 1)
                if self.consecutive_attacks == 0:
                    self.state = DefenseState.NORMAL
                    reason = "suspect_cleared"
            else:
                # Dải trễ [exit_threshold, enter_threshold): giữ SUSPECT, không reset.
                reason = "hysteresis_hold"

        elif self.state == DefenseState.DEFENDING:
            if is_high:
                self.consecutive_attacks += 1
                self.last_attack_at = now_ts
                reason = "attack_ongoing"
            elif is_low:
                self.consecutive_attacks = max(0, self.consecutive_attacks - 1)
                if self.consecutive_attacks == 0:
                    self.state = DefenseState.COOLDOWN
                    self.cooldown_started_at = now_ts
                    reason = "attack_subsided_enter_cooldown"
            else:
                reason = "defending_hysteresis_hold"

        elif self.state == DefenseState.COOLDOWN:
            if is_high:
                self.consecutive_attacks += 1
                self.last_attack_at = now_ts
                self.state = DefenseState.DEFENDING
                self.cooldown_started_at = None
                reason = "attack_resumed_during_cooldown"
            elif self.cooldown_started_at is not None and (now_ts - self.cooldown_started_at) >= self.cooldown_seconds:
                self.state = DefenseState.NORMAL
                self.defense_started_at = None
                self.cooldown_started_at = None
                action = "DISABLE_DEFENSE"
                reason = "cooldown_elapsed_recover"
            else:
                reason = "cooldown_waiting"

        if below_min_volume and raw_high and reason == "steady":
            reason = "below_min_attack_flows"

        return DecisionOutcome(
            state=self.state,
            previous_state=prev,
            action=action,
            reason=reason,
            consecutive_attacks=self.consecutive_attacks,
            is_attack_window=is_high,
        )

    def tick_idle(self, now_ts: float) -> Optional[DecisionOutcome]:
        """Đẩy các bộ đếm cooldown/fail-open khi không có cửa sổ mới đến."""
        if self.state == DefenseState.DEFENDING and self.last_attack_at is not None:
            # Im lặng >= 10s: chuyển DEFENDING -> COOLDOWN.
            if (now_ts - self.last_attack_at) >= 10.0:
                prev = self.state
                self.consecutive_attacks = 0
                self.state = DefenseState.COOLDOWN
                self.cooldown_started_at = now_ts
                return DecisionOutcome(
                    state=self.state,
                    previous_state=prev,
                    action=None,
                    reason="idle_enter_cooldown",
                    consecutive_attacks=0,
                    is_attack_window=False,
                )
        if self.state == DefenseState.COOLDOWN:
            return self.step(prob_attack=0.0, now_ts=now_ts, pred_label=0)
        if self.state == DefenseState.DEFENDING and self.defense_started_at is not None:
            if (now_ts - self.defense_started_at) >= self.max_defense_seconds:
                return self.step(prob_attack=0.0, now_ts=now_ts, pred_label=0)
        return None
