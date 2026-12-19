"""Bộ phát hiện SYN flood: ghép cửa sổ + Random Forest + FSM, theo từng Agent.

Nguyên tắc an toàn:
  - Mỗi Agent có buffer cửa sổ và FSM riêng, lưu theo agent_id; xóa khi Agent
    ngắt kết nối (forget).
  - Thiếu file mô hình, hoặc phiên bản scikit-learn lúc huấn luyện khác lúc chạy,
    thì bộ phát hiện TỰ VÔ HIỆU và ghi log; Manager không được dừng. Khi đó chạy
    ở chế độ "chỉ ghi nhận": vẫn tính đặc trưng để quan sát, nhưng không chạy FSM
    và không tạo sự cố.
  - Suy luận RF là tác vụ nặng CPU: handler WebSocket phải gọi classify() trong
    thread (asyncio.to_thread) để không chặn vòng lặp xử lý của các Agent khác.
"""

import logging
import os

logger = logging.getLogger(__name__)

# Đường dẫn file mô hình (bundle joblib). Mặc định trỏ tới thư mục models trong
# container; Giai đoạn 2 chưa có file -> chế độ chỉ ghi nhận.
_DEFAULT_MODEL_PATH = os.getenv("AI_SYNFLOOD_MODEL_PATH", "/models/synflood_rf.joblib")


def _sklearn_version():
    try:
        import sklearn
        return sklearn.__version__
    except Exception:  # noqa: BLE001
        return None


class SynFloodDetector:
    def __init__(self, model_path=None):
        from app.services.detection.synflood.window_buffer import WindowBuffer, FEATURE_NAMES
        self._WindowBuffer = WindowBuffer
        self._feature_names = list(FEATURE_NAMES)
        self._model = None
        self._attack_index = 1  # cột xác suất lớp "tấn công" trong predict_proba
        self._disabled_reason = None
        self._agents = {}  # agent_id -> {"buffer": WindowBuffer, "fsm": DetectionStateMachine}
        self._load_model(model_path or _DEFAULT_MODEL_PATH)

    # ---- nạp mô hình -----------------------------------------------------
    def _load_model(self, path):
        if not path or not os.path.exists(path):
            self._disabled_reason = "model_missing"
            logger.info("SYN flood: chưa có mô hình (%s) — chạy chế độ chỉ ghi nhận.", path)
            return
        try:
            import joblib
            bundle = joblib.load(path)
        except Exception as e:  # noqa: BLE001
            self._disabled_reason = f"model_load_error:{type(e).__name__}"
            logger.warning("SYN flood: nạp mô hình lỗi (%s) — chế độ chỉ ghi nhận.", type(e).__name__)
            return
        model = bundle.get("model") if isinstance(bundle, dict) else bundle
        meta = bundle if isinstance(bundle, dict) else {}
        trained_version = meta.get("sklearn_version")
        current_version = _sklearn_version()
        if trained_version and current_version and trained_version != current_version:
            self._disabled_reason = f"sklearn_version_mismatch:{trained_version}!={current_version}"
            logger.warning(
                "SYN flood: mô hình huấn luyện bằng scikit-learn %s nhưng đang chạy %s — tự vô hiệu.",
                trained_version, current_version,
            )
            return
        feature_names = meta.get("feature_names")
        if feature_names:
            self._feature_names = list(feature_names)
        classes = list(getattr(model, "classes_", [0, 1]))
        self._attack_index = classes.index(1) if 1 in classes else len(classes) - 1
        self._model = model
        self._disabled_reason = None
        logger.info("SYN flood: đã nạp mô hình (%d đặc trưng).", len(self._feature_names))

    @property
    def has_model(self):
        return self._model is not None

    @property
    def disabled_reason(self):
        return self._disabled_reason

    # ---- trạng thái theo Agent ------------------------------------------
    def _state_for(self, agent_id):
        state = self._agents.get(agent_id)
        if state is None:
            from app.services.detection.synflood.decision import DetectionStateMachine
            state = {"buffer": self._WindowBuffer(), "fsm": DetectionStateMachine()}
            self._agents[agent_id] = state
        return state

    def observe(self, agent_id, sample):
        """Thêm mẫu vào buffer của Agent. Trả về (features, volume, ts) khi cửa
        sổ đủ dữ liệu, ngược lại None. Hàm nhanh (không CPU nặng)."""
        state = self._state_for(agent_id)
        buf = state["buffer"]
        buf.add(sample)
        if not buf.ready():
            return None
        return buf.features(), buf.volume(), sample.get("ts")

    def classify(self, features):
        """Chạy Random Forest (nặng CPU — gọi qua asyncio.to_thread).

        Trả về (label:int, prob_attack:float). Không có mô hình thì trả (0, 0.0).
        """
        if self._model is None:
            return 0, 0.0
        vector = [[float(features.get(name, 0.0)) for name in self._feature_names]]
        proba = self._model.predict_proba(vector)[0]
        prob_attack = float(proba[self._attack_index])
        label = int(self._model.predict(vector)[0])
        return label, prob_attack

    def step_fsm(self, agent_id, label, prob_attack, volume, now_ts):
        """Đưa kết quả chấm vào FSM của Agent, trả về DecisionOutcome."""
        fsm = self._state_for(agent_id)["fsm"]
        return fsm.step(prob_attack=prob_attack, now_ts=float(now_ts or 0.0),
                        pred_label=label, total_connections=int(volume))

    def forget(self, agent_id):
        """Xóa buffer + FSM của Agent (gọi khi Agent ngắt kết nối)."""
        self._agents.pop(agent_id, None)

    def tracked_agents(self):
        return list(self._agents.keys())


_detector = None


def get_synflood_detector():
    """Trả về singleton bộ phát hiện (nạp mô hình một lần lúc gọi đầu)."""
    global _detector
    if _detector is None:
        _detector = SynFloodDetector()
    return _detector


def reset_synflood_detector():
    """Dùng cho test: ép tạo lại singleton."""
    global _detector
    _detector = None
