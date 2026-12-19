"""Phát hiện SYN flood bằng Random Forest cho LARP EDR.

Agent chỉ đếm số liệu (/proc) và gửi NET_WINDOW_STATS; Manager ghép cửa sổ,
chạy mô hình + FSM, và khi xác nhận tấn công thì tạo sự cố kèm gợi ý syn_protect
(Bán tự động: cần phân tích viên phê duyệt). Mặc định TẮT qua luật
``ddos_syn_flood_ml`` (enabled=false).
"""

from app.services.detection.synflood.decision import (
    DecisionOutcome,
    DefenseState,
    DetectionStateMachine,
)
from app.services.detection.synflood.detector import (
    SynFloodDetector,
    get_synflood_detector,
    reset_synflood_detector,
)
from app.services.detection.synflood.window_buffer import FEATURE_NAMES, WindowBuffer

__all__ = [
    "DecisionOutcome",
    "DefenseState",
    "DetectionStateMachine",
    "SynFloodDetector",
    "get_synflood_detector",
    "reset_synflood_detector",
    "FEATURE_NAMES",
    "WindowBuffer",
]
