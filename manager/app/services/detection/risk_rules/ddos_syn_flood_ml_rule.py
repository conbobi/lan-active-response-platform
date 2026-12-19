"""Luật công tắc cho phát hiện SYN flood bằng Random Forest.

Đây là CÔNG TẮC (mặc định TẮT), không phải luật chấm điểm telemetry thông thường.
Việc phát hiện thật diễn ra trong handler NET_WINDOW_STATS (ghép cửa sổ + mô hình
+ FSM), handler đó kiểm tra cờ enabled của chính luật này trong bảng detection_rules.

Giữ evaluate() là no-op để luật xuất hiện trong trang quản lý Rule và được
seed vào DB như các luật khác, nhưng không tự cộng điểm vào pipeline telemetry.
"""

from typing import Any, Dict, Tuple

from app.services.detection.risk_rules.base import RiskRule

RULE_ID = "ddos_syn_flood_ml"


class DdosSynFloodMlRule(RiskRule):
    rule_id = RULE_ID
    name = "DDoS SYN Flood (Random Forest)"
    description = (
        "Phát hiện SYN flood trên máy có Agent bằng mô hình Random Forest trên số "
        "liệu /proc (SYN_RECV, syncookies, drop hàng đợi). Công tắc tắt mặc định; "
        "bật để Manager tạo sự cố kèm gợi ý syn_protect khi xác nhận tấn công."
    )
    enabled = False
    weight = 1.0
    base_score = 85.0
    category = "network"

    async def evaluate(self, telemetry: Dict[str, Any], context: Dict[str, Any]) -> Tuple[float, str]:
        # Không chấm điểm trong pipeline telemetry; phát hiện nằm ở NET_WINDOW_STATS.
        return 0.0, ""
