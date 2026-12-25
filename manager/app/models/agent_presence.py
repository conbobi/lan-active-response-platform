"""Bảng ``agent_presence``: Manager nào đang giữ kết nối (đã xác thực bằng token) của Agent nào.

Chỉ dùng khi chạy nhiều Manager (cờ ``LARP_SHARED_PRESENCE``). Mỗi Agent tối đa một dòng. Dòng được ghi khi kết nối
được thiết lập và xóa khi kết nối đóng — KHÔNG ghi theo từng heartbeat; độ tươi lấy từ ``agents.last_seen``.
``conn_epoch`` tăng dần mỗi lần Agent nối, để một Manager biết kết nối nó đang giữ còn là kết nối hiện hành hay
Agent đã nối sang Manager khác. Bảng mới, không đụng bảng cũ.
"""
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import BigInteger, DateTime, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AgentPresence(Base):
    __tablename__ = "agent_presence"

    agent_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    manager_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    conn_epoch: Mapped[int] = mapped_column(BigInteger, nullable=False)
    connected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    # {"items": [...], "reported_at": iso, "platform": "linux"} — những gì Agent tự báo trong heartbeat.
    capabilities: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    # Đường của kết nối: "lan" (cổng TLS nội bộ của Nginx) | "public" (Cloudflare) | "other". Rỗng với dòng cũ.
    conn_path: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
