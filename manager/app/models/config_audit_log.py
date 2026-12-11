import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import DateTime, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ConfigAuditLog(Base):
    """Nhật ký thao tác cho các thay đổi cấu hình (mức quan trọng máy, allowlist mạng...).

    Dùng chung cho mọi loại cấu hình: action đặt tiền tố theo miền, ví dụ
    "network_allowlist.create", "agent_group.criticality_update".
    """
    __tablename__ = "config_audit_logs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    detail: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
