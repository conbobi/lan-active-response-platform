import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class NetworkAllowlistEntry(Base, TimestampMixin):
    """Nguồn mạng được phép bỏ qua một số luật rủi ro nhất định (máy quét nội bộ, máy test...).

    Bỏ qua có giới hạn: đúng luật (rule_ids), đúng phạm vi máy (scope), có lý do, có hạn dùng.
    """
    __tablename__ = "network_allowlist_entries"
    __table_args__ = (
        Index("ix_network_allowlist_enabled_expires", "enabled", "expires_at"),
    )

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=lambda: f"alw_{uuid.uuid4().hex[:12]}"
    )
    cidr: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_ids: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    scope_type: Mapped[str] = mapped_column(String(16), nullable=False, default="all")  # all|group|agent
    scope_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    reason: Mapped[str] = mapped_column(String(512), nullable=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_hit_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class NetworkAllowlistHit(Base):
    """Nhật ký mỗi lần một allowlist entry làm một luật bỏ qua một quan sát rủi ro."""
    __tablename__ = "network_allowlist_hits"
    __table_args__ = (
        Index("ix_network_allowlist_hits_entry_time", "allowlist_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=lambda: f"alwh_{uuid.uuid4().hex[:12]}"
    )
    allowlist_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("network_allowlist_entries.id", ondelete="CASCADE"), nullable=False, index=True
    )
    agent_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    would_be_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
