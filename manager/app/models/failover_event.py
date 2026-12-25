"""Bảng ``failover_events``: nhật ký các lần chuyển máy (sang máy AWS, hoặc trả về máy chính).

Chỉ để xem trên trang "Máy chủ và dự phòng". Dòng do ``scripts/chuyen_sang_aws.sh`` và
``scripts/tra_ve_may_chinh.sh`` ghi ở bước cuối; ghi lỗi thì script chỉ cảnh báo. Số nào script không đo được thì
để trống (NULL) — trang hiện "chưa đo", không điền số ước lượng. Bảng mới, không đụng bảng cũ.
"""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

DIRECTIONS = ("to_aws", "to_main")


class FailoverEvent(Base):
    __tablename__ = "failover_events"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    direction: Mapped[str] = mapped_column(String(16), nullable=False)            # to_aws | to_main
    web_outage_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    agent_reconnect_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    incidents_before: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    incidents_after: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
