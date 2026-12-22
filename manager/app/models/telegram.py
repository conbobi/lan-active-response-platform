"""Telegram alert bot: two NEW tables, nothing existing is altered.

- ``telegram_sent_incidents`` marks which incidents have already been pushed to Telegram, so a restart
  (or a slow poll) never re-sends the same alert.
- ``telegram_runtime`` keeps the getUpdates long-poll offset and the "only alert on incidents newer than
  this" cutoff, so enabling the feature does not blast every pre-existing incident at once.

Everything here is dormant unless TELEGRAM_ALERT_ENABLED is on. No secret is stored in the DB.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import BigInteger, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class TelegramSentIncident(Base):
    """One row per incident already announced to Telegram (idempotency / no duplicate sends)."""
    __tablename__ = "telegram_sent_incidents"

    incident_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    message_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)


class TelegramRuntime(Base):
    """Single-row runtime state (id == 1): the getUpdates offset and the alert cutoff timestamp."""
    __tablename__ = "telegram_runtime"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    update_offset: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    alert_since: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
