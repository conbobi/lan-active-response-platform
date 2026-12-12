"""Storage of the three-tier Q&A: log retention (and, from P3, the exact-key answer cache)."""
from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete

logger = logging.getLogger("larp.ai.qa_store")


def _int_env(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except ValueError:
        return default


def log_retention_days() -> int:
    """QA_LOG_RETENTION_DAYS, default 90."""
    return _int_env("QA_LOG_RETENTION_DAYS", 90)


async def purge_expired(session, now: Optional[datetime] = None) -> dict:
    """Delete log rows older than the retention period. Returns how many rows were removed."""
    from app.models.qa_answer import QaAnswerLog
    now = now or datetime.now(timezone.utc)
    logs = await session.execute(delete(QaAnswerLog).where(
        QaAnswerLog.created_at < now - timedelta(days=log_retention_days())))
    await session.commit()
    return {"logs": logs.rowcount or 0}
