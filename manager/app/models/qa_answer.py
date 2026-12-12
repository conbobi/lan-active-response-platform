"""AI Risk Analyst Q&A bookkeeping: one log row per question (which tier answered, how fast)."""
import uuid
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import Boolean, DateTime, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class QaAnswerLog(Base):
    """How one analyst question was answered. Kept QA_LOG_RETENTION_DAYS (default 90) days.

    tier: "1" intent tree, "2" exact-key cache, "3" model (verified), "fallback" data-only answer after the model was
    skipped, busy, too slow, cancelled or rejected (fallback_reason says which).
    """
    __tablename__ = "qa_answer_log"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: f"qal_{uuid.uuid4().hex[:24]}")
    run_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    user_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    question_normalized: Mapped[str] = mapped_column(Text, nullable=False)
    matched_intents: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    tier: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    prompt_eval_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    eval_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    llm_duration_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    fallback_reason: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    verifier_passed: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    tree_version: Mapped[str] = mapped_column(String(32), nullable=False)
    model_version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)


class QaAnswerCache(Base):
    """A verified model answer (tier 3) reused for the exact same question on unchanged data (tier 2).

    ``key`` = SHA-256 of incident, evidence hash, normalised question, model version, tree version and the follow-up
    chain. The evidence hash covers the evidence IDs, score, matched rules, response actions and the facts the answer
    cites, so any new evidence, score change or new action yields another key and the old answer is never served.
    """
    __tablename__ = "qa_answer_cache"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    evidence_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    question_normalized: Mapped[str] = mapped_column(Text, nullable=False)
    model_version: Mapped[str] = mapped_column(String(128), nullable=False)
    tree_version: Mapped[str] = mapped_column(String(32), nullable=False)
    source_run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    answer: Mapped[dict] = mapped_column(JSON, nullable=False)
    hits: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
