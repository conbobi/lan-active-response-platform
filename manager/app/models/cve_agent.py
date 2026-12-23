"""Public vulnerability data preloaded for the CVE lookup agent: NVD CVEs and the CISA KEV catalog.

Two new tables, nothing existing is changed. Rows hold public data only (no host, incident or account data).
``source_url`` is written by the loader from a fixed template; the agent cites that link and no other.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import DateTime, Float, Index, JSON, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

J = JSON().with_variant(JSONB, "postgresql")

JOB_STATUSES = (
    "queued",
    "drafting",
    "validating",
    "needs_review",
    "approved",
    "active",
    "rejected",
    "failed",
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class CveCache(Base):
    """One CVE as published by NVD (API 2.0)."""
    __tablename__ = "cve_cache"

    cve_id: Mapped[str] = mapped_column(String(24), primary_key=True)
    description: Mapped[Optional[str]] = mapped_column(Text)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float)
    cvss_severity: Mapped[Optional[str]] = mapped_column(String(16))   # CRITICAL / HIGH / MEDIUM / LOW, or NULL
    cvss_version: Mapped[Optional[str]] = mapped_column(String(8))
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(128))
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    modified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    source_url: Mapped[str] = mapped_column(String(256))
    content_hash: Mapped[str] = mapped_column(String(64))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    __table_args__ = (Index("ix_cve_cache_modified_at", "modified_at"),
                      Index("ix_cve_cache_severity", "cvss_severity"))


class KevCache(Base):
    """One entry of the CISA Known Exploited Vulnerabilities catalog."""
    __tablename__ = "kev_cache"

    cve_id: Mapped[str] = mapped_column(String(24), primary_key=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(128))
    product: Mapped[Optional[str]] = mapped_column(String(128))
    name: Mapped[Optional[str]] = mapped_column(String(256))
    description: Mapped[Optional[str]] = mapped_column(Text)
    required_action: Mapped[Optional[str]] = mapped_column(Text)
    known_ransomware: Mapped[Optional[str]] = mapped_column(String(16))
    date_added: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    due_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    source_url: Mapped[str] = mapped_column(String(256))
    content_hash: Mapped[str] = mapped_column(String(64))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    __table_args__ = (Index("ix_kev_cache_date_added", "date_added"),)


class CveAgentRule(Base):
    """Source of truth for CVE/Harvest rule jobs and committed rules.

    Lifecycle ``status``: queued -> drafting -> validating -> needs_review -> approved -> active | rejected | failed.
    Draft-only safety: ``rule_candidate_id`` and ``policy_id`` stay NULL until an admin explicitly approves/commits.
    ``fingerprint`` enforces idempotency across job creation and commit.
    """
    __tablename__ = "cve_agent_rules"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    rule_candidate_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    policy_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    rule_name: Mapped[str] = mapped_column(String(256), default="")
    source_links: Mapped[List[str]] = mapped_column(J, default=list)
    mode: Mapped[str] = mapped_column(String(16), default="alert_only")  # alert_only | auto_block
    committed_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    committed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    autoblock_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    autoblock_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Phase A: Harvest Job lifecycle & durable step trace
    status: Mapped[str] = mapped_column(String(24), default="active", index=True)
    source_cve_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    input_text: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    draft_yaml: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    intent: Mapped[Optional[Dict[str, Any]]] = mapped_column(J, nullable=True)
    validation_result: Mapped[Optional[Dict[str, Any]]] = mapped_column(J, nullable=True)
    # PHASE 1: the incident a rule was bound to, plus the structured provenance table (each rule field ->
    # artifact -> source) and the self-verification result. Additive & nullable; filled by the harvest job.
    incident_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    provenance: Mapped[Optional[Dict[str, Any]]] = mapped_column(J, nullable=True)
    steps: Mapped[List[Dict[str, Any]]] = mapped_column(J, default=list)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)
