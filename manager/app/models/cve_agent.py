"""Public vulnerability data preloaded for the CVE lookup agent: NVD CVEs and the CISA KEV catalog.

Two new tables, nothing existing is changed. Rows hold public data only (no host, incident or account data).
``source_url`` is written by the loader from a fixed template; the agent cites that link and no other.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import DateTime, Float, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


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
