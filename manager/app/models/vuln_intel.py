"""Vulnerability intelligence: host inventory, cached CVE/OSV/KEV records, findings and their history.

A finding is "this package version on this Agent relates to this CVE, with this verdict". It is never an
incident: a published CVE says nothing about exploitation on the host.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy import Boolean, DateTime, Float, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

J = JSON().with_variant(JSONB, "postgresql")

CLASSIFICATIONS = ("CONFIRMED_AFFECTED", "LIKELY_AFFECTED", "POSSIBLY_AFFECTED", "NOT_AFFECTED", "UNKNOWN")
PATCH_STATUSES = ("FIX_AVAILABLE", "FIX_ESM_ONLY", "NO_FIX_YET", "FIXED_IN_INSTALLED", "NOT_APPLICABLE", "UNKNOWN")
INVENTORY_STATES = ("INVENTORY_NOT_COLLECTED", "INVENTORY_COLLECTING", "INVENTORY_READY", "INVENTORY_EMPTY",
                    "INVENTORY_STALE", "INVENTORY_FAILED", "UNSUPPORTED_PLATFORM")
INTELLIGENCE_STATES = ("INTELLIGENCE_NOT_INITIALIZED", "INTELLIGENCE_SYNCING", "INTELLIGENCE_READY",
                       "INTELLIGENCE_STALE", "INTELLIGENCE_FAILED")
ASSESSMENT_STATES = ("ASSESSMENT_NOT_RUN", "ASSESSMENT_RUNNING", "ASSESSMENT_COMPLETED_WITH_FINDINGS",
                     "ASSESSMENT_COMPLETED_NO_MATCH", "ASSESSMENT_PARTIAL", "ASSESSMENT_FAILED", "ASSESSMENT_INTERRUPTED")
SYNC_STATUSES = ("RUNNING", "SUCCESS", "PARTIAL", "FAILED", "INTERRUPTED")
REQUEST_STATES = ("PENDING", "SENT", "COMPLETED", "FAILED", "TIMEOUT", "OFFLINE", "UNSUPPORTED")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return uuid.uuid4().hex


class HostInventory(Base):
    """Latest package inventory snapshot reported by an Agent (one row per Agent)."""
    __tablename__ = "vuln_host_inventories"

    agent_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    os_id: Mapped[Optional[str]] = mapped_column(String(32))
    os_version: Mapped[Optional[str]] = mapped_column(String(32))
    codename: Mapped[Optional[str]] = mapped_column(String(32))
    ecosystem: Mapped[Optional[str]] = mapped_column(String(48))  # OSV ecosystem, e.g. "Debian:13"
    package_manager: Mapped[Optional[str]] = mapped_column(String(16))
    package_count: Mapped[int] = mapped_column(Integer, default=0)
    digest: Mapped[Optional[str]] = mapped_column(String(64))
    collected_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    collector_errors: Mapped[List[str]] = mapped_column(J, default=list)
    # Added with inventory schema v2 (older rows: NULL). See initializers.init_db.ensure_vuln_intel_schema.
    schema_version: Mapped[Optional[int]] = mapped_column(Integer)
    kernel_release: Mapped[Optional[str]] = mapped_column(String(64))
    arch: Mapped[Optional[str]] = mapped_column(String(16))
    raw_package_count: Mapped[Optional[int]] = mapped_column(Integer)      # entries the Agent sent, before validation
    listening_services: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(J)
    package_lists_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    request_id: Mapped[Optional[str]] = mapped_column(String(32))
    software: Mapped[Optional[Dict[str, Any]]] = mapped_column(J)   # summary of the service/software inventory


class InventoryPackage(Base):
    __tablename__ = "vuln_inventory_packages"
    __table_args__ = (
        UniqueConstraint("agent_id", "name", "arch", name="uq_vuln_pkg_agent_name_arch"),
        Index("ix_vuln_pkg_source", "source_name", "source_version"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    name: Mapped[str] = mapped_column(String(128))
    version: Mapped[str] = mapped_column(String(128))
    source_name: Mapped[str] = mapped_column(String(128))
    source_version: Mapped[str] = mapped_column(String(128))
    arch: Mapped[str] = mapped_column(String(16), default="")
    purl: Mapped[Optional[str]] = mapped_column(String(512))
    running: Mapped[bool] = mapped_column(Boolean, default=False)       # a running process executes a file of it
    listening: Mapped[bool] = mapped_column(Boolean, default=False)     # ... and that process holds a listen socket
    listen_ports: Mapped[List[int]] = mapped_column(J, default=list)
    processes: Mapped[List[str]] = mapped_column(J, default=list)       # executable paths, at most a few


class IntelRecord(Base):
    """Cached record from a source (OSV entry, NVD CVE). ``data`` is the validated subset we use."""
    __tablename__ = "vuln_intel_records"

    record_id: Mapped[str] = mapped_column(String(96), primary_key=True)   # e.g. NVD:CVE-2024-6387, OSV:DSA-5724-1
    source: Mapped[str] = mapped_column(String(16), index=True)            # NVD | OSV
    cve_ids: Mapped[List[str]] = mapped_column(J, default=list)
    modified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    data: Mapped[Dict[str, Any]] = mapped_column(J, default=dict)
    content_hash: Mapped[str] = mapped_column(String(64))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)


class PackageQueryCache(Base):
    """Which OSV record IDs affect (ecosystem, source package, version): lets correlation run offline."""
    __tablename__ = "vuln_package_queries"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)  # sha256(ecosystem|name|version)
    ecosystem: Mapped[str] = mapped_column(String(48))
    name: Mapped[str] = mapped_column(String(128))
    version: Mapped[str] = mapped_column(String(128))
    record_ids: Mapped[List[str]] = mapped_column(J, default=list)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class KevEntry(Base):
    __tablename__ = "vuln_kev_entries"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(128))
    product: Mapped[Optional[str]] = mapped_column(String(128))
    name: Mapped[Optional[str]] = mapped_column(String(256))
    date_added: Mapped[Optional[str]] = mapped_column(String(16))
    due_date: Mapped[Optional[str]] = mapped_column(String(16))
    known_ransomware: Mapped[Optional[str]] = mapped_column(String(16))
    catalog_version: Mapped[Optional[str]] = mapped_column(String(32))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class VulnFinding(Base):
    """Dedup key: Agent + package + CVE (+ arch). The verdict and version state are updated in place and every
    change is written to ``VulnFindingHistory``, so the same fact never raises a second alert."""
    __tablename__ = "vuln_findings"
    __table_args__ = (
        UniqueConstraint("dedup_key", name="uq_vuln_finding_dedup"),
        Index("ix_vuln_findings_agent_class", "agent_id", "classification"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    dedup_key: Mapped[str] = mapped_column(String(64))
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    package: Mapped[str] = mapped_column(String(128))
    source_package: Mapped[str] = mapped_column(String(128))
    installed_version: Mapped[str] = mapped_column(String(128))
    fixed_version: Mapped[Optional[str]] = mapped_column(String(128))
    classification: Mapped[str] = mapped_column(String(24), index=True)
    patch_status: Mapped[str] = mapped_column(String(24), default="UNKNOWN")
    version_state: Mapped[str] = mapped_column(String(160))   # part of what makes an alert "new"
    method: Mapped[str] = mapped_column(String(48))           # distro_tracker | cpe_upstream | ...
    severity: Mapped[Optional[str]] = mapped_column(String(16))
    cvss_score: Mapped[Optional[float]] = mapped_column(Float)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(160))
    distro_urgency: Mapped[Optional[str]] = mapped_column(String(32))
    kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    kev_date_added: Mapped[Optional[str]] = mapped_column(String(16))
    exposure: Mapped[str] = mapped_column(String(16), default="UNKNOWN")  # LISTENING | RUNNING | INSTALLED_ONLY
    priority: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    summary: Mapped[Optional[str]] = mapped_column(Text)
    evidence: Mapped[List[Dict[str, Any]]] = mapped_column(J, default=list)
    sources: Mapped[List[Dict[str, Any]]] = mapped_column(J, default=list)
    cve_published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    cve_modified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    intel_fetched_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))  # package upgraded/removed
    notified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    # Software beyond dpkg (added later; NULL = a dpkg package finding). See ensure_vuln_intel_schema.
    component_type: Mapped[Optional[str]] = mapped_column(String(16))     # dpkg | unmanaged | maven
    component_id: Mapped[Optional[str]] = mapped_column(String(32))
    install_path: Mapped[Optional[str]] = mapped_column(String(512))
    verification: Mapped[Optional[str]] = mapped_column(String(40))       # VERSION_MATCH | PRECONDITIONS_VERIFIED | ...
    cwe: Mapped[Optional[List[str]]] = mapped_column(J)
    preconditions: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(J)


class VulnFindingHistory(Base):
    __tablename__ = "vuln_finding_history"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    finding_id: Mapped[str] = mapped_column(String(32), index=True)
    change: Mapped[str] = mapped_column(String(32))  # CREATED | CLASSIFICATION | PATCH_PUBLISHED | KEV_ADDED | ...
    old_value: Mapped[Optional[str]] = mapped_column(String(160))
    new_value: Mapped[Optional[str]] = mapped_column(String(160))
    detail: Mapped[Optional[str]] = mapped_column(String(512))
    sync_run_id: Mapped[Optional[str]] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)


class IntelSyncRun(Base):
    __tablename__ = "vuln_intel_sync_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    trigger: Mapped[str] = mapped_column(String(16))     # schedule | manual
    actor: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="RUNNING", index=True)  # RUNNING|SUCCESS|PARTIAL|FAILED
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    stats: Mapped[Dict[str, Any]] = mapped_column(J, default=dict)
    source_status: Mapped[Dict[str, Any]] = mapped_column(J, default=dict)  # per source: ok/offline/error
    errors: Mapped[List[str]] = mapped_column(J, default=list)
    # Durable progress (written while the run works, not only at the end). See ensure_vuln_intel_schema.
    heartbeat_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    progress: Mapped[Optional[Dict[str, Any]]] = mapped_column(J)
    error_code: Mapped[Optional[str]] = mapped_column(String(48))


class IntelSettings(Base):
    __tablename__ = "vuln_intel_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    interval_hours: Mapped[int] = mapped_column(Integer, default=6)
    retention_days: Mapped[int] = mapped_column(Integer, default=180)
    nvd_window_days: Mapped[int] = mapped_column(Integer, default=2)
    updated_by: Mapped[Optional[str]] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class IntelAuditLog(Base):
    __tablename__ = "vuln_intel_audit_logs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(48), index=True)
    target: Mapped[Optional[str]] = mapped_column(String(128))
    detail: Mapped[Dict[str, Any]] = mapped_column(J, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)


class InventoryRequest(Base):
    """A read-only "collect package inventory" task sent to an Agent through the Agent command channel.

    At most one is active (PENDING/SENT) per Agent; automatic ones (onboarding, stale inventory) back off between
    attempts, so a reconnecting Agent never receives a stream of tasks."""
    __tablename__ = "vuln_inventory_requests"
    __table_args__ = (Index("ix_vuln_invreq_agent_status", "agent_id", "status"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    reason: Mapped[str] = mapped_column(String(24))          # ONBOARDING | STALE | MANUAL | ASSESSMENT | RETRY
    actor: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="PENDING")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    command_id: Mapped[Optional[str]] = mapped_column(String(64))
    error: Mapped[Optional[str]] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    next_attempt_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class VulnAssessment(Base):
    """One vulnerability assessment of one Agent: which inventory was checked against which intelligence, how
    much of it could be evaluated, and the outcome. "0 findings" alone never decides the status."""
    __tablename__ = "vuln_assessments"
    __table_args__ = (Index("ix_vuln_assess_agent_started", "agent_id", "started_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    trigger: Mapped[str] = mapped_column(String(16))          # sync | schedule | inventory | manual
    actor: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(40), default="ASSESSMENT_RUNNING")
    run_id: Mapped[Optional[str]] = mapped_column(String(64))       # decision trace of an orchestrated assessment
    sync_run_id: Mapped[Optional[str]] = mapped_column(String(32))
    inventory_digest: Mapped[Optional[str]] = mapped_column(String(64))
    inventory_collected_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    ecosystems: Mapped[List[str]] = mapped_column(J, default=list)
    packages_total: Mapped[int] = mapped_column(Integer, default=0)
    source_packages: Mapped[int] = mapped_column(Integer, default=0)
    source_packages_evaluated: Mapped[int] = mapped_column(Integer, default=0)
    unchecked: Mapped[List[str]] = mapped_column(J, default=list)   # source packages without intelligence (capped)
    findings_affected: Mapped[int] = mapped_column(Integer, default=0)
    findings_not_affected: Mapped[int] = mapped_column(Integer, default=0)
    counts: Mapped[Dict[str, Any]] = mapped_column(J, default=dict)
    intelligence: Mapped[Dict[str, Any]] = mapped_column(J, default=dict)  # state + freshness at assessment time
    errors: Mapped[List[str]] = mapped_column(J, default=list)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    report_generated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    current_stage: Mapped[Optional[str]] = mapped_column(String(48))
    heartbeat_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    progress: Mapped[Optional[Dict[str, Any]]] = mapped_column(J)


class SoftwareComponent(Base):
    """A piece of software found on an Agent, with how its identity was established. The id is stable for the
    same Agent + kind + path + version, so evidence IDs keep pointing at the same component across inventories."""
    __tablename__ = "vuln_software_components"
    __table_args__ = (Index("ix_vuln_sw_agent_kind", "agent_id", "kind"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    kind: Mapped[str] = mapped_column(String(16))              # service | unmanaged | jar
    product: Mapped[Optional[str]] = mapped_column(String(128))
    vendor: Mapped[Optional[str]] = mapped_column(String(128))
    version: Mapped[Optional[str]] = mapped_column(String(128))
    identity_source: Mapped[Optional[str]] = mapped_column(String(64))  # dpkg | version_header | pom.properties | ...
    managed: Mapped[bool] = mapped_column(Boolean, default=False)
    package: Mapped[Optional[str]] = mapped_column(String(128))         # dpkg owner of the executable
    exe_path: Mapped[Optional[str]] = mapped_column(String(512))
    install_path: Mapped[Optional[str]] = mapped_column(String(512))
    sha256: Mapped[Optional[str]] = mapped_column(String(64))
    user: Mapped[Optional[str]] = mapped_column(String(64))
    ports: Mapped[List[Dict[str, Any]]] = mapped_column(J, default=list)
    parent_id: Mapped[Optional[str]] = mapped_column(String(32))        # JAR → the service that loads it
    facts: Mapped[Dict[str, Any]] = mapped_column(J, default=dict)      # build options, modules, indicators, manifest
    assessment: Mapped[Dict[str, Any]] = mapped_column(J, default=dict) # status of the last CVE assessment
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class HostWeakness(Base):
    """A security weakness that is not (necessarily) a CVE: unsupported OS, legacy protocol, exposed service,
    excessive privilege, writable executable path, suspicious source/binary. Never evidence of exploitation."""
    __tablename__ = "vuln_host_weaknesses"
    __table_args__ = (UniqueConstraint("dedup_key", name="uq_vuln_weakness_dedup"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    dedup_key: Mapped[str] = mapped_column(String(64))
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(40))             # OBSERVED | NEEDS_VERIFICATION | VERIFIED_MODIFIED_BUILD ...
    component_id: Mapped[Optional[str]] = mapped_column(String(32))
    detail: Mapped[Optional[str]] = mapped_column(Text)
    evidence: Mapped[List[Dict[str, Any]]] = mapped_column(J, default=list)
    references: Mapped[List[Dict[str, Any]]] = mapped_column(J, default=list)
    remediation: Mapped[Optional[str]] = mapped_column(String(512))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
