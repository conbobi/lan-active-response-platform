"""Continuous vulnerability monitoring: sync sources into the cache, correlate every inventory, upsert findings.

A sync never raises an incident and never changes a host: it only reads the Internet (through the allowlisted
client) and writes findings. When a source is offline the run continues on the cached data and is marked
PARTIAL, with the age of the data it used.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from sqlalchemy import delete, select

from app.models.vuln_intel import (
    HostInventory, IntelAuditLog, IntelRecord, IntelSettings, IntelSyncRun, InventoryPackage, KevEntry,
    PackageQueryCache, VulnAssessment, VulnFinding, VulnFindingHistory,
)
from app.services.vuln_intel import connectors as c
from app.services.vuln_intel.correlation import (
    LOW_URGENCY, SUPPORTED_ECOSYSTEMS, Candidate, correlate, cpe_hits, query_ecosystems, tracker_identity,
)
from app.services.vuln_intel.http import IntelFetchError, IntelHttpClient

logger = logging.getLogger("larp.vuln_intel.monitor")

ALERT_CLASSES = {"CONFIRMED_AFFECTED", "LIKELY_AFFECTED", "POSSIBLY_AFFECTED"}
MAX_OSV_FETCH = int(os.getenv("VULN_MAX_OSV_FETCH", "8000"))
OSV_CONCURRENCY = int(os.getenv("VULN_OSV_CONCURRENCY", "8"))
OSV_BATCH = 200  # records fetched between two commits (progress is durable, a crash keeps what was fetched)
ACTIVE_SYNC_RUNS: set = set()  # sync runs executing in this Manager process (stale detection)
MAX_NVD_LOOKUPS = int(os.getenv("VULN_MAX_NVD_LOOKUPS", "40" if os.getenv("NVD_API_KEY") else "12"))
KEV_FRESH_FOR = timedelta(hours=24)
FULL_TRIGGERS = ("schedule", "manual")
MAX_UNCHECKED_LISTED = 50
_sync_lock: Optional[asyncio.Lock] = None


def sync_lock() -> asyncio.Lock:
    """Syncs and per-Agent assessments write the same cache and finding rows: one at a time per Manager."""
    global _sync_lock
    if _sync_lock is None:
        _sync_lock = asyncio.Lock()
    return _sync_lock


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


async def get_settings(db) -> IntelSettings:
    row = await db.get(IntelSettings, 1)
    if row is None:
        row = IntelSettings(id=1)
        db.add(row)
        await db.flush()
    return row


async def audit(db, actor: str, action: str, target: Optional[str] = None, **detail) -> None:
    db.add(IntelAuditLog(actor=actor, action=action, target=target, detail=detail))


def _query_key(ecosystem: str, name: str, version: str) -> str:
    return hashlib.sha256(f"{ecosystem}|{name}|{version}".encode()).hexdigest()


async def _store_record(db, source: str, record_id: str, data: Dict[str, Any], cves: List[str],
                        published: Any, modified: Any) -> None:
    key = f"{source}:{record_id}"
    row = await db.get(IntelRecord, key)
    values = dict(source=source, cve_ids=cves, data=data, content_hash=c.content_hash(data),
                  published_at=c._time(published), modified_at=c._time(modified), fetched_at=utcnow())
    if row is None:
        db.add(IntelRecord(record_id=key, **values))
    else:
        for name, value in values.items():
            setattr(row, name, value)


class SyncContext:
    def __init__(self, db, run: IntelSyncRun, client: IntelHttpClient, progress_hook: Optional[Callable] = None):
        self.db, self.run, self.client = db, run, client
        self.stats: Dict[str, Any] = {}
        self.sources: Dict[str, Any] = {}
        self.errors: List[str] = []
        self.hook = progress_hook
        self.missing_records = 0  # records named by a cached OSV answer but absent from the cache

    async def persist(self, phase: str, **counts) -> None:
        """Commit the work so far and record where the run is: per-source status, errors, progress, heartbeat.
        Readers (dashboard, stale detection) see a running sync as it advances, not only when it ends."""
        progress = {"phase": phase, **counts, "at": utcnow().isoformat()}
        self.run.source_status, self.run.errors = dict(self.sources), list(self.errors[:50])
        self.run.progress, self.run.heartbeat_at = progress, utcnow()
        await self.db.commit()
        if self.hook is not None:
            try:
                await self.hook(progress)
            except Exception:  # a progress observer never breaks the sync
                logger.debug("progress hook failed", exc_info=True)

    def offline(self, source: str, exc: Exception, cached_at: Optional[datetime] = None):
        kind = getattr(exc, "kind", type(exc).__name__)
        self.sources[source] = {"status": "OFFLINE", "error": f"{kind}: {str(exc)[:160]}", "error_code": kind,
                                "cached_at": cached_at.isoformat() if cached_at else None,
                                "attempted_at": utcnow().isoformat()}
        self.errors.append(f"{source}: {kind}")


async def sync_kev(ctx: SyncContext) -> Dict[str, Dict[str, Any]]:
    db = ctx.db
    try:
        version, entries = await c.fetch_kev_catalog(ctx.client)
        await db.execute(delete(KevEntry).execution_options(synchronize_session=False))
        now = utcnow()
        for entry in entries:
            db.add(KevEntry(**entry, catalog_version=version, fetched_at=now))
        await db.flush()
        ctx.sources["CISA_KEV"] = {"status": "OK", "catalog_version": version, "entries": len(entries),
                                   "fetched_at": now.isoformat()}
    except (IntelFetchError, ValueError) as exc:
        newest = await db.scalar(select(KevEntry.fetched_at).order_by(KevEntry.fetched_at.desc()).limit(1))
        ctx.offline("CISA_KEV", exc, newest)
    await ctx.persist("kev")
    rows = (await db.scalars(select(KevEntry))).all()
    return {r.cve_id: {"date_added": r.date_added, "due_date": r.due_date, "name": r.name,
                       "known_ransomware": r.known_ransomware} for r in rows}


async def sync_nvd_recent(ctx: SyncContext, settings: IntelSettings) -> None:
    db = ctx.db
    # Only full runs fetched the NVD window; targeted (per-Agent) and cache-only runs did not.
    last = await db.scalar(select(IntelSyncRun.started_at).where(IntelSyncRun.status.in_(("SUCCESS", "PARTIAL")),
                                                                  IntelSyncRun.trigger.in_(FULL_TRIGGERS),
                                                                  IntelSyncRun.id != ctx.run.id)
                           .order_by(IntelSyncRun.started_at.desc()).limit(1))
    end = utcnow()
    # Since the last good run (1 h overlap), at most 30 days back; first run: the configured window.
    start = (max(_aware(last) - timedelta(hours=1), end - timedelta(days=30)) if last
             else end - timedelta(days=max(settings.nvd_window_days, 1)))
    try:
        records, meta = await c.fetch_recent_cves(ctx.client, start, end, api_key=os.getenv("NVD_API_KEY"))
        for rec in records:
            await _store_record(db, "NVD", rec["cve_id"], rec, [rec["cve_id"]], rec["published"], rec["modified"])
        ctx.sources["NVD"] = {"status": "OK", "window_start": start.isoformat(), "window_end": end.isoformat(),
                              "records": len(records), **meta}
        if meta.get("truncated"):
            ctx.errors.append("NVD: page budget reached, window truncated")
    except (IntelFetchError, ValueError) as exc:
        ctx.offline("NVD", exc)
    await ctx.persist("nvd")


async def sync_osv(ctx: SyncContext, inventories: List[HostInventory],
                   packages: Dict[str, List[Dict[str, Any]]]) -> Dict[Tuple[str, str, str], List[str]]:
    """OSV query per distinct (ecosystem, source package, version); fetch records that are new or changed."""
    db = ctx.db
    queries = sorted({(eco, p["source_name"], p["source_version"])
                      for inv in inventories if inv.ecosystem for eco in query_ecosystems(inv.ecosystem)
                      for p in packages.get(inv.agent_id, [])})
    ids_by_query: Dict[Tuple[str, str, str], List[str]] = {}
    online = True
    try:
        answers = await c.query_package_vulnerabilities(ctx.client, queries) if queries else {}
    except (IntelFetchError, ValueError) as exc:
        online, answers = False, {}
        ctx.offline("OSV", exc)
    fetched = reused = failed = 0
    truncated = False
    if online:
        for query, vulns in answers.items():
            ids_by_query[query] = [v["id"] for v in vulns]
            key = _query_key(*query)
            row = await db.get(PackageQueryCache, key)
            if row is None:
                db.add(PackageQueryCache(key=key, ecosystem=query[0], name=query[1], version=query[2],
                                         record_ids=ids_by_query[query]))
            else:
                row.record_ids, row.fetched_at = ids_by_query[query], utcnow()
        wanted = {v["id"]: v.get("modified") for vulns in answers.values() for v in vulns}
        todo = []
        for osv_id, modified in wanted.items():
            cached = await db.get(IntelRecord, f"OSV:{osv_id}")
            if cached is not None and modified and _aware(cached.modified_at) == c._time(modified):
                reused += 1
            else:
                todo.append(osv_id)
        if len(todo) > MAX_OSV_FETCH:
            ctx.errors.append(f"OSV: record fetch budget reached ({MAX_OSV_FETCH}/{len(todo)}); remaining records next run")
            truncated, todo = True, todo[:MAX_OSV_FETCH]  # records not fetched are missing: never a full result
        ctx.sources["OSV"] = {"status": "RUNNING", "queries": len(queries), "records": len(wanted), "to_fetch": len(todo),
                              "reused_from_cache": reused}
        await ctx.persist("osv_records", done=0, total=len(todo), reused=reused)
        sem = asyncio.Semaphore(OSV_CONCURRENCY)

        async def one(osv_id):
            async with sem:
                try:
                    return osv_id, c.parse_osv(await c.get_osv_record(ctx.client, osv_id)), None
                except (IntelFetchError, ValueError) as exc:
                    return osv_id, None, exc

        for start in range(0, len(todo), OSV_BATCH):
            for osv_id, parsed, exc in await asyncio.gather(*(one(i) for i in todo[start:start + OSV_BATCH])):
                if parsed is not None:
                    await _store_record(db, "OSV", osv_id, parsed, parsed["cve_ids"], parsed["published"], parsed["modified"])
                    fetched += 1
                else:
                    failed += 1
                    if failed <= 5:
                        ctx.errors.append(f"OSV {osv_id}: {getattr(exc, 'kind', 'INVALID')}")
            ctx.sources["OSV"].update(fetched=fetched, failed=failed)
            await ctx.persist("osv_records", done=min(start + OSV_BATCH, len(todo)), total=len(todo), reused=reused)
        ctx.sources["OSV"] = {"status": "OK" if not failed and not truncated else "DEGRADED", "queries": len(queries),
                              "budget_exhausted": truncated, "attempted_at": utcnow().isoformat(),
                              "records": len(wanted), "fetched": fetched, "reused_from_cache": reused, "failed": failed}
    else:
        for query in queries:
            row = await db.get(PackageQueryCache, _query_key(*query))
            if row is not None:
                ids_by_query[query] = list(row.record_ids or [])
        ctx.sources["OSV"]["cached_queries"] = len(ids_by_query)
    await ctx.persist("osv")
    return ids_by_query


async def _distro_by_cve(ctx: SyncContext, ecosystem: str, cves: List[str]) -> Dict[str, Dict[str, Any]]:
    """DEBIAN-CVE-/UBUNTU-CVE- records by id, for CVEs whose upstream CPE range matched (backport check)."""
    prefix = "DEBIAN-" if ecosystem.startswith("Debian") else "UBUNTU-" if ecosystem.startswith("Ubuntu") else None
    out: Dict[str, Dict[str, Any]] = {}
    if not prefix:
        return out
    for cve in cves:
        osv_id = prefix + cve
        cached = await ctx.db.get(IntelRecord, f"OSV:{osv_id}")
        if cached is not None and utcnow() - _aware(cached.fetched_at) < timedelta(hours=6):
            out[cve] = cached.data
            continue
        try:
            parsed = c.parse_osv(await c.get_osv_record(ctx.client, osv_id))
            await _store_record(ctx.db, "OSV", osv_id, parsed, parsed["cve_ids"], parsed["published"], parsed["modified"])
            out[cve] = parsed
        except IntelFetchError as exc:
            if exc.status == 404:
                continue  # the distro tracker has no entry for this CVE yet
            if cached is not None:
                out[cve] = cached.data
    return out


async def _nvd_for(ctx: SyncContext, cves: List[str], budget: List[int]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for cve in cves:
        cached = await ctx.db.get(IntelRecord, f"NVD:{cve}")
        if cached is not None:
            out[cve] = cached.data
            continue
        if budget[0] <= 0 or ctx.sources.get("NVD", {}).get("status") == "OFFLINE":
            continue
        budget[0] -= 1
        try:
            rec = await c.lookup_cve(ctx.client, cve, api_key=os.getenv("NVD_API_KEY"))
        except (IntelFetchError, ValueError) as exc:
            ctx.errors.append(f"NVD {cve}: {getattr(exc, 'kind', 'INVALID')}")
            continue
        if rec:
            await _store_record(ctx.db, "NVD", cve, rec, [cve], rec["published"], rec["modified"])
            out[cve] = rec
    return out


def alertable(classification: str, urgency: Optional[str], kev: bool) -> bool:
    """A finding worth an alert: affected, and either in CISA KEV or not rated negligible by the distro."""
    if classification not in ALERT_CLASSES:
        return False
    return kev or (urgency or "") not in LOW_URGENCY


def package_rows(rows: List[InventoryPackage]) -> List[Dict[str, Any]]:
    """Inventory rows with source_name/source_version as the distro tracker names them (see tracker_identity)."""
    out = []
    for r in rows:
        row = {"name": r.name, "version": r.version, "source_name": r.source_name, "source_version": r.source_version,
               "arch": r.arch, "running": r.running, "listening": r.listening, "listen_ports": r.listen_ports or [],
               "processes": r.processes or []}
        identity = tracker_identity(row)
        if identity is not None:
            row["source_name"], row["source_version"] = identity
            out.append(row)
    return out


def installed_versions(packages: List[Dict[str, Any]]) -> Dict[str, set]:
    versions: Dict[str, set] = {}
    for p in packages:
        versions.setdefault(p["source_name"], set()).add(p["source_version"])
    return versions


async def cached_ids(db, inv: HostInventory, packages: List[Dict[str, Any]]):
    """OSV answers cached for this inventory: ({(ecosystem, source, version): [record ids]}, unchecked sources).

    A source package is evaluated only when every ecosystem it must be checked in has a cached answer."""
    ids: Dict[Tuple[str, str, str], List[str]] = {}
    unchecked: List[str] = []
    ecosystems = query_ecosystems(inv.ecosystem)
    for key in sorted({(p["source_name"], p["source_version"]) for p in packages}):
        complete = True
        for eco in ecosystems:
            row = await db.get(PackageQueryCache, _query_key(eco, *key))
            if row is None:
                complete = False
            else:
                ids[(eco, *key)] = list(row.record_ids or [])
        if not complete:
            unchecked.append(f"{key[0]} {key[1]}")
    return ids, unchecked


async def correlate_host_inventory(ctx: SyncContext, inv: HostInventory, packages: List[Dict[str, Any]],
                                   ids_by_query, kev, nvd_budget: List[int]) -> List[Candidate]:
    db = ctx.db
    ecosystems = query_ecosystems(inv.ecosystem)
    distro_records: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for p in packages:
        key = (p["source_name"], p["source_version"])
        if key in distro_records:
            continue
        ids = list(dict.fromkeys(i for eco in ecosystems for i in ids_by_query.get((eco, *key), [])))
        rows = [await db.get(IntelRecord, f"OSV:{i}") for i in ids]
        ctx.missing_records += sum(1 for r in rows if r is None)
        distro_records[key] = [r.data for r in rows if r is not None]
    nvd_cached = {r.data["cve_id"]: r.data for r in (await db.scalars(select(IntelRecord).where(
        IntelRecord.source == "NVD"))).all() if r.data.get("cpes")}
    hits = cpe_hits(packages, {"ecosystem": inv.ecosystem, "codename": inv.codename}, nvd_cached)
    distro_by_cve = await _distro_by_cve(ctx, inv.ecosystem or "", sorted({cve for cve, _ in hits}))
    inventory = {"ecosystem": inv.ecosystem, "codename": inv.codename, "ecosystems": ecosystems}
    first = correlate(inv.agent_id, inventory, packages,
                      distro_records=distro_records, nvd_records={cve: nvd_cached[cve] for cve, _ in hits},
                      kev=kev, distro_by_cve=distro_by_cve)
    # CVSS for the CVEs that matter, most urgent first (NVD rate limit: a budget per run, the rest next run).
    wanted = [cand.cve_id for cand in sorted(first, key=lambda c: (not c.kev, -c.priority))
              if cand.classification in ALERT_CLASSES]
    nvd = await _nvd_for(ctx, list(dict.fromkeys(wanted)), nvd_budget)
    nvd.update({cve: nvd_cached[cve] for cve, _ in hits})
    return correlate(inv.agent_id, inventory, packages,
                     distro_records=distro_records, nvd_records=nvd, kev=kev, distro_by_cve=distro_by_cve,
                     fetched_at=ctx.run.started_at)


def _history(db, finding_id, change, old, new, detail, run_id):
    db.add(VulnFindingHistory(finding_id=finding_id, change=change, old_value=None if old is None else str(old)[:160],
                              new_value=None if new is None else str(new)[:160], detail=detail, sync_run_id=run_id))


SOFTWARE_TYPES = ("unmanaged", "maven")


async def upsert_findings(db, agent_id: str, candidates: List[Candidate], run_id: Optional[str],
                          inventory_versions: Dict[str, set], *, scope: str = "dpkg") -> Dict[str, int]:
    """One row per Agent + source package (or component) + CVE + installed version. Returns counters.

    ``scope`` "dpkg" or "software": only findings of that kind are compared/resolved, so assessing one kind never
    resolves the other."""
    counts = {"new": 0, "updated": 0, "unchanged": 0, "resolved": 0, "new_alerts": 0, "baseline": 0}
    kind = (VulnFinding.component_type.in_(SOFTWARE_TYPES) if scope == "software"
            else (VulnFinding.component_type.is_(None) | (VulnFinding.component_type == "dpkg")))
    existing = {f.dedup_key: f for f in (await db.scalars(select(VulnFinding).where(
        VulnFinding.agent_id == agent_id, kind))).all()}
    # The first correlation of an Agent records what is already there (baseline) instead of alerting on every
    # long-standing open CVE; later runs alert only on what is new for this Agent.
    baseline = not existing
    now = utcnow()
    seen = set()
    for cand in candidates:
        seen.add(cand.dedup_key)
        values = dict(
            fixed_version=cand.fixed_version, classification=cand.classification, patch_status=cand.patch_status,
            version_state=cand.version_state, method=cand.method, severity=cand.severity,
            cvss_score=((cand.nvd or {}).get("cvss") or {}).get("score"),
            cvss_vector=((cand.nvd or {}).get("cvss") or {}).get("vector"), distro_urgency=cand.urgency,
            kev=bool(cand.kev), kev_date_added=(cand.kev or {}).get("date_added"), exposure=cand.group.exposure,
            priority=cand.priority, summary=(cand.summary or "")[:4000] or None, evidence=cand.evidence,
            sources=cand.sources, cve_published_at=c._time(cand.published), cve_modified_at=c._time(cand.modified),
            intel_fetched_at=now, last_seen_at=now, component_type=cand.component_type, component_id=cand.component_id,
            install_path=cand.install_path, verification=cand.verification, cwe=cand.cwe,
            preconditions=cand.preconditions,
        )
        row = existing.get(cand.dedup_key)
        if row is None:
            row = VulnFinding(dedup_key=cand.dedup_key, agent_id=agent_id, cve_id=cand.cve_id,
                              package=", ".join(sorted(b["name"] for b in cand.group.binaries))[:128],
                              source_package=cand.group.name, installed_version=cand.group.version,
                              first_seen_at=now, **values)
            if alertable(cand.classification, cand.urgency, bool(cand.kev)) and (not baseline or cand.kev):
                row.notified_at = now
                counts["new_alerts"] += 1
            elif baseline:
                counts["baseline"] += 1
            db.add(row)
            await db.flush()
            _history(db, row.id, "CREATED", None, cand.classification, f"Phương pháp {cand.method}", run_id)
            counts["new"] += 1
            continue
        changed = False
        for field_name, change in (("classification", "CLASSIFICATION"), ("patch_status", "PATCH_STATUS"),
                                   ("fixed_version", "FIXED_VERSION"), ("kev", "KEV_STATUS"),
                                   ("verification", "VERIFICATION")):
            old, new = getattr(row, field_name), values[field_name]
            if old == new:
                continue
            if change == "PATCH_STATUS" and old == "NO_FIX_YET" and new == "FIX_AVAILABLE":
                change, detail = "PATCH_PUBLISHED", "Distro/vendor đã công bố bản vá cho phiên bản này."
            elif change == "KEV_STATUS" and new:
                change, detail = "KEV_ADDED", "CVE được thêm vào CISA KEV."
            else:
                detail = None
            _history(db, row.id, change, old, new, detail, run_id)
            changed = True
        if row.resolved_at is not None:
            _history(db, row.id, "REOPENED", "RESOLVED", cand.classification, None, run_id)
            row.resolved_at = None
            changed = True
        if values["kev"] and not row.kev and row.classification in ALERT_CLASSES:
            row.notified_at = now
            counts["new_alerts"] += 1
        for name, value in values.items():
            setattr(row, name, value)
        counts["updated" if changed else "unchanged"] += 1
    for key, row in existing.items():
        if key in seen or row.resolved_at is not None:
            continue
        installed = inventory_versions.get(row.component_id or row.source_package) or set()
        if row.installed_version in installed:
            continue  # same version still installed, record not returned this run (offline/budget): keep as is
        row.resolved_at = now
        _history(db, row.id, "RESOLVED", row.installed_version, ", ".join(sorted(installed)) or "removed",
                 "Package đã được nâng cấp hoặc gỡ khỏi máy.", run_id)
        counts["resolved"] += 1
    await db.flush()
    return counts


async def apply_retention(db, settings: IntelSettings) -> Dict[str, int]:
    cutoff = utcnow() - timedelta(days=max(settings.retention_days, 7))
    sync = {"synchronize_session": False}  # bulk deletes; objects in this session are not evaluated in Python
    runs = await db.execute(delete(IntelSyncRun).where(IntelSyncRun.started_at < cutoff).execution_options(**sync))
    old = (await db.scalars(select(VulnFinding.id).where(VulnFinding.resolved_at.is_not(None),
                                                         VulnFinding.resolved_at < cutoff))).all()
    if old:
        await db.execute(delete(VulnFindingHistory).where(VulnFindingHistory.finding_id.in_(old)).execution_options(**sync))
        await db.execute(delete(VulnFinding).where(VulnFinding.id.in_(old)).execution_options(**sync))
    audit_rows = await db.execute(delete(IntelAuditLog).where(IntelAuditLog.created_at < cutoff - timedelta(days=185))
                                  .execution_options(**sync))
    return {"sync_runs": runs.rowcount or 0, "resolved_findings": len(old), "audit_logs": audit_rows.rowcount or 0}


def supported(inv: Optional[HostInventory]) -> bool:
    return bool(inv and (inv.ecosystem or "").startswith(SUPPORTED_ECOSYSTEMS))


async def open_affected(db, agent_id: str) -> Tuple[int, int]:
    rows = (await db.execute(select(VulnFinding.classification).where(
        VulnFinding.agent_id == agent_id, VulnFinding.resolved_at.is_(None)))).scalars().all()
    affected = sum(1 for c in rows if c in ALERT_CLASSES)
    return affected, sum(1 for c in rows if c == "NOT_AFFECTED")


async def assess_agent(ctx: SyncContext, inv: HostInventory, kev, budget: List[int], *, trigger: str, actor: str,
                       assessment: Optional[VulnAssessment] = None, include_software: bool = True) -> VulnAssessment:
    """Correlate one inventory against the cached intelligence, upsert its findings and record the outcome.

    The status says how much was evaluated, not only how many findings came out: an inventory whose packages
    have no cached intelligence is PARTIAL, never "no match"."""
    db = ctx.db
    packages = package_rows((await db.scalars(select(InventoryPackage).where(
        InventoryPackage.agent_id == inv.agent_id))).all())
    if assessment is None:
        assessment = VulnAssessment(agent_id=inv.agent_id, trigger=trigger, actor=actor)
        db.add(assessment)
    assessment.status, assessment.sync_run_id = "ASSESSMENT_RUNNING", ctx.run.id
    assessment.inventory_digest, assessment.inventory_collected_at = inv.digest, inv.collected_at
    assessment.ecosystems = query_ecosystems(inv.ecosystem)
    assessment.packages_total = inv.package_count
    await db.flush()
    ids, unchecked = await cached_ids(db, inv, packages)
    sources = {(p["source_name"], p["source_version"]) for p in packages}
    cands = await correlate_host_inventory(ctx, inv, packages, ids, kev, budget)
    counts = await upsert_findings(db, inv.agent_id, cands, ctx.run.id, installed_versions(packages))
    sw = None
    if include_software:
        from app.services.vuln_intel import software
        sw = await software.assess(db, ctx.client, inv, kev, ctx.run.id,
                                   allow_online=not isinstance(ctx.client, _OfflineClient))
    affected, not_affected = await open_affected(db, inv.agent_id)
    osv = ctx.sources.get("OSV") or {}
    errors = [e for e in ctx.errors if e.startswith(("OSV", "CISA_KEV"))][:20]
    assessment.source_packages = len(sources)
    assessment.source_packages_evaluated = len(sources) - len(unchecked)
    assessment.unchecked = unchecked[:MAX_UNCHECKED_LISTED]
    assessment.findings_affected, assessment.findings_not_affected = affected, not_affected
    assessment.counts = {**counts, "unchecked_total": len(unchecked), "candidates": len(cands),
                         "packages_skipped": max(0, (inv.package_count or 0) - len(packages)),
                         "rejected_backport": sum(1 for x in cands if x.classification == "NOT_AFFECTED"),
                         "records_missing": ctx.missing_records}
    if sw is not None:
        assessment.counts["software"] = {k: v for k, v in sw.items() if k != "counts"}
        errors += sw["errors"][:5]
    assessment.errors = errors
    if ctx.missing_records:
        errors.append(f"OSV: {ctx.missing_records} bản ghi được tham chiếu chưa có trong cache (đồng bộ chưa xong)")
    if (unchecked or ctx.missing_records or osv.get("status") in ("OFFLINE", "DEGRADED", "RUNNING")
            or (sw is not None and not sw["complete"])):
        assessment.status = "ASSESSMENT_PARTIAL"
    else:
        assessment.status = "ASSESSMENT_COMPLETED_WITH_FINDINGS" if affected else "ASSESSMENT_COMPLETED_NO_MATCH"
    assessment.finished_at = utcnow()
    await db.flush()
    return assessment


async def _cached_kev(db) -> Tuple[Dict[str, Dict[str, Any]], Optional[datetime]]:
    rows = (await db.scalars(select(KevEntry))).all()
    newest = max((_aware(r.fetched_at) for r in rows), default=None)
    return ({r.cve_id: {"date_added": r.date_added, "due_date": r.due_date, "name": r.name,
                        "known_ransomware": r.known_ransomware} for r in rows}, newest)


async def run_sync(session_factory: Callable, *, trigger: str, actor: str,
                   client_factory: Callable[[], IntelHttpClient] = IntelHttpClient,
                   run_id: Optional[str] = None, agent_ids: Optional[List[str]] = None,
                   correlate_agents: bool = True, progress_hook: Optional[Callable] = None) -> str:
    """Refresh the intelligence and assess every inventory (or only ``agent_ids``).

    A targeted run (one Agent: onboarding or "check now") refreshes OSV for that Agent's packages only, reuses a
    KEV catalog younger than 24 h and skips the NVD time window, so it costs a few requests."""
    async with sync_lock():
        return await _run_sync(session_factory, trigger=trigger, actor=actor, client_factory=client_factory,
                               run_id=run_id, agent_ids=agent_ids, correlate_agents=correlate_agents,
                               progress_hook=progress_hook)


async def _run_sync(session_factory, *, trigger, actor, client_factory, run_id, agent_ids, correlate_agents,
                    progress_hook=None):
    targeted = agent_ids is not None
    async with session_factory() as db:
        run = await db.get(IntelSyncRun, run_id) if run_id else None
        if run is None:
            run = IntelSyncRun(trigger=trigger, actor=actor)
            db.add(run)
        await db.commit()
        settings = await get_settings(db)
        client = client_factory()
        ctx = SyncContext(db, run, client, progress_hook)
        assessments: Dict[str, str] = {}
        run_pk = run.id  # read now: after a rollback the instance is expired and must not lazy-load (async)
        ACTIVE_SYNC_RUNS.add(run_pk)
        try:
            kev, kev_at = await _cached_kev(db)
            if targeted and kev and kev_at and utcnow() - kev_at < KEV_FRESH_FOR:
                ctx.sources["CISA_KEV"] = {"status": "CACHED", "fetched_at": kev_at.isoformat(), "entries": len(kev)}
            else:
                kev = await sync_kev(ctx)
            if targeted:
                ctx.sources["NVD"] = {"status": "SKIPPED", "reason": "targeted run: CVSS lookups only"}
            else:
                await sync_nvd_recent(ctx, settings)
            await db.commit()
            stmt = select(HostInventory)
            if targeted:
                stmt = stmt.where(HostInventory.agent_id.in_(agent_ids or [""]))
            inventories = (await db.scalars(stmt)).all()
            packages = {inv.agent_id: package_rows((await db.scalars(select(InventoryPackage).where(
                InventoryPackage.agent_id == inv.agent_id))).all()) for inv in inventories if supported(inv)}
            await sync_osv(ctx, [inv for inv in inventories if supported(inv)], packages)
            await db.commit()
            totals: Dict[str, int] = {}
            budget = [MAX_NVD_LOOKUPS]
            unsupported = [inv.agent_id for inv in inventories if not supported(inv)]
            if correlate_agents:
                for inv in inventories:
                    if not supported(inv) or not packages.get(inv.agent_id):
                        continue
                    row = await assess_agent(ctx, inv, kev, budget, trigger=trigger, actor=actor)
                    assessments[inv.agent_id] = row.id
                    for key, value in (row.counts or {}).items():
                        if isinstance(value, int):
                            totals[key] = totals.get(key, 0) + value
                    await db.commit()
            ctx.stats = {"agents": len(inventories), "unsupported_agents": unsupported, **totals,
                         "assessments": assessments, "targeted": targeted,
                         # Agents whose packages were refreshed by this run (also when it did not correlate them).
                         "refreshed_agents": sorted(packages)[:200],
                         "nvd_lookups_used": MAX_NVD_LOOKUPS - budget[0], "http_requests": client.requests}
            if not targeted:
                ctx.stats["retention"] = await apply_retention(db, settings)
            run.status = "PARTIAL" if ctx.errors else "SUCCESS"
        except asyncio.CancelledError:
            # Stage/overall timeout or shutdown: what was committed stays; the run never stays RUNNING. The
            # cancelled session may be mid-statement, so the final state is written through a fresh session.
            run_id_, sources, errors = run_pk, dict(ctx.sources), list(ctx.errors)
            try:
                await asyncio.shield(_mark_interrupted(session_factory, run_id_, sources, errors))
            except Exception:  # never replace the cancellation with a cleanup error
                logger.exception("could not mark sync run %s interrupted", run_id_)
            ACTIVE_SYNC_RUNS.discard(run_id_)
            raise
        except Exception as exc:  # recorded on the run; never propagates to the scheduler loop
            logger.exception("vulnerability sync failed")
            await db.rollback()
            run = await db.get(IntelSyncRun, run_pk)
            ctx.errors.append(f"{type(exc).__name__}: {str(exc)[:200]}")
            run.status, run.error_code = "FAILED", type(exc).__name__[:48]
            for agent_id in (agent_ids or []) if correlate_agents else []:  # only runs that were to assess them
                if agent_id not in assessments:
                    db.add(VulnAssessment(agent_id=agent_id, trigger=trigger, actor=actor, status="ASSESSMENT_FAILED",
                                          sync_run_id=run.id, errors=ctx.errors[-3:], finished_at=utcnow()))
        finally:
            ACTIVE_SYNC_RUNS.discard(run_pk)
            await client.aclose()
        run.finished_at = run.heartbeat_at = utcnow()
        run.stats, run.source_status, run.errors = ctx.stats, ctx.sources, ctx.errors[:50]
        run.progress = {"phase": "done", "at": utcnow().isoformat()}
        await audit(db, actor, "SYNC_FINISHED", run.id, trigger=trigger, status=run.status,
                    new_alerts=ctx.stats.get("new_alerts", 0), agents=agent_ids)
        await db.commit()
        if ctx.stats.get("new_alerts"):
            await _broadcast(run.id, ctx.stats["new_alerts"])
        return run.id


async def _mark_interrupted(session_factory, run_id: str, sources: Dict[str, Any], errors: List[str]) -> None:
    async with session_factory() as db:
        run = await db.get(IntelSyncRun, run_id)
        if run is not None and run.status == "RUNNING":
            run.status, run.error_code, run.finished_at = "INTERRUPTED", "CANCELLED", utcnow()
            run.source_status = sources
            run.errors = (errors + ["Đồng bộ bị dừng (timeout/huỷ); dữ liệu đã commit được giữ."])[:50]
            await db.commit()


class _OfflineClient(IntelHttpClient):
    async def _request(self, *args, **kwargs):
        raise IntelFetchError("OFFLINE", "cache-only correlation")


async def assess_one(session_factory: Callable, agent_id: str, *, trigger: str, actor: str,
                     client_factory: Optional[Callable[[], IntelHttpClient]] = None,
                     sync_run_id: Optional[str] = None, assessment_id: Optional[str] = None,
                     include_software: bool = True) -> Optional[str]:
    """Assess one Agent from the cache. With ``client_factory`` the NVD CVSS lookups may go online; without, no
    request leaves the Manager. Returns the assessment id (None: no supported inventory)."""
    async with sync_lock():
        async with session_factory() as db:
            inv = await db.get(HostInventory, agent_id)
            if not supported(inv) or not inv.package_count:
                return None
            run = await db.get(IntelSyncRun, sync_run_id) if sync_run_id else None
            own_run = run is None
            if own_run:
                # Cache-only (no source refreshed): never counted as fresh intelligence (see intelligence_state).
                run = IntelSyncRun(trigger="inventory", actor=actor, status="RUNNING")
                db.add(run)
                await db.flush()
            client = (client_factory or _OfflineClient)()
            ctx = SyncContext(db, run, client)
            if sync_run_id and run is not None:
                ctx.sources = dict(run.source_status or {})
                ctx.errors = list(run.errors or [])
            assessment = await db.get(VulnAssessment, assessment_id) if assessment_id else None
            kev, _ = await _cached_kev(db)
            try:
                row = await assess_agent(ctx, inv, kev, [MAX_NVD_LOOKUPS if client_factory else 0],
                                         trigger=trigger, actor=actor, assessment=assessment,
                                         include_software=include_software)
            except Exception as exc:
                logger.exception("assessment failed for %s", agent_id)
                await db.rollback()
                failed = (await db.get(VulnAssessment, assessment_id)) if assessment_id else None
                if failed is None:
                    failed = VulnAssessment(agent_id=agent_id, trigger=trigger, actor=actor)
                    db.add(failed)
                failed.status, failed.finished_at = "ASSESSMENT_FAILED", utcnow()
                failed.errors = [f"CVE_CORRELATION: {type(exc).__name__}: {str(exc)[:160]}"]
                await db.commit()
                return failed.id
            finally:
                await client.aclose()
            if own_run:
                run.status, run.finished_at = "SUCCESS", utcnow()
                run.stats = {"agents": 1, **{k: v for k, v in (row.counts or {}).items() if isinstance(v, int)},
                             "mode": "cache_only" if client_factory is None else "cache+nvd",
                             "uncached_packages": len(row.unchecked or []), "assessments": {agent_id: row.id}}
                run.source_status = {"ALL": {"status": "CACHE_ONLY"}}
            await db.commit()
            return row.id


async def _broadcast(run_id: str, count: int) -> None:
    try:
        from app.websocket.dashboard_connection_manager import dashboard_manager
        await dashboard_manager.broadcast({"type": "VULN_FINDINGS_NEW", "payload": {"sync_run_id": run_id,
                                                                                   "new_alerts": count}})
    except Exception:  # dashboard push is best effort
        logger.debug("dashboard broadcast failed", exc_info=True)


async def due(db) -> bool:
    settings = await get_settings(db)
    if not settings.enabled:
        return False
    running = await db.scalar(select(IntelSyncRun.id).where(IntelSyncRun.status == "RUNNING",
                                                           IntelSyncRun.started_at > utcnow() - timedelta(hours=2)))
    if running:
        return False
    last = await db.scalar(select(IntelSyncRun.started_at).where(IntelSyncRun.trigger == "schedule")
                           .order_by(IntelSyncRun.started_at.desc()).limit(1))
    return last is None or utcnow() - _aware(last) >= timedelta(hours=max(settings.interval_hours, 1))
