"""Threat Intelligence / CVE Monitoring API.

Read endpoints follow the operator's Agent scope. Changing the schedule, starting a sync (outbound requests to
the intelligence sources), requesting an inventory and running an assessment are admin-only and audited. The
only Agent task is the read-only package inventory collection. No endpoint accepts a URL, changes a package or
touches a firewall.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from app.core.deps import get_db
from app.core.network_security import authenticate_operator_request
from app.models.agent import Agent
from app.models.decision_trace import AIAnalysisRun
from app.models.vuln_intel import (
    HostInventory, HostWeakness, IntelAuditLog, IntelSyncRun, InventoryPackage, KevEntry, SoftwareComponent,
    VulnAssessment, VulnFinding, VulnFindingHistory,
)
from app.services.ai.ai_client import ai_client
from app.services.ai.decision_trace import (
    ACTIVE_RUN_STATUSES, TraceRecorder, app_session_factory, serialize_run, trace_broker,
)
from app.services.vuln_intel import assessment, monitor
from app.services.vuln_intel.correlation import SUPPORTED_ECOSYSTEMS
from app.services.vuln_intel.report import build_markdown

router = APIRouter(prefix="/vuln-intel", tags=["Threat Intelligence / CVE Monitoring"])
AFFECTED = ("CONFIRMED_AFFECTED", "LIKELY_AFFECTED", "POSSIBLY_AFFECTED")


class SettingsBody(BaseModel):
    enabled: bool
    interval_hours: int = Field(6, ge=1, le=168)
    retention_days: int = Field(180, ge=7, le=730)
    nvd_window_days: int = Field(2, ge=1, le=30)


class AnalysisBody(BaseModel):
    finding_id: Optional[str] = Field(None, max_length=32, pattern=r"^[a-f0-9]{32}$")
    force: bool = False  # run the model again even if an identical analysis of the same findings exists


class AssessmentBody(BaseModel):
    include_ai: bool = True
    force_inventory: bool = False


NEXT_ACTION = {"INVENTORY_NOT_COLLECTED": "COLLECT_INVENTORY", "INVENTORY_FAILED": "COLLECT_INVENTORY",
               "INVENTORY_EMPTY": "COLLECT_INVENTORY", "INVENTORY_COLLECTING": "WAIT",
               "INTELLIGENCE_NOT_READY": "SYNC_INTELLIGENCE", "ASSESSMENT_NOT_RUN": "ASSESS_NOW",
               "ASSESSMENT_FAILED": "ASSESS_NOW", "ASSESSMENT_INTERRUPTED": "RETRY", "ASSESSMENT_RUNNING": "WAIT", "UNSUPPORTED_PLATFORM": None}
VULN_TASKS = ("vulnerability_analysis", "vulnerability_assessment")


async def _ctx(db, authorization, agent_id=None, admin=False):
    actor, ctx = await authenticate_operator_request(authorization, db, agent_id=agent_id, write=admin,
                                                     allowed_write_roles={"admin"} if admin else None)
    return actor, ctx


def _scoped(stmt, column, ctx):
    """Operators and scoped analysts only see their Agents."""
    if ctx.role == "operator" or (ctx.role != "admin" and ctx.agents):
        return stmt.where(column.in_(sorted(ctx.agents) or [""]))
    return stmt


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).isoformat()


def finding_view(f: VulnFinding, *, full: bool = False) -> dict:
    out = {"id": f.id, "agent_id": f.agent_id, "cve_id": f.cve_id, "package": f.package, "source_package": f.source_package,
           "installed_version": f.installed_version, "fixed_version": f.fixed_version,
           "classification": f.classification, "patch_status": f.patch_status, "method": f.method,
           "severity": f.severity, "cvss_score": f.cvss_score, "kev": f.kev, "kev_date_added": f.kev_date_added,
           "exposure": f.exposure, "priority": f.priority, "distro_urgency": f.distro_urgency,
           "cve_published_at": _iso(f.cve_published_at), "cve_modified_at": _iso(f.cve_modified_at),
           "intel_fetched_at": _iso(f.intel_fetched_at), "first_seen_at": _iso(f.first_seen_at),
           "last_seen_at": _iso(f.last_seen_at), "resolved_at": _iso(f.resolved_at),
           "component_type": f.component_type or "dpkg", "component_id": f.component_id, "install_path": f.install_path,
           "verification": f.verification}
    if full:
        out.update({"summary": f.summary, "cvss_vector": f.cvss_vector, "evidence": f.evidence or [],
                    "sources": f.sources or [], "version_state": f.version_state, "cwe": f.cwe or [],
                    "preconditions": f.preconditions or []})
    return out


def sync_view(run: IntelSyncRun) -> dict:
    return {"id": run.id, "trigger": run.trigger, "actor": run.actor, "status": run.status,
            "started_at": _iso(run.started_at), "finished_at": _iso(run.finished_at), "stats": run.stats or {},
            "source_status": run.source_status or {}, "errors": run.errors or []}


@router.get("/overview")
async def overview(authorization: Optional[str] = Header(None), db=Depends(get_db)):
    _, ctx = await _ctx(db, authorization)
    base = _scoped(select(VulnFinding.classification, func.count()).where(VulnFinding.resolved_at.is_(None)),
                   VulnFinding.agent_id, ctx).group_by(VulnFinding.classification)
    counts = {c: n for c, n in (await db.execute(base)).all()}
    kev = await db.scalar(_scoped(select(func.count()).select_from(VulnFinding).where(
        VulnFinding.resolved_at.is_(None), VulnFinding.kev.is_(True), VulnFinding.classification.in_(AFFECTED)),
        VulnFinding.agent_id, ctx))
    agents = (await db.execute(_scoped(select(VulnFinding.agent_id, func.count()).where(
        VulnFinding.resolved_at.is_(None), VulnFinding.classification.in_(AFFECTED)), VulnFinding.agent_id, ctx)
        .group_by(VulnFinding.agent_id))).all()
    inventories = (await db.scalars(_scoped(select(HostInventory), HostInventory.agent_id, ctx))).all()
    last = await db.scalar(select(IntelSyncRun).where(IntelSyncRun.trigger != "inventory")
                           .order_by(IntelSyncRun.started_at.desc()).limit(1))
    last_ok = await db.scalar(select(IntelSyncRun).where(IntelSyncRun.trigger != "inventory",
                                                        IntelSyncRun.status.in_(("SUCCESS", "PARTIAL")))
                              .order_by(IntelSyncRun.started_at.desc()).limit(1))
    settings = await monitor.get_settings(db)
    kev_meta = await db.execute(select(func.count(), func.max(KevEntry.fetched_at), func.max(KevEntry.catalog_version)))
    kev_total, kev_fetched, kev_version = kev_meta.one()
    new_24h = await db.scalar(_scoped(select(func.count()).select_from(VulnFinding).where(
        VulnFinding.classification.in_(AFFECTED), VulnFinding.first_seen_at >= monitor.utcnow() - timedelta(hours=24)), VulnFinding.agent_id, ctx))
    return {
        "counts": counts, "kev_affected": kev or 0, "new_last_24h": new_24h or 0,
        "affected_agents": [{"agent_id": a, "findings": n} for a, n in agents],
        "inventories": [{"agent_id": i.agent_id, "ecosystem": i.ecosystem, "os": f"{i.os_id or '?'} {i.os_version or ''}".strip(),
                         "packages": i.package_count, "received_at": _iso(i.received_at),
                         "supported": bool(i.ecosystem and i.ecosystem.startswith(SUPPORTED_ECOSYSTEMS)),
                         "collector_errors": i.collector_errors or []} for i in inventories],
        "last_sync": sync_view(last) if last else None,
        "last_successful_sync_at": _iso(last_ok.started_at) if last_ok else None,
        "kev_catalog": {"entries": kev_total, "version": kev_version, "fetched_at": _iso(kev_fetched)},
        "settings": {"enabled": settings.enabled, "interval_hours": settings.interval_hours,
                     "retention_days": settings.retention_days, "nvd_window_days": settings.nvd_window_days},
        "intelligence": await assessment.source_states(db),
    }


@router.get("/findings")
async def list_findings(agent_id: Optional[str] = None, classification: Optional[str] = None,
                        kev: Optional[bool] = None, q: Optional[str] = Query(None, max_length=64),
                        include_resolved: bool = False, limit: int = Query(100, ge=1, le=500),
                        offset: int = Query(0, ge=0), authorization: Optional[str] = Header(None), db=Depends(get_db)):
    _, ctx = await _ctx(db, authorization, agent_id)
    stmt = _scoped(select(VulnFinding), VulnFinding.agent_id, ctx)
    if agent_id:
        stmt = stmt.where(VulnFinding.agent_id == agent_id)
    if classification:
        stmt = stmt.where(VulnFinding.classification.in_(classification.split(",")))
    else:
        stmt = stmt.where(VulnFinding.classification != "NOT_AFFECTED")
    if kev is not None:
        stmt = stmt.where(VulnFinding.kev.is_(kev))
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(VulnFinding.cve_id.ilike(like), VulnFinding.source_package.ilike(like),
                              VulnFinding.package.ilike(like)))
    if not include_resolved:
        stmt = stmt.where(VulnFinding.resolved_at.is_(None))
    total = await db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = (await db.scalars(stmt.order_by(VulnFinding.priority.desc(), VulnFinding.cve_id).offset(offset).limit(limit))).all()
    return {"total": total, "items": [finding_view(f) for f in rows]}


@router.get("/findings/{finding_id}")
async def get_finding(finding_id: str, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    finding = await db.get(VulnFinding, finding_id)
    if finding is None:
        raise HTTPException(404, "Không tìm thấy finding")
    await _ctx(db, authorization, finding.agent_id)
    history = (await db.scalars(select(VulnFindingHistory).where(VulnFindingHistory.finding_id == finding_id)
                                .order_by(VulnFindingHistory.created_at))).all()
    return {**finding_view(finding, full=True), "history": [
        {"change": h.change, "old_value": h.old_value, "new_value": h.new_value, "detail": h.detail,
         "sync_run_id": h.sync_run_id, "created_at": _iso(h.created_at)} for h in history]}


@router.get("/agents/{agent_id}/inventory")
async def get_inventory(agent_id: str, q: Optional[str] = Query(None, max_length=64), limit: int = Query(200, ge=1, le=2000),
                        authorization: Optional[str] = Header(None), db=Depends(get_db)):
    await _ctx(db, authorization, agent_id)
    inv = await db.get(HostInventory, agent_id)
    if inv is None:
        raise HTTPException(404, "Agent chưa gửi inventory package")
    stmt = select(InventoryPackage).where(InventoryPackage.agent_id == agent_id)
    if q:
        stmt = stmt.where(InventoryPackage.name.ilike(f"%{q.strip()}%"))
    rows = (await db.scalars(stmt.order_by(InventoryPackage.listening.desc(), InventoryPackage.running.desc(),
                                           InventoryPackage.name).limit(limit))).all()
    return {"agent_id": agent_id, "ecosystem": inv.ecosystem, "codename": inv.codename, "packages_total": inv.package_count,
            "received_at": _iso(inv.received_at), "collected_at": _iso(inv.collected_at),
            "collector_errors": inv.collector_errors or [],
            "packages": [{"name": p.name, "version": p.version, "source_name": p.source_name,
                          "source_version": p.source_version, "arch": p.arch, "purl": p.purl, "running": p.running,
                          "listening": p.listening, "listen_ports": p.listen_ports or [], "processes": p.processes or []}
                         for p in rows]}


@router.get("/sync-runs")
async def list_sync_runs(limit: int = Query(20, ge=1, le=100), authorization: Optional[str] = Header(None),
                         db=Depends(get_db)):
    await _ctx(db, authorization)
    rows = (await db.scalars(select(IntelSyncRun).order_by(IntelSyncRun.started_at.desc()).limit(limit))).all()
    return {"items": [sync_view(r) for r in rows]}


@router.post("/sync", status_code=202)
async def start_sync(request: Request, background: BackgroundTasks, authorization: Optional[str] = Header(None),
                     db=Depends(get_db)):
    actor, _ = await _ctx(db, authorization, admin=True)
    await assessment.recover_interrupted(app_session_factory(request.app), only_stale=True)  # a dead run never blocks
    running = await db.scalar(select(IntelSyncRun.id).where(IntelSyncRun.status == "RUNNING",
                                                           IntelSyncRun.trigger != "inventory",
                                                           IntelSyncRun.started_at > monitor.utcnow() - timedelta(hours=2)))
    if running:
        raise HTTPException(409, "Đang có một lượt đồng bộ chạy")
    run = IntelSyncRun(trigger="manual", actor=actor)
    db.add(run)
    await monitor.audit(db, actor, "SYNC_REQUESTED", run.id)
    await db.commit()
    factory = app_session_factory(request.app)
    client_factory = getattr(request.app.state, "vuln_intel_client_factory", None)

    async def job():
        kwargs = {"client_factory": client_factory} if client_factory else {}
        await monitor.run_sync(factory, trigger="manual", actor=actor, run_id=run.id, **kwargs)

    background.add_task(job)
    return {"status": "RUNNING", "sync_run_id": run.id}


@router.get("/settings")
async def get_settings(authorization: Optional[str] = Header(None), db=Depends(get_db)):
    await _ctx(db, authorization)
    s = await monitor.get_settings(db)
    await db.commit()
    return {"enabled": s.enabled, "interval_hours": s.interval_hours, "retention_days": s.retention_days,
            "nvd_window_days": s.nvd_window_days, "updated_by": s.updated_by, "updated_at": _iso(s.updated_at)}


@router.put("/settings")
async def put_settings(body: SettingsBody, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    actor, _ = await _ctx(db, authorization, admin=True)
    s = await monitor.get_settings(db)
    before = {"enabled": s.enabled, "interval_hours": s.interval_hours, "retention_days": s.retention_days,
              "nvd_window_days": s.nvd_window_days}
    for key, value in body.model_dump().items():
        setattr(s, key, value)
    s.updated_by, s.updated_at = actor, monitor.utcnow()
    await monitor.audit(db, actor, "SETTINGS_UPDATED", "schedule", before=before, after=body.model_dump())
    await db.commit()
    return await get_settings(authorization, db)


@router.post("/agents/{agent_id}/analyses", status_code=202)
async def start_analysis(agent_id: str, body: AnalysisBody, request: Request, background: BackgroundTasks,
                         authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """AI analysis of the Agent's findings. Only runs the model when there is something to analyse: without an
    assessment it explains what is missing (no run is created), after an assessment with no match it records
    that result without calling the model, and an identical request reuses the existing run."""
    actor, _ = await _ctx(db, authorization, agent_id)
    if body.finding_id:
        finding = await db.get(VulnFinding, body.finding_id)
        if finding is None or finding.agent_id != agent_id:
            raise HTTPException(404, "Không tìm thấy finding của Agent này")
    active = await db.scalar(select(AIAnalysisRun).where(
        AIAnalysisRun.agent_id == agent_id, AIAnalysisRun.task_type.in_(VULN_TASKS),
        AIAnalysisRun.status.in_(ACTIVE_RUN_STATUSES),
        AIAnalysisRun.created_at > monitor.utcnow() - timedelta(minutes=30)).order_by(AIAnalysisRun.created_at.desc()).limit(1))
    if active is not None:
        return _run_reply(active, reused=True, status="analyzing")
    affected = await db.scalar(select(func.count()).select_from(VulnFinding).where(
        VulnFinding.agent_id == agent_id, VulnFinding.resolved_at.is_(None), VulnFinding.classification.in_(AFFECTED)))
    if not affected:
        outcome = await assessment.no_findings_outcome(db, agent_id)
        if outcome["result"] is None:
            await monitor.audit(db, actor, "AI_ANALYSIS_BLOCKED", agent_id, reason=outcome["code"])
            await db.commit()
            return {"status": "blocked", "reason": outcome["code"], "message": outcome["message"],
                    "next_action": NEXT_ACTION.get(outcome["code"]), "run_id": None}
        version = f"nomatch:{outcome['result']['assessment_id']}"
        existing = await _same_run(db, agent_id, version)
        if existing is not None:
            return _run_reply(existing, reused=True)
        run = await trace_broker.create_task_run(db, task_type="vulnerability_analysis", requested_by=actor,
                                                 agent_id=agent_id, subject_id=agent_id, evidence_version=version)
        await monitor.audit(db, actor, "AI_ANALYSIS_NO_MATCH", agent_id, run_id=run.id)
        await db.commit()
        await _record_no_match(app_session_factory(request.app), run.id, agent_id, outcome["result"])
        await db.refresh(run)
        return _run_reply(run)
    version = f"f:{(await assessment.findings_digest(db, agent_id))[:40]}:{body.finding_id or ''}"[:64]
    if not body.force:
        existing = await _same_run(db, agent_id, version)
        if existing is not None:
            return _run_reply(existing, reused=True)
    run = await trace_broker.create_task_run(db, task_type="vulnerability_analysis", requested_by=actor,
                                             agent_id=agent_id, subject_id=body.finding_id or agent_id,
                                             model_name=ai_client.model, evidence_version=version)
    await monitor.audit(db, actor, "AI_ANALYSIS_REQUESTED", agent_id, run_id=run.id, finding_id=body.finding_id)
    await db.commit()
    factory = app_session_factory(request.app)

    async def job():
        from app.services.vuln_intel.ai_analyst import analyze
        await analyze(run.id, agent_id, body.finding_id, session_factory=factory, model=ai_client.model)

    background.add_task(job)
    return _run_reply(run, status="analyzing")


def _run_reply(run: AIAnalysisRun, *, reused: bool = False, status: Optional[str] = None) -> dict:
    return {"status": status or ("analyzing" if run.status in ACTIVE_RUN_STATUSES else "completed"),
            "run_id": run.id, "run_status": run.status, "task_type": run.task_type, "reused": reused,
            "stream_url": f"/api/v1/ai/runs/{run.id}/stream"}


async def _same_run(db, agent_id: str, version: str) -> Optional[AIAnalysisRun]:
    """A finished analysis of exactly the same findings (24 h): returned instead of a new model run."""
    return await db.scalar(select(AIAnalysisRun).where(
        AIAnalysisRun.agent_id == agent_id, AIAnalysisRun.task_type == "vulnerability_analysis",
        AIAnalysisRun.evidence_version == version, AIAnalysisRun.status == "COMPLETED",
        AIAnalysisRun.created_at > monitor.utcnow() - timedelta(hours=24)).order_by(AIAnalysisRun.created_at.desc()).limit(1))


async def _record_no_match(factory, run_id: str, agent_id: str, result: dict) -> None:
    rec = TraceRecorder(run_id=run_id, incident_id=None, session_factory=factory)
    await rec.start_run(summary="Đọc kết quả đánh giá lỗ hổng của Agent", stage="RUN", mode="fresh", agent_id=agent_id,
                        safe_result={"task_type": "vulnerability_analysis"})
    await rec.start_stage("VULN_FINDINGS_LOADED", summary="Đang đọc findings.", source_type="MANAGER_STORE")
    await rec.complete_stage("VULN_FINDINGS_LOADED", source_type="MANAGER_STORE", evidence_refs=[result["assessment_id"]],
                             summary="0 CVE phù hợp sau đánh giá " + str(result.get("outcome")),
                             safe_result={"findings": 0, "assessment_id": result["assessment_id"]})
    await rec.skip_stage("MODEL_ANALYSIS", reason="Không có CVE phù hợp để phân tích: không gọi mô hình.",
                         source_type="AI_INFERENCE")
    await rec.start_stage("RESULT_SYNTHESIS", summary="Đang tổng hợp kết quả.")
    await rec.complete_stage("RESULT_SYNTHESIS", summary=result["conclusion"], safe_result={"conclusion_source": "DETERMINISTIC"})
    await rec.complete_run(final_stage="RUN", result=result, model_name=None)


@router.get("/agents/{agent_id}/analyses")
async def list_analyses(agent_id: str, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    await _ctx(db, authorization, agent_id)
    rows = (await db.scalars(select(AIAnalysisRun).where(AIAnalysisRun.task_type == "vulnerability_analysis",
                                                         AIAnalysisRun.agent_id == agent_id)
                             .order_by(AIAnalysisRun.created_at.desc()).limit(20))).all()
    return {"items": [serialize_run(r) for r in rows]}


@router.get("/agents/{agent_id}/report.md", response_class=PlainTextResponse)
async def export_report(agent_id: str, include_not_affected: bool = False, authorization: Optional[str] = Header(None),
                        db=Depends(get_db)):
    actor, _ = await _ctx(db, authorization, agent_id)
    text = await build_markdown(db, agent_id, include_not_affected=include_not_affected)
    await monitor.audit(db, actor, "REPORT_EXPORTED", agent_id, include_not_affected=include_not_affected)
    await db.commit()
    stamp = monitor.utcnow().strftime("%Y%m%d-%H%M")
    return PlainTextResponse(text, media_type="text/markdown; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="larp-cve-{agent_id[:40]}-{stamp}.md"'})


@router.get("/audit")
async def audit_log(limit: int = Query(50, ge=1, le=500), authorization: Optional[str] = Header(None), db=Depends(get_db)):
    await _ctx(db, authorization, admin=True)
    rows = (await db.scalars(select(IntelAuditLog).order_by(IntelAuditLog.created_at.desc()).limit(limit))).all()
    return {"items": [{"actor": r.actor, "action": r.action, "target": r.target, "detail": r.detail,
                       "created_at": _iso(r.created_at)} for r in rows]}


# ── per-Agent assessment lifecycle ─────────────────────────────────────────────────────────────────────────────
@router.get("/agents")
async def list_agents(authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """Every registered Agent (also those that never sent an inventory), with its pipeline state."""
    _, ctx = await _ctx(db, authorization)
    agents = (await db.scalars(_scoped(select(Agent).where(Agent.decommissioned_at.is_(None)), Agent.id, ctx)
                               .order_by(Agent.last_seen.desc()))).all()
    inventories = {i.agent_id: i for i in (await db.scalars(select(HostInventory))).all()}
    affected = dict((await db.execute(select(VulnFinding.agent_id, func.count()).where(
        VulnFinding.resolved_at.is_(None), VulnFinding.classification.in_(AFFECTED)).group_by(VulnFinding.agent_id))).all())
    items = []
    for agent in agents:
        inv = inventories.get(agent.id)
        last = await assessment.latest_assessment(db, agent.id)
        state = assessment.inventory_state(inv, await assessment.latest_request(db, agent.id),
                                           assessment.PLATFORMS.get(agent.id))
        items.append({"agent_id": agent.id, "hostname": agent.hostname, "online": assessment.is_online(agent.id),
                      "last_seen": _iso(agent.last_seen), "inventory_state": state["state"], "packages": state["packages"],
                      "ecosystem": state["ecosystem"], "os": state["os"],
                      "assessment_status": assessment.assessment_view(last)["status"],
                      "findings_affected": affected.get(agent.id, 0)})
    return {"items": items}


@router.get("/agents/{agent_id}/status")
async def agent_status(agent_id: str, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    _, ctx = await _ctx(db, authorization, agent_id)
    result = await assessment.agent_status(db, agent_id, is_admin=ctx.role == "admin")
    if not result["known"] and result["inventory"]["state"] == "INVENTORY_NOT_COLLECTED":
        raise HTTPException(404, "Agent chưa đăng ký với Manager")
    await db.commit()
    return result


@router.post("/agents/{agent_id}/inventory-requests", status_code=202)
async def request_inventory(agent_id: str, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """Read-only collection task for one Agent (idempotent: an active request is returned, not duplicated)."""
    actor, _ = await _ctx(db, authorization, agent_id, admin=True)
    req = await assessment.request_inventory(db, agent_id, reason="MANUAL", actor=actor)
    await db.commit()
    return {"request": assessment.request_view(req)}


@router.post("/agents/{agent_id}/assessments", status_code=202)
async def start_assessment(agent_id: str, body: AssessmentBody, request: Request, background: BackgroundTasks,
                           authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """'Kiểm tra lỗ hổng ngay': inventory → intelligence → correlation → AI → report, with a live trace."""
    actor, _ = await _ctx(db, authorization, agent_id, admin=True)
    if await db.get(Agent, agent_id) is None:
        raise HTTPException(404, "Agent chưa đăng ký với Manager")
    await assessment.recover_interrupted(app_session_factory(request.app), only_stale=True)
    running = await db.scalar(select(VulnAssessment).where(
        VulnAssessment.agent_id == agent_id, VulnAssessment.status == "ASSESSMENT_RUNNING",
        VulnAssessment.started_at > monitor.utcnow() - assessment.RUNNING_STALE_AFTER)
        .order_by(VulnAssessment.started_at.desc()).limit(1))
    if running is not None and running.run_id:
        return {"status": "running", "reused": True, "assessment_id": running.id, "run_id": running.run_id,
                "stream_url": f"/api/v1/ai/runs/{running.run_id}/stream"}
    run = await trace_broker.create_task_run(db, task_type="vulnerability_assessment", requested_by=actor,
                                             agent_id=agent_id, subject_id=agent_id,
                                             model_name=ai_client.model if body.include_ai else None)
    row = VulnAssessment(agent_id=agent_id, trigger="manual", actor=actor, status="ASSESSMENT_RUNNING", run_id=run.id)
    db.add(row)
    await db.flush()
    await monitor.audit(db, actor, "ASSESSMENT_REQUESTED", agent_id, run_id=run.id, assessment_id=row.id,
                        include_ai=body.include_ai)
    await db.commit()
    factory = app_session_factory(request.app)
    client_factory = getattr(request.app.state, "vuln_intel_client_factory", None)
    wait = getattr(request.app.state, "vuln_inventory_wait_seconds", None)

    async def job():
        from app.services.vuln_intel.orchestrator import run_assessment
        await run_assessment(run.id, row.id, agent_id, actor, session_factory=factory, client_factory=client_factory,
                             include_ai=body.include_ai, model=ai_client.model,
                             **({"wait_seconds": wait, "poll_seconds": 0.2} if wait is not None else {}))

    background.add_task(job)
    return {"status": "running", "reused": False, "assessment_id": row.id, "run_id": run.id,
            "stream_url": f"/api/v1/ai/runs/{run.id}/stream"}


@router.get("/agents/{agent_id}/assessments")
async def list_assessments(agent_id: str, limit: int = Query(10, ge=1, le=50),
                           authorization: Optional[str] = Header(None), db=Depends(get_db)):
    await _ctx(db, authorization, agent_id)
    rows = (await db.scalars(select(VulnAssessment).where(VulnAssessment.agent_id == agent_id)
                             .order_by(VulnAssessment.started_at.desc()).limit(limit))).all()
    runs = (await db.scalars(select(AIAnalysisRun).where(AIAnalysisRun.agent_id == agent_id,
                                                         AIAnalysisRun.task_type == "vulnerability_assessment")
                             .order_by(AIAnalysisRun.created_at.desc()).limit(limit))).all()
    return {"items": [assessment.assessment_view(r) for r in rows], "runs": [serialize_run(r) for r in runs]}



# ── software beyond dpkg: coverage, components, weaknesses ────────────────────────────────────────────────────
def weakness_view(w: HostWeakness) -> dict:
    return {"id": w.id, "kind": w.kind, "title": w.title, "severity": w.severity, "status": w.status,
            "component_id": w.component_id, "detail": w.detail, "evidence": w.evidence or [],
            "references": w.references or [], "remediation": w.remediation, "first_seen_at": _iso(w.first_seen_at),
            "last_seen_at": _iso(w.last_seen_at)}


@router.get("/agents/{agent_id}/software")
async def agent_software(agent_id: str, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """Software Inventory Coverage: every listening service with its executable, owner and CVE status, the unmanaged
    software and Java dependencies, coverage counters and the non-CVE weaknesses."""
    from app.services.vuln_intel import software
    await _ctx(db, authorization, agent_id)
    inv = await db.get(HostInventory, agent_id)
    rows = await software.coverage_table(db, agent_id)
    last = await assessment.latest_assessment(db, agent_id, finished=True)
    weaknesses = (await db.scalars(select(HostWeakness).where(HostWeakness.agent_id == agent_id,
                                                             HostWeakness.resolved_at.is_(None))
                                   .order_by(HostWeakness.severity))).all()
    coverage = ((last.counts or {}).get("software") or {}).get("coverage") if last else None
    return {"agent_id": agent_id, "collected": bool(inv and inv.software), "collector": inv.software if inv else None,
            "coverage": coverage, "rows": rows, "weaknesses": [weakness_view(w) for w in weaknesses],
            "assessment_id": last.id if last else None}


@router.get("/components/{component_id}")
async def component_evidence(component_id: str, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    comp = await db.get(SoftwareComponent, component_id)
    if comp is None:
        raise HTTPException(404, "Không tìm thấy thành phần phần mềm")
    await _ctx(db, authorization, comp.agent_id)
    findings = (await db.scalars(select(VulnFinding).where(VulnFinding.component_id == component_id,
                                                          VulnFinding.resolved_at.is_(None))
                                 .order_by(VulnFinding.priority.desc()))).all()
    return {"id": comp.id, "agent_id": comp.agent_id, "kind": comp.kind, "product": comp.product, "vendor": comp.vendor,
            "version": comp.version, "identity_source": comp.identity_source, "managed": comp.managed,
            "package": comp.package, "exe_path": comp.exe_path, "install_path": comp.install_path, "sha256": comp.sha256,
            "user": comp.user, "ports": comp.ports or [], "parent_id": comp.parent_id, "facts": comp.facts or {},
            "assessment": comp.assessment or {}, "findings": [finding_view(f) for f in findings]}
