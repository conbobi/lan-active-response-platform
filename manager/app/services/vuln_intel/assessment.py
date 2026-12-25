"""Vulnerability assessment lifecycle of one Agent: inventory → intelligence → correlation → AI → report.

Every step has an explicit state, so "0 findings" is never read as either "safe" or "failed":

  inventory      INVENTORY_NOT_COLLECTED | _COLLECTING | _READY | _EMPTY | _STALE | _FAILED | UNSUPPORTED_PLATFORM
  intelligence   INTELLIGENCE_NOT_INITIALIZED | _SYNCING | _READY | _STALE | _FAILED
  assessment     ASSESSMENT_NOT_RUN | _RUNNING | _COMPLETED_WITH_FINDINGS | _COMPLETED_NO_MATCH | _PARTIAL | _FAILED

Inventory collection is a read-only task sent through the Agent command channel (``collect_package_inventory``);
the Agent collects in the background and answers with PACKAGE_INVENTORY carrying the request id. At most one
request is active per Agent, automatic requests back off, and nothing here blocks the WebSocket handler.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import func, select

from app.models.agent import Agent
from app.models.command import Command
from app.models.decision_trace import AIAnalysisRun
from app.models.vuln_intel import (
    HostInventory, HostWeakness, IntelSyncRun, InventoryRequest, VulnAssessment, VulnFinding,
)
from app.schemas.enums import CommandStatus
from app.services.vuln_intel import monitor
from app.services.vuln_intel.correlation import query_ecosystems

logger = logging.getLogger("larp.vuln_intel.assessment")

INVENTORY_COMMAND = "collect_package_inventory"
CAPABILITY_NAMES = {INVENTORY_COMMAND, "package_inventory"}
INVENTORY_STALE_AFTER = timedelta(hours=int(os.getenv("VULN_INVENTORY_STALE_HOURS", "24")))
REQUEST_TIMEOUT = timedelta(seconds=int(os.getenv("VULN_INVENTORY_REQUEST_TIMEOUT", "180")))
ONBOARDING_GRACE = float(os.getenv("VULN_ONBOARDING_GRACE_SECONDS", "120"))  # the Agent sends one 60 s after connect
RECHECK_SECONDS = float(os.getenv("VULN_ONBOARDING_RECHECK_SECONDS", "600"))
AUTO_ATTEMPTS_PER_DAY = 3
AUTO_REASONS = ("ONBOARDING", "STALE", "RETRY")
ACTIVE = ("PENDING", "SENT")
AFFECTED = ("CONFIRMED_AFFECTED", "LIKELY_AFFECTED", "POSSIBLY_AFFECTED")
UNSUPPORTED_PLATFORMS = {"windows", "darwin"}
DONE = ("ASSESSMENT_COMPLETED_WITH_FINDINGS", "ASSESSMENT_COMPLETED_NO_MATCH", "ASSESSMENT_PARTIAL")
RETRYABLE = ("ASSESSMENT_FAILED", "ASSESSMENT_INTERRUPTED")
RUNNING_STALE_AFTER = timedelta(minutes=45)  # a RUNNING row older than this was interrupted (Manager restart)

class _Platforms(dict):
    """agent_id → platform from its heartbeats (this Manager process). With LARP_SHARED_PRESENCE, an Agent held by
    another Manager is looked up in the shared presence row; with the flag off this is a plain dict."""

    def get(self, key, default=None):
        value = super().get(key)
        if value is None:
            from app.services.core import presence
            value = (presence.remote_capabilities(key) or {}).get("platform")
        return default if value is None else value


PLATFORMS: Dict[str, str] = _Platforms()
_first_seen: Dict[str, float] = {}
_last_check: Dict[str, float] = {}
_locks: Dict[str, asyncio.Lock] = {}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def _iso(value: Optional[datetime]) -> Optional[str]:
    value = _aware(value)
    return value.isoformat() if value else None


def _lock(agent_id: str) -> asyncio.Lock:
    if agent_id not in _locks:
        _locks[agent_id] = asyncio.Lock()
    return _locks[agent_id]


# ── Agent facts ────────────────────────────────────────────────────────────────────────────────────────────────
def is_online(agent_id: str) -> bool:
    from app.services.core import presence   # tắt LARP_SHARED_PRESENCE: chỉ đọc RAM của Manager này, như trước
    return presence.is_connected(agent_id)


def capabilities(agent_id: str) -> Optional[set]:
    from app.services.response.containment import capabilities_of
    entry = capabilities_of(agent_id)
    return set(entry["items"]) if entry else None


def can_collect(agent_id: str) -> bool:
    return bool((capabilities(agent_id) or set()) & CAPABILITY_NAMES)


# ── states ─────────────────────────────────────────────────────────────────────────────────────────────────────
def inventory_state(inv: Optional[HostInventory], request: Optional[InventoryRequest], platform: Optional[str] = None,
                    now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or utcnow()
    base = {"collected_at": _iso(inv.collected_at) if inv else None, "received_at": _iso(inv.received_at) if inv else None,
            "packages": inv.package_count if inv else 0, "ecosystem": inv.ecosystem if inv else None,
            "os": f"{inv.os_id or '?'} {inv.os_version or ''}".strip() if inv else None,
            "kernel": inv.kernel_release if inv else None, "arch": inv.arch if inv else None,
            "errors": list(inv.collector_errors or []) if inv else [],
            "request": request_view(request) if request else None}
    if request is not None and request.status in ACTIVE:
        return {**base, "state": "INVENTORY_COLLECTING", "reason": "Đã gửi tác vụ thu thập inventory, đang chờ Agent trả lời."}
    if inv is None:
        if (platform or "").lower() in UNSUPPORTED_PLATFORMS:
            return {**base, "state": "UNSUPPORTED_PLATFORM",
                    "reason": f"Nền tảng {platform} chưa hỗ trợ kiểm kê package (hiện hỗ trợ Debian/Ubuntu)."}
        return {**base, "state": "INVENTORY_NOT_COLLECTED", "reason": "Agent chưa gửi dữ liệu kiểm kê phần mềm."}
    if inv.package_count == 0:
        if inv.collector_errors or inv.package_manager == "dpkg":
            detail = "; ".join(inv.collector_errors or []) or (
                "dpkg có trên máy nhưng collector trả 0 package (Agent cũ không đọc được định dạng dpkg của máy này)")
            return {**base, "state": "INVENTORY_FAILED", "reason": f"Thu thập inventory lỗi: {detail}."}
        if not monitor.supported(inv):
            return {**base, "state": "UNSUPPORTED_PLATFORM",
                    "reason": f"Hệ điều hành {base['os']} chưa hỗ trợ (hiện hỗ trợ Debian/Ubuntu dùng dpkg)."}
        return {**base, "state": "INVENTORY_EMPTY", "reason": "Agent gửi inventory rỗng."}
    if not monitor.supported(inv):
        return {**base, "state": "UNSUPPORTED_PLATFORM",
                "reason": f"Hệ điều hành {base['os']} chưa hỗ trợ đối chiếu CVE (hiện hỗ trợ Debian/Ubuntu)."}
    stamp = _aware(inv.collected_at or inv.received_at)
    if stamp and now - stamp > INVENTORY_STALE_AFTER:
        hours = int((now - stamp).total_seconds() // 3600)
        return {**base, "state": "INVENTORY_STALE", "reason": f"Inventory đã cũ {hours} giờ."}
    return {**base, "state": "INVENTORY_READY", "reason": f"{inv.package_count} package, {inv.ecosystem}."}


async def intelligence_state(db, agent_id: Optional[str] = None) -> Dict[str, Any]:
    """Global freshness of the cache, plus (for one Agent) whether its packages were looked up at all."""
    settings = await monitor.get_settings(db)
    running = await db.scalar(select(IntelSyncRun).where(
        IntelSyncRun.status == "RUNNING", IntelSyncRun.trigger != "inventory",
        IntelSyncRun.started_at > utcnow() - timedelta(hours=2)).order_by(IntelSyncRun.started_at.desc()).limit(1))
    runs = (await db.scalars(select(IntelSyncRun).where(IntelSyncRun.trigger != "inventory")
                             .order_by(IntelSyncRun.started_at.desc()).limit(30))).all()
    # "Good" = finished and at least one source actually answered; a run where every source was offline only
    # re-used the cache and says nothing about freshness.
    good = [r for r in runs if r.status in ("SUCCESS", "PARTIAL") and any(
        (v or {}).get("status") in ("OK", "DEGRADED") for v in (r.source_status or {}).values())]
    full = [r for r in good if r.trigger in monitor.FULL_TRIGGERS]
    covering = [r for r in good if r.trigger in monitor.FULL_TRIGGERS
                or (agent_id and (agent_id in ((r.stats or {}).get("assessments") or {})
                                  or agent_id in ((r.stats or {}).get("refreshed_agents") or [])))]
    last_good = covering[0] if covering else None
    stale_after = timedelta(hours=max(2 * settings.interval_hours, 24))
    out: Dict[str, Any] = {
        "last_success_at": _iso(last_good.finished_at or last_good.started_at) if last_good else None,
        "last_full_sync_at": _iso(full[0].finished_at or full[0].started_at) if full else None,
        "last_run": {"id": runs[0].id, "status": runs[0].status, "trigger": runs[0].trigger,
                     "started_at": _iso(runs[0].started_at), "errors": (runs[0].errors or [])[:5]} if runs else None,
        "syncing_run_id": running.id if running else None, "schedule_enabled": settings.enabled,
        "interval_hours": settings.interval_hours, "sources": (await source_states(db))["sources"],
        "syncing_progress": running.progress if running is not None else None,
    }
    if running is not None:
        out.update(state="INTELLIGENCE_SYNCING", reason="Đang đồng bộ dữ liệu lỗ hổng.")
    elif last_good is None:
        failed = next((r for r in runs if r.status == "FAILED" or (r.status == "PARTIAL" and r not in good)), None)
        if failed is not None:
            out.update(state="INTELLIGENCE_FAILED",
                       reason="Lần đồng bộ intelligence gần nhất thất bại: " + ("; ".join((failed.errors or [])[:2]) or "?"))
        else:
            out.update(state="INTELLIGENCE_NOT_INITIALIZED", reason="Chưa đồng bộ dữ liệu CVE (NVD / OSV / CISA KEV) lần nào.")
    elif utcnow() - _aware(last_good.finished_at or last_good.started_at) > stale_after:
        out.update(state="INTELLIGENCE_STALE", reason="Chưa có dữ liệu CVE đủ mới để đánh giá.")
    else:
        out.update(state="INTELLIGENCE_READY", reason="Dữ liệu CVE đủ mới.")
    return out


def request_view(r: InventoryRequest) -> Dict[str, Any]:
    return {"id": r.id, "status": r.status, "reason": r.reason, "actor": r.actor, "attempts": r.attempts,
            "error": r.error, "created_at": _iso(r.created_at), "sent_at": _iso(r.sent_at),
            "completed_at": _iso(r.completed_at), "next_attempt_at": _iso(r.next_attempt_at)}


def assessment_view(a: Optional[VulnAssessment]) -> Dict[str, Any]:
    if a is None:
        return {"status": "ASSESSMENT_NOT_RUN", "reason": "Chưa đánh giá lỗ hổng cho Agent này."}
    status = a.status
    errors = list(a.errors or [])
    if status == "ASSESSMENT_RUNNING" and utcnow() - _aware(a.started_at) > RUNNING_STALE_AFTER:
        status, errors = "ASSESSMENT_FAILED", errors + ["Lượt đánh giá bị gián đoạn (không kết thúc sau 45 phút)."]
    reasons = {
        "ASSESSMENT_RUNNING": "Đang đánh giá lỗ hổng.",
        "ASSESSMENT_COMPLETED_WITH_FINDINGS": f"{a.findings_affected} CVE phù hợp với phiên bản đã cài.",
        "ASSESSMENT_COMPLETED_NO_MATCH": "Chưa phát hiện CVE phù hợp trong phạm vi dữ liệu và thời điểm kiểm tra.",
        "ASSESSMENT_PARTIAL": (f"Đánh giá một phần: {a.source_packages_evaluated}/{a.source_packages} source package "
                               "có dữ liệu intelligence."),
        "ASSESSMENT_FAILED": "Đánh giá thất bại: " + ("; ".join(errors) or "?"),
        "ASSESSMENT_INTERRUPTED": "Đánh giá bị gián đoạn: " + ("; ".join(errors) or "?"),
    }
    counts = a.counts or {}
    sw = counts.get("software") or {}
    cov = sw.get("coverage") or {}
    return {"id": a.id, "status": status, "reason": reasons.get(status, status), "trigger": a.trigger,
            "actor": a.actor, "run_id": a.run_id, "sync_run_id": a.sync_run_id, "ecosystems": a.ecosystems or [],
            "packages_total": a.packages_total, "source_packages": a.source_packages,
            "source_packages_evaluated": a.source_packages_evaluated, "unchecked": a.unchecked or [],
            "unchecked_total": (a.counts or {}).get("unchecked_total", len(a.unchecked or [])),
            "findings_affected": a.findings_affected, "findings_not_affected": a.findings_not_affected,
            "counts": a.counts or {}, "errors": errors, "started_at": _iso(a.started_at),
            "finished_at": _iso(a.finished_at), "inventory_digest": a.inventory_digest,
            "report_generated_at": _iso(a.report_generated_at), "current_stage": a.current_stage,
            "heartbeat_at": _iso(a.heartbeat_at), "progress": a.progress, "retryable": status in RETRYABLE,
            "stats": {"packages_total": a.packages_total, "packages_skipped": counts.get("packages_skipped"),
                      "source_packages": a.source_packages, "source_packages_evaluated": a.source_packages_evaluated,
                      "source_packages_without_intel": counts.get("unchecked_total", len(a.unchecked or [])),
                      "services_evaluated": cov.get("services"), "unmanaged_evaluated": cov.get("assessed"),
                      "unmanaged_total": cov.get("total"),
                      "cves_matched": (counts.get("candidates") or 0) + sum((sw.get("classes") or {}).values())
                      if counts.get("candidates") is not None else None,
                      "rejected_backport": counts.get("rejected_backport", a.findings_not_affected),
                      "rejected_false_positive": sw.get("rejected"),
                      "findings_persisted": sum(counts.get(k, 0) for k in ("new", "updated", "unchanged")
                                                if isinstance(counts.get(k), int)),
                      "findings_affected": a.findings_affected}}


async def latest_assessment(db, agent_id: str, *, finished: bool = False) -> Optional[VulnAssessment]:
    stmt = select(VulnAssessment).where(VulnAssessment.agent_id == agent_id)
    if finished:
        stmt = stmt.where(VulnAssessment.status.in_(DONE))
    return await db.scalar(stmt.order_by(VulnAssessment.started_at.desc()).limit(1))


async def latest_request(db, agent_id: str) -> Optional[InventoryRequest]:
    return await db.scalar(select(InventoryRequest).where(InventoryRequest.agent_id == agent_id)
                           .order_by(InventoryRequest.created_at.desc()).limit(1))


async def active_request(db, agent_id: str) -> Optional[InventoryRequest]:
    return await db.scalar(select(InventoryRequest).where(InventoryRequest.agent_id == agent_id,
                                                         InventoryRequest.status.in_(ACTIVE))
                           .order_by(InventoryRequest.created_at.desc()).limit(1))


async def findings_digest(db, agent_id: str) -> str:
    rows = (await db.execute(select(VulnFinding.dedup_key, VulnFinding.classification, VulnFinding.patch_status,
                                    VulnFinding.kev).where(VulnFinding.agent_id == agent_id,
                                                           VulnFinding.resolved_at.is_(None))
                             .order_by(VulnFinding.dedup_key))).all()
    return hashlib.sha256(repr([tuple(r) for r in rows]).encode()).hexdigest()


async def agent_status(db, agent_id: str, *, is_admin: bool) -> Dict[str, Any]:
    agent = await db.get(Agent, agent_id)
    inv = await db.get(HostInventory, agent_id)
    req = await latest_request(db, agent_id)
    inventory = inventory_state(inv, req, PLATFORMS.get(agent_id))
    intel = await intelligence_state(db, agent_id)
    last = await latest_assessment(db, agent_id)
    assessment = assessment_view(last)
    counts = dict((await db.execute(select(VulnFinding.classification, func.count()).where(
        VulnFinding.agent_id == agent_id, VulnFinding.resolved_at.is_(None)).group_by(VulnFinding.classification))).all())
    affected = sum(counts.get(c, 0) for c in AFFECTED)
    ai_run = await db.scalar(select(AIAnalysisRun).where(AIAnalysisRun.agent_id == agent_id, AIAnalysisRun.task_type.in_(
        ("vulnerability_analysis", "vulnerability_assessment"))).order_by(AIAnalysisRun.created_at.desc()).limit(1))
    online = is_online(agent_id)
    caps = capabilities(agent_id)
    sw_cov = (((last.counts or {}).get("software") or {}).get("coverage") or {}) if last else {}
    weaknesses = await db.scalar(select(func.count()).select_from(HostWeakness).where(
        HostWeakness.agent_id == agent_id, HostWeakness.resolved_at.is_(None)))
    unassessed_software = sw_cov.get("unassessed") or []
    software_summary = {"collected": bool(inv and inv.software), "coverage": sw_cov or None, "weaknesses": weaknesses or 0}
    explanation = None
    if affected == 0:
        explanation = no_findings_reason(inventory, intel, assessment)
        if unassessed_software:  # never "0 CVE = safe" while software is left unassessed
            explanation += (f" Có {len(unassessed_software)} phần mềm/thư viện ngoài dpkg chưa đánh giá được: "
                            "0 CVE không có nghĩa là máy an toàn.")
    running = assessment["status"] == "ASSESSMENT_RUNNING"
    syncing = intel["state"] == "INTELLIGENCE_SYNCING"
    inv_state = inventory["state"]
    usable_inventory = inv_state in ("INVENTORY_READY", "INVENTORY_STALE") or (
        inv_state == "INVENTORY_COLLECTING" and inv is not None and inv.package_count > 0 and monitor.supported(inv))

    def action(enabled: bool, reason: str = "") -> Dict[str, Any]:
        return {"enabled": enabled, "reason": "" if enabled else reason}

    admin_only = "Chỉ SOC Admin thực hiện được."
    actions = {
        "collect_inventory": action(
            is_admin and online and can_collect(agent_id) and inv_state not in ("INVENTORY_COLLECTING", "UNSUPPORTED_PLATFORM"),
            admin_only if not is_admin else "Agent đang offline." if not online else
            "Agent chưa báo hỗ trợ thu thập theo yêu cầu (cần cập nhật Agent)." if not can_collect(agent_id) else
            "Đang thu thập inventory." if inv_state == "INVENTORY_COLLECTING" else "Nền tảng chưa hỗ trợ."),
        "sync_intelligence": action(is_admin and not syncing, admin_only if not is_admin else "Đang đồng bộ."),
        "assess_now": dict(action(
            is_admin and not running and inv_state != "UNSUPPORTED_PLATFORM" and (usable_inventory or online),
            admin_only if not is_admin else "Đang đánh giá." if running else "Nền tảng chưa hỗ trợ."
            if inv_state == "UNSUPPORTED_PLATFORM" else "Agent offline và chưa có inventory dùng được."),
            retry=assessment["status"] in RETRYABLE),
        "analyze": action(
            affected > 0 and not running and (ai_run is None or ai_run.status not in ("CREATED", "RUNNING")),
            "Đang đánh giá." if running else "Đang phân tích AI." if ai_run is not None and ai_run.status in
            ("CREATED", "RUNNING") else no_findings_reason(inventory, intel, assessment)),
        "report": action(inv is not None, "Agent chưa có inventory để lập báo cáo."),
    }
    return {
        "agent_id": agent_id, "hostname": agent.hostname if agent else None,
        "known": agent is not None, "online": online, "agent_status": getattr(getattr(agent, "status", None), "value", None) if agent else None,
        "last_seen": _iso(agent.last_seen) if agent else None, "platform": PLATFORMS.get(agent_id),
        "capabilities": {"reported": caps is not None, "inventory_on_demand": can_collect(agent_id)},
        "inventory": inventory, "intelligence": intel, "assessment": assessment,
        "findings": {"affected": affected, "by_class": counts},
        "ai_analysis": {"run_id": ai_run.id, "status": ai_run.status, "task_type": ai_run.task_type,
                        "error_code": ai_run.error_code, "created_at": _iso(ai_run.created_at)} if ai_run else None,
        "report": {"available": inv is not None,
                   "kind": "assessment" if last is not None and last.status in DONE else "status",
                   "generated_at": assessment.get("report_generated_at")},
        "explanation": explanation,
        "software": software_summary,
        "actions": actions,
    }


def no_findings_reason(inventory: Dict[str, Any], intel: Dict[str, Any], assessment: Dict[str, Any]) -> str:
    """Why this Agent has no finding to analyse, in the order the pipeline would stop."""
    state = inventory["state"]
    if state == "INVENTORY_NOT_COLLECTED":
        return "Agent chưa có dữ liệu kiểm kê phần mềm. Đề xuất: Thu thập inventory."
    if state == "INVENTORY_COLLECTING" and not inventory.get("packages"):
        return "Đang kiểm kê phần mềm trên Agent."
    if state in ("INVENTORY_FAILED", "INVENTORY_EMPTY", "UNSUPPORTED_PLATFORM"):
        return inventory["reason"] + (" Đề xuất: Thu thập inventory." if state != "UNSUPPORTED_PLATFORM" else "")
    status = assessment["status"]
    if status == "ASSESSMENT_RUNNING":
        return "Đang đánh giá lỗ hổng."
    if status in RETRYABLE:
        return assessment["reason"] + " Đề xuất: Thử lại."
    if status == "ASSESSMENT_NOT_RUN" or (status == "ASSESSMENT_PARTIAL" and not assessment.get("source_packages_evaluated")):
        if intel["state"] == "INTELLIGENCE_SYNCING":
            return "Đang đồng bộ dữ liệu lỗ hổng."
        if intel["state"] != "INTELLIGENCE_READY":
            return "Chưa có dữ liệu CVE đủ mới để đánh giá. Đề xuất: Đồng bộ CVE intelligence."
        return "Package của Agent chưa được đối chiếu với intelligence. Đề xuất: Kiểm tra lỗ hổng ngay."
    if status == "ASSESSMENT_PARTIAL":
        return (f"Đánh giá một phần ({assessment['source_packages_evaluated']}/{assessment['source_packages']} source "
                "package có dữ liệu) và chưa có CVE phù hợp ở phần đã kiểm tra.")
    return "Chưa phát hiện CVE phù hợp trong phạm vi dữ liệu và thời điểm kiểm tra."


async def no_findings_outcome(db, agent_id: str) -> Dict[str, Any]:
    """For an AI request on an Agent without affected findings: a result (assessed, nothing matched) or the
    precise reason the pipeline has nothing yet. Never a generic NO_FINDINGS failure."""
    inv = await db.get(HostInventory, agent_id)
    inventory = inventory_state(inv, await latest_request(db, agent_id), PLATFORMS.get(agent_id))
    intel = await intelligence_state(db, agent_id)
    last = await latest_assessment(db, agent_id)
    view = assessment_view(last)
    reason = no_findings_reason(inventory, intel, view)
    evaluated = bool(last and last.status in DONE and last.source_packages_evaluated)
    if evaluated:
        return {"code": None, "message": reason, "result": no_match_result(agent_id, inv, last, intel)}
    if inventory["state"] in ("INVENTORY_NOT_COLLECTED", "INVENTORY_FAILED", "INVENTORY_EMPTY",
                              "UNSUPPORTED_PLATFORM", "INVENTORY_COLLECTING"):
        code = inventory["state"]
    elif view["status"] in ("ASSESSMENT_RUNNING", "ASSESSMENT_FAILED", "ASSESSMENT_INTERRUPTED"):
        code = view["status"]
    elif intel["state"] != "INTELLIGENCE_READY":
        code = "INTELLIGENCE_NOT_READY"
    else:
        code = "ASSESSMENT_NOT_RUN"
    return {"code": code, "message": reason, "result": None}


def no_match_result(agent_id: str, inv: Optional[HostInventory], a: VulnAssessment, intel: Dict[str, Any]) -> Dict[str, Any]:
    partial = a.status == "ASSESSMENT_PARTIAL"
    scope = (f"{a.source_packages_evaluated}/{a.source_packages} source package ({a.packages_total} package) trên "
             f"{', '.join(a.ecosystems or []) or '?'}")
    conclusion = ("Chưa phát hiện CVE phù hợp trong phạm vi dữ liệu và thời điểm kiểm tra"
                  + (" (đánh giá một phần)" if partial else "") + f": đã đối chiếu {scope}.")
    limitations = ["Không có nghĩa là máy không có lỗ hổng: chỉ đối chiếu package do dpkg quản lý với dữ liệu "
                   "distro/NVD/CISA KEV đã đồng bộ.",
                   "Phần mềm cài ngoài trình quản lý gói và cấu hình dịch vụ không được đánh giá."]
    if partial:
        limitations.insert(0, f"{(a.counts or {}).get('unchecked_total', len(a.unchecked or []))} source package chưa có "
                              "dữ liệu intelligence (xem danh sách trong báo cáo).")
    if intel.get("state") != "INTELLIGENCE_READY":
        limitations.append(intel.get("reason") or "Dữ liệu intelligence chưa đủ mới.")
    return {"task_type": "vulnerability_analysis", "agent_id": agent_id, "finding_id": None,
            "conclusion": conclusion, "conclusion_source": "DETERMINISTIC", "outcome": a.status,
            "assessment_id": a.id, "impact": None, "recommendations": [
                {"text": "Giữ lịch đồng bộ intelligence và inventory định kỳ; đánh giá lại khi có CVE mới.",
                 "requires_approval": True}],
            "verification_steps": ["Tải báo cáo Markdown để xem phạm vi đã kiểm tra và các package chưa đánh giá."],
            "observed_facts": [], "cited_facts": [], "validation_results": [], "limitations": limitations,
            "cves": [], "model_name": None, "attempts": 0, "intel_stale": intel.get("state") != "INTELLIGENCE_READY"}


# ── inventory collection tasks ─────────────────────────────────────────────────────────────────────────────────
async def request_inventory(db, agent_id: str, *, reason: str, actor: str) -> InventoryRequest:
    """Create (or return the active) read-only collection task. Offline / incapable Agents get a terminal request
    that says why, so the operator sees the reason instead of a silent wait."""
    current = await active_request(db, agent_id)
    if current is not None:
        if utcnow() - _aware(current.sent_at or current.created_at) <= REQUEST_TIMEOUT:
            return current
        current.status, current.completed_at = "TIMEOUT", utcnow()
        current.error = f"Agent không trả inventory trong {int(REQUEST_TIMEOUT.total_seconds())} giây."
    req = InventoryRequest(agent_id=agent_id, reason=reason, actor=actor, attempts=1)
    db.add(req)
    if await db.get(Agent, agent_id) is None:
        req.status, req.error, req.completed_at = "FAILED", "Agent chưa đăng ký với Manager.", utcnow()
    elif not is_online(agent_id):
        req.status, req.error, req.completed_at = "OFFLINE", "Agent đang offline: tác vụ chưa gửi được.", utcnow()
    elif not can_collect(agent_id):
        req.status, req.completed_at = "UNSUPPORTED", utcnow()
        req.error = ("Agent chưa báo capability thu thập inventory theo yêu cầu (bản Agent cũ). Agent vẫn tự gửi "
                     "inventory định kỳ; cập nhật Agent để thu thập ngay.")
    else:
        await db.flush()
        command = Command(id=f"invreq-{req.id[:20]}", agent_id=agent_id, action=INVENTORY_COMMAND,
                          payload={"request_id": req.id}, max_retries=0)
        db.add(command)
        req.command_id, req.status, req.sent_at = command.id, "SENT", utcnow()
    await db.flush()
    await monitor.audit(db, actor, "INVENTORY_REQUESTED", agent_id, request_id=req.id, reason=reason, status=req.status)
    return req


async def complete_request(db, agent_id: str, request_id: Optional[str], *, ok: bool, error: Optional[str] = None) -> None:
    """An inventory arrived: it answers the request it names, or else the Agent's active one."""
    req = await db.get(InventoryRequest, request_id) if request_id else None
    if req is not None and req.agent_id != agent_id:
        req = None
    if req is None:
        req = await active_request(db, agent_id)
    if req is None or req.status == "COMPLETED":
        return
    req.status = "COMPLETED" if ok else "FAILED"
    req.completed_at, req.error = utcnow(), (error or None) and error[:300]


async def command_failed(db, agent_id: str, command: Command, error: Optional[str]) -> None:
    req = await db.scalar(select(InventoryRequest).where(InventoryRequest.command_id == command.id))
    if req is not None and req.agent_id == agent_id and req.status in ACTIVE:
        req.status, req.completed_at = "FAILED", utcnow()
        req.error = f"Agent từ chối tác vụ: {error or 'không rõ lý do'}"[:300]


async def ensure_inventory(session_factory: Callable, agent_id: str) -> Optional[str]:
    """Automatic onboarding: ask a connected Agent for an inventory when it has none (or a failed/stale one).
    Backs off after failures and stops after a few attempts a day, so reconnects never flood the Agent."""
    async with _lock(agent_id):
        async with session_factory() as db:
            inv = await db.get(HostInventory, agent_id)
            if await active_request(db, agent_id) is not None:
                return None
            state = inventory_state(inv, None, PLATFORMS.get(agent_id))["state"]
            if state in ("INVENTORY_READY", "UNSUPPORTED_PLATFORM") or not is_online(agent_id):
                return None
            since = utcnow() - timedelta(hours=24)
            recent = (await db.scalars(select(InventoryRequest).where(
                InventoryRequest.agent_id == agent_id, InventoryRequest.reason.in_(AUTO_REASONS),
                InventoryRequest.created_at >= since).order_by(InventoryRequest.created_at.desc()))).all()
            if len(recent) >= AUTO_ATTEMPTS_PER_DAY:
                return None
            if recent:
                wait = timedelta(minutes=5 * 2 ** len(recent))
                if utcnow() - _aware(recent[0].created_at) < wait:
                    return None
                if recent[0].status == "UNSUPPORTED" and not can_collect(agent_id):
                    return None  # nothing changed: the Agent still cannot do it
            reason = ("RETRY" if recent else "ONBOARDING" if inv is None else
                      "STALE" if state == "INVENTORY_STALE" else "RETRY")
            req = await request_inventory(db, agent_id, reason=reason, actor="system:onboarding")
            await db.commit()
            logger.info("Inventory request %s for %s (%s): %s", req.id, agent_id, reason, req.status)
            return req.id


def on_heartbeat(agent_id: str, platform: Optional[str]) -> None:
    """Called from the WebSocket heartbeat handler: records the platform and schedules the onboarding check
    (first after a grace period, then at most every few minutes). Never blocks the handler."""
    if platform:
        PLATFORMS[agent_id] = str(platform).lower()[:16]
        from app.services.core import presence   # nhiều Manager: Manager kia cũng cần biết (không làm gì khi tắt cờ)
        presence.note_facts(agent_id, platform=PLATFORMS[agent_id])
    now = time.monotonic()
    first = _first_seen.setdefault(agent_id, now)
    if now - first < ONBOARDING_GRACE or now - _last_check.get(agent_id, 0.0) < RECHECK_SECONDS:
        return
    _last_check[agent_id] = now
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    from app.core.database import AsyncSessionLocal

    async def job():
        try:
            await ensure_inventory(AsyncSessionLocal, agent_id)
        except Exception:
            logger.exception("onboarding check failed for %s", agent_id)

    loop.create_task(job())


async def sweep(session_factory: Callable) -> Dict[str, int]:
    """Scheduler: time out requests the Agent never answered."""
    timed_out = 0
    async with session_factory() as db:
        rows = (await db.scalars(select(InventoryRequest).where(InventoryRequest.status.in_(ACTIVE)))).all()
        for req in rows:
            if utcnow() - _aware(req.sent_at or req.created_at) > REQUEST_TIMEOUT:
                req.status, req.completed_at = "TIMEOUT", utcnow()
                req.error = f"Agent không trả inventory trong {int(REQUEST_TIMEOUT.total_seconds())} giây."
                if req.command_id:
                    cmd = await db.get(Command, req.command_id)
                    if cmd is not None and cmd.status in (CommandStatus.PENDING, CommandStatus.SENT):
                        cmd.acknowledge(CommandStatus.TIMEOUT, "inventory request timed out")
                timed_out += 1
        await db.commit()
    return {"timed_out": timed_out}


# ── after an inventory arrives ─────────────────────────────────────────────────────────────────────────────────
async def after_inventory(session_factory: Callable, agent_id: str, *, changed: bool,
                          client_factory: Optional[Callable] = None) -> Optional[str]:
    """Assess the new inventory: from the cache when it covers every package, else with a targeted online sync if
    the admin enabled automatic monitoring (the Manager only goes online when allowed)."""
    async with session_factory() as db:
        inv = await db.get(HostInventory, agent_id)
        if not monitor.supported(inv) or not inv.package_count:
            return None
        last = await latest_assessment(db, agent_id)
        if (not changed and last is not None and last.status in DONE and last.inventory_digest == inv.digest
                and utcnow() - _aware(last.finished_at or last.started_at) < timedelta(hours=1)):
            return last.id  # same inventory assessed moments ago (e.g. a retried request)
        from app.models.vuln_intel import InventoryPackage
        packages = monitor.package_rows((await db.scalars(select(InventoryPackage).where(
            InventoryPackage.agent_id == agent_id))).all())
        _, unchecked = await monitor.cached_ids(db, inv, packages)
        settings = await monitor.get_settings(db)
        total = len({(p["source_name"], p["source_version"]) for p in packages})
    if unchecked and settings.enabled:
        kwargs = {"client_factory": client_factory} if client_factory else {}
        run_id = await monitor.run_sync(session_factory, trigger="onboarding", actor=f"agent:{agent_id}",
                                        agent_ids=[agent_id], **kwargs)
        async with session_factory() as db:
            run = await db.get(IntelSyncRun, run_id)
            return ((run.stats or {}).get("assessments") or {}).get(agent_id)
    if len(unchecked) == total:
        return None  # nothing cached for this host and no permission to go online: intelligence not initialized
    return await monitor.assess_one(session_factory, agent_id, trigger="inventory", actor=f"agent:{agent_id}")


def schedule_after_inventory(session_factory: Callable, agent_id: str, *, changed: bool) -> None:
    async def job():
        await asyncio.sleep(1)  # the WebSocket handler commits the inventory first
        try:
            await after_inventory(session_factory, agent_id, changed=changed)
        except Exception:
            logger.exception("assessment after inventory failed for %s", agent_id)
    asyncio.get_running_loop().create_task(job())


# ── durability: stale/interrupted work never stays RUNNING ────────────────────────────────────────────────────
ACTIVE_ASSESSMENTS: set = set()  # assessments executing in this Manager process
STALE_HEARTBEAT = timedelta(minutes=int(os.getenv("VULN_STALE_HEARTBEAT_MINUTES", "15")))
INTERRUPTED_REASON = {
    "MANAGER_RESTART": "Manager khởi động lại trong lúc chạy; dữ liệu đã commit được giữ. Admin có thể thử lại.",
    "STALE_HEARTBEAT": "Tác vụ không còn chạy (không có heartbeat); dữ liệu đã commit được giữ. Admin có thể thử lại.",
}


async def recover_interrupted(session_factory: Callable, *, only_stale: bool = False) -> Dict[str, int]:
    """At startup (``only_stale=False``) every RUNNING sync run / assessment / vulnerability AI run belongs to a process
    that no longer exists. Periodically (``only_stale=True``) the same applies to rows that are not executing in this
    process and whose heartbeat is older than STALE_HEARTBEAT. They become INTERRUPTED (assessment) / INTERRUPTED (sync
    run) / FAILED with error INTERRUPTED (AI run); nothing already committed is deleted. No automatic retry."""
    from app.services.ai.decision_trace import TraceRecorder
    reason = "STALE_HEARTBEAT" if only_stale else "MANAGER_RESTART"
    now = utcnow()
    counts = {"sync_runs": 0, "assessments": 0, "ai_runs": 0}
    runs_to_fail: List[str] = []

    def stale(row) -> bool:
        if not only_stale:
            return True
        beat = _aware(getattr(row, "heartbeat_at", None)) or _aware(row.started_at)
        return beat is None or now - beat > STALE_HEARTBEAT

    async with session_factory() as db:
        for run in (await db.scalars(select(IntelSyncRun).where(IntelSyncRun.status == "RUNNING"))).all():
            if only_stale and run.id in monitor.ACTIVE_SYNC_RUNS or not stale(run):
                continue
            run.status, run.error_code, run.finished_at = "INTERRUPTED", reason, now
            run.errors = list(run.errors or []) + [INTERRUPTED_REASON[reason]]
            counts["sync_runs"] += 1
        for row in (await db.scalars(select(VulnAssessment).where(VulnAssessment.status == "ASSESSMENT_RUNNING"))).all():
            if only_stale and row.id in ACTIVE_ASSESSMENTS or not stale(row):
                continue
            row.status, row.finished_at = "ASSESSMENT_INTERRUPTED", now
            row.errors = list(row.errors or []) + [f"{reason}: {INTERRUPTED_REASON[reason]}"
                                                   + (f" Stage cuối: {row.current_stage}." if row.current_stage else "")]
            counts["assessments"] += 1
            if row.run_id:
                runs_to_fail.append(row.run_id)
        if not only_stale:
            runs_to_fail += [r.id for r in (await db.scalars(select(AIAnalysisRun).where(
                AIAnalysisRun.task_type.in_(("vulnerability_analysis", "vulnerability_assessment")),
                AIAnalysisRun.status.in_(("CREATED", "RUNNING"))))).all()]
        await db.commit()
    for run_id in dict.fromkeys(runs_to_fail):
        async with session_factory() as db:
            run = await db.get(AIAnalysisRun, run_id)
            if run is None or run.status not in ("CREATED", "RUNNING"):
                continue
        rec = TraceRecorder(run_id=run_id, incident_id=None, session_factory=session_factory)
        await rec.fail_run(status="FAILED", stage=run.current_stage or "RUN", error_code="INTERRUPTED",
                           error_message=INTERRUPTED_REASON[reason], summary=INTERRUPTED_REASON[reason])
        counts["ai_runs"] += 1
    if any(counts.values()):
        logger.warning("Recovered interrupted vulnerability work (%s): %s", reason, counts)
    return counts


async def beat(session_factory: Callable, assessment_id: str, stage: Optional[str],
               progress: Optional[Dict[str, Any]] = None) -> None:
    """Durable heartbeat of a running assessment: current stage, progress (real counters), timestamp."""
    async with session_factory() as db:
        row = await db.get(VulnAssessment, assessment_id)
        if row is None or row.status != "ASSESSMENT_RUNNING":
            return
        row.heartbeat_at = utcnow()
        if stage:
            row.current_stage = stage
        row.progress = progress
        await db.commit()


# ── intelligence status per source ────────────────────────────────────────────────────────────────────────────
INTEL_SOURCES = ("NVD", "OSV", "CISA_KEV")
SOURCE_LABEL = {"NVD": "NVD", "OSV": "OSV (Debian/Ubuntu tracker, DSA/DLA/USN, GHSA)", "CISA_KEV": "CISA KEV"}


def _entry_time(run: IntelSyncRun, entry: Dict[str, Any], *keys) -> Optional[datetime]:
    for key in keys:
        value = entry.get(key)
        if isinstance(value, str):
            try:
                return _aware(datetime.fromisoformat(value.replace("Z", "+00:00")))
            except ValueError:
                pass
    return _aware(run.finished_at or run.heartbeat_at or run.started_at)


async def source_states(db) -> Dict[str, Any]:
    """Each connector finishes independently, so each has its own state:
    NEVER_SYNCED | SYNCING | SUCCESS | PARTIAL | FAILED | STALE, with last success / last attempt / error / cache."""
    from app.models.vuln_intel import IntelRecord, KevEntry
    settings = await monitor.get_settings(db)
    stale_after = timedelta(hours=max(2 * settings.interval_hours, 24))
    runs = (await db.scalars(select(IntelSyncRun).where(IntelSyncRun.trigger != "inventory")
                             .order_by(IntelSyncRun.started_at.desc()).limit(60))).all()
    kev_count, kev_at = (await db.execute(select(func.count(), func.max(KevEntry.fetched_at)))).one()
    cache = {"CISA_KEV": (kev_count, kev_at)}
    for src in ("NVD", "OSV"):
        cache[src] = tuple((await db.execute(select(func.count(), func.max(IntelRecord.fetched_at))
                                             .where(IntelRecord.source == src))).one())
    out: Dict[str, Any] = {}
    for src in INTEL_SOURCES:
        entries = [(r, (r.source_status or {}).get(src)) for r in runs]
        running = next((r for r, e in entries if r.status == "RUNNING" and (e is None or e.get("status") == "RUNNING")), None)
        attempted = [(r, e) for r, e in entries if e and e.get("status") not in ("SKIPPED", "CACHED", "RUNNING", None)]
        success = [(r, e) for r, e in attempted if e.get("status") in ("OK", "DEGRADED")]
        last_attempt = attempted[0] if attempted else None
        last_success = success[0] if success else None
        count, cached_at = cache[src]
        success_at = _entry_time(*last_success, "fetched_at", "attempted_at") if last_success else None
        if running is not None:
            state = "SYNCING"
        elif last_attempt is None:
            state = "NEVER_SYNCED"
        elif last_attempt[1].get("status") == "OFFLINE":
            state = "FAILED"
        elif last_attempt[1].get("status") == "DEGRADED":
            state = "PARTIAL"
        elif success_at and utcnow() - success_at > stale_after:
            state = "STALE"
        else:
            state = "SUCCESS"
        out[src] = {
            "state": state, "label": SOURCE_LABEL[src],
            "last_success_at": _iso(success_at),
            "last_attempt_at": _iso(_entry_time(*last_attempt, "attempted_at", "fetched_at")) if last_attempt else None,
            "last_attempt_status": last_attempt[1].get("status") if last_attempt else None,
            "error": last_attempt[1].get("error") if last_attempt and last_attempt[1].get("status") != "OK" else None,
            "cache_records": count, "cache_updated_at": _iso(cached_at),
            "progress": running.progress if running is not None else None, "running_run_id": running.id if running else None,
        }
    out["VENDOR"] = {**out["OSV"], "label": "Distro/vendor advisories (DSA/DLA/USN qua OSV)"}
    states = [out[s]["state"] for s in INTEL_SOURCES]
    if "SYNCING" in states:
        overall = "SYNCING"
    elif all(s == "NEVER_SYNCED" for s in states):
        overall = "NEVER_SYNCED"
    elif all(s in ("FAILED", "NEVER_SYNCED") for s in states):
        overall = "FAILED"
    elif all(s == "SUCCESS" for s in states):
        overall = "SUCCESS"
    elif any(s in ("FAILED", "PARTIAL", "NEVER_SYNCED") for s in states):
        overall = "PARTIAL"
    else:
        overall = "STALE"
    attempts = [out[s]["last_attempt_at"] for s in INTEL_SOURCES if out[s]["last_attempt_at"]]
    successes = [out[s]["last_success_at"] for s in INTEL_SOURCES if out[s]["last_success_at"]]
    last_run = runs[0] if runs else None
    return {"state": overall, "sources": out, "last_attempt_at": max(attempts) if attempts else None,
            "last_success_at": max(successes) if successes else None,
            "last_run": {"id": last_run.id, "status": last_run.status, "trigger": last_run.trigger,
                         "started_at": _iso(last_run.started_at), "finished_at": _iso(last_run.finished_at),
                         "progress": last_run.progress, "error_code": last_run.error_code,
                         "errors": (last_run.errors or [])[:5]} if last_run else None}
