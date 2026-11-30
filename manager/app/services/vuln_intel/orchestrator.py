"""'Kiểm tra lỗ hổng ngay': one admin-triggered, end-to-end assessment of one Agent with a real Decision Trace.

AGENT_CAPABILITY_CHECK → INVENTORY_STATUS_CHECK → INVENTORY_COLLECTION → INTELLIGENCE_STATUS_CHECK →
INTELLIGENCE_SYNC → CVE_CORRELATION (dpkg) → SERVICE_EXECUTABLE_MAPPING → PACKAGE_OWNERSHIP →
UNMANAGED_SOFTWARE_IDENTIFICATION → PRODUCT_VERSION_VERIFICATION → SOFTWARE_CVE_LOOKUP → AFFECTED_CONDITION_CHECK →
FALSE_POSITIVE_CHECK → CONFIGURATION_WEAKNESS_CHECK → FINDING_VERIFICATION → FINDINGS_PERSISTENCE →
VULN_FINDINGS_LOADED → MODEL_ANALYSIS → CLAIM_VERIFICATION → RESULT_SYNTHESIS → REPORT_GENERATION.

Each stage reports what actually happened (COMPLETED / PARTIAL / SKIPPED / WAITING / FAILED / TIMEOUT). A step
that cannot run stops the pipeline only when nothing after it can be trusted; the assessment row keeps whatever
was established, so earlier results stay visible when the AI step cannot run. Nothing here changes the host:
the only Agent task is the read-only inventory collection.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
from typing import Any, Callable, Dict, Optional

from sqlalchemy import select

from app.models.agent import Agent
from app.models.vuln_intel import HostInventory, IntelSyncRun, InventoryPackage, InventoryRequest, VulnAssessment
from app.services.ai.ai_client import DEFAULT_MODEL, OLLAMA_URL
from app.services.ai.decision_trace import TraceRecorder
from app.services.vuln_intel import assessment as A
from app.services.vuln_intel import monitor

logger = logging.getLogger("larp.vuln_intel.orchestrator")

import os

NEEDS_COLLECTION = ("INVENTORY_NOT_COLLECTED", "INVENTORY_EMPTY", "INVENTORY_FAILED", "INVENTORY_STALE")
ASSESSMENT_TIMEOUT = float(os.getenv("VULN_ASSESSMENT_TIMEOUT_SECONDS", "5400"))
SYNC_STAGE_TIMEOUT = float(os.getenv("VULN_SYNC_STAGE_TIMEOUT_SECONDS", "2700"))


class _BeatingRecorder:
    """The trace recorder, plus a durable heartbeat (current stage + timestamp) on the assessment row at every stage."""

    def __init__(self, rec, factory, assessment_id):
        self._rec, self._factory, self._id = rec, factory, assessment_id
        self.current: Optional[str] = None

    def __getattr__(self, name):
        return getattr(self._rec, name)

    async def start_stage(self, stage, **kwargs):
        self.current = stage
        await A.beat(self._factory, self._id, stage)
        return await self._rec.start_stage(stage, **kwargs)

    async def skip_stage(self, stage, **kwargs):
        await A.beat(self._factory, self._id, stage)
        return await self._rec.skip_stage(stage, **kwargs)

    async def complete_stage(self, stage, **kwargs):
        if self.current == stage:
            self.current = None  # only a stage that is still open can later be marked failed
        return await self._rec.complete_stage(stage, **kwargs)

    async def fail_stage(self, stage, **kwargs):
        if self.current == stage:
            self.current = None
        return await self._rec.fail_stage(stage, **kwargs)


class Stop(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


async def run_assessment(run_id: str, assessment_id: str, agent_id: str, actor: str, *, session_factory: Callable,
                         client_factory: Optional[Callable] = None, include_ai: bool = True,
                         model: str = DEFAULT_MODEL, url: str = OLLAMA_URL, poll_seconds: float = 2.0,
                         wait_seconds: Optional[float] = None) -> Dict[str, Any]:
    rec = _BeatingRecorder(TraceRecorder(run_id=run_id, incident_id=None, session_factory=session_factory),
                           session_factory, assessment_id)
    await rec.start_run(summary="Bắt đầu kiểm tra lỗ hổng của Agent", stage="RUN", mode="fresh", agent_id=agent_id,
                        model_name=model if include_ai else None, safe_result={"task_type": "vulnerability_assessment"})
    flow = _Flow(rec, run_id, assessment_id, agent_id, actor, session_factory, client_factory, include_ai, model, url,
                 poll_seconds, wait_seconds if wait_seconds is not None else A.REQUEST_TIMEOUT.total_seconds())
    A.ACTIVE_ASSESSMENTS.add(assessment_id)
    try:
        return await asyncio.wait_for(flow.run(), timeout=ASSESSMENT_TIMEOUT)
    except Stop as stop:
        await flow.finish_failed(stop.code, stop.message)
        return {"status": "FAILED", "error_code": stop.code}
    except asyncio.TimeoutError:
        await flow.fail_current_stage("TIMEOUT", "ASSESSMENT_TIMEOUT")
        await flow.finish_failed("ASSESSMENT_TIMEOUT", f"Đánh giá vượt quá {int(ASSESSMENT_TIMEOUT)} giây; "
                                                       "dữ liệu đã thu thập được giữ.")
        return {"status": "FAILED", "error_code": "ASSESSMENT_TIMEOUT"}
    except asyncio.CancelledError:  # Manager shutting down: leave a durable INTERRUPTED state, then stop
        await asyncio.shield(flow.finish_failed("INTERRUPTED", "Manager dừng trong lúc đánh giá; dữ liệu đã commit được giữ.",
                                                interrupted=True))
        raise
    except Exception as exc:  # noqa: BLE001 - the run must end visibly
        logger.exception("vulnerability assessment failed run=%s", run_id)
        await flow.fail_current_stage("FAILED", "ASSESSMENT_ERROR")
        await flow.finish_failed("ASSESSMENT_ERROR", f"Lỗi hệ thống khi đánh giá: {type(exc).__name__}: {str(exc)[:160]}")
        return {"status": "FAILED", "error_code": "ASSESSMENT_ERROR"}
    finally:
        A.ACTIVE_ASSESSMENTS.discard(assessment_id)


class _Flow:
    def __init__(self, rec, run_id, assessment_id, agent_id, actor, factory, client_factory, include_ai, model, url,
                 poll, wait):
        self.rec, self.run_id, self.assessment_id, self.agent_id, self.actor = rec, run_id, assessment_id, agent_id, actor
        self.factory, self.client_factory, self.include_ai, self.model, self.url = factory, client_factory, include_ai, model, url
        self.poll, self.wait = poll, wait
        self.notes: list = []
        self.sync_incomplete = False
        self.outcome: Optional[str] = None

    async def run(self) -> Dict[str, Any]:
        await self.capability_check()
        inv_state = await self.inventory_status()
        await self.inventory_collection(inv_state)
        unchecked, intel = await self.intelligence_status()
        sync_run_id = await self.intelligence_sync(unchecked, intel)
        row = await self.correlation(sync_run_id)
        row = await self.software_phase(row)
        await self.persistence(row)
        row = await self.finalize(row)  # ASSESSMENT_COMPLETED/PARTIAL only once every finding is persisted
        analysis = await self.analysis(row)
        await self.report(row)
        return await self.finish(row, analysis)

    # ── stages ──
    async def capability_check(self):
        rec = self.rec
        await rec.start_stage("AGENT_CAPABILITY_CHECK", summary="Đang kết nối Agent.", source_type="MANAGER_STORE")
        async with self.factory() as db:
            agent = await db.get(Agent, self.agent_id)
        online, collect = A.is_online(self.agent_id), A.can_collect(self.agent_id)
        platform = A.PLATFORMS.get(self.agent_id)
        facts = {"registered": agent is not None, "online": online, "inventory_on_demand": collect,
                 "capabilities_reported": A.capabilities(self.agent_id) is not None, "platform": platform}
        if agent is None:
            await rec.fail_stage("AGENT_CAPABILITY_CHECK", error_code="AGENT_NOT_REGISTERED", safe_result=facts,
                                 summary=f"Agent {self.agent_id} chưa đăng ký với Manager.")
            raise Stop("AGENT_NOT_REGISTERED", f"Agent {self.agent_id} chưa đăng ký với Manager.")
        await rec.complete_stage("AGENT_CAPABILITY_CHECK", source_type="ENDPOINT_AGENT", safe_result=facts,
                                 summary=f"Agent {'online' if online else 'offline'}"
                                         f"{f' ({platform})' if platform else ''}; thu thập inventory theo yêu cầu: "
                                         f"{'có' if collect else 'không (Agent cũ hoặc chưa báo capability)'}.")

    async def inventory_status(self) -> str:
        await self.rec.start_stage("INVENTORY_STATUS_CHECK", summary="Đang kiểm tra inventory hiện có.",
                                   source_type="MANAGER_STORE")
        async with self.factory() as db:
            inv = await db.get(HostInventory, self.agent_id)
            state = A.inventory_state(inv, await A.active_request(db, self.agent_id), A.PLATFORMS.get(self.agent_id))
        await self.rec.complete_stage("INVENTORY_STATUS_CHECK", source_type="MANAGER_STORE",
                                      summary=f"{state['state']}: {state['reason']}",
                                      safe_result={"state": state["state"], "packages": state["packages"],
                                                   "collected_at": state["collected_at"]})
        if state["state"] == "UNSUPPORTED_PLATFORM":
            raise Stop("UNSUPPORTED_PLATFORM", state["reason"])
        return state["state"]

    async def inventory_collection(self, state: str):
        rec = self.rec
        if state not in NEEDS_COLLECTION and state != "INVENTORY_COLLECTING":
            await rec.skip_stage("INVENTORY_COLLECTION", reason="Inventory còn mới; không cần thu thập lại.",
                                 source_type="ENDPOINT_AGENT", safe_result=await self._services())
            return
        async with self.factory() as db:
            req = await A.request_inventory(db, self.agent_id, reason="ASSESSMENT", actor=self.actor)
            await db.commit()
            req_view = A.request_view(req)
        if req.status != "SENT":
            await rec.fail_stage("INVENTORY_COLLECTION", error_code=f"INVENTORY_{req.status}", source_type="ENDPOINT_AGENT",
                                 summary=req.error or req.status, safe_result={"request": req_view})
            await self._continue_or_stop(f"INVENTORY_{req.status}", req.error or req.status)
            return
        await rec.start_stage("INVENTORY_COLLECTION", status="WAITING", source_type="ENDPOINT_AGENT",
                              summary=f"Đang kiểm kê phần mềm: đã gửi tác vụ {req.id[:8]} (chỉ đọc), chờ Agent trả inventory.",
                              safe_result={"request": req_view})
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.wait
        while True:
            async with self.factory() as db:
                current = await db.get(InventoryRequest, req.id)
                status, error = current.status, current.error
                if status in A.ACTIVE and loop.time() >= deadline:
                    current.status, current.completed_at = "TIMEOUT", A.utcnow()
                    current.error = error = f"Agent không trả inventory trong {int(self.wait)} giây."
                    status = "TIMEOUT"
                    await db.commit()
            if status not in A.ACTIVE:
                break
            await asyncio.sleep(self.poll)
        if status == "COMPLETED":
            services = await self._services()
            await rec.complete_stage("INVENTORY_COLLECTION", source_type="ENDPOINT_AGENT", safe_result=services,
                                     summary=f"Agent trả {services['packages']} package; {services['listening']} dịch vụ "
                                             f"đang lắng nghe ({services['outside_package_manager']} không thuộc dpkg).")
            return
        if status == "TIMEOUT":
            await rec.fail_stage("INVENTORY_COLLECTION", status="TIMEOUT", error_code="INVENTORY_TIMEOUT",
                                 source_type="ENDPOINT_AGENT", summary=error or "Hết thời gian chờ inventory.")
        else:
            await rec.fail_stage("INVENTORY_COLLECTION", error_code=f"INVENTORY_{status}", source_type="ENDPOINT_AGENT",
                                 summary=error or status)
        await self._continue_or_stop("INVENTORY_TIMEOUT" if status == "TIMEOUT" else f"INVENTORY_{status}",
                                     error or status)

    async def _continue_or_stop(self, code: str, message: str):
        """Without a fresh inventory, continue on the previous one if it is usable (the result is then marked as
        based on older data); stop when there is nothing to assess."""
        async with self.factory() as db:
            inv = await db.get(HostInventory, self.agent_id)
        if monitor.supported(inv) and inv.package_count:
            self.notes.append(f"Không thu thập được inventory mới ({message}); dùng inventory nhận lúc "
                              f"{A._iso(inv.received_at)}.")
            return
        raise Stop(code, message)

    async def _services(self) -> Dict[str, Any]:
        async with self.factory() as db:
            inv = await db.get(HostInventory, self.agent_id)
        services = list((inv.listening_services if inv else None) or [])
        return {"packages": inv.package_count if inv else 0, "listening": len(services),
                "outside_package_manager": sum(1 for s in services if not s.get("package"))}

    async def intelligence_status(self):
        rec = self.rec
        await rec.start_stage("INTELLIGENCE_STATUS_CHECK", summary="Đang kiểm tra độ mới của CVE intelligence.",
                              source_type="VULN_INTEL")
        async with self.factory() as db:
            inv = await db.get(HostInventory, self.agent_id)
            packages = monitor.package_rows((await db.scalars(select(InventoryPackage).where(
                InventoryPackage.agent_id == self.agent_id))).all())
            _, unchecked = await monitor.cached_ids(db, inv, packages)
            intel = await A.intelligence_state(db, self.agent_id)
        total = len({(p["source_name"], p["source_version"]) for p in packages})
        await rec.complete_stage("INTELLIGENCE_STATUS_CHECK", source_type="VULN_INTEL",
                                 summary=f"{intel['state']}: {intel['reason']} {total - len(unchecked)}/{total} source "
                                         "package của Agent đã có dữ liệu trong cache.",
                                 safe_result={"state": intel["state"], "last_success_at": intel["last_success_at"],
                                              "source_packages": total, "uncached": len(unchecked)})
        return unchecked, intel

    async def intelligence_sync(self, unchecked, intel) -> Optional[str]:
        rec = self.rec
        if not unchecked and intel["state"] == "INTELLIGENCE_READY":
            await rec.skip_stage("INTELLIGENCE_SYNC", reason="Intelligence đủ mới và đã có cho mọi package của Agent.",
                                 source_type="VULN_INTEL")
            return None
        await rec.start_stage("INTELLIGENCE_SYNC", source_type="VULN_INTEL",
                              summary=f"Đang đồng bộ CVE cho {len(unchecked)} source package chưa có dữ liệu "
                                      "(OSV, CISA KEV; chỉ đọc từ Internet).")
        kwargs = {"client_factory": self.client_factory} if self.client_factory else {}
        async with self.factory() as db:  # created first, so a timeout still knows which run to report
            run = IntelSyncRun(trigger="assessment", actor=self.actor)
            db.add(run)
            await db.commit()
            run_id = run.id

        async def progress(p):
            await A.beat(self.factory, self.assessment_id, "INTELLIGENCE_SYNC", p)
        try:
            await asyncio.wait_for(monitor.run_sync(self.factory, trigger="assessment", actor=self.actor, run_id=run_id,
                                                    agent_ids=[self.agent_id], correlate_agents=False,
                                                    progress_hook=progress, **kwargs), timeout=SYNC_STAGE_TIMEOUT)
        except asyncio.TimeoutError:
            await rec.fail_stage("INTELLIGENCE_SYNC", status="TIMEOUT", error_code="INTELLIGENCE_SYNC_TIMEOUT",
                                 source_type="VULN_INTEL", safe_result={"sync_run_id": run_id},
                                 summary=f"Đồng bộ vượt {int(SYNC_STAGE_TIMEOUT)} giây; dùng phần dữ liệu đã commit.")
            self.notes.append("Đồng bộ intelligence hết thời gian; đánh giá dùng phần dữ liệu đã đồng bộ được (PARTIAL).")
            self.sync_incomplete = True
            return run_id
        except Exception as exc:  # a sync failure costs this stage, not the assessment: continue on the cache
            logger.exception("intelligence sync failed in assessment %s", self.run_id)
            await rec.fail_stage("INTELLIGENCE_SYNC", error_code="INTELLIGENCE_SYNC_FAILED", source_type="VULN_INTEL",
                                 safe_result={"sync_run_id": run_id},
                                 summary=f"Đồng bộ lỗi ({type(exc).__name__}); dùng phần dữ liệu đã commit.")
            self.notes.append("Đồng bộ intelligence lỗi; đánh giá dùng phần dữ liệu đã đồng bộ được (PARTIAL).")
            self.sync_incomplete = True
            return run_id
        async with self.factory() as db:
            run = await db.get(IntelSyncRun, run_id)
            status, errors, sources = run.status, list(run.errors or []), dict(run.source_status or {})
        summary = "; ".join(f"{k}: {v.get('status')}" for k, v in sources.items())
        result = {"sync_run_id": run_id, "status": status, "sources": {k: v.get("status") for k, v in sources.items()},
                  "errors": errors[:5]}
        if status == "SUCCESS":
            await rec.complete_stage("INTELLIGENCE_SYNC", source_type="VULN_INTEL", safe_result=result,
                                     summary=f"Đồng bộ xong ({summary}).")
        elif status == "PARTIAL":
            await rec.complete_stage("INTELLIGENCE_SYNC", status="PARTIAL", source_type="VULN_INTEL", safe_result=result,
                                     summary=f"Đồng bộ một phần ({summary}); phần còn lại dùng cache. Lỗi: "
                                             + "; ".join(errors[:3]))
        else:
            await rec.fail_stage("INTELLIGENCE_SYNC", error_code="INTELLIGENCE_SYNC_FAILED", source_type="VULN_INTEL",
                                 safe_result=result, summary="Đồng bộ thất bại: " + ("; ".join(errors[:3]) or "?"))
            self.notes.append("Đồng bộ intelligence thất bại; đối chiếu dùng dữ liệu cache hiện có.")
            self.sync_incomplete = True  # a failed refresh never yields a complete result
        return run_id

    async def correlation(self, sync_run_id) -> VulnAssessment:
        rec = self.rec
        await rec.start_stage("CVE_CORRELATION", source_type="VULN_INTEL",
                              summary="Đang đối chiếu phiên bản package với distro tracker / NVD / CISA KEV.")
        kwargs = {"client_factory": self.client_factory} if self.client_factory else {}
        await monitor.assess_one(self.factory, self.agent_id, trigger="assessment", actor=self.actor,
                                 sync_run_id=sync_run_id, assessment_id=self.assessment_id, include_software=False,
                                 **kwargs)
        async with self.factory() as db:
            row = await db.get(VulnAssessment, self.assessment_id)
            view = A.assessment_view(row)
        result = {k: view[k] for k in ("status", "source_packages", "source_packages_evaluated", "unchecked_total",
                                        "findings_affected", "findings_not_affected", "ecosystems")}
        if row.status == "ASSESSMENT_FAILED" or row.status == "ASSESSMENT_RUNNING":
            await rec.fail_stage("CVE_CORRELATION", error_code="CVE_CORRELATION_FAILED", source_type="VULN_INTEL",
                                 safe_result=result, summary=view["reason"])
            raise Stop("CVE_CORRELATION_FAILED", view["reason"])
        summary = (f"Đã đối chiếu {row.source_packages_evaluated}/{row.source_packages} source package trên "
                   f"{', '.join(row.ecosystems or [])}: {row.findings_affected} CVE ảnh hưởng, "
                   f"{row.findings_not_affected} đã loại nhờ backport/ngoài khoảng.")
        await rec.complete_stage("CVE_CORRELATION", status="PARTIAL" if row.status == "ASSESSMENT_PARTIAL" else "COMPLETED",
                                 source_type="VULN_INTEL", safe_result=result, summary=summary)
        # The dpkg part is done, the assessment is not: it stays RUNNING (a later failure must be able to fail it).
        self.outcome = row.status
        async with self.factory() as db:
            fresh = await db.get(VulnAssessment, row.id)
            fresh.status, fresh.finished_at = "ASSESSMENT_RUNNING", None
            await db.commit()
            return fresh

    async def software_phase(self, row: VulnAssessment) -> VulnAssessment:
        """Services, unmanaged software and Java dependencies, one real trace stage per step (software.assess)."""
        from app.services.vuln_intel import software
        from app.services.vuln_intel.http import IntelHttpClient
        client = (self.client_factory or IntelHttpClient)()
        try:
            async with monitor.sync_lock():
                async with self.factory() as db:
                    inv = await db.get(HostInventory, self.agent_id)
                    kev, _ = await monitor._cached_kev(db)
                    result = await software.assess(db, client, inv, kev, row.sync_run_id, allow_online=True, rec=self.rec)
                    fresh = await db.get(VulnAssessment, row.id)
                    affected, not_affected = await monitor.open_affected(db, self.agent_id)
                    fresh.findings_affected, fresh.findings_not_affected = affected, not_affected
                    counts = dict(fresh.counts or {})
                    counts["software"] = {k: v for k, v in result.items() if k != "counts"}
                    for key, value in (result.get("counts") or {}).items():
                        counts[key] = counts.get(key, 0) + value if isinstance(value, int) else counts.get(key)
                    fresh.counts = counts
                    if not result["complete"]:
                        self.outcome = "ASSESSMENT_PARTIAL"
                        fresh.errors = list(fresh.errors or []) + result["errors"][:5]
                    elif self.outcome == "ASSESSMENT_COMPLETED_NO_MATCH" and affected:
                        self.outcome = "ASSESSMENT_COMPLETED_WITH_FINDINGS"
                    await db.commit()
                    return fresh
        finally:
            await client.aclose()

    async def persistence(self, row: VulnAssessment):
        counts = row.counts or {}
        await self.rec.start_stage("FINDINGS_PERSISTENCE", summary="Đang lưu findings và kết quả đánh giá.",
                                   source_type="MANAGER_STORE")
        await self.rec.complete_stage(
            "FINDINGS_PERSISTENCE", source_type="MANAGER_STORE", evidence_refs=[row.id],
            summary=(f"Lưu kết quả {self.outcome}: {counts.get('new', 0)} finding mới, {counts.get('updated', 0)} đổi trạng "
                     f"thái, {counts.get('resolved', 0)} đã xử lý, {counts.get('new_alerts', 0)} cảnh báo"
                     + (" (lần đầu: baseline)" if counts.get("baseline") else "") + "."),
            safe_result={"assessment_id": row.id, **{k: v for k, v in counts.items() if isinstance(v, int)}})

    async def finalize(self, row: VulnAssessment) -> VulnAssessment:
        async with self.factory() as db:
            fresh = await db.get(VulnAssessment, row.id)
            if self.sync_incomplete and self.outcome != "ASSESSMENT_PARTIAL":
                self.outcome = "ASSESSMENT_PARTIAL"  # a sync that did not finish never yields a complete result
            fresh.status, fresh.finished_at, fresh.current_stage = self.outcome, A.utcnow(), "FINDINGS_PERSISTENCE"
            await db.commit()
            return fresh

    async def analysis(self, row: VulnAssessment) -> Optional[Dict[str, Any]]:
        rec = self.rec
        if not row.findings_affected:
            await rec.start_stage("VULN_FINDINGS_LOADED", summary="Đang đọc findings.", source_type="MANAGER_STORE")
            await rec.complete_stage("VULN_FINDINGS_LOADED", source_type="MANAGER_STORE",
                                     summary="0 finding ảnh hưởng sau khi đối chiếu.", safe_result={"findings": 0})
            for stage in ("MODEL_ANALYSIS", "CLAIM_VERIFICATION"):
                await rec.skip_stage(stage, reason="Không có CVE phù hợp để phân tích: không gọi mô hình.",
                                     source_type="AI_INFERENCE" if stage == "MODEL_ANALYSIS" else "DETERMINISTIC")
            return None
        if not self.include_ai:
            for stage in ("MODEL_ANALYSIS", "CLAIM_VERIFICATION"):
                await rec.skip_stage(stage, reason="Không yêu cầu phân tích AI trong lượt kiểm tra này.")
            return None
        from app.services.vuln_intel.ai_analyst import model_stages
        try:
            status, error_code, result = await model_stages(rec, self.agent_id, None, self.factory, self.model, self.url)
        except Exception as exc:  # the assessment stays valid when the AI step breaks
            logger.exception("AI step failed in assessment %s", self.run_id)
            await rec.fail_stage("MODEL_ANALYSIS", error_code="MODEL_ERROR", source_type="AI_INFERENCE",
                                 summary=f"Bước AI lỗi ({type(exc).__name__}); kết quả đánh giá vẫn được giữ.")
            self.notes.append("Bước phân tích AI lỗi; kết quả đánh giá và findings vẫn được giữ.")
            return None
        if status != "COMPLETED":
            self.notes.append("Mô hình không trả lời được; phần giải thích là bản tổng hợp từ dữ liệu.")
        return result

    async def report(self, row: VulnAssessment):
        from app.services.vuln_intel.report import build_markdown
        await self.rec.start_stage("REPORT_GENERATION", summary="Đang tạo báo cáo Markdown.", source_type="MANAGER_STORE")
        async with self.factory() as db:
            text = await build_markdown(db, self.agent_id)
            fresh = await db.get(VulnAssessment, row.id)
            fresh.report_generated_at = A.utcnow()
            await db.commit()
        await self.rec.complete_stage("REPORT_GENERATION", source_type="MANAGER_STORE",
                                      summary=f"Báo cáo Markdown sẵn sàng ({len(text)} ký tự).",
                                      safe_result={"chars": len(text),
                                                   "sha256": hashlib.sha256(text.encode()).hexdigest()[:16]})

    async def finish(self, row: VulnAssessment, analysis: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        async with self.factory() as db:
            fresh = await db.get(VulnAssessment, row.id)
            inv = await db.get(HostInventory, self.agent_id)
            intel = await A.intelligence_state(db, self.agent_id)
            view = A.assessment_view(fresh)
        body = analysis or A.no_match_result(self.agent_id, inv, fresh, intel)
        if analysis is None and fresh.findings_affected:
            body = {**body, "conclusion": f"{fresh.findings_affected} CVE ảnh hưởng tới Agent; chưa chạy phân tích AI.",
                    "outcome": fresh.status}
        result = {**body, "task_type": "vulnerability_assessment", "assessment": view,
                  "limitations": (self.notes + list(body.get("limitations") or []))[:10]}
        await self.rec.complete_run(final_stage="RUN", result=result,
                                    model_name=self.model if analysis and analysis.get("conclusion_source") == "AI_INFERENCE"
                                    else None)
        return result

    async def fail_current_stage(self, status: str, code: str):
        stage = getattr(self.rec, "current", None)
        if stage:
            try:
                await self.rec.fail_stage(stage, status=status, error_code=code, summary=f"{stage}: {code}")
            except Exception:  # the run status below matters more than this event
                logger.debug("could not record stage failure", exc_info=True)

    async def finish_failed(self, code: str, message: str, interrupted: bool = False):
        async with self.factory() as db:
            row = await db.get(VulnAssessment, self.assessment_id)
            if row is not None and row.status == "ASSESSMENT_RUNNING":
                row.status = "ASSESSMENT_INTERRUPTED" if interrupted else "ASSESSMENT_FAILED"
                row.finished_at = A.utcnow()
                row.errors = list(row.errors or []) + [f"{code}: {message}"[:300]]
            await db.commit()
            view = A.assessment_view(row) if row else None
        await self.rec.fail_run(status="FAILED", stage="RUN", error_code=code[:64], error_message=message,
                                summary=message, result={"task_type": "vulnerability_assessment", "assessment": view,
                                                         "agent_id": self.agent_id})
