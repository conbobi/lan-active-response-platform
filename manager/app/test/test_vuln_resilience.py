"""Intelligence sync and assessment never lie about their state and never stay RUNNING.

Covers: per-source intelligence states (KEV cached while NVD never synced, NVD rate limit, OSV timeout), durable
progress during a sync, Manager restart and dead-task recovery, overall/stage timeouts, background exceptions, a
database failure during persistence, missing data never presented as "safe". Data: the recorded lab host
(Metasploitable3, Ubuntu 14.04) and the recorded intelligence answers; only the transport is simulated, and where a
failure is the subject, the transport is made to fail (429, timeout, slow answers) exactly as the real one would.
"""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError

from app.models.decision_trace import AIAnalysisRun
from app.models.vuln_intel import IntelRecord, IntelSyncRun, KevEntry, VulnAssessment, VulnFinding
from app.services.ai.decision_trace import load_run_trace
from app.services.vuln_intel import assessment, monitor, orchestrator, software
from app.services.vuln_intel.http import IntelHttpClient
from test_decision_trace import trace_env  # noqa: F401
from test_http_response_assist import lab  # noqa: F401
from test_network_module import AGENT
from test_software_inventory import LabSources, payload, store
from test_vuln_assessment import enable_schedule, env, online, start_assessment, ub_payload  # noqa: F401


def factory_of(handler):
    async def nosleep(_):
        return None
    return lambda: IntelHttpClient(transport=httpx.MockTransport(handler), sleep=nosleep, retries=1,
                                   rate_limits={h: (10000, 1.0) for h in ("services.nvd.nist.gov", "api.osv.dev", "www.cisa.gov")})


class Failing(LabSources):
    """The recorded sources, with chosen failures: NVD 429, OSV timeout, or slow OSV records."""

    def __init__(self, nvd_429=False, osv_timeout=False, osv_delay=0.0):
        super().__init__()
        self.nvd_429, self.osv_timeout, self.osv_delay = nvd_429, osv_timeout, osv_delay

    async def __call__(self, request):
        if self.nvd_429 and request.url.host == "services.nvd.nist.gov":
            return httpx.Response(429, json={"message": "rate limited"})
        if self.osv_timeout and request.url.host == "api.osv.dev":
            raise httpx.ReadTimeout("timed out", request=request)
        if self.osv_delay and request.url.path.startswith("/v1/vulns/"):
            await asyncio.sleep(self.osv_delay)
        return super().__call__(request)


async def states(factory):
    async with factory() as db:
        return await assessment.source_states(db)


async def status_of(factory):
    async with factory() as db:
        return await assessment.agent_status(db, AGENT, is_admin=True)


# ── 1-4: intelligence status per source ────────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_kev_synced_but_nvd_never_is_not_reported_as_never_synced(env):
    _, factory = env
    await store(factory, payload())
    await monitor.run_sync(factory, trigger="assessment", actor="t", agent_ids=[AGENT], correlate_agents=False,
                           client_factory=factory_of(Failing()))
    s = await states(factory)
    assert s["sources"]["CISA_KEV"]["state"] == "SUCCESS" and s["sources"]["CISA_KEV"]["cache_records"] > 100
    assert s["sources"]["NVD"]["state"] == "NEVER_SYNCED"  # the targeted run skipped the NVD window
    assert s["sources"]["OSV"]["state"] == "SUCCESS" and s["state"] == "PARTIAL" and s["last_success_at"]
    st = await status_of(factory)
    assert st["intelligence"]["state"] == "INTELLIGENCE_READY"  # this Agent's packages were refreshed


@pytest.mark.asyncio
async def test_nvd_rate_limit_gives_partial_run_and_keeps_kev(env):
    _, factory = env
    await store(factory, payload())
    run_id = await monitor.run_sync(factory, trigger="manual", actor="t", client_factory=factory_of(Failing(nvd_429=True)))
    async with factory() as db:
        run = await db.get(IntelSyncRun, run_id)
        kev = await db.scalar(select(func.count()).select_from(KevEntry))
    assert run.status == "PARTIAL" and run.source_status["NVD"]["status"] == "OFFLINE"
    assert run.source_status["NVD"]["error_code"] == "RATE_LIMIT" and any("NVD" in e for e in run.errors)
    assert run.source_status["CISA_KEV"]["status"] == "OK" and kev > 100
    assert run.started_at and run.finished_at and run.progress["phase"] == "done"
    s = await states(factory)
    assert s["sources"]["NVD"]["state"] == "FAILED" and "RATE_LIMIT" in s["sources"]["NVD"]["error"]
    assert s["sources"]["CISA_KEV"]["state"] == "SUCCESS" and s["state"] == "PARTIAL"


@pytest.mark.asyncio
async def test_osv_timeout_keeps_findings_and_never_reads_as_no_cve(env):
    _, factory = env
    await store(factory, payload())
    await enable_schedule(factory)
    await assessment.after_inventory(factory, AGENT, changed=True, client_factory=factory_of(Failing()))
    async with factory() as db:
        before = await db.scalar(select(func.count()).select_from(VulnFinding).where(VulnFinding.resolved_at.is_(None)))
    assert before > 100
    await monitor.run_sync(factory, trigger="manual", actor="t", client_factory=factory_of(Failing(osv_timeout=True)))
    async with factory() as db:
        after = await db.scalar(select(func.count()).select_from(VulnFinding).where(VulnFinding.resolved_at.is_(None)))
        last = await assessment.latest_assessment(db, AGENT)
    assert after == before  # an unanswered source never resolves findings
    assert last.status == "ASSESSMENT_PARTIAL"
    s = await states(factory)
    assert s["sources"]["OSV"]["state"] == "FAILED" and "TIMEOUT" in s["sources"]["OSV"]["error"]


@pytest.mark.asyncio
async def test_sync_progress_and_records_are_committed_while_it_runs(env, monkeypatch):
    _, factory = env
    await store(factory, ub_payload())
    monkeypatch.setattr(monitor, "OSV_BATCH", 40)
    seen = []

    async def watch(progress):
        async with factory() as other:  # another connection, like the dashboard
            records = await other.scalar(select(func.count()).select_from(IntelRecord))
            run = (await other.scalars(select(IntelSyncRun).where(IntelSyncRun.status == "RUNNING"))).first()
            seen.append((progress["phase"], progress.get("done"), progress.get("total"), records,
                         run.progress["phase"] if run else None, bool(run and run.heartbeat_at)))
    await monitor.run_sync(factory, trigger="assessment", actor="t", agent_ids=[AGENT], correlate_agents=False,
                           client_factory=factory_of(Failing()), progress_hook=watch)
    batches = [x for x in seen if x[0] == "osv_records" and x[1]]
    assert len(batches) >= 3 and batches[-1][1] == batches[-1][2]
    assert batches[0][3] > 0 and batches[0][3] < batches[-1][3]  # visible, growing, before the run ends
    assert all(x[4] == x[0] and x[5] for x in seen if x[4])


# ── 5-6: restart and dead tasks ────────────────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_manager_restart_interrupts_running_work_and_allows_retry(env):
    _, factory = env
    await store(factory, payload())
    online()
    run_id, assessment_id = await start_assessment(factory)
    async with factory() as db:
        db.add(IntelSyncRun(id="s" * 32, trigger="assessment", actor="admin", status="RUNNING"))
        row = await db.get(VulnAssessment, assessment_id)
        row.current_stage = "INTELLIGENCE_SYNC"
        await db.commit()
    counts = await assessment.recover_interrupted(factory)
    assert counts == {"sync_runs": 1, "assessments": 1, "ai_runs": 1}
    async with factory() as db:
        row = await db.get(VulnAssessment, assessment_id)
        sync = await db.get(IntelSyncRun, "s" * 32)
        trace = await load_run_trace(db, run_id)
    assert row.status == "ASSESSMENT_INTERRUPTED" and "INTELLIGENCE_SYNC" in row.errors[-1]
    assert sync.status == "INTERRUPTED" and sync.error_code == "MANAGER_RESTART" and sync.finished_at
    assert trace["run"]["status"] == "FAILED" and trace["run"]["error_code"] == "INTERRUPTED"
    assert trace["events"][-1]["event_type"] == "run_failed"
    st = await status_of(factory)
    assert st["assessment"]["status"] == "ASSESSMENT_INTERRUPTED" and st["assessment"]["retryable"]
    assert st["actions"]["assess_now"]["enabled"] and st["actions"]["assess_now"]["retry"]
    assert "Thử lại" in st["explanation"]
    assert await assessment.recover_interrupted(factory) == {"sync_runs": 0, "assessments": 0, "ai_runs": 0}  # idempotent


@pytest.mark.asyncio
async def test_stale_detection_only_touches_dead_work(env):
    _, factory = env
    now = assessment.utcnow()
    async with factory() as db:
        for i, (beat, active) in enumerate(((now - assessment.STALE_HEARTBEAT * 2, False),
                                            (now - assessment.STALE_HEARTBEAT * 2, True), (now, False))):
            db.add(VulnAssessment(id=f"{i}" * 32, agent_id=AGENT, trigger="manual", actor="a", status="ASSESSMENT_RUNNING",
                                  started_at=beat, heartbeat_at=beat))
            if active:
                assessment.ACTIVE_ASSESSMENTS.add(f"{i}" * 32)
        await db.commit()
    try:
        assert (await assessment.recover_interrupted(factory, only_stale=True))["assessments"] == 1
    finally:
        assessment.ACTIVE_ASSESSMENTS.clear()
    async with factory() as db:
        got = {r.id[0]: r.status for r in (await db.scalars(select(VulnAssessment))).all()}
    assert got == {"0": "ASSESSMENT_INTERRUPTED", "1": "ASSESSMENT_RUNNING", "2": "ASSESSMENT_RUNNING"}


# ── 7-8: timeouts ──────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_overall_timeout_fails_the_assessment_and_leaves_no_running_sync(env, monkeypatch):
    _, factory = env
    await store(factory, payload())
    online()
    monkeypatch.setattr(orchestrator, "ASSESSMENT_TIMEOUT", 1.5)
    run_id, assessment_id = await start_assessment(factory)
    await orchestrator.run_assessment(run_id, assessment_id, AGENT, "admin", session_factory=factory, include_ai=False,
                                      client_factory=factory_of(Failing(osv_delay=5)))
    async with factory() as db:
        row = await db.get(VulnAssessment, assessment_id)
        trace = await load_run_trace(db, run_id)
        running = await db.scalar(select(func.count()).select_from(IntelSyncRun).where(IntelSyncRun.status == "RUNNING"))
        sync = (await db.scalars(select(IntelSyncRun).where(IntelSyncRun.trigger == "assessment"))).one()
        kev = await db.scalar(select(func.count()).select_from(KevEntry))
    assert row.status == "ASSESSMENT_FAILED" and "ASSESSMENT_TIMEOUT" in row.errors[-1]
    assert trace["run"]["status"] == "FAILED" and trace["run"]["error_code"] == "ASSESSMENT_TIMEOUT"
    assert any(e["stage"] == "INTELLIGENCE_SYNC" and e["status"] == "TIMEOUT" for e in trace["events"])
    assert running == 0 and sync.status == "INTERRUPTED" and kev > 100  # committed work kept
    assert row.current_stage == "INTELLIGENCE_SYNC" and row.heartbeat_at is not None


@pytest.mark.asyncio
async def test_sync_stage_timeout_continues_on_the_committed_cache_as_partial(env, monkeypatch):
    _, factory = env
    await store(factory, ub_payload())
    online()
    monkeypatch.setattr(orchestrator, "SYNC_STAGE_TIMEOUT", 2.0)
    monkeypatch.setattr(monitor, "OSV_BATCH", 10)
    run_id, assessment_id = await start_assessment(factory)
    await orchestrator.run_assessment(run_id, assessment_id, AGENT, "admin", session_factory=factory, include_ai=False,
                                      client_factory=factory_of(Failing(osv_delay=0.2)))
    async with factory() as db:
        row = await db.get(VulnAssessment, assessment_id)
        trace = await load_run_trace(db, run_id)
    stages = {e["stage"]: e["status"] for e in trace["events"] if e["event_type"] in ("stage_completed", "stage_failed")}
    assert stages["INTELLIGENCE_SYNC"] == "TIMEOUT" and trace["run"]["status"] == "COMPLETED"
    assert row.status == "ASSESSMENT_PARTIAL" and row.counts["records_missing"] > 0
    assert any("hết thời gian" in n for n in trace["run"]["result"]["limitations"])


# ── 9-10: exceptions and database failures end the run visibly ────────────────────────────────────────────
@pytest.mark.asyncio
async def test_background_exception_fails_with_its_stage_and_error_code(env, monkeypatch):
    _, factory = env
    await store(factory, payload())
    online()

    def boom(*args, **kwargs):
        raise RuntimeError("software matcher crashed")
    monkeypatch.setattr(software, "weaknesses_for", boom)  # fails inside an open stage of the software phase
    run_id, assessment_id = await start_assessment(factory)
    await orchestrator.run_assessment(run_id, assessment_id, AGENT, "admin", session_factory=factory, include_ai=False,
                                      client_factory=factory_of(Failing()))
    async with factory() as db:
        row = await db.get(VulnAssessment, assessment_id)
        trace = await load_run_trace(db, run_id)
    assert row.status == "ASSESSMENT_FAILED" and "software matcher crashed" in row.errors[-1]
    assert trace["run"]["error_code"] == "ASSESSMENT_ERROR"
    failed = [e["stage"] for e in trace["events"] if e["event_type"] == "stage_failed"]
    assert failed == ["CONFIGURATION_WEAKNESS_CHECK"]  # the open stage, never one that had completed
    assert any(e["stage"] == "CVE_CORRELATION" and e["event_type"] == "stage_completed" for e in trace["events"])


@pytest.mark.asyncio
async def test_database_failure_during_persistence_fails_the_correlation_stage(env, monkeypatch):
    _, factory = env
    await store(factory, payload())
    online()

    async def broken(*args, **kwargs):
        raise OperationalError("INSERT INTO vuln_findings", {}, Exception("could not serialize access"))
    monkeypatch.setattr(monitor, "upsert_findings", broken)
    run_id, assessment_id = await start_assessment(factory)
    await orchestrator.run_assessment(run_id, assessment_id, AGENT, "admin", session_factory=factory, include_ai=False,
                                      client_factory=factory_of(Failing()))
    async with factory() as db:
        row = await db.get(VulnAssessment, assessment_id)
        trace = await load_run_trace(db, run_id)
        findings = await db.scalar(select(func.count()).select_from(VulnFinding))
    assert row.status == "ASSESSMENT_FAILED" and "OperationalError" in row.errors[0]
    assert trace["run"]["status"] == "FAILED" and trace["run"]["error_code"] == "CVE_CORRELATION_FAILED"
    assert findings == 0  # the failed transaction left nothing half-written


# ── 11-13: never "0 CVE = safe" without a finished assessment ─────────────────────────────────────────────
@pytest.mark.asyncio
async def test_inventory_ready_without_correlation_is_not_a_result(env):
    _, factory = env
    await store(factory, payload())
    st = await status_of(factory)
    assert st["inventory"]["state"] == "INVENTORY_READY" and st["assessment"]["status"] == "ASSESSMENT_NOT_RUN"
    assert st["findings"]["affected"] == 0 and "Chưa phát hiện" not in (st["explanation"] or "")
    assert "Đồng bộ CVE intelligence" in st["explanation"]


@pytest.mark.asyncio
async def test_unmanaged_software_without_version_is_unassessed(env):
    _, factory = env
    data = payload()
    for comp in data["software"]["components"]:
        if comp.get("product") == "proftpd":
            comp["version"], comp["evidence"] = None, []
    await store(factory, data)
    await enable_schedule(factory)
    await assessment.after_inventory(factory, AGENT, changed=True, client_factory=factory_of(Failing()))
    async with factory() as db:
        table = await software.coverage_table(db, AGENT)
        ftp = await db.scalar(select(func.count()).select_from(VulnFinding).where(VulnFinding.source_package == "proftpd"))
    row = next(r for r in table if r["kind"] == "service" and any(p["port"] == 21 for p in r["ports"]))
    assert row["status"] == "UNASSESSED_UNIDENTIFIED" and ftp == 0
    st = await status_of(factory)
    assert any(u["path"] == "/opt/proftpd/sbin/proftpd" for u in st["software"]["coverage"]["unassessed"])


@pytest.mark.asyncio
@pytest.mark.skipif(not __import__("os").getenv("LARP_PG_TEST_URL"), reason="set LARP_PG_TEST_URL to a throwaway PostgreSQL database")
async def test_postgresql_restart_recovery_and_timeout(monkeypatch):
    """The live failure mode on the production engine: a sync run table from the previous schema with a RUNNING
    row left by a dead process, upgraded in place, recovered at startup, then a timed-out assessment."""
    import os
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.initializers.init_db import ensure_vuln_intel_schema
    from app.models.agent import Agent
    from app.models.base import Base
    engine = create_async_engine(os.environ["LARP_PG_TEST_URL"])
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.execute(text("CREATE TABLE vuln_intel_sync_runs (id VARCHAR(32) PRIMARY KEY, trigger VARCHAR(16) NOT NULL, "
                                "actor VARCHAR(64) NOT NULL, status VARCHAR(16) NOT NULL, started_at TIMESTAMPTZ NOT NULL, "
                                "finished_at TIMESTAMPTZ, stats JSONB NOT NULL, source_status JSONB NOT NULL, errors JSONB NOT NULL)"))
        await conn.execute(text("INSERT INTO vuln_intel_sync_runs VALUES ('dead', 'assessment', 'admin', 'RUNNING', now(), NULL, "
                                "'{}', '{}', '[]')"))
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(ensure_vuln_intel_schema)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    assessment._locks.clear()
    monitor._sync_lock = None
    try:
        assert (await assessment.recover_interrupted(factory))["sync_runs"] == 1
        async with factory() as db:
            assert (await db.get(IntelSyncRun, "dead")).status == "INTERRUPTED"
            db.add(Agent(id=AGENT, hostname=AGENT, ip_address="192.0.2.1", mac_address="00:00:00:00:00:01"))
            await db.commit()
        await store(factory, payload())
        online()
        monkeypatch.setattr(orchestrator, "ASSESSMENT_TIMEOUT", 1.5)
        run_id, assessment_id = await start_assessment(factory)
        await orchestrator.run_assessment(run_id, assessment_id, AGENT, "admin", session_factory=factory, include_ai=False,
                                          client_factory=factory_of(Failing(osv_delay=5)))
        async with factory() as db:
            row = await db.get(VulnAssessment, assessment_id)
            running = await db.scalar(select(func.count()).select_from(IntelSyncRun).where(IntelSyncRun.status == "RUNNING"))
        assert row.status == "ASSESSMENT_FAILED" and running == 0
    finally:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
        await engine.dispose()


@pytest.mark.asyncio
async def test_sync_crash_costs_the_stage_not_the_assessment(env, monkeypatch):
    _, factory = env
    await store(factory, payload())
    online()
    original = monitor.sync_osv

    async def crash(*args, **kwargs):
        raise OperationalError("INSERT INTO vuln_intel_records", {}, Exception("connection lost"))
    monkeypatch.setattr(monitor, "sync_osv", crash)
    run_id, assessment_id = await start_assessment(factory)
    await orchestrator.run_assessment(run_id, assessment_id, AGENT, "admin", session_factory=factory, include_ai=False,
                                      client_factory=factory_of(Failing()))
    monkeypatch.setattr(monitor, "sync_osv", original)
    async with factory() as db:
        row = await db.get(VulnAssessment, assessment_id)
        trace = await load_run_trace(db, run_id)
        running = await db.scalar(select(func.count()).select_from(IntelSyncRun).where(IntelSyncRun.status == "RUNNING"))
    statuses = {e["stage"]: e["status"] for e in trace["events"] if e["event_type"] in ("stage_completed", "stage_failed")}
    async with factory() as db:
        runs = [(r.trigger, r.status, r.error_code, r.errors) for r in (await db.scalars(select(IntelSyncRun))).all()]
    assert running == 0 and runs == [("assessment", "FAILED", "OperationalError", runs[0][3])]  # never left RUNNING
    assert any("connection lost" in e for e in runs[0][3])
    assert statuses["INTELLIGENCE_SYNC"] == "COMPLETED" or statuses["INTELLIGENCE_SYNC"] == "FAILED"
    assert row.status == "ASSESSMENT_PARTIAL"  # the dpkg part ran on the cache; nothing claims completeness
    assert trace["run"]["status"] == "COMPLETED"
    async with factory() as db:  # no stray assessment row was created by the failed targeted sync
        assert await db.scalar(select(func.count()).select_from(VulnAssessment)) == 1
