"""Vulnerability assessment lifecycle of a new Agent: onboarding → inventory → intelligence → correlation → AI → report.

Data: ``testdata/vuln_intel_ub1404_real.json`` was captured live from the lab host metasploitable3-ub1404 (Ubuntu
14.04.6, dpkg 1.17.5) with the new collector, plus the real OSV answers for its packages in both ``Ubuntu:14.04:LTS``
and ``Ubuntu:Pro:14.04:LTS``. Every finding asserted below comes from those records.

What is simulated, and only at the boundary: the HTTP transport (answers replayed from the recording), the Agent's
WebSocket presence (an entry in the connection registry) and the Agent answering a collection task (it stores the
recorded inventory through the same ``inventory.store`` path the WebSocket handler uses). The model is replaced by a
stub where a test is about the pipeline, never about model quality. ``LARP_PG_TEST_URL`` runs the end-to-end test on
PostgreSQL against a table created with the previous schema.
"""
from __future__ import annotations

import asyncio
import copy
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select

from app.main import app
from app.models.agent import Agent
from app.models.command import Command
from app.models.decision_trace import AIAnalysisRun
from app.models.vuln_intel import (
    HostInventory, IntelSyncRun, InventoryRequest, VulnAssessment, VulnFinding,
)
from app.schemas.enums import CommandStatus
from app.services.ai.decision_trace import load_run_trace, trace_broker
from app.services.response import containment
from app.services.vuln_intel import ai_analyst, assessment, inventory, monitor
from app.services.vuln_intel.correlation import query_ecosystems
from app.services.vuln_intel.http import IntelHttpClient
from app.services.vuln_intel.orchestrator import run_assessment
from app.services.vuln_intel.report import build_markdown
from app.websocket.connection_manager import connection_manager
from test_decision_trace import OUT_OF_SCOPE_HEADER, trace_env  # noqa: F401  (fixture re-export)
from test_http_response_assist import ADMIN, ANALYST, lab  # noqa: F401
from test_network_module import AGENT
from test_vuln_intel import REAL, Sources

UB = json.loads((Path(__file__).parent / "testdata" / "vuln_intel_ub1404_real.json").read_text(encoding="utf-8"))
OTHER = "agent-debian-b"
QUERIES = {(e, n, v): ids for e, n, v, ids in UB["queries"]}


def ub_payload(*names, request_id=None):
    payload = copy.deepcopy(UB["inventory"])
    if names:
        payload["packages"] = [p for p in payload["packages"] if p["name"] in names]
    payload["collected_at"] = datetime.now(timezone.utc).isoformat()
    payload["request_id"] = request_id
    return payload


class UbuntuSources(Sources):
    """Replays the recorded OSV answers for the lab host (both ecosystems); KEV as the recorded catalog."""

    def __init__(self, offline=False):
        super().__init__(offline=offline)
        self.queried = []

    def __call__(self, request):
        if self.offline:
            raise httpx.ConnectError("no route", request=request)
        url = request.url
        if url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            results = []
            for q in queries:
                key = (q["package"]["ecosystem"], q["package"]["name"], q["version"])
                self.queried.append(key)
                ids = QUERIES.get(key, [])
                results.append({"vulns": [{"id": i, "modified": UB["osv"][i]["modified"]} for i in ids]})
            return httpx.Response(200, json={"results": results})
        if url.path.startswith("/v1/vulns/"):
            osv_id = url.path.rsplit("/", 1)[1]
            self.fetched.append(osv_id)
            if osv_id not in UB["osv"]:
                return httpx.Response(404, json={"code": 5})
            return httpx.Response(200, json=UB["osv"][osv_id])
        if url.host == "services.nvd.nist.gov":
            return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})
        return super().__call__(request)


def client_factory(sources):
    async def nosleep(_):
        return None
    return lambda: IntelHttpClient(transport=httpx.MockTransport(sources), sleep=nosleep,
                                   rate_limits={h: (10000, 1.0) for h in ("services.nvd.nist.gov", "api.osv.dev", "www.cisa.gov")})


@pytest.fixture
def env(lab):
    """Isolated lab DB + clean in-process registries (Agent presence, capabilities, locks)."""
    client, factory = lab
    assessment.PLATFORMS.clear()
    assessment._first_seen.clear()
    assessment._last_check.clear()
    assessment._locks.clear()
    monitor._sync_lock = None
    saved = dict(connection_manager.active_connections)
    yield client, factory
    connection_manager.active_connections.clear()
    connection_manager.active_connections.update(saved)
    containment.CAPABILITIES.pop(AGENT, None)
    containment.CAPABILITIES.pop(OTHER, None)
    app.state.__dict__.pop("vuln_intel_client_factory", None)
    app.state.__dict__.pop("vuln_inventory_wait_seconds", None)


def online(agent_id=AGENT, capable=True):
    connection_manager.active_connections[agent_id] = object()  # presence only: nothing is sent through it here
    if capable:
        containment.record_capabilities(agent_id, ["collect_package_inventory", "package_inventory", "kill_process"])


async def store(factory, payload, agent_id=AGENT):
    async with factory() as db:
        result = await inventory.store(db, agent_id, payload)
        await db.commit()
    return result


async def enable_schedule(factory, enabled=True):
    async with factory() as db:
        settings = await monitor.get_settings(db)
        settings.enabled = enabled
        await db.commit()


async def status(factory, agent_id=AGENT, admin=True):
    async with factory() as db:
        return await assessment.agent_status(db, agent_id, is_admin=admin)


async def answer_inventory_task(factory, payload, agent_id=AGENT, timeout=10.0):
    """The Agent side of a collection task: pick the pending command (what the heartbeat does), collect, and send
    PACKAGE_INVENTORY carrying the request id through the Manager's ingestion path."""
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        async with factory() as db:
            cmd = await db.scalar(select(Command).where(Command.agent_id == agent_id,
                                                        Command.action == assessment.INVENTORY_COMMAND,
                                                        Command.status == CommandStatus.PENDING))
            if cmd is not None:
                cmd.send_to_agent()
                await inventory.store(db, agent_id, {**payload, "request_id": cmd.payload["request_id"]})
                await db.commit()
                return cmd.payload["request_id"]
        await asyncio.sleep(0.05)
    raise AssertionError("no inventory task was sent")


def stub_model(monkeypatch, prompts=None):
    async def generate(url, model, system, user, schema, **kwargs):
        if prompts is not None:
            prompts.append(user)
        return {"fact_ids": ["F1"], "summary": "Agent có các CVE ảnh hưởng trong dữ kiện F1; cần phê duyệt trước khi vá.",
                "impact": "Xem mức phơi nhiễm của từng finding.", "recommendations": ["Lập kế hoạch nâng cấp package."],
                "verification_steps": ["Kiểm tra phiên bản bằng dpkg-query (chỉ đọc)."], "limitations": ["Dữ liệu có hạn."]}
    monkeypatch.setattr(ai_analyst, "generate_json", generate)


def forbid_model(monkeypatch):
    async def generate(*args, **kwargs):
        raise AssertionError("the model must not be called")
    monkeypatch.setattr(ai_analyst, "generate_json", generate)


async def start_assessment(factory, include_ai=False, agent_id=AGENT):
    async with factory() as db:
        run = await trace_broker.create_task_run(db, task_type="vulnerability_assessment", requested_by="admin",
                                                 agent_id=agent_id, subject_id=agent_id)
        row = VulnAssessment(agent_id=agent_id, trigger="manual", actor="admin", status="ASSESSMENT_RUNNING", run_id=run.id)
        db.add(row)
        await db.commit()
        return run.id, row.id


def stage_statuses(events):
    out = {}
    for e in events:
        if e["stage"] != "RUN" and e["event_type"] != "answer_delta":
            out.setdefault(e["stage"], []).append(e["status"])
    return out


# ── Collector on old dpkg ──────────────────────────────────────────────────────────────────────────────────
def test_collector_reads_dpkg_1_17_and_never_reports_a_silent_empty_inventory():
    import importlib.util
    import subprocess
    spec = importlib.util.spec_from_file_location("package_inventory", Path(__file__).parents[3] / "agent" / "package_inventory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # Lines exactly as dpkg-query 1.17.5 prints DPKG_FORMAT on the lab host.
    lines = ("acl\t2.2.52-1\t\tamd64\tinstall ok installed\n"
             "libssl1.0.0\t1.0.1f-1ubuntu2.27\topenssl\tamd64\tinstall ok installed\n"
             "linux-image-3.13.0-170-generic\t3.13.0-170.220\tlinux-signed (3.13.0-170.220)\tamd64\tinstall ok installed\n"
             "old-pkg\t1.0\t\tall\tdeinstall ok config-files\n")
    got = mod.list_dpkg_packages(lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=lines, stderr=""))
    assert [(p["name"], p["source_name"], p["source_version"]) for p in got] == [
        ("acl", "acl", "2.2.52-1"), ("libssl1.0.0", "openssl", "1.0.1f-1ubuntu2.27"),
        ("linux-image-3.13.0-170-generic", "linux-signed", "3.13.0-170.220")]
    # What the previous format produced on dpkg 1.17 (the status field printed empty): an error, not 0 packages.
    broken = "acl\t2.2.52-1\tacl\t2.2.52-1\tamd64\t\n"
    with pytest.raises(RuntimeError, match="không đọc được package"):
        mod.list_dpkg_packages(lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=broken, stderr=""))


def test_ubuntu_lts_past_standard_support_is_queried_in_ubuntu_pro_too():
    assert query_ecosystems("Ubuntu:14.04:LTS") == ["Ubuntu:14.04:LTS", "Ubuntu:Pro:14.04:LTS"]
    assert query_ecosystems("Debian:13") == ["Debian:13"]
    assert inventory.ecosystem_for("ubuntu", "14.04") == "Ubuntu:14.04:LTS"


# ── Inventory states ──────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_new_agent_without_inventory_is_not_collected_and_ai_is_not_called(env, monkeypatch):
    client, factory = env
    forbid_model(monkeypatch)
    st = await status(factory)
    assert st["inventory"]["state"] == "INVENTORY_NOT_COLLECTED"
    assert st["assessment"]["status"] == "ASSESSMENT_NOT_RUN"
    assert st["actions"]["analyze"]["enabled"] is False
    assert "chưa có dữ liệu kiểm kê" in st["actions"]["analyze"]["reason"]
    for _ in range(3):  # repeated clicks: never a pile of failed runs
        r = await asyncio.to_thread(client.post, f"/api/v1/vuln-intel/agents/{AGENT}/analyses", headers=ANALYST, json={})
        assert r.status_code == 202 and r.json()["status"] == "blocked", r.text
        assert r.json()["reason"] == "INVENTORY_NOT_COLLECTED" and r.json()["next_action"] == "COLLECT_INVENTORY"
    async with factory() as db:
        assert await db.scalar(select(func.count()).select_from(AIAnalysisRun)) == 0


@pytest.mark.asyncio
async def test_old_agent_empty_dpkg_inventory_is_a_collector_failure(env):
    _, factory = env
    payload = ub_payload()
    payload.update(packages=[], schema_version=None, errors=[])  # what the old collector sent from dpkg 1.17
    result = await store(factory, payload)
    assert result["packages"] == 0 and "collector không tương thích" in result["errors"][0]
    st = await status(factory)
    assert st["inventory"]["state"] == "INVENTORY_FAILED"
    assert st["explanation"].startswith("Thu thập inventory lỗi")


@pytest.mark.asyncio
async def test_inventory_states_ready_stale_unsupported():
    inv = HostInventory(agent_id="x", os_id="ubuntu", os_version="14.04", ecosystem="Ubuntu:14.04:LTS",
                        package_manager="dpkg", package_count=12, collected_at=datetime.now(timezone.utc),
                        received_at=datetime.now(timezone.utc), collector_errors=[])
    assert assessment.inventory_state(inv, None)["state"] == "INVENTORY_READY"
    inv.collected_at = datetime.now(timezone.utc) - timedelta(days=3)
    assert assessment.inventory_state(inv, None)["state"] == "INVENTORY_STALE"
    rhel = HostInventory(agent_id="y", os_id="rhel", os_version="9", ecosystem=None, package_manager=None,
                         package_count=0, collector_errors=["dpkg: FileNotFoundError"], received_at=datetime.now(timezone.utc))
    assert assessment.inventory_state(rhel, None)["state"] == "INVENTORY_FAILED"
    assert assessment.inventory_state(None, None, platform="windows")["state"] == "UNSUPPORTED_PLATFORM"


# ── Onboarding tasks ──────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_onboarding_sends_one_task_and_reconnects_do_not_duplicate_it(env):
    _, factory = env
    online()
    first = await assessment.ensure_inventory(factory, AGENT)
    assert first is not None
    for _ in range(5):  # reconnect storm / repeated heartbeats
        assert await assessment.ensure_inventory(factory, AGENT) is None
    async with factory() as db:
        reqs = (await db.scalars(select(InventoryRequest))).all()
        cmds = (await db.scalars(select(Command).where(Command.action == assessment.INVENTORY_COMMAND))).all()
    assert len(reqs) == 1 and reqs[0].status == "SENT" and reqs[0].reason == "ONBOARDING"
    assert len(cmds) == 1 and cmds[0].payload == {"request_id": first} and cmds[0].max_retries == 0
    st = await status(factory)
    assert st["inventory"]["state"] == "INVENTORY_COLLECTING"


@pytest.mark.asyncio
async def test_unanswered_task_times_out_then_backs_off_and_stops_after_a_few_attempts(env, monkeypatch):
    _, factory = env
    online()
    await assessment.ensure_inventory(factory, AGENT)
    monkeypatch.setattr(assessment, "REQUEST_TIMEOUT", timedelta(seconds=0))
    assert (await assessment.sweep(factory))["timed_out"] == 1
    assert await assessment.ensure_inventory(factory, AGENT) is None  # backoff right after a timeout
    async with factory() as db:
        for req in (await db.scalars(select(InventoryRequest))).all():
            req.created_at = req.created_at - timedelta(minutes=30)
        await db.commit()
    second = await assessment.ensure_inventory(factory, AGENT)
    assert second is not None
    async with factory() as db:
        assert (await db.get(InventoryRequest, second)).reason == "RETRY"
        cmd = (await db.scalars(select(Command).where(Command.action == assessment.INVENTORY_COMMAND)
                                .order_by(Command.created_at))).all()
        assert cmd[0].status == CommandStatus.TIMEOUT
    await assessment.sweep(factory)
    async with factory() as db:
        for req in (await db.scalars(select(InventoryRequest))).all():
            req.created_at = req.created_at - timedelta(hours=2)
        await db.commit()
    assert await assessment.ensure_inventory(factory, AGENT) is not None
    await assessment.sweep(factory)
    async with factory() as db:
        for req in (await db.scalars(select(InventoryRequest))).all():
            req.created_at = req.created_at - timedelta(hours=2)
        await db.commit()
    assert await assessment.ensure_inventory(factory, AGENT) is None  # 3 automatic attempts in 24 h: stop
    async with factory() as db:
        assert await db.scalar(select(func.count()).select_from(InventoryRequest)) == 3


@pytest.mark.asyncio
async def test_offline_or_incapable_agent_gets_a_reason_not_a_task(env):
    _, factory = env
    async with factory() as db:
        offline = await assessment.request_inventory(db, AGENT, reason="MANUAL", actor="admin")
        await db.commit()
    assert offline.status == "OFFLINE" and "offline" in offline.error
    online(capable=False)
    async with factory() as db:
        old = await assessment.request_inventory(db, AGENT, reason="MANUAL", actor="admin")
        await db.commit()
        assert await db.scalar(select(func.count()).select_from(Command)) == 0
    assert old.status == "UNSUPPORTED" and "Agent cũ" in old.error
    assert await assessment.ensure_inventory(factory, AGENT) is not None  # records why, once
    assert await assessment.ensure_inventory(factory, AGENT) is None


@pytest.mark.asyncio
async def test_inventory_answers_only_its_own_agents_request_and_invalid_payload_fails_it(env):
    _, factory = env
    async with factory() as db:
        db.add(Agent(id=OTHER, hostname=OTHER, ip_address="192.0.2.2", mac_address="00:00:00:00:00:02"))
        await db.commit()
    online()
    online(OTHER)
    async with factory() as db:
        mine = await assessment.request_inventory(db, AGENT, reason="MANUAL", actor="admin")
        theirs = await assessment.request_inventory(db, OTHER, reason="MANUAL", actor="admin")
        await db.commit()
    await store(factory, ub_payload("acl", request_id=theirs.id), agent_id=AGENT)  # wrong agent names B's request
    async with factory() as db:
        assert (await db.get(InventoryRequest, theirs.id)).status == "SENT"
        assert (await db.get(InventoryRequest, mine.id)).status == "COMPLETED"  # A's active request answered
    from app.websocket import agent_ws
    async with factory() as db:
        reply = await agent_ws._handle_package_inventory(OTHER, {"payload": {"request_id": theirs.id, "packages": "x"}}, db)
        await db.commit()
    assert reply["status"] == "error"
    async with factory() as db:
        failed = await db.get(InventoryRequest, theirs.id)
        assert failed.status == "FAILED" and "không hợp lệ" in failed.error
        assert await db.get(HostInventory, OTHER) is None


# ── Intelligence and correlation on the real Ubuntu 14.04 records ──────────────────────────────────────────
@pytest.mark.asyncio
async def test_inventory_without_synced_intelligence_says_so_and_does_not_go_online(env, monkeypatch):
    client, factory = env
    forbid_model(monkeypatch)
    await store(factory, ub_payload())
    sources = UbuntuSources()
    assert await assessment.after_inventory(factory, AGENT, changed=True, client_factory=client_factory(sources)) is None
    assert sources.queried == []  # automatic monitoring is off: the Manager stays offline
    st = await status(factory)
    assert st["inventory"]["state"] == "INVENTORY_READY"
    assert st["intelligence"]["state"] == "INTELLIGENCE_NOT_INITIALIZED"
    assert "Đồng bộ CVE intelligence" in st["explanation"]
    r = await asyncio.to_thread(client.post, f"/api/v1/vuln-intel/agents/{AGENT}/analyses", headers=ANALYST, json={})
    assert r.json()["status"] == "blocked" and r.json()["reason"] == "INTELLIGENCE_NOT_READY"
    assert r.json()["next_action"] == "SYNC_INTELLIGENCE"


@pytest.mark.asyncio
async def test_targeted_sync_finds_the_real_esm_cves_of_ubuntu_14_04(env):
    _, factory = env
    await store(factory, ub_payload())
    await enable_schedule(factory)
    sources = UbuntuSources()
    assessment_id = await assessment.after_inventory(factory, AGENT, changed=True, client_factory=client_factory(sources))
    assert {e for e, _, _ in sources.queried} == {"Ubuntu:14.04:LTS", "Ubuntu:Pro:14.04:LTS"}
    async with factory() as db:
        row = await db.get(VulnAssessment, assessment_id)
        findings = (await db.scalars(select(VulnFinding).where(VulnFinding.agent_id == AGENT))).all()
        run = await db.get(IntelSyncRun, row.sync_run_id)
    assert row.status == "ASSESSMENT_COMPLETED_WITH_FINDINGS"
    assert row.source_packages == row.source_packages_evaluated == 11 and row.unchecked == []  # 12 binaries
    assert run.trigger == "onboarding" and run.source_status["NVD"]["status"] == "SKIPPED"
    by = {(f.source_package, f.cve_id): f for f in findings}
    ssl = by[("openssl", "CVE-2021-23840")]  # real record UBUNTU-CVE-2021-23840, fixed only in trusty/esm
    assert ssl.patch_status == "FIX_ESM_ONLY" and ssl.fixed_version == "1.0.1f-1ubuntu2.27+esm10"
    assert ssl.installed_version == "1.0.1f-1ubuntu2.27" and ssl.distro_urgency == "low"
    assert any("Ubuntu Pro/ESM" in step["detail"] for step in ssl.evidence)
    ssh = [f for f in findings if f.source_package == "openssh"]
    assert ssh and all(f.exposure == "LISTENING" for f in ssh)  # sshd listens on 22 in the captured inventory
    # acl's records are in the standard ecosystem (Ubuntu:14.04:LTS), everything else in Ubuntu Pro.
    acl = [f for f in findings if f.source_package == "acl"]
    assert acl and all(any("Ubuntu:14.04:LTS" in step["detail"] and "Pro" not in step["detail"] for step in f.evidence)
                       for f in acl)
    expected = {i for (eco, name, ver), ids in QUERIES.items() for i in ids}
    assert len({f.cve_id for f in findings}) <= len(expected) and len(findings) > 100
    assert all(f.agent_id == AGENT for f in findings)


@pytest.mark.asyncio
async def test_failed_sync_leaves_a_partial_assessment_not_a_no_match(env, monkeypatch):
    client, factory = env
    forbid_model(monkeypatch)
    await store(factory, ub_payload())
    await enable_schedule(factory)
    assessment_id = await assessment.after_inventory(factory, AGENT, changed=True,
                                                     client_factory=client_factory(UbuntuSources(offline=True)))
    async with factory() as db:
        row = await db.get(VulnAssessment, assessment_id)
    assert row.status == "ASSESSMENT_PARTIAL" and row.source_packages_evaluated == 0
    st = await status(factory)
    assert st["intelligence"]["state"] == "INTELLIGENCE_FAILED"
    r = await asyncio.to_thread(client.post, f"/api/v1/vuln-intel/agents/{AGENT}/analyses", headers=ANALYST, json={})
    assert r.json()["status"] == "blocked" and r.json()["reason"] == "INTELLIGENCE_NOT_READY"


@pytest.mark.asyncio
async def test_assessed_with_no_match_is_a_result_without_the_model_and_is_not_repeated(env, monkeypatch):
    client, factory = env
    forbid_model(monkeypatch)
    await store(factory, ub_payload("adduser"))  # real package with no record in either ecosystem
    await enable_schedule(factory)
    await assessment.after_inventory(factory, AGENT, changed=True, client_factory=client_factory(UbuntuSources()))
    st = await status(factory)
    assert st["assessment"]["status"] == "ASSESSMENT_COMPLETED_NO_MATCH"
    assert st["explanation"] == "Chưa phát hiện CVE phù hợp trong phạm vi dữ liệu và thời điểm kiểm tra."
    replies = [await asyncio.to_thread(client.post, f"/api/v1/vuln-intel/agents/{AGENT}/analyses", headers=ANALYST, json={})
               for _ in range(3)]
    bodies = [r.json() for r in replies]
    assert bodies[0]["status"] == "completed" and not bodies[0]["reused"]
    assert all(b["run_id"] == bodies[0]["run_id"] and b["reused"] for b in bodies[1:])
    async with factory() as db:
        runs = (await db.scalars(select(AIAnalysisRun))).all()
        trace = await load_run_trace(db, bodies[0]["run_id"])
        text = await build_markdown(db, AGENT)
    assert len(runs) == 1 and runs[0].status == "COMPLETED" and runs[0].error_code is None
    assert trace["run"]["result"]["conclusion"].startswith("Chưa phát hiện CVE phù hợp")
    assert trace["run"]["result"]["conclusion_source"] == "DETERMINISTIC"
    assert any("không có nghĩa là máy không có lỗ hổng" in item.lower() for item in trace["run"]["result"]["limitations"])
    assert stage_statuses(trace["events"])["MODEL_ANALYSIS"] == ["SKIPPED"]
    assert text.startswith("# Báo cáo lỗ hổng") and "## Phạm vi đánh giá" in text and "| Source package đã đánh giá | 1/1" in text
    assert "## Dịch vụ đang lắng nghe" in text and "## Giới hạn" in text and "Ubuntu Pro/ESM" in text


@pytest.mark.asyncio
async def test_report_without_an_assessment_is_a_status_report_only(env):
    _, factory = env
    async with factory() as db:
        text = await build_markdown(db, AGENT)
    assert text.startswith("# Báo cáo trạng thái đánh giá lỗ hổng")
    assert "không phải** báo cáo đánh giá" in text and "## Danh sách CVE" not in text
    assert "Thu thập inventory" in text


@pytest.mark.asyncio
async def test_findings_and_ai_context_never_mix_agents(env, monkeypatch):
    _, factory = env
    prompts = []
    stub_model(monkeypatch, prompts)
    async with factory() as db:
        db.add(Agent(id=OTHER, hostname=OTHER, ip_address="192.0.2.2", mac_address="00:00:00:00:00:02"))
        await db.commit()
    await store(factory, ub_payload())
    await store(factory, copy.deepcopy(REAL["inventory"]), agent_id=OTHER)
    await enable_schedule(factory)
    await assessment.after_inventory(factory, AGENT, changed=True, client_factory=client_factory(UbuntuSources()))
    async with factory() as db:
        assert await db.scalar(select(func.count()).select_from(VulnFinding).where(VulnFinding.agent_id == OTHER)) == 0
        mine = {f.cve_id for f in (await db.scalars(select(VulnFinding).where(VulnFinding.agent_id == AGENT))).all()}
        run = await trace_broker.create_task_run(db, task_type="vulnerability_analysis", requested_by="t", agent_id=OTHER)
        await db.commit()
    result = await ai_analyst.analyze(run.id, OTHER, None, session_factory=factory)
    assert result is None and prompts == []  # B has no findings: no model call with A's data
    async with factory() as db:
        failed = await db.get(AIAnalysisRun, run.id)
    assert failed.error_code == "INTELLIGENCE_NOT_READY"  # B's packages were never looked up
    async with factory() as db:
        run = await trace_broker.create_task_run(db, task_type="vulnerability_analysis", requested_by="t", agent_id=AGENT)
        await db.commit()
    await ai_analyst.analyze(run.id, AGENT, None, session_factory=factory)
    assert len(prompts) == 1 and OTHER not in prompts[0]
    assert {c for c in mine if c in prompts[0]} and all(c in mine for c in ai_analyst.CVE_IN_TEXT.findall(prompts[0]))


@pytest.mark.asyncio
async def test_scope_is_enforced_on_the_new_endpoints(trace_env):
    client, _ = trace_env
    for method, path in (("get", "status"), ("get", "assessments")):
        r = await asyncio.to_thread(getattr(client, method), f"/api/v1/vuln-intel/agents/{AGENT}/{path}", headers=OUT_OF_SCOPE_HEADER)
        assert r.status_code == 403, (path, r.text)
    for path in ("inventory-requests", "assessments"):
        r = await asyncio.to_thread(client.post, f"/api/v1/vuln-intel/agents/{AGENT}/{path}", headers=ANALYST, json={})
        assert r.status_code == 403, (path, r.text)  # analysts read; only admins start Agent tasks
    r = await asyncio.to_thread(client.get, "/api/v1/vuln-intel/agents", headers=ANALYST)
    assert r.status_code == 200 and [a["agent_id"] for a in r.json()["items"]] == [AGENT]
    assert r.json()["items"][0]["inventory_state"] == "INVENTORY_NOT_COLLECTED"


# ── End-to-end orchestration ("Kiểm tra lỗ hổng ngay") ──────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_check_now_collects_syncs_correlates_analyses_and_reports(env, monkeypatch):
    client, factory = env
    prompts = []
    stub_model(monkeypatch, prompts)
    online()
    sources = UbuntuSources()
    app.state.vuln_intel_client_factory = client_factory(sources)
    app.state.vuln_inventory_wait_seconds = 10
    agent = asyncio.create_task(answer_inventory_task(factory, ub_payload()))
    r = await asyncio.to_thread(client.post, f"/api/v1/vuln-intel/agents/{AGENT}/assessments", headers=ADMIN, json={})
    assert r.status_code == 202, r.text
    await agent
    body = r.json()
    async with factory() as db:
        trace = await load_run_trace(db, body["run_id"])
        row = await db.get(VulnAssessment, body["assessment_id"])
    stages = stage_statuses(trace["events"])
    assert list(stages) == ["AGENT_CAPABILITY_CHECK", "INVENTORY_STATUS_CHECK", "INVENTORY_COLLECTION",
                            "INTELLIGENCE_STATUS_CHECK", "INTELLIGENCE_SYNC", "CVE_CORRELATION",
                            "SERVICE_EXECUTABLE_MAPPING", "PACKAGE_OWNERSHIP", "UNMANAGED_SOFTWARE_IDENTIFICATION",
                            "PRODUCT_VERSION_VERIFICATION", "SOFTWARE_CVE_LOOKUP", "AFFECTED_CONDITION_CHECK",
                            "FALSE_POSITIVE_CHECK", "CONFIGURATION_WEAKNESS_CHECK", "FINDING_VERIFICATION",
                            "FINDINGS_PERSISTENCE",
                            "VULN_FINDINGS_LOADED", "INTEL_FRESHNESS", "ENDPOINT_BEHAVIOR", "PREVIOUS_FINDINGS",
                            "MODEL_ANALYSIS", "CLAIM_VERIFICATION", "RESULT_SYNTHESIS", "REPORT_GENERATION"]
    assert stages["INVENTORY_COLLECTION"] == ["WAITING", "COMPLETED"]
    assert stages["INTELLIGENCE_SYNC"] == ["RUNNING", "COMPLETED"] and stages["CVE_CORRELATION"] == ["RUNNING", "COMPLETED"]
    for name, statuses in stages.items():  # one card per stage: a stage never starts twice without an attempt
        assert sum(s in ("RUNNING", "WAITING") for s in statuses) <= 1, name
    assert trace["run"]["status"] == "COMPLETED" and trace["run"]["task_type"] == "vulnerability_assessment"
    result = trace["run"]["result"]
    assert result["conclusion_source"] == "AI_INFERENCE" and result["assessment"]["status"] == "ASSESSMENT_COMPLETED_WITH_FINDINGS"
    assert row.status == "ASSESSMENT_COMPLETED_WITH_FINDINGS" and row.report_generated_at is not None
    assert row.run_id == body["run_id"] and len(prompts) == 1
    again = await asyncio.to_thread(client.get, f"/api/v1/vuln-intel/agents/{AGENT}/status", headers=ANALYST)
    st = again.json()
    assert st["inventory"]["state"] == "INVENTORY_READY" and st["assessment"]["status"] == "ASSESSMENT_COMPLETED_WITH_FINDINGS"
    assert st["findings"]["affected"] > 100 and st["report"]["kind"] == "assessment"
    assert st["intelligence"]["state"] == "INTELLIGENCE_READY"  # the targeted sync of this check counts as fresh
    report = await asyncio.to_thread(client.get, f"/api/v1/vuln-intel/agents/{AGENT}/report.md", headers=ANALYST)
    assert "CVE-2021-23840" in report.text and "Bản vá chỉ có qua Ubuntu Pro/ESM" in report.text
    # The trace survives a reconnect: the events after any sequence are served again from the database.
    from app.services.ai.decision_trace import fetch_events_after
    _, rest = await fetch_events_after(factory, body["run_id"], trace["events"][3]["sequence"])
    assert [e["sequence"] for e in rest] == [e["sequence"] for e in trace["events"][4:]]


@pytest.mark.asyncio
async def test_check_now_with_an_unresponsive_agent_times_out_and_keeps_the_previous_inventory(env, monkeypatch):
    _, factory = env
    forbid_model(monkeypatch)
    await store(factory, ub_payload("adduser"))
    async with factory() as db:  # make it stale so a fresh one is requested
        inv = await db.get(HostInventory, AGENT)
        inv.collected_at = datetime.now(timezone.utc) - timedelta(days=3)
        await db.commit()
    online()
    run_id, assessment_id = await start_assessment(factory)
    await run_assessment(run_id, assessment_id, AGENT, "admin", session_factory=factory, include_ai=False,
                         client_factory=client_factory(UbuntuSources()), wait_seconds=0.3, poll_seconds=0.05)
    async with factory() as db:
        trace = await load_run_trace(db, run_id)
        row = await db.get(VulnAssessment, assessment_id)
        req = (await db.scalars(select(InventoryRequest))).one()
    stages = stage_statuses(trace["events"])
    assert stages["INVENTORY_COLLECTION"] == ["WAITING", "TIMEOUT"] and req.status == "TIMEOUT"
    assert row.status == "ASSESSMENT_COMPLETED_NO_MATCH" and trace["run"]["status"] == "COMPLETED"
    assert any("Không thu thập được inventory mới" in item for item in trace["run"]["result"]["limitations"])
    assert stages["MODEL_ANALYSIS"] == ["SKIPPED"]


@pytest.mark.asyncio
async def test_check_now_without_any_inventory_and_offline_agent_fails_with_the_precise_stage(env):
    _, factory = env
    run_id, assessment_id = await start_assessment(factory)
    await run_assessment(run_id, assessment_id, AGENT, "admin", session_factory=factory, include_ai=False)
    async with factory() as db:
        trace = await load_run_trace(db, run_id)
        row = await db.get(VulnAssessment, assessment_id)
    assert trace["run"]["status"] == "FAILED" and trace["run"]["error_code"] == "INVENTORY_OFFLINE"
    assert stage_statuses(trace["events"])["INVENTORY_COLLECTION"] == ["FAILED"]
    assert row.status == "ASSESSMENT_FAILED" and "offline" in row.errors[0]
    assert "CVE_CORRELATION" not in stage_statuses(trace["events"])


@pytest.mark.asyncio
async def test_status_actions_follow_the_pipeline(env):
    _, factory = env
    st = await status(factory, admin=False)
    assert not st["actions"]["assess_now"]["enabled"] and st["actions"]["assess_now"]["reason"] == "Chỉ SOC Admin thực hiện được."
    st = await status(factory)
    assert not st["actions"]["collect_inventory"]["enabled"] and st["actions"]["collect_inventory"]["reason"] == "Agent đang offline."
    assert not st["actions"]["assess_now"]["enabled"]
    online()
    st = await status(factory)
    assert st["actions"]["collect_inventory"]["enabled"] and st["actions"]["assess_now"]["enabled"]
    assert st["actions"]["sync_intelligence"]["enabled"] and not st["actions"]["report"]["enabled"]


# ── PostgreSQL (opt-in): the same flow on the production database engine, schema upgraded in place ─────────
@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("LARP_PG_TEST_URL"), reason="set LARP_PG_TEST_URL to a throwaway PostgreSQL database")
async def test_postgresql_end_to_end_with_schema_upgrade(monkeypatch):
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.initializers.init_db import ensure_vuln_intel_schema
    from app.models.base import Base
    engine = create_async_engine(os.environ["LARP_PG_TEST_URL"])
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        # The table as the previous release created it (no inventory v2 columns).
        await conn.execute(text("CREATE TABLE vuln_host_inventories (agent_id VARCHAR(64) PRIMARY KEY, os_id VARCHAR(32), "
                                "os_version VARCHAR(32), codename VARCHAR(32), ecosystem VARCHAR(48), package_manager VARCHAR(16), "
                                "package_count INTEGER NOT NULL, digest VARCHAR(64), collected_at TIMESTAMPTZ, "
                                "received_at TIMESTAMPTZ NOT NULL, collector_errors JSONB NOT NULL)"))
        await conn.execute(text("INSERT INTO vuln_host_inventories VALUES ('legacy', 'ubuntu', '14.04', NULL, "
                                "'Ubuntu:14.04:LTS', 'dpkg', 0, NULL, now(), now(), '[]')"))
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(ensure_vuln_intel_schema)
        await conn.run_sync(ensure_vuln_intel_schema)  # idempotent
    factory = async_sessionmaker(engine, expire_on_commit=False)
    assessment._locks.clear()
    monitor._sync_lock = None
    stub_model(monkeypatch)
    saved = dict(connection_manager.active_connections)
    try:
        async with factory() as db:
            db.add(Agent(id=AGENT, hostname=AGENT, ip_address="192.0.2.1", mac_address="00:00:00:00:00:01"))
            await db.commit()
            legacy = await db.get(HostInventory, "legacy")
            assert assessment.inventory_state(legacy, None)["state"] == "INVENTORY_FAILED"  # the live row's case
        online()
        run_id, assessment_id = await start_assessment(factory)
        agent = asyncio.create_task(answer_inventory_task(factory, ub_payload()))
        await run_assessment(run_id, assessment_id, AGENT, "admin", session_factory=factory, include_ai=True,
                             client_factory=client_factory(UbuntuSources()), wait_seconds=10, poll_seconds=0.05)
        await agent
        async with factory() as db:
            trace = await load_run_trace(db, run_id)
            row = await db.get(VulnAssessment, assessment_id)
            inv = await db.get(HostInventory, AGENT)
            count = await db.scalar(select(func.count()).select_from(VulnFinding).where(VulnFinding.agent_id == AGENT))
        assert trace["run"]["status"] == "COMPLETED" and row.status == "ASSESSMENT_COMPLETED_WITH_FINDINGS"
        assert inv.schema_version == 2 and inv.kernel_release == "3.13.0-170-generic" and inv.listening_services
        assert count > 100
    finally:
        connection_manager.active_connections.clear()
        connection_manager.active_connections.update(saved)
        containment.CAPABILITIES.pop(AGENT, None)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
        await engine.dispose()
