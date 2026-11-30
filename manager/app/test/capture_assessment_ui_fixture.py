"""Writes frontend/tests/fixtures/vuln_assessment_states.json: real responses of the assessment endpoints.

Not a test: run ``python -m pytest app/test/capture_assessment_ui_fixture.py -p no:cacheprovider`` (it uses the same
isolated lab as test_vuln_assessment.py). The browser test replays these bodies so the dashboard is checked against
what the backend really returns for: a new Agent, inventory without intelligence, and a finished "check now".
"""
import asyncio
import json
from pathlib import Path

import pytest

from test_software_inventory import SW, LabSources
from test_vuln_assessment import (  # noqa: F401  (fixtures)
    ADMIN, AGENT, ANALYST, answer_inventory_task, app, assessment, client_factory, env, lab, online,
    store, stub_model, ub_payload,
)


def with_software(data):
    return {**data, "software": SW["software"]}

OUT = Path(__file__).parents[3] / "frontend" / "tests" / "fixtures" / "vuln_assessment_states.json"


@pytest.mark.asyncio
async def test_capture(env, monkeypatch):
    client, factory = env
    stub_model(monkeypatch)
    get = lambda path, h=ANALYST: asyncio.to_thread(client.get, f"/api/v1/vuln-intel{path}", headers=h)  # noqa: E731
    post = lambda path, h=ANALYST: asyncio.to_thread(client.post, f"/api/v1/vuln-intel{path}", headers=h, json={})  # noqa: E731
    out = {"agent_id": AGENT}
    online()
    out["new_agent"] = {"overview": (await get("/overview")).json(), "agents": (await get("/agents")).json(), "status": (await get(f"/agents/{AGENT}/status", ADMIN)).json(),
                        "analysis": (await post(f"/agents/{AGENT}/analyses")).json()}
    await store(factory, with_software(ub_payload()))
    out["no_intel"] = {"overview": (await get("/overview")).json(), "agents": (await get("/agents")).json(), "status": (await get(f"/agents/{AGENT}/status", ADMIN)).json(),
                       "analysis": (await post(f"/agents/{AGENT}/analyses")).json()}
    from datetime import datetime, timedelta, timezone
    from app.models.vuln_intel import HostInventory
    async with factory() as db:  # stale, so "check now" asks the Agent for a fresh one (WAITING stage)
        (await db.get(HostInventory, AGENT)).collected_at = datetime.now(timezone.utc) - timedelta(days=2)
        await db.commit()
    app.state.vuln_intel_client_factory = client_factory(LabSources())
    app.state.vuln_inventory_wait_seconds = 10
    agent = asyncio.create_task(answer_inventory_task(factory, with_software(ub_payload())))
    started = (await post(f"/agents/{AGENT}/assessments", ADMIN)).json()
    await agent
    run_id = started["run_id"]
    trace = (await asyncio.to_thread(client.get, f"/api/v1/ai/runs/{run_id}/trace", headers=ANALYST)).json()
    out["assessed"] = {"start": started, "overview": (await get("/overview")).json(), "agents": (await get("/agents")).json(),
                       "status": (await get(f"/agents/{AGENT}/status", ADMIN)).json(),
                       "assessments": (await get(f"/agents/{AGENT}/assessments")).json(), "trace": trace,
                       "findings": (await get(f"/findings?agent_id={AGENT}&limit=5")).json(),
                       "report": (await get(f"/agents/{AGENT}/report.md")).text,
                       "software": (await get(f"/agents/{AGENT}/software")).json()}
    sw = out["assessed"]["software"]
    out["assessed"]["components"] = {i: (await get(f"/components/{i}")).json()
                                     for row in sw["rows"] if row["kind"] == "service" for i in row["evidence_ids"][-1:]}
    # A Manager restart while a check runs: the real recovery path turns it into INTERRUPTED (retry offered).
    from app.services.ai.decision_trace import trace_broker
    from app.models.vuln_intel import VulnAssessment
    async with factory() as db:
        run = await trace_broker.create_task_run(db, task_type="vulnerability_assessment", requested_by="admin",
                                                 agent_id=AGENT, subject_id=AGENT)
        db.add(VulnAssessment(agent_id=AGENT, trigger="manual", actor="admin", status="ASSESSMENT_RUNNING", run_id=run.id,
                              current_stage="INTELLIGENCE_SYNC"))
        await db.commit()
    await assessment.recover_interrupted(factory)
    out["interrupted"] = {"overview": (await get("/overview")).json(), "agents": (await get("/agents")).json(),
                          "status": (await get(f"/agents/{AGENT}/status", ADMIN)).json(),
                          "assessments": (await get(f"/agents/{AGENT}/assessments")).json(),
                          "trace": (await asyncio.to_thread(client.get, f"/api/v1/ai/runs/{run.id}/trace", headers=ANALYST)).json()}
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    assert out["assessed"]["trace"]["run"]["status"] == "COMPLETED"
