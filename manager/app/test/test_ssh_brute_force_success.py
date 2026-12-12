"""SSH brute force that succeeds (lab run 2026-12-12 13:39, metasploitable3-ub1404).

sshd wrote 17 "Failed password for root from 192.168.0.1" lines and then "Accepted password for root" in the same
second as the last failure. The Agent delivered every line; the Manager scored the success 75 (the success had to
be strictly later than the last failure) and left the first, 55-point incident frozen at 8 failures because each
stage (repeated failures → brute force) opened its own incident. Fixture data only; documentation addresses.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from app.models.command import Command
from app.models.containment import ContainmentAction
from app.models.incident import Incident
from app.models.incident_note import IncidentNote
from app.models.response_action import ResponseAction
from app.schemas.enums import IncidentSeverity
from app.services.detection.behavior_evidence import BRUTE_FORCE, REPEATED
from app.services.detection.risk_rules.brute_force_rule import BruteForceRule
from app.websocket import agent_ws
from test_brute_force_rule import attempt, classify
from test_http_response_assist import lab  # noqa: F401  (fixture re-export)
from test_network_module import AGENT

ATTACKER = "192.0.2.77"


# ── rule ───────────────────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_success_in_the_same_second_as_the_last_failure_is_a_successful_brute_force():
    start = datetime.now(timezone.utc).replace(microsecond=0)
    failures = [attempt(start + timedelta(seconds=2 * i), i, username="root") for i in range(17)]
    last = start + timedelta(seconds=32)
    success = attempt(last, 99, username="root", status="success")
    score, reason, findings = await classify([*failures, success])
    assert score == 85.0 and "suspected compromise" in reason
    finding = findings[0]
    assert finding["classification"] == BRUTE_FORCE and finding["compromise_suspected"] is True
    assert finding["brute_force_outcome"] == "success" and finding["failures_before_success"] == 17
    assert finding["failed_attempts"] == 17 and finding["successful_attempts"] == 1
    assert finding["success_username"] == "root" and finding["first_success_at"] == last.isoformat()
    assert finding["success_event_id"] == "auth_99"


@pytest.mark.asyncio
async def test_failures_without_a_success_keep_their_current_score():
    start = datetime.now(timezone.utc)
    spaced = [attempt(start + timedelta(seconds=5 * i), i) for i in range(8)]  # not a burst
    score, _, findings = await classify(spaced)
    assert score == 55.0 and findings[0]["classification"] == REPEATED
    assert "compromise_suspected" not in findings[0]
    burst = [attempt(start + timedelta(seconds=i), i) for i in range(15)]
    assert (await classify(burst))[0] == 75.0


@pytest.mark.asyncio
async def test_two_mistypes_then_a_success_is_a_legitimate_login():
    start = datetime.now(timezone.utc)
    events = [attempt(start, 0), attempt(start + timedelta(seconds=4), 1),
              attempt(start + timedelta(seconds=9), 2, status="success")]
    assert (await classify(events))[0] == 0.0


@pytest.mark.asyncio
async def test_threshold_is_configurable_and_never_below_three():
    start = datetime.now(timezone.utc)
    events = lambda n: [*[attempt(start + timedelta(seconds=5 * i), i) for i in range(n)],  # noqa: E731
                        attempt(start + timedelta(seconds=5 * n), 50, status="success")]
    rule = BruteForceRule()
    rule.config = {**rule.config, "success_min_failures": 8}
    assert (await classify(events(6), rule=rule))[0] == 55.0
    assert (await classify(events(8), rule=rule))[0] == 85.0
    rule.config = {**rule.config, "threshold": 1, "success_min_failures": 1}
    assert (await classify(events(2), rule=rule))[0] != 85.0


@pytest.mark.asyncio
async def test_success_counts_per_source_and_service():
    start = datetime.now(timezone.utc)
    failures = [attempt(start + timedelta(seconds=i), i) for i in range(8)]
    success = attempt(start + timedelta(seconds=9), 9, status="success")
    for same_source in ({"auth_method": "publickey"}, {"username": "other"}):
        assert (await classify([*failures, {**success, **same_source}]))[0] == 85.0
    for elsewhere in ({"source_ip": "192.0.2.99"}, {"service": "ftp"}):
        assert (await classify([*failures, {**success, **elsewhere}]))[0] < 85.0


@pytest.mark.asyncio
async def test_success_before_the_failures_is_not_a_compromise():
    start = datetime.now(timezone.utc)
    events = [attempt(start, 0, status="success"),
              *[attempt(start + timedelta(seconds=1 + 5 * i), i + 1) for i in range(8)]]
    assert (await classify(events))[0] == 55.0


# ── end to end: the lab run, batch by batch ────────────────────────────────────────────────────────────────────
def ssh(stamp: datetime, index: int, status: str = "failed") -> dict:
    return {"service": "ssh", "source_ip": ATTACKER, "username": "root", "status": status, "count": 1,
            "auth_method": "password", "timestamp": stamp.isoformat(), "timestamp_source": "log",
            "event_id": f"{index:064x}"}


async def send(factory, events):
    async with factory() as db:
        await agent_ws._handle_auth_event(AGENT, {"wait_ack": False, "payload": {"agent_id": AGENT, "events": events}},
                                          db)
        await db.commit()


async def auth_incidents(factory):
    async with factory() as db:
        rows = (await db.scalars(select(Incident))).all()
    return [i for i in rows if ((i.detection_evidence or {}).get("behavior") or {}).get("source_ip") == ATTACKER]


async def replay_lab_run(factory, *, success: bool = True):
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=40)
    offsets = [0, 2, 5, 7, 9, 11, 13, 15, 17, 19, 22, 24, 26, 29, 31, 33, 35]  # 17 failures, 13:39:16 → 13:39:51
    failures = [ssh(start + timedelta(seconds=o), i) for i, o in enumerate(offsets)]
    await send(factory, failures[:8])                      # delivered 13:39:33 → 55, repeated failures
    first = await auth_incidents(factory)
    await send(factory, failures[8:15])                    # delivered 13:39:48 → 75, brute force
    last = failures[15:]
    if success:
        last.append(ssh(start + timedelta(seconds=35), 99, status="success"))  # same second as the last failure
    await send(factory, last)                              # delivered 13:40:03
    return first


@pytest.mark.asyncio
async def test_lab_run_upgrades_one_incident_to_a_critical_successful_brute_force(lab):
    _, factory = lab
    first = await replay_lab_run(factory)
    assert [(i.risk_score, i.detection_evidence["behavior"]["classification"]) for i in first] == [(55.0, REPEATED)]
    incident, = await auth_incidents(factory)
    assert incident.id == first[0].id                      # the open incident was upgraded, not duplicated
    behavior = incident.detection_evidence["behavior"]
    assert incident.risk_score == 85.0 and incident.severity == IncidentSeverity.CRITICAL
    assert behavior["failed_attempts"] == 17 and behavior["successful_attempts"] == 1
    assert behavior["compromise_suspected"] is True and behavior["failures_before_success"] == 17
    assert incident.detection_evidence["rule_id"] == BRUTE_FORCE
    assert "thành công" in incident.title and "nghi ngờ máy bị chiếm" in incident.title
    async with factory() as db:
        notes = (await db.scalars(select(IncidentNote.content).where(IncidentNote.incident_id == incident.id))).all()
        side_effects = [await db.scalar(select(func.count()).select_from(m))
                        for m in (Command, ContainmentAction, ResponseAction)]
    assert sum("Đăng nhập SSH thành công lúc" in n for n in notes) == 1
    # Scoring and labels only: semi-automatic mode still waits for an analyst before any containment.
    assert side_effects == [0, 0, 0]


@pytest.mark.asyncio
async def test_failures_after_the_success_keep_the_compromise(lab):
    _, factory = lab
    await replay_lab_run(factory)
    later = datetime.now(timezone.utc).replace(microsecond=0)
    await send(factory, [ssh(later + timedelta(seconds=i), 200 + i) for i in range(16)])
    incident, = await auth_incidents(factory)
    assert incident.risk_score == 85.0
    assert incident.detection_evidence["behavior"]["compromise_suspected"] is True


@pytest.mark.asyncio
async def test_lab_run_without_success_stays_a_brute_force_without_compromise(lab):
    _, factory = lab
    await replay_lab_run(factory, success=False)
    incident, = await auth_incidents(factory)
    behavior = incident.detection_evidence["behavior"]
    assert incident.risk_score == 75.0 and behavior["classification"] == BRUTE_FORCE
    assert behavior["failed_attempts"] == 17 and behavior["successful_attempts"] == 0
    assert "compromise_suspected" not in behavior and "thành công" not in incident.title


# ── Q&A answers successful-login questions from the data (tier 1) ─────────────────────────────────────────────
import time  # noqa: E402

from test_decision_trace import trace_env  # noqa: E402,F401  (fixture re-export)
from test_qa_three_tier import ask, no_model, seed_auth_incident  # noqa: E402


async def seed_compromised(factory, inc_id="inc_bf_ok"):
    await seed_auth_incident(factory, inc_id, failed=17, succeeded=1)
    async with factory.begin() as db:
        row = await db.get(Incident, inc_id)
        evidence = dict(row.detection_evidence)
        evidence["behavior"] = {**evidence["behavior"], "compromise_suspected": True, "brute_force_outcome": "success",
                                "first_success_at": "2026-12-12T13:05:00+00:00", "failures_before_success": 17,
                                "success_username": "root", "success_auth_method": "password",
                                "success_event_id": f"auth_{inc_id}_17"}
        row.detection_evidence = evidence
        row.risk_score = 85.0
    return inc_id


@pytest.mark.asyncio
async def test_qa_reports_the_successful_brute_force_without_the_model(trace_env, monkeypatch):
    client, factory = trace_env
    calls = no_model(monkeypatch)
    inc = await seed_compromised(factory)
    started = time.perf_counter()
    result, _ = ask(client, inc, "Có đăng nhập thành công không?")
    assert calls == [] and time.perf_counter() - started < 1.0
    assert result["tier"] == "1" and result["intent_nodes"] == ["evidence.auth.success_any"]
    assert result["conclusion"] == ("Ghi nhận 17 lần thất bại rồi 1 lần đăng nhập SSH thành công từ 192.168.0.1 "
                                    "(tài khoản root) lúc 13:05:00 UTC ngày 12/12/2026; nghi ngờ brute force đã thành "
                                    "công.")
    sentence, = result["conclusion_sentences"]
    shown = {f["fact_id"]: f["statement"] for f in result["observed_facts"]}
    assert set(sentence["fact_ids"]) <= set(shown)
    assert any(shown[f].startswith("Đăng nhập thành công:") for f in sentence["fact_ids"])
    assert f"auth_{inc}_17" in sentence["evidence_ids"]
    count, _ = ask(client, inc, "Đăng nhập thành công bao nhiêu lần?")
    assert count["intent_nodes"] == ["evidence.auth.success_count"] and "1 lần đăng nhập SSH thành công" in \
        count["conclusion"]


@pytest.mark.asyncio
async def test_qa_on_failures_only_says_no_success_in_the_collected_data(trace_env, monkeypatch):
    client, factory = trace_env
    no_model(monkeypatch)
    inc = await seed_auth_incident(factory, "inc_bf_fail")
    for question in ("Có đăng nhập thành công không?", "Đăng nhập thành công bao nhiêu lần?"):
        result, _ = ask(client, inc, question)
        assert result["conclusion"] == ("Không ghi nhận lần đăng nhập SSH thành công nào từ 192.168.0.1 trong dữ "
                                        "liệu đã thu.")


@pytest.mark.asyncio
async def test_timeline_shows_the_failures_and_the_successful_login(lab):
    from app.services.incident.incident_timeline_service import IncidentTimelineService
    _, factory = lab
    await replay_lab_run(factory)
    incident, = await auth_incidents(factory)
    async with factory() as db:
        items = (await IncidentTimelineService(db).build_timeline(incident.id))["timeline"]
    kinds = [i["type"] for i in items]
    assert "auth_failure" in kinds and "auth_success" in kinds
    success = next(i for i in items if i["type"] == "auth_success")
    assert success["severity"] == "critical" and success["time"] == incident.detection_evidence["behavior"][
        "first_success_at"]
    assert "Đăng nhập SSH thành công vào tài khoản root" in success["title"] and "17 lần thất bại" in success["title"]
    assert kinds.index("auth_failure") < kinds.index("auth_success")
