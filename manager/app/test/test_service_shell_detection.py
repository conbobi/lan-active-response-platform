"""A network daemon (UnrealIRCd backdoor, Samba usermap, ProFTPD mod_copy) spawning a shell.

Regression for the KB2 exercise (2026-12-15): the "Webshell Detection on Linux" rule never matched the four
shells ircd spawned, because (1) Sigma rules ran only on the 30-process snapshot, which never held the
sub-second shells, (2) a parent outside that snapshot left ParentCommandLine empty, (3) the 24 h dry-run read
``process_info`` (latest snapshot only) and (4) the validator scored the rule on Flask attacks only.
Processes below are the recorded KB2 values.
"""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.base import Base
from app.models.incident import Incident
from app.models.process_instance import ProcessInstance
from app.models.rule_candidate import RuleCandidate
from app.models.rule_monitor_hit import RuleMonitorHit
from app.services.ai import rule_assistant
from app.services.ai import validation_service as validation_module
from app.services.detection import sigma_runtime
from app.services.rule_engine import RuleEngine
from app.websocket import agent_ws

AGENT = "metasploitable3-ub1404"
IRCD = {"pid": 1742, "parent_pid": 1, "process_start_time": 1797337111.42, "name": "ircd",
        "exe": "/opt/unrealircd/Unreal3.2/src/ircd", "cmdline": "/opt/unrealircd/Unreal3.2/src/ircd",
        "uid": 1121, "euid": 1121}
SHELL = {"pid": 4813, "parent_pid": 1742, "process_start_time": 1797338860.11, "name": "sh", "exe": "/bin/dash",
         "cmdline": "sh -c AB;id > /var/www/html/irc_kb2.txt; whoami >> /var/www/html/irc_kb2.txt",
         "uid": 1121, "euid": 1121, "username": "boba_fett"}
INTENT = {"platform": "linux", "parent": ["ircd", "proftpd", "smbd", "apache2"], "parent_hint": "web server",
          "child": ["sh", "bash", "dash"], "command": [], "chaining": False, "severity": "medium",
          "mitre": ["T1059.004"], "title": "Webshell Detection on Linux"}
# logrotate on the lab host: a shell whose command line mentions apache2 (2026-12-13 13:55).
LOGROTATE = {"pid": 5955, "parent_pid": 5948, "process_start_time": 1797170136.0, "name": "sh", "exe": "/bin/dash",
             "cmdline": "/bin/sh /etc/init.d/apache2 reload", "uid": 0, "euid": 0}
LOGROTATE_PARENT = {"pid": 5948, "parent_pid": 5944, "process_start_time": 1797170135.9, "name": "sh",
                    "exe": "/bin/dash", "cmdline": "sh -c if /etc/init.d/apache2 status > /dev/null ; then "
                                                   "/etc/init.d/apache2 reload > /dev/null; fi;"}


def compiled():
    text, rule = rule_assistant.compile_rule(INTENT, "shell spawned by a network service")
    return text, rule


def exec_event(child, parent):
    return {"event": "exec", "observed_at": "2026-12-15T12:47:41+00:00", "source": "proc_connector",
            **child, "parent": {k: parent.get(k) for k in ("pid", "parent_pid", "process_start_time", "name",
                                                           "exe", "cmdline", "uid", "euid")}}


@pytest.fixture
async def db(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'svc.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


async def add_rule(factory, status="monitoring"):
    text, rule = compiled()
    rule_id = uuid.uuid4()
    async with factory.begin() as session:
        session.add(RuleCandidate(id=rule_id, rule_yaml=text, rule_name=rule["title"], source="ai_assistant",
                                  status=status, severity="medium", created_at=datetime.now(timezone.utc),
                                  mitre_techniques=["T1059.004"]))
    return rule_id


# --- 1. compiler -------------------------------------------------------------------------------------------

def test_program_parents_compile_to_parent_image():
    _, rule = compiled()
    assert rule["detection"]["selection"] == {
        "ParentImage|endswith": ["/ircd", "/proftpd", "/smbd", "/apache2"],
        "Image|endswith": ["/sh", "/dash", "/bash"]}


@pytest.mark.parametrize("parents", [["vulnerable_web/app.py"], ["python3 app.py"], ["gunicorn app:app"]])
def test_scripts_and_commands_keep_parent_command_line(parents):
    _, rule = rule_assistant.compile_rule({**INTENT, "parent": parents}, "x")
    assert set(rule["detection"]["selection"]) == {"ParentCommandLine|contains", "Image|endswith"}


def test_parent_image_does_not_match_a_shell_that_mentions_apache2():
    _, rule = compiled()
    events = sigma_runtime.normalize_snapshot([LOGROTATE, LOGROTATE_PARENT])
    assert sigma_runtime.matching_events(rule, events, mitre=["T1059.004"], name=rule["title"]) == []
    old = {**rule, "detection": {"selection": {"ParentCommandLine|contains": INTENT["parent"],
                                               "Image|endswith": ["/sh", "/dash", "/bash"]}, "condition": "selection"}}
    assert sigma_runtime.matching_events(old, events, mitre=["T1059.004"], name=rule["title"])  # the old false positive


# --- 2. exec events ----------------------------------------------------------------------------------------

def test_exec_events_carry_the_parent_read_from_proc():
    events = sigma_runtime.normalize_exec_events([
        exec_event(SHELL, IRCD),
        {"event": "exec", "pid": 4814, "parent_pid": 4813, "partial": True},          # exited before read
        exec_event({**SHELL, "pid": 4900, "parent_pid": 999}, IRCD),                   # parent PID mismatch
    ])
    assert [e["pid"] for e in events] == [4813, 4900]
    assert events[0]["parent_exe"] == IRCD["exe"] and events[0]["parent_source"] == "exec_event"
    assert events[1]["parent_exe"] is None


@pytest.mark.asyncio
async def test_monitoring_rule_records_a_hit_from_an_exec_event_once(db):
    rule_id = await add_rule(db)
    engine = RuleEngine()
    async with db() as session:
        await engine.evaluate({"agent_id": AGENT, "exec_events": [exec_event(SHELL, IRCD)]}, session)
        # The same process instance later appears in a snapshot whose capped list still holds ircd.
        await engine.evaluate({"agent_id": AGENT, "process_list": [SHELL, IRCD]}, session)
        await session.commit()
        hits = (await session.scalars(select(RuleMonitorHit))).all()
        incidents = (await session.scalars(select(Incident))).all()
    assert [h.rule_id for h in hits] == [rule_id]
    assert hits[0].process["pid"] == 4813 and hits[0].process["parent"]["source"] == "exec_event"
    assert incidents == []  # monitoring never raises an incident


@pytest.mark.asyncio
async def test_active_rule_raises_one_incident_for_exec_and_snapshot_of_the_same_process(db):
    await add_rule(db, status="active")
    engine = RuleEngine()
    async with db() as session:
        first = await engine.evaluate({"agent_id": AGENT, "exec_events": [exec_event(SHELL, IRCD)]}, session)
        second = await engine.evaluate({"agent_id": AGENT, "process_list": [SHELL, IRCD]}, session)
        incidents = (await session.scalars(select(Incident))).all()
    assert len(first) == 1 and second == [] and len(incidents) == 1


@pytest.mark.asyncio
async def test_process_event_handler_runs_the_rules(db, monkeypatch):
    await add_rule(db)
    monkeypatch.setattr(agent_ws, "rule_engine", RuleEngine())
    async with db() as session:
        await agent_ws._handle_process_event(AGENT, {"payload": {
            "agent_id": AGENT, "available": True, "events": [exec_event(SHELL, IRCD)]}}, session)
        await session.commit()
        hits = (await session.scalars(select(RuleMonitorHit))).all()
    assert [h.process["pid"] for h in hits] == [4813]


# --- 4. snapshot parent from process history ---------------------------------------------------------------

async def record_ircd(factory, exited_at=None, start=IRCD["process_start_time"]):
    now = datetime.now(timezone.utc)
    async with factory.begin() as session:
        session.add(ProcessInstance(
            id=uuid.uuid4().hex, agent_id=AGENT, pid=1742, parent_pid=1, process_start_time=start,
            start_time_source="procfs", name="ircd", exe=IRCD["exe"], cmdline=IRCD["cmdline"], uid=1121, euid=1121,
            partial=False, sources=["snapshot"], first_seen=now - timedelta(hours=1), last_seen=now,
            exited_at=exited_at))


@pytest.mark.asyncio
async def test_snapshot_without_its_parent_uses_recorded_process_history(db):
    await add_rule(db)
    await record_ircd(db)
    engine = RuleEngine()
    async with db() as session:
        await engine.evaluate({"agent_id": AGENT, "process_list": [SHELL]}, session)  # ircd cut by the 30 cap
        await session.commit()
        hits = (await session.scalars(select(RuleMonitorHit))).all()
    assert len(hits) == 1 and hits[0].process["parent"]["source"] == "process_history"


@pytest.mark.asyncio
@pytest.mark.parametrize("start, exited", [
    (SHELL["process_start_time"] + 5, None),                                       # started after the child
    (IRCD["process_start_time"], datetime.fromtimestamp(IRCD["process_start_time"] + 10, timezone.utc)),  # gone
])
async def test_a_reused_or_exited_pid_is_not_taken_as_the_parent(db, start, exited):
    await add_rule(db)
    await record_ircd(db, exited_at=exited, start=start)
    async with db() as session:
        await RuleEngine().evaluate({"agent_id": AGENT, "process_list": [SHELL]}, session)
        await session.commit()
        assert (await session.scalars(select(RuleMonitorHit))).all() == []


# --- 3. dry-run over process history -----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dry_run_reads_recorded_process_creations_with_their_parent(db):
    now = datetime.now(timezone.utc)
    async with db.begin() as session:
        for proc, parent in ((SHELL, IRCD), (LOGROTATE, LOGROTATE_PARENT)):
            session.add(ProcessInstance(
                id=uuid.uuid4().hex, agent_id=AGENT, pid=proc["pid"], parent_pid=proc["parent_pid"],
                process_start_time=proc["process_start_time"], start_time_source="procfs", name=proc["name"],
                exe=proc["exe"], cmdline=proc["cmdline"], uid=0, euid=0, partial=False, sources=["exec_event"],
                parent_snapshot=parent, first_seen=now - timedelta(hours=3), last_seen=now - timedelta(hours=3),
                exited_at=now - timedelta(hours=3)))
    _, rule = compiled()
    async with db() as session:
        preview = await rule_assistant.preview_recent(rule, session)
    assert preview["source"] == "process_instances" and preview["processes_scanned"] == 2
    assert preview["matches"] == 1 and preview["samples"][0]["pid"] == 4813
    assert preview["samples"][0]["parent_exe"] == IRCD["exe"]


# --- 5. validator ------------------------------------------------------------------------------------------

@pytest.fixture
def no_model(monkeypatch):
    async def never(*args, **kwargs):
        raise AssertionError("Ollama must not be called")
    monkeypatch.setattr(validation_module.ValidationService, "_generate_llm_fp_explanation", never)


@pytest.mark.asyncio
async def test_validator_scores_the_service_rule_on_service_attacks(no_model):
    text, _ = compiled()
    result = await validation_module.ValidationService().validate_rule(rule_yaml=text)
    assert result["verdict"] == "PASSED", result["reason"]
    assert result["confusion"] == {"tp": 6, "fp": 0, "fn": 0, "tn": 42}
    assert result["dataset"]["coverage"]["same_parent_attacks"] == 6


@pytest.mark.asyncio
async def test_parent_command_line_version_fails_on_service_management_shells():
    old = yaml.safe_load(compiled()[0])
    old["detection"]["selection"] = {"ParentCommandLine|contains": INTENT["parent"],
                                     "Image|endswith": ["/sh", "/dash", "/bash"]}
    service = validation_module.ValidationService()

    async def explain(*args, **kwargs):
        return None
    service._generate_llm_fp_explanation = explain
    result = await service.validate_rule(rule_yaml=yaml.safe_dump(old))
    assert result["verdict"] == "FAILED"
    assert {s["event_id"] for s in result["fp_samples"]} == {"lab-svc-benign-01", "lab-svc-benign-02",
                                                             "lab-svc-benign-04"}


@pytest.mark.asyncio
async def test_no_attack_of_the_same_kind_is_reported_as_a_dataset_gap(no_model):
    _, rule = rule_assistant.compile_rule({**INTENT, "parent": ["inetd"]}, "x")
    result = await validation_module.ValidationService().validate_rule(rule_yaml=yaml.safe_dump(rule))
    assert result["verdict"] == "INCONCLUSIVE" and result["recall"] is None
    assert "thiếu mẫu cùng loại" in result["reason"] and "Recall 0%" not in result["reason"]
