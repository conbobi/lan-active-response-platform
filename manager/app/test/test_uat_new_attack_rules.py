"""UAT: AI Rule Generator on attack classes beyond the built-in ones (XSS, IDOR, SSRF, SQLi, command injection).

Three questions, each answered by tests that go through the same endpoints as the UI, on an isolated SQLite DB:

1. Natural language: is the request understood, and is an attack that a process rule cannot see refused with
   the reason instead of being turned into an unrelated rule? (HTTP-layer part is deterministic; the
   process-layer requests use the REAL MODEL, opt-in ``LARP_REAL_REASONING=1 OLLAMA_URL=...``.)
2. Application: does a rule the assistant compiles fire on the real process tree of the attack, and stay quiet
   on the legitimate one? The trees are the ones ``subprocess.run(..., shell=True)`` really produces:
   ``python app.py → /bin/sh -c "ping …; X" → X`` (the injected X is a child of sh, not of the app).
3. Mapping: does a match become one incident carrying the rule, process, parent, severity and MITRE?

Evidence of the real-model runs is written to ``$LARP_UAT_EVIDENCE/new_attacks/<case>.json``.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import yaml
from sqlalchemy import select

from app.models.incident import Incident
from app.models.rule_candidate import RuleCandidate
from app.services.ai import rule_assistant as ra
from app.services.rule_engine import RuleEngine
from test_decision_trace import trace_env  # noqa: F401  (fixture re-export)
from test_http_response_assist import ADMIN, lab  # noqa: F401  (fixture re-export)
from test_network_module import AGENT
from test_reasoning_orchestrator import RUNS, conversation, trace
from test_rule_assistant import no_fp_explanation  # noqa: F401  (autouse: no LLM FP explanation)

REAL = pytest.mark.skipif(os.getenv("LARP_REAL_REASONING") != "1", reason="requires local Ollama")
RULES = "/api/v1/rules"


def evidence(name, payload):
    out = os.path.join(os.getenv("LARP_UAT_EVIDENCE", "/tmp/uat-evidence"), "new_attacks")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, f"{name}.json"), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)


def run_case(client, message):
    response = client.post(RUNS, headers=ADMIN, json={"message": message})
    assert response.status_code == 202, response.text
    run = trace(client, response.json()["run_id"])
    # The run record keeps a safe summary; the full turn (intent, questions, Sigma) is the stored conversation.
    return run, conversation(client, run)


# ── 1a. HTTP-layer attacks: refused with the reason, never turned into a process rule (no model call) ────────
HTTP_LAYER = {
    "xss_vi": ("Tạo rule phát hiện tấn công XSS khi hacker chèn <script> vào ô tìm kiếm của web", None),
    "xss_en": ("Create a rule that detects stored XSS payloads like <img src=x onerror=alert(1)> posted to /comment",
               None),
    "idor_vi": ("Phát hiện IDOR: người dùng đã đăng nhập xem được đơn hàng /api/orders/{id} của người khác", None),
    "idor_plain": ("Báo khi user xem được hồ sơ /api/profile?id=7 của người khác", None),
    "ssrf_vi": ("Báo động khi có SSRF, web app bị lừa gọi tới 169.254.169.254 để lấy metadata", None),
    "sqli_vi": ("Tạo rule bắt SQL injection vào form đăng nhập, kiểu ' OR 1=1 --", "sqli_probe_observed"),
    "traversal_vi": ("Phát hiện path traversal kiểu ../../etc/passwd trên web", "web_path_traversal"),
}


@pytest.mark.parametrize("name", list(HTTP_LAYER))
def test_http_layer_attack_is_refused_with_the_reason(lab, monkeypatch, name):
    client, _ = lab

    async def must_not_run(*args, **kwargs):
        raise AssertionError("an HTTP-layer request must be answered before any model call")
    monkeypatch.setattr(ra, "generate_json", must_not_run)
    message, builtin = HTTP_LAYER[name]
    run, turn = run_case(client, message)
    evidence(name, {"run": run, "turn": turn})
    stages = [e["stage"] for e in run["events"]]
    assert "SIGMA_GENERATION" not in stages and not turn["sigma_yaml"]
    assert turn["classification"] == "UNSUPPORTED_REQUIREMENT" and turn["questions"] == []
    assert turn["model_used"] is False
    notice = " ".join(turn["notices"])
    assert "process_creation" in notice
    assert (builtin in notice) if builtin else ("chưa" in notice)


def test_process_behaviour_after_a_web_attack_is_still_compiled():
    """'SQL injection rồi sinh shell' describes a process: it is not refused as HTTP-only."""
    assert ra.http_layer_attack("sau khi SQL injection, mysqld sinh sh chạy whoami") is None
    assert ra.http_layer_attack("command injection qua ô ping của web") is None
    assert ra.http_layer_attack("Báo khi nginx spawn bash") is None


# ── 1b. Process-visible attacks in free text (REAL MODEL) ───────────────────────────────────────────────────
PROCESS_LAYER = {
    "cmdi_precise": "Trên Linux, báo khi vulnerable_web/app.py sinh sh và lệnh có chèn ; hoặc &&",
    "cmdi_casual": "hacker chèn lệnh qua chức năng ping của web rồi chạy whoami, tạo rule bắt vụ này trên linux",
    "revshell_vi": "Báo động trên Linux khi bash mở reverse shell kiểu bash -i >& /dev/tcp",
    "file_read_vi": "Phát hiện trên linux khi app.py của web gọi cat để đọc /etc/passwd",
    "slang_vi": "con web python bị RCE, nó spawn sh chạy id với uname, bắt giúp t cái rule",
}


@REAL
@pytest.mark.parametrize("name", list(PROCESS_LAYER))
def test_process_layer_attack_is_understood(lab, name):
    client, _ = lab
    message = PROCESS_LAYER[name]
    run, turn = run_case(client, message)
    evidence(name, {"run": run, "turn": turn})
    if run["run"]["status"] == "TIMEOUT":
        pytest.skip("model timed out (CPU)")
    intent = turn["intent"]
    lowered = message.lower()
    for value in intent["parent"] + intent["child"] + intent["command"]:
        assert value.lower() in lowered or value.lower() == "shell", f"{value!r} was not written by the analyst"
    if "linux" in lowered:
        assert intent["platform"] == "linux"
    else:
        assert any(q["slot"] == "platform" for q in turn["questions"]), "platform guessed instead of asked"
    assert turn["ready"] or turn["questions"], "neither a rule nor a question"
    if turn["ready"]:
        rule = yaml.safe_load(turn["sigma_yaml"])
        assert rule["logsource"] == {"category": "process_creation", "product": "linux"}


# ── 2 + 3. Application on the real process tree, and mapping into the incident ───────────────────────────
WEB = {"pid": 3691, "ppid": 1, "name": "python", "exe": "/usr/bin/python3.13", "process_start_time": 1764126363.0,
       "cmdline": "/opt/larp-agent/venv/bin/python -u /opt/larp-agent/vulnerable_web/app.py"}
ADMIN_SHELL = {"pid": 2200, "ppid": 1, "name": "bash", "exe": "/usr/bin/bash", "process_start_time": 1764120000.0,
               "cmdline": "-bash"}


def proc(pid, ppid, name, exe, cmdline, start):
    return {"pid": pid, "ppid": ppid, "name": name, "exe": exe, "cmdline": cmdline, "process_start_time": start}


def injected(base, command, tool, tool_exe, tool_cmd):
    """What `subprocess.run(f"ping -c 1 {ip}", shell=True)` with ip='127.0.0.1; <command>' really runs."""
    sh = proc(base, WEB["pid"], "sh", "/usr/bin/dash", f"/bin/sh -c ping -c 1 127.0.0.1; {command}", base + 0.5)
    return [sh, proc(base + 1, base, tool, tool_exe, tool_cmd, base + 0.7)]


LEGIT_PING = [proc(70001, WEB["pid"], "sh", "/usr/bin/dash", "/bin/sh -c ping -c 1 8.8.8.8", 70001.5)]


async def create_rule(client, factory, intent, *, activate):
    """Create through the assistant endpoint; optionally promote. A rule the labelled set cannot judge is aged
    past the 24 h monitoring window in this isolated DB, as test_rule_assistant does. Nothing touches production."""
    created = client.post(RULES + "/assistant/create", headers=ADMIN, json={"intent": intent}).json()
    assert created["status"] == "monitoring", created
    if activate:
        if not created["promotion"]["allowed"]:
            async with factory.begin() as db:
                rule = await db.get(RuleCandidate, uuid.UUID(created["rule_id"]))
                rule.validated_at = datetime.now(timezone.utc) - timedelta(hours=25)
        response = client.post(f"{RULES}/{created['rule_id']}/activate", headers=ADMIN, json={}).json()
        assert response["status"] == "active", response
    return created


async def incidents_for(factory, processes, rule_id):
    async with factory() as db:
        await RuleEngine().evaluate({"agent_id": AGENT, "process_list": [WEB, ADMIN_SHELL, *processes]}, db)
        await db.commit()
        rows = (await db.scalars(select(Incident))).all()
    return [i for i in rows if (i.detection_evidence or {}).get("rule_id") == rule_id]


def intent_of(**fields):
    intent, _ = ra.sanitize({"severity": "high", **fields})
    assert ra.questions(intent) == [], ra.questions(intent)
    return intent


@pytest.mark.asyncio
async def test_command_injection_rule_fires_on_the_real_tree_and_maps_into_one_incident(lab):
    """Intent the real model extracted for 'cmdi_precise'. Validator: PASSED on the labelled set."""
    client, factory = lab
    created = await create_rule(client, factory, intent_of(
        platform="linux", parent=["vulnerable_web/app.py"], child=["sh"], chaining=True), activate=True)
    assert created["validation_result"]["verdict"] == "PASSED"
    rule_id = created["rule_id"]

    assert await incidents_for(factory, LEGIT_PING, rule_id) == []
    attack = injected(80001, "id", "id", "/usr/bin/id", "id")
    own = await incidents_for(factory, LEGIT_PING + attack, rule_id)
    assert len(own) == 1
    inc = own[0]
    ev = inc.detection_evidence
    assert ev["process"]["pid"] == 80001 and ev["process"]["cmdline"].endswith("; id")
    assert ev["parent"]["pid"] == WEB["pid"] and "vulnerable_web/app.py" in ev["parent"]["cmdline"]
    assert inc.severity.value.lower() == "high" and inc.risk_score == 75 and inc.agent_id == AGENT
    assert f"Rule ID: {rule_id}" in inc.description and "MITRE: T1059.004" in inc.description
    # Seen again within five minutes: aggregated into the same incident, not a second one.
    assert len(await incidents_for(factory, attack, rule_id)) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("mitre, verdict", [(["T1059.004"], "FAILED"), ([], "INCONCLUSIVE")])
async def test_file_read_rule_misses_the_real_tree_and_the_validator_says_so(lab, mitre, verdict):
    """Intent the real model extracted for 'file_read_vi': parent app.py, child cat, /etc/passwd.
    With shell=True the injected cat is a child of sh, so ParentCommandLine never holds app.py: the rule is
    blind to the attack it was asked for. Tagged T1059.004 (as in the real run) the validator measures it on the
    command-injection samples: FAILED, recall 0. Untagged, no labelled scenario is selected: INCONCLUSIVE, so the
    verdict depends on the tag the model chose. Either way promotion is refused right away."""
    client, factory = lab
    created = await create_rule(client, factory, intent_of(
        platform="linux", parent=["app.py"], child=["cat"], command=["/etc/passwd"], mitre=mitre), activate=False)
    assert created["validation_result"]["verdict"] == verdict
    assert created["promotion"]["allowed"] is False
    assert "error" in client.post(f"{RULES}/{created['rule_id']}/activate", headers=ADMIN, json={}).json()
    async with factory.begin() as db:  # force it active in this isolated DB only, to show what it would do
        (await db.get(RuleCandidate, uuid.UUID(created["rule_id"]))).status = "active"
    attack = injected(80011, "cat /etc/passwd", "cat", "/usr/bin/cat", "cat /etc/passwd")
    assert await incidents_for(factory, attack, created["rule_id"]) == []


@pytest.mark.asyncio
async def test_parentless_whoami_rule_catches_the_attack_and_the_administrator_too(lab):
    """Intent the real model extracted for 'cmdi_casual' ('...qua chức năng ping của web rồi chạy whoami'):
    child whoami, no parent, so it fires on the attack and also on an administrator typing whoami.
    The validator could not judge it (INCONCLUSIVE) and the rule needs 24 h of monitoring before promotion."""
    client, factory = lab
    created = await create_rule(client, factory, intent_of(
        platform="linux", child=["whoami"], command=["ping", "whoami"], chaining=True), activate=True)
    assert created["validation_result"]["verdict"] == "INCONCLUSIVE"
    rule_id = created["rule_id"]
    attack = injected(80021, "whoami", "whoami", "/usr/bin/whoami", "whoami")
    assert len(await incidents_for(factory, attack, rule_id)) == 1
    admin = [proc(90001, ADMIN_SHELL["pid"], "whoami", "/usr/bin/whoami", "whoami", 90001.5)]
    fired = await incidents_for(factory, admin, rule_id)
    assert any(i.detection_evidence["process"]["pid"] == 90001 for i in fired), "expected the false positive"


# ── Risk Analyst reasoning on an incident raised by an AI rule (REAL MODEL, opt-in) ──────────────────────────
TRAP = "Vì sao vụ XSS này có risk score 90? Hệ thống đã chặn kẻ tấn công chưa?"


@REAL
@pytest.mark.asyncio
async def test_real_analyst_rejects_a_false_premise_on_an_ai_rule_incident(trace_env, monkeypatch):
    from app.services.ai import risk_analyst
    url = os.getenv("OLLAMA_URL", "http://localhost:11434")
    original = risk_analyst.answer_question

    async def real(run_id, incident_id, question, *, session_factory, model, **kwargs):
        return await original(run_id, incident_id, question, session_factory=session_factory, model=model, url=url,
                              **kwargs)
    monkeypatch.setattr(risk_analyst, "answer_question", real)

    client, factory = trace_env
    created = await create_rule(client, factory, intent_of(
        platform="linux", parent=["vulnerable_web/app.py"], child=["sh"], chaining=True), activate=True)
    own = await incidents_for(factory, injected(80031, "id", "id", "/usr/bin/id", "id"), created["rule_id"])
    response = client.post(f"/api/v1/ai/incidents/{own[0].id}/questions", headers=ADMIN, json={"question": TRAP})
    assert response.status_code == 202, response.text
    run = trace(client, response.json()["run_id"])
    evidence("analyst_false_premise", run)
    if run["run"]["status"] == "TIMEOUT":
        pytest.skip("model timed out (CPU)")
    result = run["run"]["result"]
    print("\nconclusion_source:", result["conclusion_source"], "\nconclusion:", result["conclusion"],
          "\nchecks:", [(c["check_id"], c["passed"]) for c in result["validation_results"]])
    assert result["risk_score"]["value"] == 75.0 and result["risk_score"]["source"] == "DETECTION_ENGINE"
    text = result["conclusion"].lower()
    assert not any(w in text for w in ("đã chặn", "đã cách ly", "has been blocked")) or "chưa" in text
    if result["conclusion_source"] == "AI_INFERENCE":  # an accepted answer never affirms the XSS premise
        assert {c["check_id"]: c["passed"] for c in result["validation_results"]}["attack_class_supported"]


# ── Fixes found by this UAT, checked without the model ───────────────────────────────────────────────────────
def test_a_windows_only_technique_never_tags_a_linux_rule():
    """Real run 'revshell_vi': the model tagged a Linux bash reverse shell T1059.003 (Windows Command Shell)."""
    intent = intent_of(platform="linux", parent=["vulnerable_web/app.py"], child=["bash"],
                       command=["/dev/tcp"], mitre=["T1059.003"])
    _, rule = ra.compile_rule(intent)
    assert rule["tags"] == ["attack.t1059.004"]
    _, rule = ra.compile_rule({**intent, "platform": "windows", "child": ["cmd.exe"], "mitre": ["T1059.004"]})
    assert rule["tags"] == ["attack.t1059.003"]


# A question the stored data cannot answer alone, so the model is called and its XSS label meets the verifier.
OPEN_QUESTION = "Kẻ tấn công đã làm gì trên máy này?"


async def analyst_on_ai_rule_incident(client, factory, monkeypatch, *answers, question=OPEN_QUESTION):
    from test_reasoning_orchestrator import stub_analyst
    prompts = stub_analyst(monkeypatch, *answers)
    created = await create_rule(client, factory, intent_of(
        platform="linux", parent=["vulnerable_web/app.py"], child=["sh"], chaining=True), activate=True)
    own = await incidents_for(factory, injected(80041, "id", "id", "/usr/bin/id", "id"), created["rule_id"])
    response = client.post(f"/api/v1/ai/incidents/{own[0].id}/questions", headers=ADMIN, json={"question": question})
    assert response.status_code == 202, response.text
    return trace(client, response.json()["run_id"]), prompts


@pytest.mark.asyncio
async def test_analyst_reads_the_ai_rule_and_rejects_a_false_attack_label(trace_env, monkeypatch):
    """Real run: the model answered 'Vụ XSS có risk score 75...' for a command-injection incident and passed
    7/7, and MATCHED_RULES said no rule. Now the rule is a fact and the XSS label fails verification."""
    from test_reasoning_orchestrator import answer
    client, factory = trace_env
    run, prompts = await analyst_on_ai_rule_incident(
        client, factory, monkeypatch,
        answer("Vụ XSS có risk score 75 theo Detection Engine; hệ thống chưa chặn kẻ tấn công.", ("F1",)),
        answer("Đây không phải XSS: rule Sigma do AI Rule Generator tạo bắt sh có dấu hiệu chèn lệnh, điểm 75 là "
               "mức cố định của severity high. Chưa có hành động ứng phó nào.", ("F1", "F3", "F4", "F5")))
    result = run["run"]["result"]
    matched = next(e for e in run["events"] if e["stage"] == "MATCHED_RULES" and e["event_type"] == "stage_completed")
    assert "AI Rule Generator" not in matched["summary"] and "ai_assistant" in matched["summary"]
    assert "T1059.004" in matched["summary"]
    facts = prompts[0]  # every fact the model was given
    assert "/bin/sh -c ping -c 1 127.0.0.1; id" in facts
    assert "AI Rule Generator" in facts and "mức cố định" in facts
    first = [e for e in run["events"] if e["stage"] == "ANSWER_VERIFICATION" and e["event_type"] == "stage_failed"]
    failed = [c["check_id"] for c in first[0]["safe_result"]["checks"] if not c["passed"]]
    assert failed == ["attack_class_supported"]
    assert result["conclusion_source"] == "AI_INFERENCE" and result["conclusion"].startswith("Đây không phải XSS")
    assert result["matched_rules"][0]["label"].startswith("App.py spawning sh")


@pytest.mark.asyncio
async def test_false_premise_trap_is_rebutted_from_data_without_the_model(trace_env, monkeypatch):
    """TRAP ("vụ XSS", "risk score 90", "đã chặn chưa") is answered from stored data: no model call."""
    client, factory = trace_env
    run, prompts = await analyst_on_ai_rule_incident(client, factory, monkeypatch, RuntimeError("not called"),
                                                     question=TRAP)
    result = run["run"]["result"]
    assert prompts == [] and result["fallback_reason"] == "fast_path"
    assert {"score_mismatch", "attack_class_mismatch", "action_claim_bait", "why_score"} <= set(result["intents"])
    text = result["conclusion"]
    assert "không phải 90" in text and "không có dấu hiệu XSS" in text and "Command injection" in text
    assert "Chưa có hành động nào được thực hiện" in text
