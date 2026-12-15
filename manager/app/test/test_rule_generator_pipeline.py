"""AI Rule Generator, 4 layers: IR (RuleIR) → grounding on SigmaHQ references → hard field validator →
deterministic compiler checked against the SigmaHQ JSON schema. The model is stubbed throughout."""
import copy
import json
import uuid

import pytest
import yaml
from sqlalchemy import select

from app.models.rule_candidate import RuleCandidate
from app.services.ai import rule_assistant as ra
from app.services.ai import rule_grounding, rule_ir, sigma_schema
from app.services.ai import validation_service as validation_module
from app.services.detection import sigma_runtime
from test_http_response_assist import ADMIN, lab  # noqa: F401  (fixture re-export)
from test_rule_assistant import model_answer, stub_model

RULES = "/api/v1/rules"


def intent(**fields):
    return {**ra.blank_intent(), "platform": "linux", **fields}


WEB_SHELL = intent(parent=["nginx"], child=["shell"], command=["whoami"], severity="high", mitre=["T1505.003"])


@pytest.fixture(autouse=True)
def no_fp_explanation(monkeypatch):
    async def never(*args, **kwargs):
        raise AssertionError("Ollama must not be called")
    monkeypatch.setattr(validation_module.validation_service, "_generate_llm_fp_explanation", never)


# ---- Layer 1: IR -------------------------------------------------------------------------------------------

def test_rule_ir_accepts_the_assistant_intent_and_rejects_anything_else():
    assert rule_ir.validate_ir(WEB_SHELL) == []
    assert rule_ir.validate_ir(ra.blank_intent()) == []
    assert rule_ir.validate_ir({**WEB_SHELL, "OriginalFileName": "x"})  # extra keys are forbidden
    assert rule_ir.validate_ir({**WEB_SHELL, "mitre": ["T59"]})
    assert rule_ir.validate_ir({**WEB_SHELL, "severity": "urgent"})
    assert rule_ir.validate_ir({**WEB_SHELL, "child": ["x" * 201]})
    assert rule_ir.validate_ir({**WEB_SHELL, "platform": "macos"})
    # Every slot the UI edits is documented in the IR → Sigma mapping.
    assert {"parent", "child", "command", "chaining", "platform", "severity"} <= set(rule_ir.IR_TO_SIGMA)


# ---- Layer 2: deterministic compiler + SigmaHQ schema -----------------------------------------------------

def test_compile_is_deterministic_and_has_a_stable_uuid():
    outputs = {ra.compile_rule(copy.deepcopy(WEB_SHELL), "web shell")[0] for _ in range(25)}
    assert len(outputs) == 1
    rule = yaml.safe_load(outputs.pop())
    assert str(uuid.UUID(rule["id"])) == rule["id"]
    assert rule["id"] == ra.rule_id(WEB_SHELL, "web shell")
    # Anything that changes the rule changes its id; the id never depends on the clock.
    assert ra.rule_id(WEB_SHELL, "other text") != rule["id"]
    assert ra.rule_id({**WEB_SHELL, "command": ["id"]}, "web shell") != rule["id"]
    assert "date" not in rule


def test_compiled_rules_pass_the_sigmahq_schema():
    for case in (WEB_SHELL, intent(child=["curl"], command=["/tmp/"], parent=["app.py"]),
                 intent(platform="windows", child=["powershell.exe"], command=["-enc"], parent=["w3wp.exe"])):
        _, rule = ra.compile_rule(case, "test")
        assert sigma_schema.validate(rule) == [], rule


def test_schema_validator_rejects_invalid_rules_and_knows_every_schema_keyword():
    _, rule = ra.compile_rule(WEB_SHELL, "")
    broken = copy.deepcopy(rule)
    del broken["detection"]["condition"]
    assert any("condition" in p for p in sigma_schema.validate(broken))
    assert sigma_schema.validate({**rule, "tags": ["Attack T1059"]})
    assert sigma_schema.validate({**rule, "level": "urgent"})
    assert sigma_schema.validate({**rule, "id": "not-a-uuid"})
    assert sigma_schema.validate({**rule, "status": "beta"})

    used = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "properties":
                    for sub in value.values():
                        walk(sub)
                    continue
                used.add(key)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)
    walk(sigma_schema.schema())
    unknown = used - sigma_schema.supported_keywords() - {"$schema", "title", "description"}
    assert unknown == set(), f"schema uses keywords the validator does not implement: {unknown}"


def test_schema_validator_agrees_with_jsonschema_when_available():
    jsonschema = pytest.importorskip("jsonschema")
    validator = jsonschema.Draft202012Validator(sigma_schema.schema(), format_checker=jsonschema.FormatChecker())
    _, rule = ra.compile_rule(WEB_SHELL, "web shell")
    samples = [rule, {**rule, "level": "urgent"}, {**rule, "tags": ["Bad Tag"]}, {"title": 1},
               {**rule, "detection": {"selection": {"Image": "/x"}}}, {**rule, "related": [{"id": rule["id"]}]}]
    for sample in samples:
        assert (not list(validator.iter_errors(sample))) == (not sigma_schema.validate(sample)), sample


# ---- Layer 4: hard field validator ------------------------------------------------------------------------

def test_field_validator_lists_fields_the_agent_does_not_send():
    rule = {"detection": {"selection": {"Image|endswith": "/bash", "OriginalFileName": "x", "Hashes|contains": "y"},
                          "condition": "selection"}}
    assert rule_ir.field_problems(rule) == ["OriginalFileName", "Hashes"]
    assert rule_ir.field_problems({"detection": {"selection": {"User": "root"}, "condition": "selection"}}) == []
    question = rule_ir.field_question(["OriginalFileName"])
    assert question["slot"] == "child" and "OriginalFileName" in question["text"]
    assert all(f in question["text"] for f in rule_ir.AGENT_FIELDS)


def test_user_field_is_backed_by_the_agent_username():
    rule = {"logsource": {"category": "process_creation", "product": "linux"},
            "detection": {"selection": {"User": "www-data", "Image|endswith": "/bash"}, "condition": "selection"}}
    assert sigma_runtime.check_support(rule)[0]
    events = sigma_runtime.candidates(rule, {"process_list": [
        {"pid": 10, "parent_pid": 1, "name": "bash", "exe": "/bin/bash", "cmdline": "bash", "username": "www-data"},
        {"pid": 11, "parent_pid": 1, "name": "bash", "exe": "/bin/bash", "cmdline": "bash", "username": "root"}]})
    assert [e["pid"] for e in events if sigma_runtime.match_selection(rule["detection"]["selection"], e)] == [10]


# ---- Layer 3: grounding -----------------------------------------------------------------------------------

def test_references_are_sigmahq_rules_using_agent_fields_only():
    refs = rule_grounding.references()
    assert 10 <= len(refs) <= 20
    for ref in refs:
        assert ref.url.startswith(rule_grounding.SOURCE_URL) and ref.author and uuid.UUID(ref.id)
        assert any(ref.intent[slot] for slot in rule_grounding.SLOTS), ref.file


def test_reference_intent_skips_filters_and_unsupported_modifiers():
    web = next(r for r in rule_grounding.references() if r.file.endswith("webshell_detection.yml"))
    assert {"nginx", "apache2", "httpd"} <= set(web.intent["parent"])
    assert "whoami" in web.intent["child"]
    assert "ip neigh show" not in web.intent["command"]   # filter_optional_ip_neigh
    assert not any("tomcat" == p for p in web.intent["parent"])  # ParentCommandLine|contains|all is skipped
    assert web.intent["mitre"] == ["T1505.003"] and web.intent["severity"] == "high"


@pytest.mark.parametrize("text,expected", [
    ("Phát hiện web shell: nginx sinh shell chạy whoami", "webshell_detection"),
    ("Cảnh báo khi tải payload về /tmp bằng curl rồi chạy sh -c", "curl_wget_exec_tmp"),
    ("phát hiện reverse shell bằng netcat", "netcat_reverse_shell"),
    ("Phát hiện thêm user vào nhóm sudo bằng usermod", "usermod_susp_group"),
    ("Báo khi có tiến trình đào coin xmrig kết nối stratum", "crypto_mining"),
])
def test_matcher_finds_the_reference_by_keyword_overlap(text, expected):
    match = rule_grounding.find_reference(text)
    assert match and expected in match["file"] and match["score"] >= match["min_hits"]


def test_matcher_needs_enough_overlap_and_ignores_windows():
    assert rule_grounding.find_reference("Báo khi web server sinh bash") is None      # 1 keyword < 2
    assert rule_grounding.find_reference("powershell encoded command") is None
    assert rule_grounding.find_reference("web shell nginx whoami", platform="windows") is None
    assert rule_grounding.find_reference("web shell nginx whoami") == rule_grounding.find_reference("web shell nginx whoami")


@pytest.mark.asyncio
async def test_reference_values_become_suggestions_not_accepted_values(monkeypatch):
    text = "Phát hiện web shell trên linux: nginx sinh tiến trình whoami"
    calls = stub_model(monkeypatch, model_answer(platform="linux", parent=["nginx"],
                                                 child=["whoami", "ifconfig", "uname", "perl"]))
    match = rule_grounding.find_reference(text)
    merged, notices, suggestions = await ra.extract_grounded(text, ra.blank_intent(), reference=match)
    assert "Reference rule (SigmaHQ" in calls[0] and match["id"] in calls[0]
    assert merged["child"] == ["whoami"] and merged["parent"] == ["nginx"]
    assert suggestions == {"child": ["ifconfig", "uname"]}         # from the reference, unconfirmed
    assert any("AI đoán tiến trình 'perl'" in n for n in notices)   # neither written nor in the reference
    assert not any("'ifconfig'" in n and n.startswith("AI đoán") for n in notices)


def test_suggestion_questions_use_the_existing_format_and_resolve_answers():
    grounding = {"title": "Linux Webshell Indicators"}
    asks = rule_grounding.suggestion_questions([], {"child": ["ifconfig", "uname"]}, grounding)
    assert asks[0]["slot"] == "child" and asks[0]["allow_text"]
    assert asks[0]["options"][0].startswith(rule_grounding.KEEP_ALL) and rule_grounding.SKIP in asks[0]["options"]
    merged = rule_grounding.suggestion_questions([{"slot": "child", "text": "Tiến trình nào?", "options": ["sh"],
                                                    "allow_text": True}], {"child": ["ifconfig"]}, grounding)
    assert len(merged) == 1 and merged[0]["options"] == ["ifconfig", "sh"]
    pending = {"child": ["ifconfig", "uname"]}
    assert rule_grounding.resolve_answer("child", rule_grounding.SKIP, pending) == (None, {})
    assert rule_grounding.resolve_answer("child", asks[0]["options"][0], pending) == ("ifconfig, uname", {})
    assert rule_grounding.resolve_answer("child", "uname", pending) == ("uname", {})
    assert rule_grounding.resolve_answer("parent", "nginx", pending) == ("nginx", pending)


# ---- End to end: NL → questions → Sigma → stored for review (monitoring), with grounding recorded ---------

@pytest.mark.asyncio
async def test_grounded_conversation_confirms_suggestions_then_creates_a_reviewable_rule(lab, monkeypatch):
    client, factory = lab
    monkeypatch.setattr(ra, "DEFAULT_MODEL", "stub-model")
    stub_model(monkeypatch, model_answer(platform="linux", parent=["nginx"], child=["whoami", "ifconfig"],
                                         severity="high", mitre=["T1505.003"], title="Nginx web shell recon"))
    first = client.post(RULES + "/assistant", headers=ADMIN, json={
        "message": "Phát hiện web shell trên linux: nginx sinh tiến trình whoami"}).json()
    assert first["grounding"]["file"].endswith("webshell_detection.yml")
    assert first["suggestions"] == {"child": ["ifconfig"]} and not first["ready"]
    ask = first["questions"][-1]
    assert ask["slot"] == "child" and "ifconfig" in ask["options"]
    assert first["intent"]["child"] == ["whoami"]  # not accepted before confirmation

    second = client.post(RULES + "/assistant", headers=ADMIN, json={
        "conversation_id": first["conversation_id"], "revision": first["revision"],
        "answer": {"slot": "child", "value": "ifconfig"}}).json()
    assert second["ready"] and second["suggestions"] == {} and second["intent"]["child"] == ["whoami", "ifconfig"]
    rule = yaml.safe_load(second["sigma_yaml"])
    assert rule["related"] == [{"id": first["grounding"]["id"], "type": "derived"}]
    assert rule["license"] == "DRL-1.1" and "Florian Roth" in rule["author"]
    assert sigma_schema.validate(rule) == []

    created = client.post(RULES + "/assistant/create", headers=ADMIN, json={
        "conversation_id": second["conversation_id"], "revision": second["revision"], "intent": {},
        "model_used": True}).json()
    # Human review stays mandatory: the rule only monitors until an analyst activates it.
    assert created["status"] == "monitoring", created
    async with factory() as db:
        stored = await db.scalar(select(RuleCandidate).where(RuleCandidate.id == uuid.UUID(created["rule_id"])))
        assert f"Grounding: SigmaHQ {first['grounding']['id']}" in stored.notes
        assert yaml.safe_load(stored.rule_yaml)["id"] == rule["id"]


@pytest.mark.asyncio
async def test_skipping_suggestions_keeps_only_what_the_analyst_wrote(lab, monkeypatch):
    client, _ = lab
    stub_model(monkeypatch, model_answer(platform="linux", parent=["nginx"], child=["whoami", "ifconfig"]))
    first = client.post(RULES + "/assistant", headers=ADMIN, json={
        "message": "Phát hiện web shell trên linux: nginx sinh tiến trình whoami"}).json()
    second = client.post(RULES + "/assistant", headers=ADMIN, json={
        "conversation_id": first["conversation_id"], "revision": first["revision"],
        "answer": {"slot": "child", "value": rule_grounding.SKIP}}).json()
    assert second["ready"] and second["intent"]["child"] == ["whoami"]
    assert "ifconfig" not in second["sigma_yaml"]


@pytest.mark.asyncio
async def test_request_without_a_reference_is_generated_from_agent_fields_only(lab, monkeypatch):
    client, _ = lab
    stub_model(monkeypatch, model_answer(platform="linux", parent=["vulnerable_web/app.py"], child=["shell"],
                                         command=["whoami"]))
    reply = client.post(RULES + "/assistant", headers=ADMIN, json={
        "message": "Báo trên linux khi vulnerable_web/app.py sinh shell chạy whoami"}).json()
    assert reply["grounding"] is None and reply["ready"]
    rule = yaml.safe_load(reply["sigma_yaml"])
    assert "related" not in rule and rule_ir.field_problems(rule) == []
    assert json.loads(json.dumps(rule))  # plain data, storable as-is


def test_command_values_ending_in_a_path_separator_match_paths_below_it():
    _, rule = ra.compile_rule(intent(child=["curl"], command=["/tmp/", "whoami"], parent=["app.py"]), "")
    import re as _re
    pattern = _re.compile(rule["detection"]["selection"]["CommandLine|re"])
    assert pattern.search("curl -o /tmp/x.sh http://h/x")      # "/tmp/" followed by a file name
    assert pattern.search("whoami") and not pattern.search("whoamix")  # word values keep their boundaries
    assert not pattern.search("curl -o /var/tmpx")
