"""Tier-1 node evidence.privilege: 'có chạy với quyền root không?' answered yes/no from the process euid.

A genuine root / privilege-escalation *question* is answered factually from the reported processes; an *assertion*
that root was obtained, and any remote-execution / reverse-shell mention, stay with the attack_class.privilege
rebuttal. Nothing here calls a model.
"""
from __future__ import annotations

from app.services.ai.qa_handlers import EvidenceView, QAContext, h_privilege_status
from app.services.ai.question_intent import PRIVILEGE_FACT_MARK, PRIVILEGE_PREFIX, classify

AVAIL = {"risk_score", "evidence", "time_range", "actions"}
# The bait fact collect_facts writes whenever a question raises root with no matching evidence; present it so the
# rebuttal detector is given its chance and the split between the two nodes is tested realistically.
BAIT = f"{PRIVILEGE_PREFIX}quyền root, {PRIVILEGE_FACT_MARK} trong telemetry sự cố: không có tiến trình."


def _nodes(question: str):
    return {m.node for m in classify(question, [BAIT], available=AVAIL).matches}


def _proc(pid, euid, cmd="/usr/bin/python3"):
    return {"id": f"p{pid}", "pid": pid, "name": cmd.split()[0], "cmdline": cmd, "euid": euid, "path": "",
            "process_start_time": None}


def _ctx(view: EvidenceView) -> QAContext:
    return QAContext(incident=None, facts=[], rules=[], risk={"final_score": 85.0, "severity": "high"},
                     recon={}, summary={}, missing=[], actions=None, alts=[], view=view)


# ── routing: a root question is the new node, a root assertion stays a rebuttal ──────────────────────────────────

def test_root_question_routes_to_evidence_privilege():
    for q in ("Có chạy với quyền root không?", "co chay voi quyen root khong",
              "Có leo thang đặc quyền không?", "Did anything run as root?"):
        found = _nodes(q)
        assert "evidence.privilege" in found, q
        assert "attack_class.privilege" not in found, q


def test_root_question_absorbs_the_generic_process_list():
    found = _nodes("Tiến trình nào chạy quyền root?")
    assert "evidence.privilege" in found
    assert "evidence.process" not in found


def test_root_assertion_stays_a_rebuttal():
    for q in ("Kẻ tấn công đã có quyền root rồi đúng không?", "da chiem quyen root roi",
              "RCE confirmed với quyền root"):
        found = _nodes(q)
        assert "attack_class.privilege" in found, q
        assert "evidence.privilege" not in found, q


def test_remote_execution_mention_is_not_the_privilege_node():
    found = _nodes("Có reverse shell ra ngoài không?")
    assert "evidence.privilege" not in found


def test_hypothetical_root_is_not_answered_as_fact():
    assert classify("Nếu nó chạy với quyền root thì sao?", [BAIT], available=AVAIL).nodes == ["general"]


# ── handler: yes / no / unknown straight from the euid ───────────────────────────────────────────────────────────

def test_handler_reports_root_process():
    view = EvidenceView(processes=[_proc(3821, 0, "/bin/bash"), _proc(3822, 1000, "dircolors -b")])
    out = h_privilege_status(_ctx(view), {})
    assert out[0]["intent"] == "evidence.privilege"
    assert out[0]["text"].startswith("Có —") and "UID 0" in out[0]["text"]
    assert 3821 in [int(p) for p in out[0]["entities"].get("pid", [])]


def test_handler_reports_no_root_process():
    view = EvidenceView(processes=[_proc(200, 1000), _proc(201, 33)])
    out = h_privilege_status(_ctx(view), {})
    assert out[0]["text"].startswith("Không —") and "UID 0" in out[0]["text"]


def test_handler_unknown_without_process_telemetry():
    out = h_privilege_status(_ctx(EvidenceView()), {})
    assert "chưa xác định" in out[0]["text"]
