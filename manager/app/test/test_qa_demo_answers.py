"""Demo script answers (tier 1, deterministic): scan ports/technique, flow time, process ↔ connection link."""
from types import SimpleNamespace as NS

from app.services.ai.qa_handlers import HANDLERS, QAContext, build_view
from app.services.ai.qa_intent_tree import TREE
from app.services.ai import question_intent as qi

T = "2026-12-12T06:07:45+00:00"


def _ctx(incident, context, nodes):
    view = build_view(incident, context)
    return QAContext(incident=incident, facts=[], rules=[], risk={}, recon={}, summary={}, missing=[], actions=None,
                     alts=[], view=view, nodes=nodes)


def _shell_context():
    return NS(facts=[], processes=[{"id": "P1", "pid": 801, "name": "bash", "cmdline": "bash -i", "euid": 33,
                                    "process_start_time": 123}],
              flows=[{"id": "N1", "tuple": {"protocol": "TCP", "src_ip": "10.0.0.5", "dst_ip": "203.0.113.9",
                                            "dst_port": 4444},
                      "state": "ESTABLISHED", "direction": "outbound", "observed_at": T,
                      "holders": [{"process": "P1", "pid": 801, "socket_fds": [0, 1], "stdio_fds": [0, 1]}]}])


def test_flow_label_has_time_and_process_is_linked_to_connection():
    inc = NS(id="INC1", agent_id="agent-a", detection_evidence={})
    ctx = _ctx(inc, _shell_context(), ["evidence.network"])
    out = HANDLERS["network"](ctx, {})
    assert "lúc 06:07:45 UTC ngày 12/12/2026" in out[0]["text"]
    link = out[1]
    assert "PID 801" in link["text"] and "203.0.113.9:4444" in link["text"] and "reverse shell" in link["text"]
    href = link["links"][0]["href"]
    assert href == "/investigate?tab=process&agent=agent-a&incident=INC1&pid=801&started=123"
    assert HANDLERS["processes"](ctx, {})[1]["text"] == link["text"]   # same sentence from either question


def test_no_link_when_evidence_does_not_tie_process_to_flow():
    ctx_data = _shell_context()
    ctx_data.flows[0]["holders"] = []
    ctx = _ctx(NS(id="I", agent_id="a", detection_evidence={}), ctx_data, ["evidence.network"])
    assert len(HANDLERS["network"](ctx, {})) == 1


def test_scan_questions_answered_from_ports_and_probe_types():
    evidence = {"behavior": {"evidence_type": "network", "classification": "network_service_scanning",
                             "source_ip": "10.0.0.9", "destination_ports": list(range(1, 101)),
                             "probe_types": ["SYN-PROBE"], "connection_count": 100,
                             "first_attempt_at": T, "last_attempt_at": T}}
    ctx = _ctx(NS(id="I", agent_id="a", detection_evidence=evidence), None, ["evidence.scan"])
    text = HANDLERS["scan_fingerprint"](ctx, {})[0]["text"]
    assert "100 cổng" in text and "SYN" in text
    scan_node = next(n for n in TREE if n["id"] == "evidence.scan")
    assert scan_node["handler"] == "scan_fingerprint"
