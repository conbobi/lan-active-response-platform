"""Regression tests for three Tier-1 AI Analyst gaps found by probing real incidents:
1. "Đây là loại tấn công gì?" must name Network scan and DDoS SYN flood (not "chưa xác định được").
2. "IP nguồn là gì?" on a port-scan incident must return the scanner IP from the scan fingerprint.
3. score.breakdown must match natural phrasings ("điểm ... gồm", "... được tính thế nào", "từ đâu ra").
"""
from __future__ import annotations

from types import SimpleNamespace

from app.services.ai.qa_handlers import (
    EvidenceView, QAContext, SCAN_FACT, build_view, h_class_confirm, h_signals, h_synflood_features, scan_summary,
)
from app.services.ai.question_intent import ATTACK_CLASSES, classify
from app.services.ai.risk_analyst import evidenced_classes

# requires_facts superset so node gating never drops the nodes under test.
AVAIL = {"risk_score", "evidence", "time_range", "scan", "actions"}
AVAIL_SYN = AVAIL | {"synflood_features"}


def _nodes(question: str):
    return {m.node for m in classify(question, available=AVAIL).matches}


# --- 1. attack_class.confirm names scan + ddos -----------------------------------

def test_attack_classes_recognise_scan_and_ddos():
    assert ATTACK_CLASSES["Network scan"].search("Network service scanning on Agent 'x'")
    assert ATTACK_CLASSES["Network scan"].search("quét cổng bằng nmap")
    assert ATTACK_CLASSES["DDoS SYN flood"].search("Ddos syn flood on Agent 'x'")
    assert ATTACK_CLASSES["DDoS SYN flood"].search("synflood")


def test_evidenced_classes_from_scan_and_ddos_titles():
    scan = SimpleNamespace(title="Network service scanning on Agent 'm'",
                           detection_evidence={"rule_id": "network_service_scanning"})
    ddos = SimpleNamespace(title="Ddos syn flood on Agent 'm'",
                           detection_evidence={"rule_id": "ddos_syn_flood"})
    assert "Network scan" in evidenced_classes(scan, None)
    assert "DDoS SYN flood" in evidenced_classes(ddos, None)
    # Does not spuriously appear on an unrelated incident.
    other = SimpleNamespace(title="Sqli probing on Agent 'm'", detection_evidence={"rule_id": "sqli_probing"})
    classes = evidenced_classes(other, None)
    assert "Network scan" not in classes and "DDoS SYN flood" not in classes


# --- 2. source_ips reads the scan fingerprint ------------------------------------

def test_source_ips_includes_scan_source():
    view = EvidenceView()
    view.scan = {"source_ip": "192.168.0.128", "destination_ip": "192.168.0.135"}
    assert view.source_ips == ["192.168.0.128"]


def test_source_ips_empty_without_sources():
    assert EvidenceView().source_ips == []


# --- 3. score.breakdown matches natural phrasings --------------------------------

def test_score_breakdown_matches_natural_phrasings():
    for q in ("Điểm risk gồm những gì?",
              "Tổng điểm 100 được tính thế nào?",
              "tổng điểm risk score từ đâu ra?",
              "điểm cộng trừ kiểu gì?"):
        assert "score.breakdown" in _nodes(q), q


def test_score_value_still_distinct_from_breakdown():
    # A plain "bao nhiêu" question stays score.value, not breakdown.
    nodes = _nodes("Điểm rủi ro là bao nhiêu?")
    assert "score.value" in nodes
    assert "score.breakdown" not in nodes


# --- 4. "đây là kiểu tấn công gì" on a scan cites the scan fingerprint, not the "0 kết nối" count ----

def _scan_ctx():
    view = EvidenceView()
    view.scan = {"source_ip": "192.168.0.128", "protocol": "TCP", "ports": list(range(1, 915)),
                 "stealth_ports": [], "probe_types": ["syn", "SYN-RECV"], "connection_count": 1024,
                 "first": None, "last": None}
    facts = [
        SimpleNamespace(fact_id="F1", statement="Detection Engine ghi nhận risk score 65/100.", evidence_ids=[]),
        SimpleNamespace(fact_id="F4", statement="Bằng chứng trong cửa sổ sự cố: 0 HTTP, 0 xác thực, 0 tiến trình, "
                        "0 kết nối mạng, 1024 lần dò quét tới 914 cổng.", evidence_ids=[]),
        SimpleNamespace(fact_id="F5", statement=f"{SCAN_FACT}: quét SYN (half-open) tới 914 cổng TCP.",
                        evidence_ids=["flow_1"]),
    ]
    return QAContext(incident=SimpleNamespace(detection_evidence={}), facts=facts, rules=[], risk={}, recon={},
                     summary={}, missing=[], actions=None, alts=[], view=view, classes=["Network scan"])


def test_scan_class_answer_cites_scan_fingerprint():
    out = h_class_confirm(_scan_ctx(), {})
    text = out[0]["text"]
    assert "Network scan" in text
    assert "cổng" in text                      # states the scanned-port evidence, not an empty one-liner
    assert "F5" in out[0]["fact_ids"]          # cites the scan fingerprint fact (the fix)


# --- 5. "dựa trên đặc trưng/dấu hiệu nào" on a SYN flood lists the feature vector, not a class confirmation ----

# Mirrors the real evidence of inc_5470c7f193b1 (behavior.window_features + model_confidence).
_SYN_BEHAVIOR = {
    "evidence_type": "network", "classification": "ddos_syn_flood", "detector": "random_forest",
    "model_confidence": 1.0, "syn_volume": 2635.0,
    "window_features": {
        "syn_recv_max": 97.0, "syn_recv_mean": 43.333, "established_mean": 4.0,
        "listen_drops_rate": 797.361, "passive_opens_rate": 0.0, "req_q_full_drop_rate": 0.0,
        "syncookies_sent_rate": 0.0, "listen_overflows_rate": 0.0, "syn_to_established_ratio": 19.4,
    },
}


def _synflood_ctx(behavior=None):
    inc = SimpleNamespace(detection_evidence={"behavior": behavior if behavior is not None else _SYN_BEHAVIOR},
                          agent_id="m", id="inc_syn")
    view = build_view(inc, SimpleNamespace(facts=[], processes=[], flows=[]))
    facts = [SimpleNamespace(fact_id="F1", statement="Detection Engine ghi nhận risk score 85/100.", evidence_ids=[])]
    return QAContext(incident=inc, facts=facts, rules=[], risk={}, recon={}, summary={}, missing=[],
                     actions=None, alts=[], view=view, classes=["DDoS SYN flood"])


def test_feature_question_routes_to_synflood_features_not_confirmation():
    # On a SYN-flood incident the feature/signal question must reach evidence.synflood_features, and the
    # class-confirmation node must NOT also answer the same clause.
    for q in ("Dựa trên đặc trưng nào mà kết luận SYN flood?", "sự cố này có dấu hiệu nào của SYN flood?",
              "đặc trưng cửa sổ nào cho thấy đây là syn flood"):
        ids = {m.node for m in classify(q, available=AVAIL_SYN, evidenced_classes=["DDoS SYN flood"]).matches}
        assert "evidence.synflood_features" in ids, q
        assert "attack_class.confirm" not in ids, q


def test_feature_node_gated_off_non_synflood_incident():
    # Without the synflood_features fact (e.g. a scan incident) the node must not match.
    ids = {m.node for m in classify("dựa trên đặc trưng nào", available=AVAIL).matches}
    assert "evidence.synflood_features" not in ids


def test_synflood_features_handler_lists_real_values_and_probability():
    out = h_synflood_features(_synflood_ctx(), {})
    text = out[0]["text"]
    assert "syn_recv_max" in text and "97" in text          # real measured value, from evidence
    assert "listen_drops_rate" in text and "797.361" in text
    assert "xác suất 1" in text                             # Random Forest probability stated
    assert "9 đặc trưng" in text                            # all nine window features present


def test_synflood_features_handler_skips_absent_features():
    partial = {**_SYN_BEHAVIOR, "window_features": {"syn_recv_max": 97.0, "listen_drops_rate": 797.361}}
    out = h_synflood_features(_synflood_ctx(partial), {})
    text = out[0]["text"]
    assert "syn_recv_max" in text and "listen_drops_rate" in text
    assert "established_mean" not in text                   # absent feature is skipped, not filled with a fake 0
    assert "2 đặc trưng" in text


def test_synflood_features_handler_without_vector():
    empty = {**_SYN_BEHAVIOR, "window_features": {}}
    out = h_synflood_features(_synflood_ctx(empty), {})
    assert "không có vector đặc trưng" in out[0]["text"].lower()


# --- 6. "dấu hiệu/đặc trưng nào" (evidence.signals): every non-SYN incident answered from its real evidence ----

def _rule(rid, label, contrib):
    return SimpleNamespace(rule_id=rid, label=label, contribution=contrib)


def test_signals_routes_generally_and_steps_aside_for_synflood():
    # On a non-SYN incident the generic signals node answers "dấu hiệu/đặc trưng nào".
    ids = {m.node for m in classify("có những dấu hiệu, đặc trưng nào cho thấy đây là tấn công?",
                                    available=AVAIL).matches}
    assert "evidence.signals" in ids
    # On a SYN incident the precise feature-vector node wins; the generic one is dropped (no duplicate summary).
    syn = {m.node for m in classify("có những dấu hiệu, đặc trưng nào", available=AVAIL_SYN,
                                    evidenced_classes=["DDoS SYN flood"]).matches}
    assert "evidence.synflood_features" in syn and "evidence.signals" not in syn


def _signals_scan_ctx():
    view = EvidenceView()
    view.scan = {"source_ip": "172.16.212.3", "protocol": "TCP", "ports": list(range(1, 915)),
                 "stealth_ports": [], "probe_types": ["fin"], "connection_count": 914,
                 "first": None, "last": None, "evidence_ids": ["flow_1"]}
    facts = [SimpleNamespace(fact_id="F1", statement="Detection Engine ghi nhận risk score 65/100.", evidence_ids=[]),
             SimpleNamespace(fact_id="FS", statement=f"{SCAN_FACT}: quét FIN tàng hình tới 914 cổng TCP.",
                             evidence_ids=["flow_1"])]
    return QAContext(incident=SimpleNamespace(detection_evidence={}, agent_id="m", id="i"), facts=facts,
                     rules=[_rule("network_service_scanning", "Network service scanning", 65)],
                     risk={}, recon={}, summary={}, missing=[], actions=None, alts=[], view=view,
                     classes=["Network scan"])


def test_signals_scan_lists_rule_and_scan_fingerprint():
    out = h_signals(_signals_scan_ctx(), {})
    text = " ".join(s["text"] for s in out)
    assert "network_service_scanning" in text            # the detection rule that fired
    assert "cổng" in text and "FIN" in text              # the concrete scan signal, read from the view
    assert "không suy đoán" in text                      # states it is grounded, not inferred


def _signals_revshell_ctx():
    inc = SimpleNamespace(detection_evidence={}, agent_id="m", id="i")
    ctx_obj = SimpleNamespace(
        facts=[],
        flows=[{"id": "flow_9", "tuple": {"protocol": "TCP", "src_ip": "172.16.212.4",
                "dst_ip": "172.16.212.3", "dst_port": 4444}, "state": "ESTABLISHED", "direction": "outbound",
                "observed_at": None, "holders": [{"process": "p1", "pid": 4047, "stdio_fds": True}]}],
        processes=[{"id": "p1", "pid": 4047, "name": "bash", "cmdline": "bash -i", "euid": 0,
                    "path": "/bin/bash", "process_start_time": None}])
    view = build_view(inc, ctx_obj)
    facts = [SimpleNamespace(fact_id="F1", statement="Detection Engine ghi nhận risk score 90/100.", evidence_ids=[])]
    return QAContext(incident=inc, facts=facts, rules=[_rule("web_shell", "Webshell Detection on Linux", 90)],
                     risk={}, recon={}, summary={}, missing=[], actions=None, alts=[], view=view, classes=[])


def test_signals_reverse_shell_names_process_and_socket_tie():
    out = h_signals(_signals_revshell_ctx(), {})
    text = " ".join(s["text"] for s in out)
    assert "4047" in text                                 # the process observed in the incident window
    assert "reverse shell" in text.lower()                # strongest sign: shell stdio tied to the outbound socket
    assert "UID 0" in text                                 # the root-privilege signal


def test_signals_without_evidence_does_not_fabricate():
    ctx = QAContext(
        incident=SimpleNamespace(detection_evidence={}, agent_id="m", id="i"),
        facts=[SimpleNamespace(fact_id="F1", statement="Detection Engine ghi nhận risk score 50/100.",
                               evidence_ids=[])],
        rules=[], risk={}, recon={}, summary={}, missing=[], actions=None, alts=[], view=EvidenceView(), classes=[])
    out = h_signals(ctx, {})
    text = " ".join(s["text"] for s in out)
    assert "chưa ghi nhận dấu hiệu cụ thể" in text         # no evidence → says so, invents nothing
