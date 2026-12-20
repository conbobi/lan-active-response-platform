"""Regression tests for three Tier-1 AI Analyst gaps found by probing real incidents:
1. "Đây là loại tấn công gì?" must name Network scan and DDoS SYN flood (not "chưa xác định được").
2. "IP nguồn là gì?" on a port-scan incident must return the scanner IP from the scan fingerprint.
3. score.breakdown must match natural phrasings ("điểm ... gồm", "... được tính thế nào", "từ đâu ra").
"""
from __future__ import annotations

from types import SimpleNamespace

from app.services.ai.qa_handlers import EvidenceView, QAContext, SCAN_FACT, h_class_confirm, scan_summary
from app.services.ai.question_intent import ATTACK_CLASSES, classify
from app.services.ai.risk_analyst import evidenced_classes

# requires_facts superset so node gating never drops the nodes under test.
AVAIL = {"risk_score", "evidence", "time_range", "scan", "actions"}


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
