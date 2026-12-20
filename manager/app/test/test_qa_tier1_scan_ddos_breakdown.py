"""Regression tests for three Tier-1 AI Analyst gaps found by probing real incidents:
1. "Đây là loại tấn công gì?" must name Network scan and DDoS SYN flood (not "chưa xác định được").
2. "IP nguồn là gì?" on a port-scan incident must return the scanner IP from the scan fingerprint.
3. score.breakdown must match natural phrasings ("điểm ... gồm", "... được tính thế nào", "từ đâu ra").
"""
from __future__ import annotations

from types import SimpleNamespace

from app.services.ai.qa_handlers import EvidenceView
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
