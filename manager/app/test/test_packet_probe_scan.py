"""Scan detection from the Agent's packet probe capture (packet_probes.py).

Lab case 13/12: `nmap -p 0-100` against Metasploitable3 reached only ports 21/22/80 through its firewall, so
conntrack saw 3 ports (< 8) and no alert was raised; `nmap -sF` produced no conntrack event at all. The packet
capture sees SYN probes to filtered ports and FIN/NULL/Xmas probes before the firewall drops them.
"""
from datetime import datetime, timedelta, timezone

from app.models.flow import Flow
from app.services.ai.knowledge.pattern_engine import service_scan_threshold
from app.services.detection.behavior_evidence import technique_for
from app.services.detection.risk_rules.network_scan_rule import scan_findings
from app.websocket.agent_ws import _flows_from_connections

VICTIM, ATTACKER, AGENT = "192.168.0.135", "192.168.0.128", "agent-victim"
NOW = datetime(2026, 12, 13, 14, 19, 48, tzinfo=timezone.utc)
SCOPE = {(ATTACKER, VICTIM, "TCP"): NOW}
_counter = iter(range(10**6))


def probe(port, status="SYN-PROBE", flags="syn", remote=ATTACKER, remote_port=49966, at=NOW):
    """A CONN_EVENT observation as the Agent sends it (src_* = local endpoint)."""
    return {"src_ip": VICTIM, "src_port": port, "dst_ip": remote, "dst_port": remote_port, "protocol": "TCP",
            "direction": "inbound", "direction_basis": "packet_capture", "status": status, "tcp_flags": flags,
            "observed_at": at.isoformat(), "attribution": "packet_capture", "source": "packet_probe_capture"}


def conntrack(port, remote_port=49966):
    return {"src_ip": VICTIM, "src_port": port, "dst_ip": ATTACKER, "dst_port": remote_port, "protocol": "TCP",
            "direction": "inbound", "direction_basis": "conntrack_event", "status": "SYN-RECV",
            "observed_at": NOW.isoformat(), "attribution": "conntrack_event", "source": "conntrack_connector"}


def rows(events):
    flows = _flows_from_connections(AGENT, events)
    for flow in flows:
        flow.id = f"flow_{next(_counter)}"
        flow.start_time = NOW
    return flows


def test_packet_capture_keeps_probe_fields_on_the_flow():
    flow = rows([probe(3000, "STEALTH-PROBE", "fin")])[0]
    assert (flow.src_ip, flow.src_port, flow.dst_ip) == (VICTIM, 3000, ATTACKER)
    assert flow.socket_evidence["status"] == "STEALTH-PROBE" and flow.socket_evidence["tcp_flags"] == "fin"


def test_syn_scan_through_a_firewall_is_now_detected():
    """Same scan as the lab: 3 ports reach conntrack, the capture sees 64 (Agent cap per source); 80 adds one more."""
    events = [conntrack(p) for p in (21, 22, 80)] + [probe(p) for p in range(1, 65)]
    assert not list(scan_findings(rows(events[:3]), SCOPE, AGENT))       # conntrack alone: 3 ports, no alert
    findings = list(scan_findings(rows(events), SCOPE, AGENT))
    assert len(findings) == 1
    finding = findings[0]
    assert finding["scan_criteria"] == "port_count" and len(finding["destination_ports"]) == 65
    assert finding["source_ip"] == ATTACKER and finding["stealth_ports"] == []
    assert technique_for(finding) == "T1046"


def test_fin_scan_is_detected_with_three_ports():
    findings = list(scan_findings(rows([probe(p, "STEALTH-PROBE", "fin") for p in (21, 22, 3000)]), SCOPE, AGENT))
    assert len(findings) == 1
    finding = findings[0]
    assert finding["scan_criteria"] == "stealth_probes" and finding["stealth_ports"] == [21, 22, 3000]
    assert finding["probe_types"] == ["fin"]
    assert technique_for(finding) == "T1046"


def test_two_stealth_ports_are_not_enough():
    assert not list(scan_findings(rows([probe(p, "STEALTH-PROBE", "null") for p in (21, 22)]), SCOPE, AGENT))


def test_conntrack_and_capture_of_the_same_syns_count_once():
    events = [conntrack(p) for p in (21, 22, 80)] + [probe(p) for p in (21, 22, 80)]
    assert not list(scan_findings(rows(events), SCOPE, AGENT))


def test_normal_client_opening_many_connections_to_one_port_is_not_a_scan():
    """A browser hitting port 80 from 40 different source ports: one local port, no alert."""
    events = [probe(80, remote_port=40000 + n) for n in range(40)] + [conntrack(80, 40000 + n) for n in range(40)]
    assert not list(scan_findings(rows(events), SCOPE, AGENT))


def test_probes_outside_the_window_or_from_another_source_do_not_add_up():
    old = [probe(p, at=NOW - timedelta(seconds=61)) for p in range(1, 6)]
    other = [probe(p, remote="192.168.0.77") for p in range(6, 9)]
    current = [probe(p) for p in range(100, 105)]
    assert not list(scan_findings(rows(old + other + current), SCOPE, AGENT))


def test_pattern_engine_accepts_stealth_scan_evidence():
    finding = next(scan_findings(rows([probe(p, "STEALTH-PROBE", "xmas") for p in (21, 22, 3000)]), SCOPE, AGENT))

    class Evidence:
        behavior = finding
        evidence_id = finding["evidence_id"]

    assert service_scan_threshold(Evidence())
