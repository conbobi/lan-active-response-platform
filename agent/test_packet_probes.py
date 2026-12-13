"""packet_probes.py: inbound TCP probes read before the firewall (SYN to filtered ports, FIN/NULL/Xmas)."""
import socket
import struct

import pytest

from packet_probes import (ACK, BPF_PROGRAM, FIN, PSH, RST, SYN, URG, ProbeAggregator, parse_packet,
                           probe_kind)

VICTIM, ATTACKER = "192.168.0.135", "192.168.0.128"


def packet(flags, dport, src=ATTACKER, dst=VICTIM, sport=49966, frag=0):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, frag, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return ip + struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 1024, 0, 0)


@pytest.mark.parametrize("flags,kind", [
    (SYN, "syn"), (FIN, "fin"), (0, "null"), (FIN | PSH | URG, "xmas"),
    (ACK, None), (SYN | ACK, None), (FIN | ACK, None), (RST, None), (PSH | ACK, None), (RST | ACK, None),
])
def test_only_probe_flag_combinations_are_kept(flags, kind):
    assert probe_kind(flags) == kind


def test_parse_reads_addresses_ports_and_kind():
    probe = parse_packet(packet(FIN, 3000))
    assert probe == {"src": ATTACKER, "dst": VICTIM, "src_port": 49966, "dst_port": 3000, "kind": "fin", "flags": FIN}
    assert parse_packet(packet(SYN, 22, frag=5)) is None       # non-first fragment carries no TCP header
    assert parse_packet(packet(SYN | ACK, 22)) is None
    assert parse_packet(b"\x60" + b"\x00" * 60) is None         # IPv6 is not handled here


def test_bpf_jumps_land_inside_the_program():
    for index, (code, jt, jf, _k) in enumerate(BPF_PROGRAM):
        if code & 0x07 == 0x05:  # BPF_JMP
            assert index + 1 + jt < len(BPF_PROGRAM) and index + 1 + jf < len(BPF_PROGRAM)
    assert BPF_PROGRAM[-1] == (0x06, 0, 0, 0) and BPF_PROGRAM[-2][0] == 0x06


def test_filtered_port_scan_becomes_one_observation_per_port():
    """nmap -p 0-100 on Metasploitable3: 98 ports filtered by its firewall, each still a SYN at the interface."""
    agg = ProbeAggregator({VICTIM})
    events = [agg.observe(parse_packet(packet(SYN, port)), 100.0) for port in range(1, 101)]
    events += [agg.observe(parse_packet(packet(SYN, port)), 101.0) for port in range(1, 101)]  # nmap retransmits
    kept = [e for e in events if e]
    assert len(kept) == 64 and agg.suppressed == 72   # capped per source per window; dropped packets incl. retransmits
    first = kept[0]
    assert (first["src_ip"], first["src_port"], first["dst_ip"]) == (VICTIM, 1, ATTACKER)
    assert first["status"] == "SYN-PROBE" and first["tcp_flags"] == "syn" and first["direction"] == "inbound"
    # next window: the same source is counted again
    assert agg.observe(parse_packet(packet(SYN, 7)), 161.0) is not None


def test_stealth_probe_and_scope():
    agg = ProbeAggregator({VICTIM})
    event = agg.observe(parse_packet(packet(FIN | PSH | URG, 3000)), 5.0)
    assert event["status"] == "STEALTH-PROBE" and event["tcp_flags"] == "xmas"
    assert agg.observe(parse_packet(packet(SYN, 80, dst="10.9.9.9")), 5.0) is None        # not addressed to us
    assert agg.observe(parse_packet(packet(SYN, 80, src=VICTIM)), 5.0) is None            # from ourselves
    assert agg.observe(parse_packet(packet(SYN, 80, src="127.0.0.1", dst=VICTIM)), 5.0) is None


def test_event_has_no_payload_bytes():
    agg = ProbeAggregator({VICTIM})
    event = agg.observe(parse_packet(packet(SYN, 22) + b"secret-payload"), 1.0)
    assert "secret" not in repr(event)
