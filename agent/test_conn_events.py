"""Conntrack connector: netlink TLV decoding and inbound-event handling."""
import socket
import struct

import conn_events as ce

NLA_F_NESTED = 0x8000


def nla(attr_type, value, nested=False):
    header = struct.pack("=HH", 4 + len(value), attr_type | (NLA_F_NESTED if nested else 0))
    body = header + value
    return body + b"\x00" * ((-len(body)) % 4)


def build_tuple(src_ip, src_port, dst_ip, dst_port, proto=6):
    ip_attr = nla(ce.CTA_IP_V4_SRC, socket.inet_aton(src_ip)) + nla(ce.CTA_IP_V4_DST, socket.inet_aton(dst_ip))
    proto_attr = (nla(ce.CTA_PROTO_NUM, bytes([proto]))
                  + nla(ce.CTA_PROTO_SRC_PORT, struct.pack(">H", src_port))
                  + nla(ce.CTA_PROTO_DST_PORT, struct.pack(">H", dst_port)))
    return nla(ce.CTA_TUPLE_IP, ip_attr, nested=True) + nla(ce.CTA_TUPLE_PROTO, proto_attr, nested=True)


def build_protoinfo(tcp_state):
    return nla(ce.CTA_PROTOINFO_TCP, nla(ce.CTA_PROTOINFO_TCP_STATE, bytes([tcp_state])), nested=True)


def ct_new_message(buf, port_id=0):
    msg_type = (ce.NFNL_SUBSYS_CTNETLINK << 8) | ce.IPCTNL_MSG_CT_NEW
    nfgenmsg = ce.NFGENMSG.pack(socket.AF_INET, 0, 0)
    body = nfgenmsg + buf
    return ce.NLMSGHDR.pack(ce.NLMSGHDR.size + len(body), msg_type, 0, 0, port_id) + body


def test_parse_message_extracts_tuple_and_tcp_state():
    buf = (nla(ce.CTA_TUPLE_ORIG, build_tuple("10.0.0.66", 54321, "10.0.0.101", 8181), nested=True)
           + nla(ce.CTA_PROTOINFO, build_protoinfo(1), nested=True))
    record = ce.parse_message(buf)
    assert record == {"src": "10.0.0.66", "dst": "10.0.0.101", "protocol": 6,
                       "src_port": 54321, "dst_port": 8181, "raw_tcp_state": 1}


def test_parse_message_skips_non_tcp_and_truncated():
    udp_buf = nla(ce.CTA_TUPLE_ORIG, build_tuple("10.0.0.66", 1, "10.0.0.101", 2, proto=17), nested=True)
    assert ce.parse_message(udp_buf) is None
    assert ce.parse_message(b"\x00" * 4) is None


def test_local_status_mapping():
    # Conntrack's own enum names the whole flow's stage, not either peer's socket state:
    # raw 1 (SYN only) and 2 (SYN+SYN-ACK, no final ACK) both mean the local passive
    # socket is still in SYN-RECV; only 3 means the handshake fully completed.
    assert ce._local_status(1) == "SYN-RECV"
    assert ce._local_status(2) == "SYN-RECV"
    assert ce._local_status(3) == "ESTABLISHED"
    assert ce._local_status(None) == "SYN-RECV"


def test_handle_datagram_end_to_end_produces_inbound_event():
    buf = (nla(ce.CTA_TUPLE_ORIG, build_tuple("10.0.0.66", 54321, "10.0.0.101", 8181), nested=True)
           + nla(ce.CTA_PROTOINFO, build_protoinfo(1), nested=True))
    listener = ce.ConnEventListener(local_ip_set={"10.0.0.101"})
    listener._handle_datagram(ct_new_message(buf))
    events, stats = listener.drain()
    assert len(events) == 1 and stats["dropped"] == 0
    event = events[0]
    # Agent convention: src_* is always the local endpoint, matching socket_telemetry.py.
    assert event["src_ip"] == "10.0.0.101" and event["src_port"] == 8181
    assert event["dst_ip"] == "10.0.0.66" and event["dst_port"] == 54321
    assert event["direction"] == "inbound"
    assert event["status"] == "SYN-RECV"
    assert event["protocol"] == "TCP"


def test_outbound_and_local_only_flows_are_ignored():
    listener = ce.ConnEventListener(local_ip_set={"10.0.0.101"})
    # This host dialing out: dst is not a local IP.
    outbound = ce.parse_message(nla(ce.CTA_TUPLE_ORIG, build_tuple("10.0.0.101", 1, "8.8.8.8", 2), nested=True))
    listener._handle_record(outbound, 0.0)
    # Loopback-to-loopback: both src and dst are local.
    loopback = ce.parse_message(nla(ce.CTA_TUPLE_ORIG, build_tuple("10.0.0.101", 1, "10.0.0.101", 2), nested=True))
    listener._handle_record(loopback, 0.0)
    events, _ = listener.drain()
    assert events == []


def test_duplicate_new_within_two_seconds_is_deduped():
    record = ce.parse_message(nla(ce.CTA_TUPLE_ORIG, build_tuple("10.0.0.66", 1, "10.0.0.101", 22), nested=True))
    listener = ce.ConnEventListener(local_ip_set={"10.0.0.101"})
    listener._handle_record(record, 1000.0)
    listener._handle_record(record, 1001.5)  # re-announced inside the 2s window: not a second observation
    listener._handle_record(record, 1003.0)  # outside the window: a fresh observation
    events, _ = listener.drain()
    assert len(events) == 2


def test_buffer_is_bounded():
    listener = ce.ConnEventListener(local_ip_set={"10.0.0.101"}, max_buffer=3)
    for port in range(5):
        record = {"src": "10.0.0.66", "src_port": port, "dst": "10.0.0.101", "dst_port": 1000 + port,
                  "protocol": 6, "raw_tcp_state": 1}
        listener._handle_record(record, 1000.0 + port * 3)  # spaced out so none are deduped
    events, stats = listener.drain()
    assert len(events) == 3 and stats["dropped"] == 2


def test_open_without_capability_falls_back_gracefully(monkeypatch):
    def deny(*_args, **_kwargs):
        raise PermissionError("Operation not permitted")

    monkeypatch.setattr(socket, "socket", deny)
    listener = ce.ConnEventListener(local_ip_set={"127.0.0.1"})
    assert listener.open() is False
    assert listener.available is False
    assert "PermissionError" in listener.error
