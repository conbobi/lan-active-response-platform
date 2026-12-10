"""Event-driven inbound-connection telemetry from netfilter conntrack (netlink, NFNETLINK).

The kernel creates a conntrack entry the instant it sees the first packet of a new flow —
for an inbound TCP probe this is the very first SYN, before any reply and regardless of
whether the destination port is open, closed or later dropped by a firewall rule further
down the chain. socket_telemetry.py samples the socket table only once every 15 s
(agent.py send_risk_telemetry); a fast port scan (``nmap -sT``/``-sS``) usually completes
each probe's connection in well under a millisecond, so that periodic sample can miss every
single port touched, no matter how many are open. This listens for the kernel's own
NEW-connection notification instead, so no polling interval can miss it.

Mirrors proc_events.py's shape: a background thread parses the netlink datagrams, buffers
observations, and the Agent drains them between its normal polling loops. Requires
CAP_NET_ADMIN (the Agent runs as root) and the nf_conntrack netfilter module — already
loaded wherever connection tracking is used (any iptables/nftables rule referencing
``state``/``conntrack``/``ctstate``, which is effectively every non-trivial firewall ruleset,
including the ones vps_up.sh's lab hosts already run). When the subscription fails, the
Agent keeps its polling-based socket_telemetry collector; nothing here is a detection, only
a raw observation forwarded to the Manager as a CONN_EVENT, in the same shape TELEMETRY_RISK
uses for `network_connections` entries.
"""
import collections
import ipaddress
import logging
import socket
import struct
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import psutil
except ImportError:  # pragma: no cover - psutil is a hard requirement elsewhere in the Agent
    psutil = None

logger = logging.getLogger(__name__)

NETLINK_NETFILTER = 12
NFNLGRP_CONNTRACK_NEW = 1
GROUPS = 1 << (NFNLGRP_CONNTRACK_NEW - 1)  # multicast group bitmask: NEW only

NFNL_SUBSYS_CTNETLINK = 1
IPCTNL_MSG_CT_NEW = 0
IPPROTO_TCP = 6

CTA_TUPLE_ORIG = 1
CTA_PROTOINFO = 4
CTA_TUPLE_IP = 1
CTA_TUPLE_PROTO = 2
CTA_IP_V4_SRC = 1
CTA_IP_V4_DST = 2
CTA_IP_V6_SRC = 3
CTA_IP_V6_DST = 4
CTA_PROTO_NUM = 1
CTA_PROTO_SRC_PORT = 2
CTA_PROTO_DST_PORT = 3
CTA_PROTOINFO_TCP = 1
CTA_PROTOINFO_TCP_STATE = 1

NLMSGHDR = struct.Struct("=IHHII")   # len, type, flags, seq, pid
NFGENMSG = struct.Struct("=BBH")     # nfgen_family, version, res_id (ignored)
NLA_HDR = struct.Struct("=HH")       # nla_len, nla_type
NLA_TYPE_MASK = 0x3FFF               # strips NLA_F_NESTED / NLA_F_NET_BYTEORDER


def _align4(n: int) -> int:
    return (n + 3) & ~3


def iter_attrs(buf: bytes):
    """Yield (type, value_bytes) for each top-level netlink attribute in buf."""
    offset = 0
    while offset + NLA_HDR.size <= len(buf):
        nla_len, nla_type = NLA_HDR.unpack_from(buf, offset)
        if nla_len < NLA_HDR.size or offset + nla_len > len(buf):
            break
        yield nla_type & NLA_TYPE_MASK, buf[offset + NLA_HDR.size: offset + nla_len]
        offset += _align4(nla_len)


def _find(buf: bytes, wanted: int) -> Optional[bytes]:
    for t, v in iter_attrs(buf):
        if t == wanted:
            return v
    return None


def parse_tuple(buf: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    ip_attr = _find(buf, CTA_TUPLE_IP)
    if ip_attr:
        v4src, v4dst = _find(ip_attr, CTA_IP_V4_SRC), _find(ip_attr, CTA_IP_V4_DST)
        if v4src and len(v4src) == 4:
            out["src"] = str(ipaddress.IPv4Address(v4src))
        elif (v6src := _find(ip_attr, CTA_IP_V6_SRC)) and len(v6src) == 16:
            out["src"] = str(ipaddress.IPv6Address(v6src))
        if v4dst and len(v4dst) == 4:
            out["dst"] = str(ipaddress.IPv4Address(v4dst))
        elif (v6dst := _find(ip_attr, CTA_IP_V6_DST)) and len(v6dst) == 16:
            out["dst"] = str(ipaddress.IPv6Address(v6dst))
    proto_attr = _find(buf, CTA_TUPLE_PROTO)
    if proto_attr:
        num = _find(proto_attr, CTA_PROTO_NUM)
        sport, dport = _find(proto_attr, CTA_PROTO_SRC_PORT), _find(proto_attr, CTA_PROTO_DST_PORT)
        if num:
            out["protocol"] = num[0]
        if sport and len(sport) == 2:
            out["src_port"] = struct.unpack(">H", sport)[0]
        if dport and len(dport) == 2:
            out["dst_port"] = struct.unpack(">H", dport)[0]
    return out


def parse_message(buf: bytes) -> Optional[Dict[str, Any]]:
    """buf is the attribute area right after nfgenmsg. Returns a flat TCP tuple record,
    or None for anything that is not a usable TCP tuple (other protocols, truncated)."""
    orig = _find(buf, CTA_TUPLE_ORIG)
    if not orig:
        return None
    tup = parse_tuple(orig)
    if tup.get("protocol") != IPPROTO_TCP or "src" not in tup or "dst" not in tup:
        return None
    raw_state = None
    protoinfo = _find(buf, CTA_PROTOINFO)
    if protoinfo:
        tcp_info = _find(protoinfo, CTA_PROTOINFO_TCP)
        if tcp_info:
            state = _find(tcp_info, CTA_PROTOINFO_TCP_STATE)
            if state:
                raw_state = state[0]
    tup["raw_tcp_state"] = raw_state
    return tup


def _local_status(raw_state: Optional[int]) -> str:
    """Map conntrack's connection-wide TCP state to the local (victim) socket's own state,
    in the vocabulary network_scan_rule.py expects (the same one `ss` reports). Conntrack's
    enum names a stage of the whole flow, not either peer's socket — e.g. its state 1
    ("SYN_SENT": only the first packet has been seen) is, for an INBOUND flow, exactly the
    moment the local *passive* socket enters `SYN-RECV`. Only state 3 (both directions
    acked) is unambiguously `ESTABLISHED`."""
    if raw_state == 3:
        return "ESTABLISHED"
    return "SYN-RECV"  # covers 1 (SYN only), 2 (SYN+SYN-ACK, no final ACK yet) and unknown/missing


def local_ips() -> Set[str]:
    ips = {"127.0.0.1", "::1"}
    if psutil is None:
        return ips
    try:
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.family in (socket.AF_INET, socket.AF_INET6):
                    ips.add(addr.address.split("%")[0])
    except OSError as exc:
        logger.debug("Could not enumerate local IPs for conntrack connector: %s", exc)
    return ips


class ConnEventListener(threading.Thread):
    """Background reader of netfilter conntrack NEW events for inbound TCP; drain() hands
    buffered observations to the sender."""

    def __init__(self, local_ip_set: Optional[Set[str]] = None, max_buffer: int = 4000):
        super().__init__(name="conn-events", daemon=True)
        self.local_ips = local_ip_set if local_ip_set is not None else local_ips()
        self.max_buffer = max_buffer
        self.available = False
        self.error: Optional[str] = None
        self._buffer: collections.deque = collections.deque()
        self._lock = threading.Lock()
        self._dropped = 0
        self._seen: "collections.OrderedDict[tuple, float]" = collections.OrderedDict()
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None

    def open(self) -> bool:
        try:
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_NETFILTER)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            sock.bind((0, GROUPS))
            sock.settimeout(1.0)
        except (AttributeError, OSError) as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            logger.warning("Conntrack connector unavailable (%s); polling only", self.error)
            return False
        self._sock = sock
        self.available = True
        return True

    def run(self):
        if self._sock is None and not self.open():
            return
        while not self._stop.is_set():
            try:
                data = self._sock.recv(65536)
            except socket.timeout:
                continue
            except OSError as exc:
                if getattr(exc, "errno", None) == 105:  # ENOBUFS: kernel dropped events under load
                    with self._lock:
                        self._dropped += 1
                    continue
                self.error = f"{type(exc).__name__}: {exc}"
                self.available = False
                logger.warning("Conntrack connector stopped: %s", self.error)
                return
            self._handle_datagram(data)

    def stop(self):
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass

    def _handle_datagram(self, data: bytes):
        offset = 0
        now = time.time()
        while offset + NLMSGHDR.size <= len(data):
            length, msg_type, _flags, _seq, _pid = NLMSGHDR.unpack_from(data, offset)
            if length < NLMSGHDR.size or offset + length > len(data):
                break
            subsys, mtype = (msg_type >> 8) & 0xFF, msg_type & 0xFF
            body, end = offset + NLMSGHDR.size, offset + length
            if subsys == NFNL_SUBSYS_CTNETLINK and mtype == IPCTNL_MSG_CT_NEW and body + NFGENMSG.size <= end:
                record = parse_message(data[body + NFGENMSG.size:end])
                if record:
                    self._handle_record(record, now)
            offset += _align4(length)

    def _handle_record(self, tup: Dict[str, Any], now: float):
        if tup["dst"] not in self.local_ips or tup["src"] in self.local_ips:
            return  # not inbound to this host (outbound, loopback, or an address we don't recognize)
        key = (tup["src"], tup.get("src_port"), tup["dst"], tup.get("dst_port"))
        last = self._seen.get(key)
        if last is not None and now - last < 2.0:
            return  # NEW re-announced almost immediately (conntrack resync): keep one observation
        self._seen[key] = now
        while len(self._seen) > 8192:
            self._seen.popitem(last=False)
        event = {
            # Agent convention: src_* is always the LOCAL endpoint (matches socket_telemetry.py).
            "src_ip": tup["dst"], "src_port": tup.get("dst_port"),
            "dst_ip": tup["src"], "dst_port": tup.get("src_port"),
            "protocol": "TCP", "direction": "inbound", "direction_basis": "conntrack_event",
            "status": _local_status(tup.get("raw_tcp_state")),
            "observed_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
            "attribution": "conntrack_event", "source": "conntrack_connector",
        }
        self._push(event)

    def _push(self, event: Dict[str, Any]):
        with self._lock:
            if len(self._buffer) >= self.max_buffer:
                self._buffer.popleft()
                self._dropped += 1
            self._buffer.append(event)

    def requeue(self, events: List[Dict[str, Any]]):
        """Put undelivered events back in front (oldest dropped first if the buffer is full)."""
        with self._lock:
            for event in reversed(events):
                if len(self._buffer) >= self.max_buffer:
                    self._dropped += 1
                    continue
                self._buffer.appendleft(event)

    def drain(self, limit: int = 500) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        with self._lock:
            events = [self._buffer.popleft() for _ in range(min(limit, len(self._buffer)))]
            stats = {"dropped": self._dropped, "available": self.available, "error": self.error,
                     "pending": len(self._buffer)}
            self._dropped = 0
        return events, stats
