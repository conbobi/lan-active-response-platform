"""Inbound TCP probe capture at the network interface (AF_PACKET + in-kernel BPF filter).

conn_events.py hears the kernel's conntrack NEW notifications, but those only exist for packets the
firewall lets through: a SYN that an iptables/nftables DROP rule discards never gets a confirmed
conntrack entry, and FIN / NULL / Xmas "stealth" probes never open one at all. On a host whose
firewall filters most ports (Metasploitable3: `nmap -p 0-100` → 98 filtered) a scan therefore
showed up as only the 2–3 open ports, below the Manager's 8-port scan threshold, and `nmap -sF`
showed up as nothing.

An AF_PACKET socket sees every frame the interface receives *before* netfilter runs. A classic BPF
program attached to it passes only inbound IPv4 TCP packets addressed to this host whose flags are
  SYN without ACK/RST/FIN   a connection attempt (open, closed or filtered port alike)
  FIN without ACK           FIN or Xmas (FIN|PSH|URG) probe - a legitimate FIN always carries ACK
  no flags at all           NULL probe
so ordinary established traffic never reaches user space. Observations are de-duplicated per
(source, local port, probe type) for 60 s and capped per source, then forwarded as CONN_EVENT
entries in the same shape conn_events.py uses. Nothing here is a detection: the Manager's
network_service_scanning rule decides. Requires root (CAP_NET_RAW); when the socket cannot be
opened the Agent keeps its conntrack and polling collectors.
"""
import collections
import ctypes
import ipaddress
import logging
import socket
import struct
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from conn_events import local_ips

logger = logging.getLogger(__name__)

ETH_P_IP = 0x0800
SO_ATTACH_FILTER = 26
PACKET_HOST = 0
SNAPLEN = 128               # IPv4 header (≤ 60) + TCP header (≤ 60)
WINDOW_SECONDS = 60.0       # de-duplication window, matches the Manager's scan window
PORTS_PER_SOURCE = 64       # distinct local ports forwarded per source per window (enough to prove a scan)

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

# Classic BPF, offsets from the IPv4 header (SOCK_DGRAM strips the link layer).
# (code, jt, jf, k); jumps count instructions to skip. 15 = accept, 16 = drop.
BPF_PROGRAM = [
    (0x20, 0, 0, 0xFFFFF004),   # 0  ld  pkttype (SKF_AD_OFF + SKF_AD_PKTTYPE)
    (0x15, 0, 14, PACKET_HOST), # 1  addressed to this host, else drop
    (0x30, 0, 0, 0),            # 2  ldb [0]
    (0x54, 0, 0, 0xF0),         # 3  and #0xf0
    (0x15, 0, 11, 0x40),        # 4  IPv4, else drop
    (0x30, 0, 0, 9),            # 5  ldb [9]   protocol
    (0x15, 0, 9, 6),            # 6  TCP, else drop
    (0x28, 0, 0, 6),            # 7  ldh [6]   flags + fragment offset
    (0x45, 7, 0, 0x1FFF),       # 8  non-first fragment → drop
    (0xB1, 0, 0, 0),            # 9  ldxb 4*([0]&0xf)   X = IP header length
    (0x50, 0, 0, 13),           # 10 ldb [x+13]  TCP flags
    (0x54, 0, 0, FIN | SYN | RST | ACK),  # 11
    (0x15, 2, 0, SYN),          # 12 SYN only      → accept
    (0x15, 1, 0, FIN),          # 13 FIN (or Xmas) → accept
    (0x15, 0, 1, 0),            # 14 NULL          → accept, else drop
    (0x06, 0, 0, SNAPLEN),      # 15 accept
    (0x06, 0, 0, 0),            # 16 drop
]


def probe_kind(flags: int) -> Optional[str]:
    """The probe a TCP flag combination is, or None for ordinary traffic."""
    flags &= 0x3F
    if flags == SYN or flags == SYN | PSH or flags == SYN | URG:
        return "syn"
    if flags == 0:
        return "null"
    if flags & (SYN | RST | ACK):
        return None
    if flags & FIN and flags & PSH and flags & URG:
        return "xmas"
    if flags & FIN:
        return "fin"
    return None


def parse_packet(packet: bytes) -> Optional[Dict[str, Any]]:
    """IPv4 + TCP header fields of one captured packet; None when it is not a well-formed TCP probe."""
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or packet[9] != 6 or len(packet) < ihl + 14:
        return None
    if struct.unpack_from("!H", packet, 6)[0] & 0x1FFF:
        return None  # non-first fragment: no TCP header
    src_port, dst_port = struct.unpack_from("!HH", packet, ihl)
    kind = probe_kind(packet[ihl + 13])
    if kind is None or not src_port or not dst_port:
        return None
    return {"src": socket.inet_ntoa(packet[12:16]), "dst": socket.inet_ntoa(packet[16:20]),
            "src_port": src_port, "dst_port": dst_port, "kind": kind, "flags": packet[ihl + 13] & 0x3F}


class ProbeAggregator:
    """De-duplicates and caps probe observations so a 65 535-port scan stays a bounded message stream."""

    def __init__(self, local_ip_set: Set[str], window: float = WINDOW_SECONDS, per_source: int = PORTS_PER_SOURCE):
        self.local_ips = local_ip_set
        self.window = window
        self.per_source = per_source
        self._seen: "collections.OrderedDict[tuple, float]" = collections.OrderedDict()
        self._ports: Dict[str, Tuple[float, Set[int]]] = {}
        self.suppressed = 0

    def observe(self, probe: Dict[str, Any], now: float) -> Optional[Dict[str, Any]]:
        if probe["dst"] not in self.local_ips or probe["src"] in self.local_ips:
            return None
        try:
            if ipaddress.ip_address(probe["src"]).is_loopback:
                return None
        except ValueError:
            return None
        key = (probe["src"], probe["dst"], probe["dst_port"], probe["kind"])
        last = self._seen.get(key)
        if last is not None and now - last < self.window:
            return None  # nmap retransmits; one observation per port and probe type per window
        started, ports = self._ports.get(probe["src"], (now, set()))
        if now - started >= self.window:
            started, ports = now, set()
        if probe["dst_port"] not in ports and len(ports) >= self.per_source:
            self.suppressed += 1
            return None
        ports.add(probe["dst_port"])
        self._ports[probe["src"]] = (started, ports)
        self._seen[key] = now
        while len(self._seen) > 16384:
            self._seen.popitem(last=False)
        if len(self._ports) > 4096:
            self._ports = {ip: v for ip, v in self._ports.items() if now - v[0] < self.window}
        stealth = probe["kind"] != "syn"
        return {
            # Agent convention: src_* is always the LOCAL endpoint (matches conn_events.py / socket_telemetry.py).
            "src_ip": probe["dst"], "src_port": probe["dst_port"],
            "dst_ip": probe["src"], "dst_port": probe["src_port"],
            "protocol": "TCP", "direction": "inbound", "direction_basis": "packet_capture",
            "status": "STEALTH-PROBE" if stealth else "SYN-PROBE", "tcp_flags": probe["kind"],
            "observed_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
            "attribution": "packet_capture", "source": "packet_probe_capture",
        }


class PacketProbeListener(threading.Thread):
    """Background reader of the filtered AF_PACKET socket; drain() hands buffered observations to the sender."""

    def __init__(self, local_ip_set: Optional[Set[str]] = None, max_buffer: int = 4000):
        super().__init__(name="packet-probes", daemon=True)
        self.aggregator = ProbeAggregator(local_ip_set if local_ip_set is not None else local_ips())
        self.max_buffer = max_buffer
        self.available = False
        self.error: Optional[str] = None
        self._buffer: collections.deque = collections.deque()
        self._lock = threading.Lock()
        self._dropped = 0
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._refreshed = time.time()

    def open(self) -> bool:
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP))
            program = b"".join(struct.pack("HBBI", *ins) for ins in BPF_PROGRAM)
            buf = ctypes.create_string_buffer(program)
            fprog = struct.pack("HL", len(BPF_PROGRAM), ctypes.addressof(buf))
            sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
            sock.settimeout(1.0)
        except (AttributeError, OSError, PermissionError) as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            logger.warning("Packet probe capture unavailable (%s)", self.error)
            return False
        self._filter_buf = buf  # keep the program alive while attached
        self._sock = sock
        self.available = True
        return True

    def run(self):
        if self._sock is None and not self.open():
            return
        while not self._stop.is_set():
            try:
                packet, address = self._sock.recvfrom(SNAPLEN)
            except socket.timeout:
                continue
            except OSError as exc:
                self.error = f"{type(exc).__name__}: {exc}"
                self.available = False
                logger.warning("Packet probe capture stopped: %s", self.error)
                return
            if len(address) > 2 and address[2] != PACKET_HOST:
                continue
            self.handle(packet, time.time())

    def handle(self, packet: bytes, now: float):
        if now - self._refreshed > 300:  # DHCP / new interface addresses
            self._refreshed = now
            fresh = local_ips()
            if fresh:
                self.aggregator.local_ips = fresh
        probe = parse_packet(packet)
        event = self.aggregator.observe(probe, now) if probe else None
        if event is None:
            return
        with self._lock:
            if len(self._buffer) >= self.max_buffer:
                self._buffer.popleft()
                self._dropped += 1
            self._buffer.append(event)

    def stop(self):
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass

    def requeue(self, events: List[Dict[str, Any]]):
        with self._lock:
            for event in reversed(events):
                if len(self._buffer) >= self.max_buffer:
                    self._dropped += 1
                    continue
                self._buffer.appendleft(event)

    def drain(self, limit: int = 200) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        with self._lock:
            events = [self._buffer.popleft() for _ in range(min(limit, len(self._buffer)))]
            stats = {"dropped": self._dropped, "available": self.available, "error": self.error,
                     "pending": len(self._buffer), "suppressed": self.aggregator.suppressed}
            self._dropped = 0
            self.aggregator.suppressed = 0
        return events, stats
