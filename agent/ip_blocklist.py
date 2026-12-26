"""Host IP blocking with an nftables table owned by LARP (inet larp_blocklist).

Ownership: every rule LARP adds lives in its own table and carries a comment
``larp-block:<block_id>`` (or ``larp-verify:<unblock_id>:<deadline>``). Nothing outside this
table is read-modify-written; the system ruleset, UFW, Docker and Tailscale chains are untouched
and the table is never flushed. Unblock deletes only the rules of one block_id.

Safety: a target is refused when it is this host, loopback/link-local, a gateway or resolver, the
Manager (resolved and connected), Tailscale's resolver or any endpoint tailscaled is talking to,
the peer of an established SSH session, an endpoint of this Agent process, or inside
LARP_PROTECTED_CIDRS. The Manager must be reachable before a block and is re-checked after it; if
the management path broke, the rules just added are removed again.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

import psutil

import manager_path
from network_sources import CollectionError, run, tool

TABLE = "larp_blocklist"
FAMILY = "inet"
CHAINS = ("input", "output")
IPT_CHAINS = {"input": "LARP_BLOCK_IN", "output": "LARP_BLOCK_OUT"}
IPT_HOOKS = {"input": "INPUT", "output": "OUTPUT"}
IPT_RULE_RE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(?:(DROP|REJECT|ACCEPT)\s+)?\S+\s+(?:--\s+)?(?:\S+\s+\S+\s+)?(\S+)\s+(\S+).*?/\*\s*(larp-(?:block|verify):[^\s*]+)\s*\*/"
)
PRIORITY = -160  # before the filter-priority chains of UFW/iptables-nft/Tailscale; policy accept
BLOCK_ID = re.compile(r"[0-9a-f]{32}\Z")
TAILSCALE_RESOLVERS = ("100.100.100.100", "fd7a:115c:a1e0::53")
VERIFY_WINDOW_MAX = 3600

Runner = Callable[..., str]


def firewall_backend_available() -> bool:
    """Máy này có công cụ tường lửa mà LARP dùng được không (nft, hoặc iptables trên Linux cũ như Ubuntu 14.04).
    Bộ báo trạng thái định kỳ dựa vào đây: máy chỉ có iptables cũng phải báo, nếu không Manager không bao giờ biết
    luật đã mất sau khi máy khởi động lại."""
    return bool(tool("nft") or tool("iptables"))


class Blocklist:
    def __init__(self, runner: Runner = run, manager_url: Optional[str] = None, websocket_peer=None,
                 probe: Optional[Callable[[], Dict[str, Any]]] = None, backend: Optional[str] = None):
        self.run = runner
        self.manager_url = manager_url or os.getenv("MANAGER_URL", "")
        self.websocket_peer = websocket_peer
        self.probe = probe or self.probe_manager
        self._resolved_backend: Optional[str] = backend

    def _backend(self) -> str:
        if self._resolved_backend is not None:
            return self._resolved_backend
        if self.run is run:
            if tool("nft"):
                self._resolved_backend = "nftables"
            elif tool("iptables"):
                self._resolved_backend = "iptables"
            else:
                raise CollectionError("nft/iptables: utility unavailable")
            return self._resolved_backend
        # Custom runner (e.g. unit-test double): default to nftables; rules() falls back on utility unavailable.
        self._resolved_backend = "nftables"
        return self._resolved_backend

    # ── nftables primitives ─────────────────────────────────────────────────────────────────
    def _nft(self, *args, script: Optional[str] = None) -> str:
        if script is not None:
            return self.run("nft", "-f", "-", input_data=script.encode())
        return self.run("nft", *args)

    # ── iptables primitives (fallback for legacy Linux e.g. Ubuntu 14.04 / kernel 3.13) ────
    @staticmethod
    def _ipt_tool(ip: str) -> str:
        return "iptables" if ipaddress.ip_address(ip).version == 4 else "ip6tables"

    def _ensure_ipt_chains(self, tool_name: str):
        for key in CHAINS:
            chain = IPT_CHAINS[key]
            hook = IPT_HOOKS[key]
            try:
                self.run(tool_name, "-N", chain)
            except CollectionError as error:
                if "already exists" not in str(error).lower():
                    raise
            try:
                self.run(tool_name, "-C", hook, "-j", chain)
            except CollectionError:
                self.run(tool_name, "-I", hook, "1", "-j", chain)

    def _ipt_rules(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        tools = ("iptables", "ip6tables")
        for tool_name in tools:
            if self.run is run and tool(tool_name) is None:
                continue
            for chain_key in CHAINS:
                ipt_chain = IPT_CHAINS[chain_key]
                try:
                    raw = self.run(tool_name, "-L", ipt_chain, "-v", "-n", "-x", "--line-numbers")
                except CollectionError as error:
                    msg = str(error).lower()
                    if "no chain" in msg or "utility unavailable" in msg or "does not exist" in msg:
                        continue
                    raise
                for line in raw.splitlines():
                    match = IPT_RULE_RE.match(line)
                    if not match:
                        continue
                    num, pkts, bytes_, verdict, src, dst, comment = match.groups()
                    raw_ip = src if chain_key == "input" else dst
                    direction = "saddr" if chain_key == "input" else "daddr"
                    try:
                        ip_str = str(ipaddress.ip_address(raw_ip.split("/", 1)[0]))
                    except ValueError:
                        ip_str = raw_ip
                    out.append({
                        "chain": chain_key,
                        "handle": int(num),
                        "comment": comment,
                        "ip": ip_str,
                        "direction": direction,
                        "packets": int(pkts),
                        "bytes": int(bytes_),
                        "verdict": verdict.lower() if verdict else None,
                        "ipt_tool": tool_name,
                        "ipt_chain": ipt_chain,
                    })
        return out

    def ensure_table(self, ip: Optional[str] = None):
        if self._backend() == "iptables":
            self._ensure_ipt_chains(self._ipt_tool(ip) if ip else "iptables")
            return
        lines = [f"add table {FAMILY} {TABLE}"]
        for chain in CHAINS:
            lines.append(f"add chain {FAMILY} {TABLE} {chain} {{ type filter hook {chain} priority {PRIORITY}; policy accept; }}")
        self._nft(script="\n".join(lines) + "\n")

    def rules(self) -> List[Dict[str, Any]]:
        if self._backend() == "iptables":
            return self._ipt_rules()
        try:
            data = json.loads(self._nft("-j", "list", "table", FAMILY, TABLE))
        except CollectionError as error:
            if "utility unavailable" in str(error).lower():
                self._resolved_backend = "iptables"
                return self._ipt_rules()
            if "No such file" in str(error) or "does not exist" in str(error):
                return []
            raise
        except ValueError as error:
            raise CollectionError("nft: invalid JSON") from error
        out = []
        for item in data.get("nftables", []):
            rule = item.get("rule")
            if not isinstance(rule, dict) or rule.get("table") != TABLE:
                continue
            parsed = {"chain": rule.get("chain"), "handle": rule.get("handle"), "comment": rule.get("comment") or "",
                      "ip": None, "direction": None, "packets": 0, "bytes": 0, "verdict": None}
            for expr in rule.get("expr", []):
                match = expr.get("match") if isinstance(expr, dict) else None
                if match and isinstance(match.get("left"), dict) and "payload" in match["left"]:
                    field = match["left"]["payload"].get("field")
                    if field in ("saddr", "daddr") and isinstance(match.get("right"), str):
                        parsed["ip"], parsed["direction"] = match["right"], field
                if isinstance(expr, dict) and "counter" in expr:
                    parsed["packets"] = int(expr["counter"].get("packets", 0))
                    parsed["bytes"] = int(expr["counter"].get("bytes", 0))
                if isinstance(expr, dict) and ("drop" in expr or "reject" in expr or "accept" in expr):
                    parsed["verdict"] = next(k for k in ("drop", "reject", "accept") if k in expr)
            out.append(parsed)
        return out

    def _delete(self, rule):
        if self._backend() == "iptables":
            self.run(rule["ipt_tool"], "-D", rule["ipt_chain"], str(rule["handle"]))
            return
        self._nft("delete", "rule", FAMILY, TABLE, rule["chain"], "handle", str(rule["handle"]))

    def _delete_many(self, rules: List[Dict[str, Any]]):
        # Descending handle order ensures iptables line numbers stay valid across deletions.
        for rule in sorted(rules, key=lambda r: int(r["handle"]), reverse=True):
            self._delete(rule)

    # ── safety ──────────────────────────────────────────────────────────────────────────────
    def manager_endpoints(self):
        """Mọi đường tới Manager: [(host, port, "public"|"lan")] — đường của ``manager_url`` rồi tới LAN_MANAGER_URL.
        Đường đang giữ kết nối WebSocket (nếu biết) đứng trước, để phép thử kênh quản trị hỏi nó trước."""
        endpoints = manager_path.manager_endpoints(self.manager_url)
        if not endpoints:
            raise CollectionError("Manager URL unavailable")
        if isinstance(self.websocket_peer, tuple):
            endpoints.sort(key=lambda item: item[0] != str(self.websocket_peer[0]))
        return endpoints

    def manager_endpoint(self):
        host, port, _path = self.manager_endpoints()[0]
        return host, port

    def probe_manager(self) -> Dict[str, Any]:
        """TCP reachability of the Manager (the management path) from this host. Với hai đường (công khai + nội bộ):
        kênh quản trị còn khi ÍT NHẤT MỘT đường còn nối được — mất Internet mà đường nội bộ còn thì vẫn quản trị được."""
        tried = []
        for host, port, path in self.manager_endpoints():
            started = time.monotonic()
            try:
                with socket.create_connection((host, port), timeout=4):
                    tried.append({"reachable": True, "endpoint": f"{host}:{port}", "path": path,
                                  "ms": round((time.monotonic() - started) * 1000)})
                    break
            except OSError as error:
                tried.append({"reachable": False, "endpoint": f"{host}:{port}", "path": path,
                              "error": type(error).__name__})
        result = {key: value for key, value in tried[-1].items() if key != "path"}
        if len(tried) > 1 or manager_path.lan_url():
            result["path"] = tried[-1]["path"]
            result["paths"] = tried
        return result

    def protected(self) -> Dict[str, str]:
        """Addresses that must never be blocked, with why."""
        out: Dict[str, str] = {}

        def add(value, reason):
            try:
                out.setdefault(str(ipaddress.ip_address(str(value).split("%")[0])), reason)
            except ValueError:
                pass

        for addresses in psutil.net_if_addrs().values():
            for address in addresses:
                add(address.address, "địa chỉ của chính máy này")
        try:
            for route in json.loads(self.run("ip", "-j", "route", "show", "default")):
                add(route.get("gateway"), "default gateway")
        except (CollectionError, ValueError):
            try:
                for line in self.run("ip", "route", "show", "default").splitlines():
                    match = re.search(r"\bvia\s+(\S+)", line)
                    if match:
                        add(match.group(1), "default gateway")
            except CollectionError:
                pass
        for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
            try:
                for line in Path(path).read_text().splitlines():
                    if line.startswith("nameserver"):
                        add(line.split()[1], "DNS resolver")
            except (OSError, IndexError):
                continue
        # Cả hai đường tới Manager cùng lúc, bất kể Agent đang đi đường nào. Đường này không phân giải được (mất
        # Internet thì tên miền công khai không ra địa chỉ) không làm mất bảo vệ của đường kia.
        try:
            endpoints = self.manager_endpoints()
        except CollectionError:
            endpoints = []
        for host, port, path in endpoints:
            try:
                for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
                    add(info[4][0], "Manager (đường nội bộ)" if path == manager_path.LAN else "Manager (kênh quản trị)")
            except OSError:
                continue
        if isinstance(self.websocket_peer, tuple):
            add(self.websocket_peer[0], "đầu kết nối WebSocket tới Manager")
        for value in TAILSCALE_RESOLVERS:
            add(value, "Tailscale MagicDNS")
        ssh_ports, tailscaled = set(), set()
        for proc in psutil.process_iter(["pid", "name"]):
            name = (proc.info.get("name") or "")
            if name == "tailscaled":
                tailscaled.add(proc.info["pid"])
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.Error, OSError):
            connections = []
        for conn in connections:
            if conn.status == psutil.CONN_LISTEN and conn.pid:
                try:
                    if psutil.Process(conn.pid).name() in ("sshd", "sshd-session"):
                        ssh_ports.add(conn.laddr.port)
                except psutil.Error:
                    continue
        for conn in connections:
            if not conn.raddr:
                continue
            if conn.pid in tailscaled:
                add(conn.raddr.ip, "Tailscale coordination/DERP đang kết nối")
            elif conn.pid == os.getpid():
                add(conn.raddr.ip, "kết nối của chính Agent")
            elif conn.status == psutil.CONN_ESTABLISHED and conn.laddr.port in ssh_ports:
                add(conn.raddr.ip, "phiên SSH quản trị đang mở")
        return out

    def refusal(self, ip: str) -> Optional[str]:
        address = ipaddress.ip_address(ip)
        if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
            return "Địa chỉ đặc biệt (loopback/link-local/multicast) không được chặn"
        for cidr in filter(None, (c.strip() for c in os.getenv("LARP_PROTECTED_CIDRS", "").split(","))):
            try:
                if address in ipaddress.ip_network(cidr, strict=False):
                    return f"Nằm trong danh sách bảo vệ {cidr}"
            except ValueError:
                continue
        reason = self.protected().get(str(address))
        return f"Địa chỉ được bảo vệ: {reason}" if reason else None

    def sessions(self, ip: str) -> List[Dict[str, Any]]:
        out = []
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.raddr and conn.raddr.ip == ip and conn.status == psutil.CONN_ESTABLISHED:
                    out.append({"pid": conn.pid, "local": f"{conn.laddr.ip}:{conn.laddr.port}",
                                "remote_port": conn.raddr.port})
        except (psutil.Error, OSError):
            pass
        return out[:20]

    # ── operations ──────────────────────────────────────────────────────────────────────────
    @staticmethod
    def _target(ip) -> str:
        try:
            address = ipaddress.ip_address(str(ip))
        except ValueError as error:
            raise CollectionError("Địa chỉ IP không hợp lệ (chỉ chấp nhận một host)") from error
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        return str(address)

    def _owned(self, rules, prefix, ident):
        return [r for r in rules if r["comment"] == f"{prefix}:{ident}" or r["comment"].startswith(f"{prefix}:{ident}:")]

    def block(self, block_id: str, ip: str) -> Dict[str, Any]:
        if not BLOCK_ID.fullmatch(str(block_id)):
            raise CollectionError("block_id không hợp lệ")
        ip = self._target(ip)
        family = "ip" if ipaddress.ip_address(ip).version == 4 else "ip6"
        try:
            self._backend()
        except CollectionError:
            return {"status": "failed", "code": "FIREWALL_UNAVAILABLE", "ip": ip, "rule_verified": False,
                    "message": "Máy này không có công cụ tường lửa (nft hoặc iptables) nên không áp được luật chặn"}
        existing = self._owned(self.rules(), "larp-block", block_id)
        if existing and set(CHAINS) <= {r["chain"] for r in existing if r["verdict"] == "drop" and r["ip"] == ip}:
            # idempotent replay: same block_id never adds rules twice
            return self._receipt("already_applied", block_id, ip, existing, self.probe(), self.probe())
        if existing:  # nửa luật còn sót (một chiều): gỡ sạch rồi áp lại đủ hai chiều
            self._delete_many(existing)
        refusal = self.refusal(ip)
        if refusal:
            return {"status": "failed", "code": "PROTECTED_TARGET", "message": refusal, "ip": ip}
        before = self.probe()
        if not before.get("reachable"):
            return {"status": "failed", "code": "MANAGEMENT_UNVERIFIED", "ip": ip, "management_before": before,
                    "message": "Không xác minh được kênh quản trị tới Manager; không áp dụng chặn"}
        sessions_before = self.sessions(ip)
        comment = f"larp-block:{block_id}"
        try:
            self.ensure_table(ip)
            if self._backend() == "iptables":
                tool_name = self._ipt_tool(ip)
                self.run(tool_name, "-A", IPT_CHAINS["input"], "-s", ip, "-m", "comment", "--comment", comment, "-j", "DROP")
                self.run(tool_name, "-A", IPT_CHAINS["output"], "-d", ip, "-m", "comment", "--comment", comment, "-j", "DROP")
            else:
                self._nft(script="\n".join((
                    f'add rule {FAMILY} {TABLE} input {family} saddr {ip} counter drop comment "{comment}"',
                    f'add rule {FAMILY} {TABLE} output {family} daddr {ip} counter drop comment "{comment}"',
                )) + "\n")
            applied = self._owned(self.rules(), "larp-block", block_id)
        except CollectionError as error:
            # Lệnh tường lửa hỏng giữa chừng: không để lại luật một chiều, và KHÔNG báo thành công.
            rolled_back = False
            try:
                self._delete_many(self._owned(self.rules(), "larp-block", block_id))
                rolled_back = not self._owned(self.rules(), "larp-block", block_id)
            except CollectionError:
                pass
            return {"status": "failed", "code": "APPLY_FAILED", "ip": ip, "block_id": block_id, "rule_verified": False,
                    "backend": self._backend(), "rolled_back": rolled_back, "management_before": before,
                    "message": f"Không áp được luật chặn lên tường lửa ({self._backend()}): {str(error)[:200]}"}
        after = self.probe()
        if not after.get("reachable"):
            self._delete_many(applied)
            left = self._owned(self.rules(), "larp-block", block_id)
            return {"status": "failed", "code": "CONNECTIVITY_GUARD_ROLLBACK", "ip": ip, "management_before": before,
                    "management_after": after, "rolled_back": not left,
                    "message": "Mất kết nối tới Manager sau khi chặn; đã gỡ rule vừa thêm"}
        receipt = self._receipt("applied", block_id, ip, applied, before, after)
        receipt["sessions_before"] = sessions_before
        return receipt

    def _receipt(self, outcome, block_id, ip, rules, before, after):
        chains = {r["chain"] for r in rules if r["verdict"] == "drop" and r["ip"] == ip}
        verified = set(CHAINS) <= chains
        backend = self._backend()
        table_name = f"filter {IPT_CHAINS['input']}/{IPT_CHAINS['output']}" if backend == "iptables" else f"{FAMILY} {TABLE}"
        return {
            "status": "success" if verified else "failed", "outcome": outcome, "block_id": block_id, "ip": ip,
            "backend": backend, "table": table_name,
            "rules": [{k: r[k] for k in ("chain", "handle", "comment", "packets", "bytes")} for r in rules],
            "rule_verified": verified, "chains": sorted(chains), "management_before": before, "management_after": after,
            "sessions_after": self.sessions(ip), "observed_at": time.time(),
            **({} if verified else {"code": "RULE_NOT_VERIFIED", "message": "Rule chặn không có đủ ở input và output"}),
        }

    def unblock(self, block_id: str, unblock_id: str, ip: str, verify_seconds: int = 300) -> Dict[str, Any]:
        if not BLOCK_ID.fullmatch(str(block_id)) or not BLOCK_ID.fullmatch(str(unblock_id)):
            raise CollectionError("block_id/unblock_id không hợp lệ")
        ip = self._target(ip)
        family = "ip" if ipaddress.ip_address(ip).version == 4 else "ip6"
        rules = self.rules()
        mine = self._owned(rules, "larp-block", block_id)
        self._delete_many(mine)
        after = self.rules()
        remaining = self._owned(after, "larp-block", block_id)
        others = sorted({r["comment"].split(":", 1)[1] for r in after
                         if r["ip"] == ip and r["comment"].startswith("larp-block:") and r not in remaining})
        verify = None
        # Restoration can only be observed once no LARP rule still drops this address.
        if not remaining and not others and not self._owned(after, "larp-verify", unblock_id):
            deadline = int(time.time()) + max(30, min(int(verify_seconds), VERIFY_WINDOW_MAX))
            self.ensure_table(ip)
            # Counter only (no verdict): counts packets from the client that now pass LARP's chain.
            if self._backend() == "iptables":
                tool_name = self._ipt_tool(ip)
                self.run(tool_name, "-A", IPT_CHAINS["input"], "-s", ip,
                         "-m", "comment", "--comment", f"larp-verify:{unblock_id}:{deadline}")
            else:
                self._nft(script=f'add rule {FAMILY} {TABLE} input {family} saddr {ip} counter '
                                 f'comment "larp-verify:{unblock_id}:{deadline}"\n')
            verify = {"deadline": deadline}
        return {
            "status": "success" if not remaining else "failed", "block_id": block_id, "unblock_id": unblock_id, "ip": ip,
            "backend": self._backend(),
            "outcome": "removed" if mine else "already_removed", "removed_rules": len(mine),
            "rule_absent_verified": not remaining, "other_larp_blocks": others, "verification_counter": verify,
            "listening_tcp_ports": self.listening_ports(), "observed_at": time.time(),
            **({} if not remaining else {"code": "RULE_STILL_PRESENT", "message": "Rule vẫn còn sau khi gỡ"}),
        }

    def listening_ports(self) -> List[int]:
        try:
            return sorted({c.laddr.port for c in psutil.net_connections(kind="tcp") if c.status == psutil.CONN_LISTEN})[:64]
        except (psutil.Error, OSError):
            return []

    def status(self) -> Dict[str, Any]:
        """Current LARP rules with counters; expired verification counters are removed (after reporting)."""
        rules = self.rules()
        blocks: Dict[str, Dict[str, Any]] = {}
        verifies: Dict[str, Dict[str, Any]] = {}
        now = time.time()
        expired_rules = []
        for rule in rules:
            if rule["comment"].startswith("larp-block:"):
                entry = blocks.setdefault(rule["comment"].split(":", 1)[1], {"ip": rule["ip"], "chains": [],
                                                                             "packets": 0, "bytes": 0})
                entry["chains"].append(rule["chain"])
                entry["packets"] += rule["packets"]
                entry["bytes"] += rule["bytes"]
            elif rule["comment"].startswith("larp-verify:"):
                _, unblock_id, deadline = (rule["comment"].split(":") + ["0"])[:3]
                verifies[unblock_id] = {"ip": rule["ip"], "packets": rule["packets"], "deadline": int(deadline or 0),
                                        "expired": int(deadline or 0) <= now}
                if int(deadline or 0) <= now:
                    expired_rules.append(rule)
        if expired_rules:
            self._delete_many(expired_rules)
        for entry in blocks.values():
            entry["complete"] = set(CHAINS) <= set(entry["chains"])
            entry["sessions"] = len(self.sessions(entry["ip"])) if entry["ip"] else 0
        return {"backend": self._backend(), "table_present": bool(rules) or self._table_present(), "blocks": blocks,
                "verifications": verifies, "listening_tcp_ports": self.listening_ports(), "observed_at": now}

    def _table_present(self) -> bool:
        if self._backend() == "iptables":
            try:
                self.run("iptables", "-L", IPT_CHAINS["input"], "-n")
                return True
            except CollectionError:
                return False
        try:
            return f"table {FAMILY} {TABLE}" in self._nft("list", "tables")
        except CollectionError:
            return False
