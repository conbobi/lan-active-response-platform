"""syn_protect: giảm nhẹ SYN flood theo TỪNG IP nguồn, dùng table/chain RIÊNG.

Nguyên tắc (đã chốt):
- Tách HẲN khỏi block_ip: syn_protect dùng table `larp_synprotect` (nft) / chain
  `LARP_SYNPROT_IN` (iptables), nên gỡ syn_protect KHÔNG đụng tới table block_ip
  (`larp_blocklist`). Hai tính năng không trộn rule vào nhau.
- Bật net.ipv4.tcp_syncookies, LƯU giá trị cũ để trả lại khi gỡ.
- Luôn cho IP của Manager đi trước (accept/RETURN ở đầu chain).
- Giới hạn SYN theo từng IP nguồn (không giới hạn tốc độ chung, không SYNPROXY).
- Tự gỡ sau TTL (mặc định 10 phút). Trạng thái lưu ra đĩa để lần chạy sau (kể cả
  sau khi Agent khởi động lại) vẫn dọn được chain và trả lại tcp_syncookies.
- Dùng CÙNG backend tường lửa mà block_ip chọn trên máy đó (nftables, fallback
  iptables cho nhân cũ như Ubuntu 14.04 / kernel 3.13).

Chế độ chạy khô (dry_run=True): KHÔNG đổi tường lửa hay sysctl của máy; chỉ ghi
lại đúng các lệnh sẽ chạy vào `planned` (vẫn ghi file trạng thái của riêng mình
để mô phỏng khôi phục sau khởi động lại).
"""

import ipaddress
import json
import os
import re
import time

from network_sources import CollectionError, run, tool

FAMILY = "inet"
TABLE = "larp_synprotect"
NFT_CHAIN = "input"
IPT_CHAIN = "LARP_SYNPROT_IN"
# Ưu tiên sau larp_blocklist (-160) nhưng trước các chain filter của UFW/iptables-nft.
PRIORITY = -150
SYNCOOKIES_PATH = "/proc/sys/net/ipv4/tcp_syncookies"
DEFAULT_SYN_LIMIT = 20   # SYN/giây cho mỗi IP nguồn trước khi drop
DEFAULT_BURST = 40
DEFAULT_TTL_SECONDS = 600
PROTECT_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
COMMENT_PREFIX = "larp-synprot"


def compute_adaptive_syn_limit(baseline_rate=None, floor=10, ceiling=200):
    """Giới hạn SYN/giây cho mỗi nguồn: nới theo nền quan sát được, kẹp trong [floor, ceiling]."""
    if baseline_rate is None:
        return DEFAULT_SYN_LIMIT
    try:
        limit = int(float(baseline_rate) * 1.5) + 5
    except (TypeError, ValueError):
        return DEFAULT_SYN_LIMIT
    return max(floor, min(ceiling, limit))


def _default_state_path():
    return os.getenv("LARP_SYNPROTECT_STATE", "/var/lib/larp-agent/syn_protect.json")


def _as_list(value):
    """Một địa chỉ Manager (chuỗi) hoặc nhiều địa chỉ (list) → list; rỗng/None → []."""
    if not value:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _ip_family(ip):
    return "ip" if ipaddress.ip_address(ip).version == 4 else "ip6"


class SynProtect:
    def __init__(self, runner=run, state_path=None, dry_run=False, backend=None,
                 syncookies_reader=None, now=time.time):
        self.run = runner
        self.dry_run = bool(dry_run)
        self._state_path = state_path or _default_state_path()
        self._resolved_backend = backend
        self._now = now
        self._syncookies_reader = syncookies_reader
        self.planned = []  # các lệnh sẽ chạy (chế độ dry-run)

    # ── backend ──────────────────────────────────────────────────────────────
    def _backend(self):
        if self._resolved_backend is not None:
            return self._resolved_backend
        if tool("nft"):
            self._resolved_backend = "nftables"
        elif tool("iptables"):
            self._resolved_backend = "iptables"
        else:
            raise CollectionError("nft/iptables: utility unavailable")
        return self._resolved_backend

    # ── thực thi (tôn trọng dry-run) ─────────────────────────────────────────
    def _cmd(self, *args, check=True):
        self.planned.append(" ".join(str(a) for a in args))
        if self.dry_run:
            return ""
        try:
            return self.run(*args)
        except (CollectionError, OSError) as error:
            if check:
                raise
            return str(error)

    def _nft_script(self, lines):
        script = "\n".join(lines) + "\n"
        self.planned.append("nft -f - <<'EOF'\n" + script + "EOF")
        if self.dry_run:
            return ""
        return self.run("nft", "-f", "-", input_data=script.encode())

    # ── sysctl tcp_syncookies ────────────────────────────────────────────────
    def _read_syncookies(self):
        if self._syncookies_reader is not None:
            return str(self._syncookies_reader()).strip()
        try:
            with open(SYNCOOKIES_PATH, "r", encoding="utf-8") as handle:
                return handle.read().strip()
        except OSError:
            return ""

    def _set_syncookies(self, value):
        self.planned.append("write %s = %s" % (SYNCOOKIES_PATH, value))
        if self.dry_run:
            return
        try:
            with open(SYNCOOKIES_PATH, "w", encoding="utf-8") as handle:
                handle.write(str(value))
        except OSError as error:
            raise CollectionError("Không ghi được tcp_syncookies: %s" % error)

    # ── trạng thái trên đĩa ──────────────────────────────────────────────────
    def _read_state(self):
        try:
            with open(self._state_path, "r", encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return {}

    def _write_state(self, state):
        directory = os.path.dirname(self._state_path)
        if directory and not os.path.isdir(directory):
            try:
                os.makedirs(directory, exist_ok=True)
            except OSError:
                pass
        with open(self._state_path, "w", encoding="utf-8") as handle:
            json.dump(state, handle)

    def _clear_state(self):
        try:
            os.unlink(self._state_path)
        except OSError:
            pass

    # ── bật bảo vệ ───────────────────────────────────────────────────────────
    def enable(self, protect_id, manager_ip, sources=None, syn_limit=None, burst=None,
               ttl_seconds=DEFAULT_TTL_SECONDS, port=None, manager_ips=None):
        """Bật giới hạn SYN theo TỪNG IP nguồn.

        - Có `sources`: chỉ giới hạn đúng các IP đó (chế độ "sources").
        - Không có `sources`: giới hạn MỖI IP nguồn một cách tự động (hashlimit srcip
          / nft meter), tùy chọn chỉ trên `port` — chế độ "per_source", dùng khi không
          biết IP tấn công (ví dụ SYN flood giả IP). Quản trị viên không phải nhập gì.
        """
        if not protect_id or not PROTECT_ID.fullmatch(str(protect_id)):
            raise CollectionError("protect_id không hợp lệ")
        clean_sources = []
        for src in sources or []:
            try:
                clean_sources.append(str(ipaddress.ip_address(str(src))))
            except ValueError:
                continue  # bỏ qua IP rác, không làm hỏng lệnh
        mode = "sources" if clean_sources else "per_source"
        try:
            port = int(port) if port not in (None, "", 0, "0") else None
        except (TypeError, ValueError):
            port = None
        limit = int(syn_limit) if syn_limit else compute_adaptive_syn_limit()
        burst = int(burst) if burst else DEFAULT_BURST
        ttl = int(ttl_seconds or DEFAULT_TTL_SECONDS)

        state = self._read_state()
        # Idempotent: cùng protect_id đang bật thì không thêm rule lần hai.
        if state.get("active") and state.get("protect_id") == str(protect_id):
            return {"status": "already_applied", "protect_id": str(protect_id),
                    "backend": state.get("backend"), "sources": state.get("sources", []),
                    "expires_at": state.get("expires_at"), "planned": list(self.planned)}

        backend = self._backend()
        prev_syncookies = state.get("prev_syncookies")
        if not state.get("active"):
            prev_syncookies = self._read_syncookies()  # chỉ lưu mốc cũ ở lần bật đầu
        self._set_syncookies(1)

        valid_manager = None
        if manager_ip:
            try:
                valid_manager = str(ipaddress.ip_address(str(manager_ip)))
            except ValueError:
                valid_manager = None
        # Mọi địa chỉ Manager được miễn giới hạn: địa chỉ lệnh gửi kèm + địa chỉ của CẢ HAI đường (công khai và nội bộ).
        valid_managers = [valid_manager] if valid_manager else []
        for extra in manager_ips or []:
            try:
                extra = str(ipaddress.ip_address(str(extra)))
            except ValueError:
                continue
            if extra not in valid_managers:
                valid_managers.append(extra)

        if backend == "iptables":
            self._apply_iptables(protect_id, valid_managers, clean_sources, limit, burst, port, mode)
        else:
            self._apply_nftables(protect_id, valid_managers, clean_sources, limit, burst, port, mode)

        now = self._now()
        new_state = {
            "active": True, "protect_id": str(protect_id), "backend": backend, "mode": mode,
            "manager_ip": valid_manager, "manager_ips": valid_managers, "sources": clean_sources, "port": port,
            "limit": limit, "burst": burst,
            "prev_syncookies": prev_syncookies, "applied_at": now, "expires_at": now + ttl,
            "ttl_seconds": ttl, "dry_run": self.dry_run,
        }
        self._write_state(new_state)
        return {"status": "dry_run" if self.dry_run else "applied", "protect_id": str(protect_id),
                "backend": backend, "mode": mode, "manager_ip": valid_manager, "manager_ips": valid_managers,
                "sources": clean_sources, "port": port, "limit": limit, "burst": burst, "prev_syncookies": prev_syncookies,
                "expires_at": new_state["expires_at"], "planned": list(self.planned)}

    def _apply_nftables(self, protect_id, manager_ip, sources, limit, burst, port=None, mode="sources"):
        comment = "%s:%s" % (COMMENT_PREFIX, protect_id)
        dport = ("tcp dport %d " % port) if port else ""
        lines = [
            "add table %s %s" % (FAMILY, TABLE),
            "add chain %s %s %s { type filter hook %s priority %d; policy accept; }" % (
                FAMILY, TABLE, NFT_CHAIN, NFT_CHAIN, PRIORITY),
        ]
        if mode == "sources":
            for src in sources:
                fam = _ip_family(src)
                lines.append(
                    'add rule %s %s %s %s saddr %s %stcp flags & (fin|syn|rst|ack) == syn '
                    'limit rate over %d/second burst %d packets drop comment "%s"' % (
                        FAMILY, TABLE, NFT_CHAIN, fam, src, dport, limit, burst, comment))
        else:
            # Giới hạn MỖI IP nguồn (IPv4) bằng meter động — không cần liệt kê IP.
            lines.append(
                'add rule %s %s %s %stcp flags & (fin|syn|rst|ack) == syn '
                'meter larp_syn_meter { ip saddr limit rate over %d/second burst %d packets } '
                'drop comment "%s"' % (FAMILY, TABLE, NFT_CHAIN, dport, limit, burst, comment))
        # Manager đi TRƯỚC: insert (chèn đầu) sau cùng để nằm trên các rule drop.
        for address in _as_list(manager_ip):
            fam = _ip_family(address)
            lines.append('insert rule %s %s %s %s saddr %s accept comment "%s:manager"' % (
                FAMILY, TABLE, NFT_CHAIN, fam, address, comment))
        self._nft_script(lines)

    def _apply_iptables(self, protect_id, manager_ip, sources, limit, burst, port=None, mode="sources"):
        comment = "%s:%s" % (COMMENT_PREFIX, protect_id)
        dport = ["--dport", str(port)] if port else []
        for toolname in ("iptables", "ip6tables"):
            self._cmd(toolname, "-N", IPT_CHAIN, check=False)  # tạo chain (bỏ qua nếu đã có)
            self._cmd(toolname, "-C", "INPUT", "-j", IPT_CHAIN, check=False)
            self._cmd(toolname, "-I", "INPUT", "1", "-j", IPT_CHAIN, check=False)
        if mode == "sources":
            for src in sources:
                toolname = "iptables" if ipaddress.ip_address(src).version == 4 else "ip6tables"
                self._cmd(toolname, "-A", IPT_CHAIN, "-s", src, "-p", "tcp", *dport, "--syn",
                          "-m", "hashlimit", "--hashlimit-above", "%d/sec" % limit,
                          "--hashlimit-burst", str(burst), "--hashlimit-mode", "srcip",
                          "--hashlimit-name", "synprot", "--hashlimit-htable-expire", "60000",
                          "-m", "comment", "--comment", comment, "-j", "DROP")
        else:
            # Giới hạn MỖI IP nguồn (srcip) — áp cho mọi nguồn, không liệt kê.
            self._cmd("iptables", "-A", IPT_CHAIN, "-p", "tcp", *dport, "--syn",
                      "-m", "hashlimit", "--hashlimit-above", "%d/sec" % limit,
                      "--hashlimit-burst", str(burst), "--hashlimit-mode", "srcip",
                      "--hashlimit-name", "synprot", "--hashlimit-htable-expire", "60000",
                      "-m", "comment", "--comment", comment, "-j", "DROP")
        for address in _as_list(manager_ip):
            toolname = "iptables" if ipaddress.ip_address(address).version == 4 else "ip6tables"
            self._cmd(toolname, "-I", IPT_CHAIN, "1", "-s", address,
                      "-m", "comment", "--comment", "%s:manager" % comment, "-j", "RETURN")

    # ── gỡ bảo vệ (chỉ đụng table/chain của riêng syn_protect) ───────────────
    def disable(self, protect_id=None):
        state = self._read_state()
        backend = state.get("backend") or self._backend()
        restored = state.get("prev_syncookies")

        if backend == "iptables":
            for toolname in ("iptables", "ip6tables"):
                # Gỡ jump khỏi INPUT (có thể lặp), rồi flush + xóa chain CỦA MÌNH.
                self._cmd(toolname, "-D", "INPUT", "-j", IPT_CHAIN, check=False)
                self._cmd(toolname, "-F", IPT_CHAIN, check=False)
                self._cmd(toolname, "-X", IPT_CHAIN, check=False)
        else:
            # Xóa đúng table larp_synprotect — KHÔNG đụng larp_blocklist của block_ip.
            self._nft_script(["delete table %s %s" % (FAMILY, TABLE)])

        if restored not in (None, ""):
            self._set_syncookies(restored)

        self._clear_state()
        return {"status": "dry_run" if self.dry_run else "removed",
                "protect_id": state.get("protect_id"), "backend": backend,
                "restored_syncookies": restored, "planned": list(self.planned)}

    # ── trạng thái ───────────────────────────────────────────────────────────
    def status(self):
        state = self._read_state()
        if not state.get("active"):
            return {"active": False}
        remaining = None
        if state.get("expires_at"):
            remaining = max(0, int(state["expires_at"] - self._now()))
        return {"active": True, "protect_id": state.get("protect_id"), "backend": state.get("backend"),
                "sources": state.get("sources", []), "manager_ip": state.get("manager_ip"),
                "limit": state.get("limit"), "remaining_seconds": remaining,
                "prev_syncookies": state.get("prev_syncookies")}


def recover(state_path=None, runner=run, dry_run=False, now=time.time):
    """Gọi lúc Agent khởi động: nếu còn trạng thái syn_protect thì dọn khi đã hết hạn.

    Trả về dict mô tả việc đã làm. Lỗi được ném ra để bên gọi tự bắt và chỉ ghi log.
    """
    sp = SynProtect(runner=runner, state_path=state_path, dry_run=dry_run, now=now)
    state = sp._read_state()
    if not state.get("active"):
        return {"action": "noop", "reason": "no_active_state"}
    expires_at = state.get("expires_at") or 0
    if now() >= expires_at:
        result = sp.disable()
        result["action"] = "removed_expired"
        return result
    return {"action": "still_active", "protect_id": state.get("protect_id"),
            "remaining_seconds": max(0, int(expires_at - now()))}
