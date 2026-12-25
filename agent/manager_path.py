"""Hai đường từ Agent tới Manager, và cách chọn giữa chúng.

* Đường công khai  — ``MANAGER_URL`` (mặc định ``wss://edr.alwayready.id.vn/ws/agent``): ra Internet, qua Cloudflare.
* Đường nội bộ     — ``LAN_MANAGER_URL`` (ví dụ ``wss://192.168.0.1/ws/agent``): thẳng tới Nginx của máy chủ trong LAN.
  Bắt buộc ``wss://`` và bắt buộc kiểm tra chứng chỉ bằng chứng chỉ gốc nội bộ ở ``LARP_LAN_CA_FILE``. Ở đây KHÔNG
  có tùy chọn nào tắt kiểm tra chứng chỉ.

Không đặt ``LAN_MANAGER_URL`` thì chỉ có đường công khai và Agent chạy đúng như trước khi có mô-đun này.

Khi có ``LAN_MANAGER_URL``:
  1. Mỗi lần nối, thử đường nội bộ trước, hạn ``LAN_OPEN_TIMEOUT`` giây cho cả bắt tay TLS lẫn nâng cấp WebSocket.
     Cổng mở mà Manager không trả lời (Nginx trả 502/503) cũng là thất bại.
  2. Thất bại thì nối đường công khai ngay trong lượt đó.
  3. Đang ở đường công khai: cứ ``PROBE_INTERVAL`` giây hỏi ``/health`` qua đường nội bộ một lần; đạt
     ``PROBE_SUCCESSES`` lần liên tiếp thì chuyển về (agent.py chọn lúc không có lệnh nào đang chờ biên nhận).
  4. Mỗi lần đổi đường và mỗi lý do không dùng được đường nội bộ ghi đúng một dòng log.

Các chỗ phải bảo vệ đường về Manager (chặn IP, cô lập máy, bảo vệ SYN, tự hoàn tác tường lửa) dùng
``manager_urls()`` / ``resolved_endpoints()`` để luôn tính CẢ HAI đường, bất kể Agent đang đi đường nào.
"""
import http.client
import ipaddress
import os
import socket
import ssl
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

DEFAULT_PUBLIC_URL = "wss://edr.alwayready.id.vn/ws/agent"
LAN_OPEN_TIMEOUT = 3.0      # giây: bắt tay TLS + nâng cấp WebSocket qua đường nội bộ
PROBE_INTERVAL = 60.0       # giây giữa hai lần thử đường nội bộ khi đang ở đường công khai
PROBE_SUCCESSES = 2         # số lần thử đạt liên tiếp trước khi chuyển về đường nội bộ

LAN, PUBLIC = "lan", "public"
NAMES = {LAN: "nội bộ (LAN)", PUBLIC: "công khai (Cloudflare)", None: "chưa nối"}


class LanUnavailable(Exception):
    """Đường nội bộ không được phép dùng lúc này; ``str(error)`` là lý do ghi vào log."""


# ── cấu hình ────────────────────────────────────────────────────────────────────────────
def public_url() -> str:
    return (os.getenv("MANAGER_URL") or "").strip() or DEFAULT_PUBLIC_URL


def lan_url() -> str:
    return (os.getenv("LAN_MANAGER_URL") or "").strip()


def lan_ca_file() -> str:
    return (os.getenv("LARP_LAN_CA_FILE") or "").strip()


def with_agent_id(url: str, agent_id: str) -> str:
    parts = urlsplit(url)
    query = [(key, value) for key, value in parse_qsl(parts.query) if key != "agent_id"]
    return urlunsplit(parts._replace(query=urlencode([*query, ("agent_id", agent_id)])))


def endpoint(url: str):
    """(host, port) của một URL Manager; ValueError nếu URL không có tên máy."""
    parts = urlsplit(url)
    if not parts.hostname:
        raise ValueError("Manager URL has no host")
    return parts.hostname, parts.port or (443 if parts.scheme in ("wss", "https") else 80)


# ── bảo vệ đường về Manager: luôn tính cả hai đường ──────────────────────────────────────
def manager_urls(primary=None):
    """Mọi URL Manager đã cấu hình: đường chính (``primary`` hoặc ``MANAGER_URL``) rồi tới ``LAN_MANAGER_URL``."""
    urls = []
    for url in (os.getenv("MANAGER_URL", "") if primary is None else primary, lan_url()):
        url = (url or "").strip()
        if url and url not in urls:
            urls.append(url)
    return urls


def manager_endpoints(primary=None):
    """[(host, port, path)] của mọi đường tới Manager; ``path`` là "lan" hoặc "public". URL hỏng bị bỏ qua."""
    out, lan = [], lan_url()
    for url in manager_urls(primary):
        try:
            host, port = endpoint(url)
        except ValueError:
            continue
        item = (host, port, LAN if url == lan else PUBLIC)
        if item[:2] not in [known[:2] for known in out]:
            out.append(item)
    return out


def resolved_endpoints(primary=None, resolver=None):
    """[(địa chỉ IP, port, path)] sau khi phân giải tên của MỌI đường. Một đường không phân giải được (mất Internet
    thì tên miền công khai không ra địa chỉ) không làm mất đường kia."""
    out, resolver = [], resolver or socket.getaddrinfo
    for host, port, path in manager_endpoints(primary):
        try:
            infos = resolver(host, port, type=socket.SOCK_STREAM)
        except OSError:
            continue
        for info in infos:
            try:
                address = ipaddress.ip_address(str(info[4][0]).split("%")[0])
            except ValueError:
                continue
            if (address, port) not in [(known[0], known[1]) for known in out]:
                out.append((address, port, path))
    return out


# ── đường nội bộ: TLS có kiểm tra chứng chỉ ─────────────────────────────────────────────
def lan_ssl_context() -> ssl.SSLContext:
    """Ngữ cảnh TLS cho đường nội bộ: chỉ tin đúng chứng chỉ gốc ở ``LARP_LAN_CA_FILE``, có kiểm tên/địa chỉ.
    Ném ``LanUnavailable`` kèm lý do khi cấu hình không cho phép dùng đường nội bộ."""
    url = lan_url()
    if not url:
        raise LanUnavailable("chưa khai báo LAN_MANAGER_URL")
    parts = urlsplit(url)
    if parts.scheme != "wss" or not parts.hostname:
        raise LanUnavailable(f"LAN_MANAGER_URL phải có dạng wss://máy-chủ/ws/agent (đang là '{parts.scheme or '?'}://')")
    ca_file = lan_ca_file()
    if not ca_file:
        raise LanUnavailable("chưa khai báo LARP_LAN_CA_FILE (tệp chứng chỉ gốc nội bộ)")
    if not os.path.isfile(ca_file):
        raise LanUnavailable(f"thiếu tệp chứng chỉ gốc {ca_file}")
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)      # check_hostname=True, verify_mode=CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=ca_file)
    except (ssl.SSLError, OSError, ValueError) as error:
        raise LanUnavailable(f"không đọc được chứng chỉ gốc {ca_file}: {error}") from error
    return context


def describe_failure(error: BaseException) -> str:
    """Một câu nói đúng vì sao đường nội bộ không dùng được (dùng cho log)."""
    for item in (error, getattr(error, "__cause__", None), getattr(error, "__context__", None)):
        if isinstance(item, LanUnavailable):
            return str(item)
        if isinstance(item, ssl.SSLCertVerificationError):
            return "chứng chỉ máy chủ không qua kiểm tra: " + (getattr(item, "verify_message", "") or str(item))
    if isinstance(error, ssl.SSLError):
        return f"lỗi TLS: {getattr(error, 'reason', None) or error}"
    if isinstance(error, TimeoutError):      # asyncio.TimeoutError là TimeoutError từ Python 3.11
        return f"quá {LAN_OPEN_TIMEOUT:g} giây chưa xong bắt tay TLS và nâng cấp WebSocket"
    response = getattr(error, "response", None)
    status = getattr(response, "status_code", None) or getattr(error, "status_code", None)
    if status:
        return f"cổng nội bộ mở nhưng Manager không trả lời (HTTP {status})"
    if isinstance(error, ConnectionRefusedError):
        return "cổng nội bộ từ chối kết nối"
    if isinstance(error, OSError):
        return f"không nối được cổng nội bộ: {error.strerror or error}"
    return f"{type(error).__name__}: {error}"


def probe_lan(timeout: float = LAN_OPEN_TIMEOUT) -> None:
    """Hỏi ``/health`` qua đường nội bộ (TLS có kiểm tra chứng chỉ). Không ném gì = Manager trả lời qua đường đó.
    Không mở WebSocket của Agent: một kết nối Agent thứ hai sẽ đá kết nối đang dùng."""
    context = lan_ssl_context()
    host, port = endpoint(lan_url())
    connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    try:
        connection.request("GET", "/health", headers={"Connection": "close", "User-Agent": "larp-agent-path-probe"})
        response = connection.getresponse()
        response.read()
        if response.status != 200:
            raise LanUnavailable(f"cổng nội bộ mở nhưng Manager không trả lời (/health trả HTTP {response.status})")
    finally:
        connection.close()


# ── trạng thái chọn đường ───────────────────────────────────────────────────────────────
class PathSelector:
    """Nhớ Agent đang đi đường nào và ghi log mỗi lần đổi. Không tự mở kết nối: agent.py làm việc đó."""

    def __init__(self, agent_id: str = "", log=None):
        self.agent_id = agent_id
        self.log = log or (lambda text: print(text, flush=True))
        self.current = None           # "lan" | "public" | None (chưa nối lần nào)
        self.lan_reason = None        # lý do gần nhất khiến đường nội bộ không dùng được (đã ghi log)
        self.probe_ok = 0             # số lần thử đường nội bộ đạt liên tiếp
        self.switch_reason = None     # đặt khi agent.py chủ động đóng kết nối để chuyển về đường nội bộ
        self._skip_backoff = False    # lượt nối ngay sau một lần chủ động chuyển đường không chờ chu kỳ lùi

    @property
    def enabled(self) -> bool:
        return bool(lan_url())

    def candidates(self):
        """Thứ tự thử trong một lượt nối: nội bộ trước (nếu có cấu hình), rồi công khai."""
        return ([(LAN, lan_url())] if self.enabled else []) + [(PUBLIC, public_url())]

    def _say(self, text: str) -> None:
        self.log(f"[{self.agent_id}] [PATH] {text}")

    def lan_failed(self, reason: str) -> None:
        """Một lượt nối đường nội bộ thất bại. Cùng một lý do chỉ ghi một dòng cho tới khi lý do đổi."""
        self.probe_ok = 0
        if reason != self.lan_reason:
            self.lan_reason = reason
            self._say(f"không dùng đường nội bộ: {reason} — dùng đường công khai")

    def connected(self, path: str) -> None:
        """Đã nối xong qua ``path``. Ghi một dòng nếu đường đổi: đường cũ, đường mới, lý do."""
        if path == LAN:
            reason = self.switch_reason or ("đường nội bộ dùng được trở lại" if self.current == PUBLIC
                                            else "đường nội bộ được ưu tiên và đang trả lời")
            self.lan_reason = None
        else:
            reason = self.lan_reason or "không cấu hình đường nội bộ"
        if path != self.current and (self.enabled or self.current is not None):
            self._say(f"đổi đường: {NAMES[self.current]} → {NAMES[path]} (lý do: {reason})")
        self.current, self.probe_ok, self.switch_reason = path, 0, None

    def probe_result(self, ok: bool, reason: str = "") -> bool:
        """Kết quả một lần thử định kỳ khi đang ở đường công khai. Trả True khi đã đủ số lần đạt liên tiếp."""
        if not ok:
            self.lan_failed(reason)
            return False
        self.probe_ok += 1
        return self.probe_ok >= PROBE_SUCCESSES

    def request_switch(self) -> None:
        self.switch_reason = f"đường nội bộ trả lời {PROBE_SUCCESSES} lần thử liên tiếp"
        self._skip_backoff = True

    def take_switch(self) -> bool:
        """True đúng một lần sau ``request_switch``: lượt nối kế tiếp không chờ chu kỳ lùi."""
        skip, self._skip_backoff = self._skip_backoff, False
        return skip
