"""Cổng gác vai trò: chạy TRƯỚC Manager, quyết định máy này có được phép chạy Manager hay không.

Vì sao cần: Docker đặt ``restart: unless-stopped``, nên máy chính bật lại là tự chạy Manager. Nếu trong lúc
máy chính chết, người quản trị đã chuyển sang máy AWS, thì hai Manager sẽ cùng ghi vào hai cơ sở dữ liệu khác
nhau và dữ liệu bị tách đôi. Cổng gác này chặn điều đó:

* ``ROLE_GUARD_MODE=ask-peer`` (máy chính): hỏi PostgreSQL máy bên kia qua Tailscale. Bên kia là bản sao →
  chạy. Bên kia đang là bản chính, hoặc không hỏi được → KHÔNG chạy, báo Telegram, hỏi lại định kỳ.
* ``ROLE_GUARD_MODE=promoted-marker`` (máy AWS): chỉ chạy khi PostgreSQL máy này đã là bản chính VÀ có dấu
  "người đã chuyển máy" do ``scripts/chuyen_sang_aws.sh`` ghi. Không bao giờ tự nhận mình là chính.

Khi Manager đang chạy, cổng gác vẫn hỏi định kỳ; nếu thấy bên kia đã thành bản chính (hoặc dấu chuyển máy bị
gỡ) thì dừng Manager. Không hỏi được bên kia KHÔNG làm dừng Manager đang chạy — mất mạng vài phút không gây
gián đoạn.

``ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE`` (mặc định tắt, CHỈ có tác dụng ở chế độ ``ask-peer``): người quản trị khai báo
trước rằng máy bên kia chỉ là máy dự phòng, nên máy chính bật lại lúc không hỏi được bên kia thì tự chạy Manager, không
cần ai chạy ``scripts/standby/cho_may_chinh_chay.sh``. Cờ này chỉ đổi nhánh "không hỏi được": thấy bên kia là bản chính thì
vẫn không chạy, và Manager đang chạy vẫn bị dừng. Trước khi chạy một mình, cổng gác hỏi lại bên kia trong
``ROLE_GUARD_ALONE_CONFIRM_SECONDS`` giây (mặc định 15) để không kết luận vội lúc Tailscale chưa kịp lên sau khi bật máy.

``ROLE_GUARD_ENABLED`` mặc định tắt: khi tắt, tệp này chỉ gọi thẳng uvicorn như trước.
Chỉ dùng thư viện chuẩn và asyncpg; không import phần còn lại của ứng dụng.
"""
from __future__ import annotations

import asyncio
import json
import os
import signal
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

UVICORN_CMD = ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--ws-max-queue", "256"]
BOOT_ID_FILE = "/proc/sys/kernel/random/boot_id"

# Vai trò của một PostgreSQL: primary | standby | down (máy này) | unreachable (máy bên kia) | none (chưa khai báo)
START_CODES = {"peer_is_standby", "no_peer_configured", "human_override", "alone_by_policy", "promoted_by_human"}
# Chỉ những lý do CHẮC CHẮN mới làm dừng một Manager đang chạy. "Không hỏi được" không nằm trong số này.
FENCE_CODES = {"peer_is_primary", "not_promoted", "local_is_standby"}

MESSAGES = {
    "peer_is_standby": "Máy bên kia là bản sao — máy này là máy chính, cho Manager chạy.",
    "no_peer_configured": "Chưa khai báo máy dự phòng (PEER_TAILSCALE_IP trống) — chạy như hệ thống một máy.",
    "human_override": "Không hỏi được máy bên kia, nhưng người quản trị đã xác nhận cho máy này chạy một mình.",
    "alone_by_policy": ("Chạy một mình theo cấu hình vì không hỏi được AWS; sẽ tự dừng nếu thấy AWS là máy chính."),
    "promoted_by_human": "Người quản trị đã chuyển vai trò chính sang máy này — cho Manager chạy.",
    "peer_is_primary": ("Máy bên kia ĐANG LÀ MÁY CHÍNH. Manager ở máy này KHÔNG chạy để tránh hai máy cùng ghi. "
                        "Trả về máy chính bằng scripts/tra_ve_may_chinh.sh."),
    "peer_unreachable": ("Không hỏi được máy bên kia ai đang là chính. Manager ở máy này CHƯA chạy. Nếu chắc chắn "
                         "máy bên kia không phải máy chính: scripts/standby/cho_may_chinh_chay.sh"),
    "local_is_standby": "PostgreSQL của máy này đang là bản sao chỉ đọc — Manager không chạy trên bản sao.",
    "local_db_down": "PostgreSQL của máy này chưa nhận kết nối — đợi.",
    "not_promoted": "Máy dự phòng: chưa có người chạy scripts/chuyen_sang_aws.sh — Manager không chạy.",
    "bad_mode": "ROLE_GUARD_MODE không hợp lệ (ask-peer | promoted-marker) — Manager không chạy.",
}


@dataclass(frozen=True)
class Decision:
    start: bool
    code: str

    @property
    def message(self) -> str:
        return MESSAGES.get(self.code, self.code)


def decide(mode: str, local: str, peer: str, promoted: bool, alone_ok: bool) -> Decision:
    """Hàm thuần: từ những gì quan sát được → có cho Manager chạy không, vì sao."""
    if mode not in ("ask-peer", "promoted-marker"):
        return Decision(False, "bad_mode")
    if local == "standby":
        return Decision(False, "local_is_standby")
    if local != "primary":
        return Decision(False, "local_db_down")
    if mode == "promoted-marker":
        return Decision(True, "promoted_by_human") if promoted else Decision(False, "not_promoted")
    if peer == "standby":
        return Decision(True, "peer_is_standby")
    if peer == "primary":
        return Decision(False, "peer_is_primary")
    if peer == "none":
        return Decision(True, "no_peer_configured")
    return Decision(True, "human_override") if alone_ok else Decision(False, "peer_unreachable")


def should_fence(decision: Decision) -> bool:
    """Một Manager đang chạy chỉ bị dừng khi có bằng chứng chắc chắn, không phải khi mất liên lạc."""
    return (not decision.start) and decision.code in FENCE_CODES


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def enabled() -> bool:
    return _env("ROLE_GUARD_ENABLED").lower() in ("1", "true", "yes", "on")


def _local_dsn() -> str:
    return _env("DATABASE_URL").replace("postgresql+asyncpg://", "postgresql://", 1)


async def _in_recovery(**connect_kwargs) -> str | None:
    import asyncpg

    conn = await asyncpg.connect(timeout=6, **connect_kwargs)
    try:
        return "standby" if await conn.fetchval("select pg_is_in_recovery()") else "primary"
    finally:
        await conn.close()


async def local_role() -> str:
    try:
        return await _in_recovery(dsn=_local_dsn()) or "down"
    except Exception:  # noqa: BLE001 — mọi lỗi nối đều là "chưa hỏi được"
        return "down"


async def peer_role() -> str:
    host = _env("PEER_TAILSCALE_IP")
    if not host:
        return "none"
    try:
        return await _in_recovery(host=host, port=5432, user=_env("REPL_USER", "larp_repl"),
                                  password=_env("REPL_PASSWORD"), database="postgres") or "unreachable"
    except Exception:  # noqa: BLE001
        return "unreachable"


def role_dir() -> Path:
    return Path(_env("ROLE_DIR", "/role"))


def boot_id() -> str:
    try:
        return Path(BOOT_ID_FILE).read_text().strip()
    except OSError:
        return ""


def promoted_marker_present() -> bool:
    return (role_dir() / "promoted").is_file()


def alone_override_valid() -> bool:
    """Lời xác nhận "cho chạy một mình" chỉ có giá trị trong lần bật máy hiện tại; máy bật lại là phải hỏi lại."""
    try:
        recorded = (role_dir() / "allow_alone").read_text().split()
    except OSError:
        return False
    current = boot_id()
    return bool(current) and bool(recorded) and recorded[0] == current


def alone_policy_enabled(mode: str) -> bool:
    """Cờ "tự chạy một mình khi không hỏi được máy bên kia". Chỉ máy chính (ask-peer) mới dùng được: máy dự phòng
    (promoted-marker) không bao giờ tự nhận mình là chính, dù ai đó có lỡ đặt cờ này ở đó."""
    return mode == "ask-peer" and _env("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE").lower() in ("1", "true", "yes", "on")


def alone_confirm_seconds() -> float:
    try:
        return min(120.0, max(0.0, float(_env("ROLE_GUARD_ALONE_CONFIRM_SECONDS", "15"))))
    except ValueError:
        return 15.0


def resolve(mode: str, local: str, peer: str, promoted: bool, override: bool, policy: bool) -> Decision:
    """Ghép lời xác nhận tay và cờ cấu hình thành ``alone_ok`` rồi gọi ``decide``. Khi được chạy nhờ CỜ (không có lời xác
    nhận tay của lần bật máy này) thì trả mã riêng ``alone_by_policy`` để log, trạng thái và Telegram phân biệt được."""
    decision = decide(mode, local, peer, promoted, alone_ok=override or policy)
    if decision.code == "human_override" and not override:
        return Decision(True, "alone_by_policy")
    return decision


def write_status(state: str, decision: Decision | None, local: str, peer: str, since: float) -> None:
    payload = {
        "node": _env("LARP_NODE", "main"), "mode": _env("ROLE_GUARD_MODE", "ask-peer"), "state": state,
        "code": decision.code if decision else None, "message": decision.message if decision else None,
        "local_db": local, "peer_db": peer,
        "since": datetime.fromtimestamp(since, timezone.utc).isoformat(timespec="seconds"),
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    try:
        directory = role_dir()
        directory.mkdir(parents=True, exist_ok=True)
        try:
            directory.chmod(0o1777)   # để người dùng trên máy chủ (không phải root) ghi được dấu xác nhận
        except OSError:
            pass
        name = _env("ROLE_STATUS_NAME", "status.json")   # chia tải: mỗi container một tệp, không ghi đè nhau
        tmp = directory / (name + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        tmp.chmod(0o644)
        tmp.replace(directory / name)
    except OSError:
        pass


def log(text: str) -> None:
    print(f"[role-guard] {text}", flush=True)


def first_to_notify(text: str, window: float = 300.0) -> bool:
    """Nhiều container cùng chạy cổng gác trên một máy (chia tải): chỉ container ĐẦU TIÊN báo một nội dung trong
    ``window`` giây được gửi; các container còn lại thấy dấu trong thư mục vai trò dùng chung và im lặng."""
    import fcntl
    import hashlib

    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    try:
        directory = role_dir()
        directory.mkdir(parents=True, exist_ok=True)
        with open(directory / "notify.lock", "a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            record = directory / "last_notify.json"
            try:
                last = json.loads(record.read_text())
            except (OSError, ValueError):
                last = {}
            if last.get("digest") == digest and time.time() - float(last.get("at") or 0) < window:
                return False
            record.write_text(json.dumps({"digest": digest, "at": time.time()}))
            return True
    except OSError:
        return True     # không ghi được dấu: thà báo trùng còn hơn không báo


def notify(text: str) -> None:
    """Báo người quản trị qua Telegram. Không bao giờ ghi token ra log, kể cả khi lỗi."""
    token, chat = _env("TELEGRAM_BOT_TOKEN"), _env("TELEGRAM_ADMIN_CHAT_ID")
    if not token or not chat:
        return
    if _env("ROLE_GUARD_NOTIFY_ONCE").lower() in ("1", "true", "yes", "on") and not first_to_notify(text):
        log("tin Telegram này đã được một container khác trên máy gửi — không gửi lại")
        return
    node = "máy AWS (dự phòng)" if _env("LARP_NODE") == "aws" else "máy chính"
    body = urllib.parse.urlencode({"chat_id": chat, "text": f"[LARP · {node}] {text}"}).encode()
    try:
        urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", data=body, timeout=8).close()
        log("đã gửi một tin Telegram cho người quản trị")
    except Exception as exc:  # noqa: BLE001
        log(f"không gửi được Telegram ({type(exc).__name__})")


async def confirm_unreachable(wait: float, step: float = 5.0) -> str:
    """Hỏi lại máy bên kia cho tới khi có câu trả lời chắc chắn hoặc hết ``wait`` giây. Dùng TRƯỚC khi tự chạy một mình:
    lúc máy vừa bật, Tailscale có thể chưa lên và lần hỏi đầu hỏng không có nghĩa là máy bên kia đã tắt."""
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        await asyncio.sleep(min(step, max(0.0, deadline - time.monotonic())))
        peer = await peer_role()
        if peer != "unreachable":
            return peer
    return "unreachable"


async def observe(before_start: bool = False) -> tuple[Decision, str, str]:
    mode = _env("ROLE_GUARD_MODE", "ask-peer")
    local = await local_role()
    peer = "none" if mode == "promoted-marker" else await peer_role()
    override, policy = alone_override_valid(), alone_policy_enabled(mode)
    if before_start and policy and not override and local == "primary" and peer == "unreachable":
        peer = await confirm_unreachable(alone_confirm_seconds())
    decision = resolve(mode, local, peer, promoted_marker_present(), override, policy)
    return decision, local, peer


async def hold_until_allowed(interval: float) -> Decision:
    last_code, since = None, time.time()
    while True:
        decision, local, peer = await observe(before_start=True)
        if decision.start:
            return decision
        if decision.code != last_code:
            last_code, since = decision.code, time.time()
            log(f"GIỮ LẠI ({decision.code}): {decision.message}")
            if decision.code != "local_db_down":
                await asyncio.to_thread(notify, decision.message)
        write_status("holding", decision, local, peer, since)
        await asyncio.sleep(interval)


async def run_and_watch(interval: float) -> int:
    """Chạy uvicorn như tiến trình con và tiếp tục hỏi định kỳ. Trả về mã thoát của uvicorn."""
    loop = asyncio.get_running_loop()
    stopping = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stopping.set)

    while not stopping.is_set():
        hold = asyncio.ensure_future(hold_until_allowed(interval))
        stop = asyncio.ensure_future(stopping.wait())
        await asyncio.wait({hold, stop}, return_when=asyncio.FIRST_COMPLETED)
        if stopping.is_set():
            hold.cancel()
            return 0
        stop.cancel()
        decision = hold.result()
        log(f"CHO CHẠY ({decision.code}): {decision.message}")
        if decision.code == "alone_by_policy":      # người quản trị phải luôn biết hệ thống đang chạy một mình
            await asyncio.to_thread(notify, decision.message)
        started = time.time()
        child = subprocess.Popen(UVICORN_CMD)
        write_status("running", decision, "primary", "-", started)
        fenced = False
        while child.poll() is None:
            try:
                await asyncio.wait_for(stopping.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass
            if stopping.is_set():
                break
            now, local, peer = await observe()
            if should_fence(now):
                log(f"DỪNG MANAGER ({now.code}): {now.message}")
                await asyncio.to_thread(notify, "Dừng Manager đang chạy. " + now.message)
                fenced = True
                break
            write_status("running", now if now.start else decision, local, peer, started)
        if child.poll() is None:
            child.terminate()
            try:
                await asyncio.to_thread(child.wait, 25)
            except subprocess.TimeoutExpired:
                child.kill()
                await asyncio.to_thread(child.wait)
        if stopping.is_set():
            return 0                         # container được yêu cầu dừng
        if not fenced:
            return child.returncode or 1     # uvicorn tự thoát → thoát theo, để Docker khởi động lại như trước
    return 0


def main() -> None:
    if not enabled():
        os.execvp(UVICORN_CMD[0], UVICORN_CMD)
    try:
        interval = max(5.0, float(_env("ROLE_GUARD_INTERVAL_SECONDS", "30")))
    except ValueError:
        interval = 30.0
    log(f"bật — chế độ {_env('ROLE_GUARD_MODE', 'ask-peer')}, hỏi lại mỗi {interval:.0f} giây")
    sys.exit(asyncio.run(run_and_watch(interval)))


if __name__ == "__main__":
    main()
