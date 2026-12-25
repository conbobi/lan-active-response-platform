"""Tin thời gian thực giữa các Manager qua LISTEN/NOTIFY của PostgreSQL (cờ ``LARP_CLUSTER_EVENTS``, mặc định TẮT).

Vì sao: ``/ws/dashboard`` và các luồng SSE (tiến trình phân tích, tiến trình soạn luật) chỉ tới trình duyệt đang nối
ĐÚNG Manager phát ra tin. Khi hai Manager chạy sau Nginx, một nửa số trình duyệt không nhận được tin của Manager kia.

Kênh này CHỈ chở mã: loại tin, mã Agent, mã lượt chạy, mã job, tên bộ đệm. Không bao giờ chở nội dung sự cố, địa chỉ
IP hay câu trả lời của mô hình — Manager nhận tin tự đọc phần còn lại từ cơ sở dữ liệu của chính nó.

Loại tin (``k``):
    d  tin dashboard: {t: loại, a: agent_id, s: stream, v: version} → phát lại cho trình duyệt nối ở Manager này
    r  lượt chạy AI có sự kiện mới: {id: run_id} → đọc sự kiện mới từ cơ sở dữ liệu, đẩy cho người đang xem luồng
    j  job soạn luật có thay đổi: {id: job_id} → đọc lại job, đẩy ảnh chụp mới cho người đang xem luồng
    i  bộ đệm cần xóa: {n: tên} → xóa bộ đệm cùng tên ở Manager này
    c  hủy một lời gọi mô hình: {id: run_id} → hủy nếu lời gọi đang chạy ở Manager này
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Any, Dict, Optional

from app.services.core import presence

logger = logging.getLogger("larp.cluster_events")

CHANNEL = "larp_events"
FLUSH_SECONDS = 0.15
MAX_PAYLOAD = 7000                 # giới hạn của NOTIFY là 8000 byte
_TRUE = {"1", "true", "yes", "on"}

_outbox: Dict[str, Dict[str, Any]] = {}      # khóa gộp → tin mới nhất (nhiều tin giống nhau trong 150 ms chỉ gửi một)
_wake: Optional[asyncio.Event] = None
_tasks: list = []
_relayed_seq: Dict[str, int] = {}            # run_id → sequence lớn nhất đã đẩy cho người xem ở Manager này
stats = {"sent": 0, "received": 0, "dropped": 0}
_applying_remote = False


def enabled() -> bool:
    return (os.environ.get("LARP_CLUSTER_EVENTS") or "").strip().lower() in _TRUE


# ── phía gửi ──────────────────────────────────────────────────────────────────────────────────────────────────────
def _queue(key: str, message: Dict[str, Any]) -> None:
    if not enabled() or _wake is None:
        return
    _outbox[key] = message
    _wake.set()


def dashboard(message: Dict[str, Any]) -> None:
    """Một tin vừa được phát cho trình duyệt nối ở Manager này: báo MÃ của nó cho các Manager khác."""
    if not isinstance(message, dict):
        return
    kind = message.get("type") or message.get("event")
    if not kind or kind == "heartbeat":      # tin heartbeat không có trang nào dùng để làm mới
        return
    codes = {"k": "d", "t": str(kind)[:48]}
    for short, name in (("a", "agent_id"), ("s", "stream"), ("v", "version")):
        value = message.get(name)
        if isinstance(value, (str, int, float)) and len(str(value)) <= 80:
            codes[short] = value
    _queue(f"d:{codes['t']}:{codes.get('a')}:{codes.get('s')}", codes)


def run_event(run_id: str) -> None:
    _queue(f"r:{run_id}", {"k": "r", "id": str(run_id)[:64]})


def job_event(job_id: str) -> None:
    _queue(f"j:{job_id}", {"k": "j", "id": str(job_id)[:64]})


def invalidate(name: str) -> None:
    if _applying_remote:      # đang xóa bộ đệm THEO tin của Manager khác: không báo ngược lại (tránh dội qua lại)
        return
    _queue(f"i:{name}", {"k": "i", "n": str(name)[:32]})


def cancel_run(run_id: str) -> None:
    _queue(f"c:{run_id}", {"k": "c", "id": str(run_id)[:64]})


async def _publisher(session_factory) -> None:
    from sqlalchemy import text
    while True:
        await _wake.wait()
        await asyncio.sleep(FLUSH_SECONDS)
        _wake.clear()
        batch = list(_outbox.values())
        _outbox.clear()
        if not batch:
            continue
        try:
            async with session_factory() as session:
                for message in batch:
                    payload = json.dumps({**message, "o": presence.manager_id()}, separators=(",", ":"))
                    if len(payload.encode()) > MAX_PAYLOAD:
                        stats["dropped"] += 1
                        continue
                    await session.execute(text("select pg_notify(:c, :p)"), {"c": CHANNEL, "p": payload})
                    stats["sent"] += 1
                await session.commit()
        except asyncio.CancelledError:
            raise
        except Exception as error:  # noqa: BLE001 — mất tin thời gian thực không được làm hỏng việc chính
            stats["dropped"] += len(batch)
            logger.warning("Không gửi được %d tin sang Manager khác (%s)", len(batch), type(error).__name__)


# ── phía nhận ─────────────────────────────────────────────────────────────────────────────────────────────────────
async def _relay_run(run_id: str) -> None:
    from app.core.database import AsyncSessionLocal
    from app.services.ai.decision_trace import load_run_trace, trace_broker
    if not trace_broker._subscribers.get(run_id):
        _relayed_seq.pop(run_id, None)
        return                                   # không ai ở Manager này đang xem lượt chạy đó
    async with AsyncSessionLocal() as session:
        trace = await load_run_trace(session, run_id)
    if trace is None:
        return
    last = _relayed_seq.get(run_id, 0)
    for event in trace["events"]:
        if event["sequence"] > last:
            trace_broker.publish(run_id, event)
            last = event["sequence"]
    _relayed_seq[run_id] = last
    if len(_relayed_seq) > 500:
        _relayed_seq.clear()


async def _relay_job(job_id: str) -> None:
    from app.core.database import AsyncSessionLocal
    from app.models.cve_agent import CveAgentRule
    from app.services.cve_agent import job_worker
    if not job_worker._SUBSCRIBERS.get(job_id):
        return
    async with AsyncSessionLocal() as session:
        job = await session.get(CveAgentRule, job_id)
        if job is None:
            return
        snap = job_worker.serialize_job(job)
    job_worker._publish(job_id, "snapshot", snap)          # trang soạn luật đặt lại toàn bộ trạng thái từ ảnh chụp
    if snap["status"] in job_worker.TERMINAL_JOB_STATUSES:
        job_worker._publish(job_id, "done", snap)


def _invalidate_local(name: str) -> None:
    global _applying_remote
    _applying_remote = True
    try:
        _invalidate_named(name)
    finally:
        _applying_remote = False


def _invalidate_named(name: str) -> None:
    if name == "rule_engine":
        from app.services.rule_engine import rule_engine
        rule_engine.invalidate_cache()
    elif name == "allowlist":
        from app.services.common.network_allowlist_service import NetworkAllowlistService
        NetworkAllowlistService.invalidate_cache()
    elif name == "criticality":
        from app.services.common import asset_criticality
        asset_criticality.invalidate()
    elif name == "chain_rules":
        from app.services.detection.risk_rules.process_chain_rule import ProcessChainRule
        ProcessChainRule.invalidate_cache()


async def handle(payload: str) -> None:
    """Xử lý một tin từ Manager khác. Tin của chính mình và tin không đọc được thì bỏ qua."""
    try:
        message = json.loads(payload)
    except ValueError:
        return
    if not isinstance(message, dict) or message.get("o") == presence.manager_id():
        return
    stats["received"] += 1
    kind = message.get("k")
    try:
        if kind == "d":
            from app.websocket.dashboard_connection_manager import dashboard_manager
            relayed = {"type": message.get("t"), "relayed": True}
            for short, name in (("a", "agent_id"), ("s", "stream"), ("v", "version")):
                if short in message:
                    relayed[name] = message[short]
            await dashboard_manager.send_local(relayed)
        elif kind == "r":
            await _relay_run(str(message.get("id")))
        elif kind == "j":
            await _relay_job(str(message.get("id")))
        elif kind == "i":
            _invalidate_local(str(message.get("n")))
        elif kind == "c":
            from app.services.ai import risk_analyst
            risk_analyst.cancel_model_call(str(message.get("id")))
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001
        logger.exception("Xử lý tin từ Manager khác lỗi (loại %s)", kind)


async def _listener(dsn: str) -> None:
    import asyncpg
    loop = asyncio.get_running_loop()

    def on_notify(_conn, _pid, _channel, payload):
        loop.create_task(handle(payload))

    while True:
        conn = None
        try:
            conn = await asyncpg.connect(dsn=dsn, timeout=8)
            await conn.add_listener(CHANNEL, on_notify)
            logger.info("Đang nghe tin từ các Manager khác (kênh %s)", CHANNEL)
            while True:
                await asyncio.sleep(15)
                await conn.execute("select 1")
        except asyncio.CancelledError:
            if conn is not None:
                await asyncio.shield(conn.close())
            raise
        except Exception as error:  # noqa: BLE001
            logger.warning("Mất kết nối nghe tin (%s) — nối lại sau 3 giây", type(error).__name__)
            if conn is not None:
                try:
                    await conn.close()
                except Exception:  # noqa: BLE001
                    pass
            await asyncio.sleep(3)


def start() -> None:
    """Bật gửi + nghe (chỉ khi cờ bật và cơ sở dữ liệu là PostgreSQL). Gọi một lần lúc Manager khởi động."""
    global _wake
    if not enabled() or _tasks:
        return
    dsn = (os.environ.get("DATABASE_URL") or "").replace("postgresql+asyncpg://", "postgresql://", 1)
    if not dsn.startswith("postgresql://"):
        logger.info("LARP_CLUSTER_EVENTS bật nhưng cơ sở dữ liệu không phải PostgreSQL — không dùng LISTEN/NOTIFY")
        return
    from app.core.database import AsyncSessionLocal
    _wake = asyncio.Event()
    _tasks.append(asyncio.create_task(_publisher(AsyncSessionLocal)))
    _tasks.append(asyncio.create_task(_listener(dsn)))
    logger.info("LARP_CLUSTER_EVENTS bật — Manager '%s' trao đổi mã sự kiện qua PostgreSQL", presence.manager_id())


def stop() -> None:
    global _wake
    for task in _tasks:
        task.cancel()
    _tasks.clear()
    _wake = None
    _outbox.clear()
