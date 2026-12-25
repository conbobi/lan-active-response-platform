"""Danh sách Agent đang nối, dùng chung giữa nhiều Manager (cờ ``LARP_SHARED_PRESENCE``, mặc định TẮT).

Một Manager chỉ thấy trong RAM những Agent nối vào chính nó. Khi hai Manager chạy sau Nginx, yêu cầu web rơi vào
Manager không giữ Agent sẽ bị trả "Agent đang offline" dù Agent đang nối ở Manager kia. Mô-đun này:

* ghi một dòng ``agent_presence`` khi một kết nối ĐÃ XÁC THỰC bằng token được thiết lập, xóa khi kết nối đóng
  (chỉ xóa nếu dòng vẫn là của chính kết nối đó) — không ghi theo heartbeat;
* giữ một bản sao trong RAM, làm mới mỗi giây, để các hàm ``online()`` (hàm thường, không async) hỏi được;
* trả lời câu hỏi "kết nối tôi đang giữ có còn là kết nối hiện hành của Agent không" trước khi giao lệnh.

Agent được coi là đang nối khi: nằm trong RAM của Manager này, HOẶC có dòng ``agent_presence`` + ``agents.last_seen``
trong ``FRESH_SECONDS`` giây + vẫn nằm trong ``NETWORK_AGENT_TOKENS``. Đọc cơ sở dữ liệu lỗi thì xóa bản sao: thà nói
"không biết Agent nào đang nối" còn hơn gửi lệnh theo dữ liệu cũ.

Khi cờ tắt, mọi hàm ở đây trả đúng kết quả đọc RAM như trước và không chạm cơ sở dữ liệu.
"""
from __future__ import annotations

import asyncio
import logging
import os
import socket
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Optional

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from app.core.network_security import is_enrolled
from app.models.agent import Agent
from app.models.agent_presence import AgentPresence

logger = logging.getLogger("larp.presence")

FRESH_SECONDS = 15.0          # heartbeat 5 giây một lần → 15 giây là ba nhịp
REFRESH_SECONDS = 1.0
SNAPSHOT_MAX_AGE = 5.0        # bản sao cũ hơn mức này (vòng làm mới chết/treo) coi như không có

_TRUE = {"1", "true", "yes", "on"}

# agent_id → {"manager_id", "conn_epoch", "capabilities"} của các Agent đang nối ở BẤT KỲ Manager nào (đã lọc độ tươi)
_snapshot: Dict[str, Dict[str, Any]] = {}
_snapshot_at: float = 0.0
# agent_id → conn_epoch của kết nối mà tiến trình NÀY đang giữ
_local_epochs: Dict[str, int] = {}
# agent_id → những gì Agent tự báo (capabilities, platform) vừa đổi, chờ vòng làm mới ghi xuống dòng presence
_dirty_caps: Dict[str, Dict[str, Any]] = {}
# agent_id → (conn_epoch, items, platform) đã ghi xuống lần gần nhất: heartbeat sau báo y hệt thì không ghi lại
_persisted: Dict[str, tuple] = {}
_task: Optional[asyncio.Task] = None
_stopping: Optional[asyncio.Event] = None


def shared() -> bool:
    return (os.environ.get("LARP_SHARED_PRESENCE") or "").strip().lower() in _TRUE


def manager_id() -> str:
    return ((os.environ.get("LARP_MANAGER_ID") or "").strip() or socket.gethostname())[:64]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _epoch_now() -> int:
    return int(time.time() * 1000)


# ── câu hỏi "Agent có đang nối không" (hàm thường) ─────────────────────────────────────────────────────────────────
def _connections():
    # Nhập muộn: gói app.websocket kéo theo agent_ws → access_control → command_dispatcher → mô-đun này.
    from app.websocket.connection_manager import connection_manager
    return connection_manager


def _remote(agent_id: str) -> Optional[Dict[str, Any]]:
    if not shared() or time.monotonic() - _snapshot_at > SNAPSHOT_MAX_AGE:
        return None
    return _snapshot.get(agent_id)


def is_online(agent_id: str) -> bool:
    """Agent có một kết nối đã xác thực đang sống, ở Manager này hoặc (khi bật cờ) ở Manager khác."""
    if agent_id in _connections().authenticated_connections:
        return True
    return _remote(agent_id) is not None and is_enrolled(agent_id)


def is_connected(agent_id: str) -> bool:
    """Như ``is_online`` nhưng phía RAM tính cả kết nối chưa xác thực (Agent kiểu cũ) — dùng cho đánh giá lỗ hổng."""
    if agent_id in _connections().active_connections:
        return True
    return _remote(agent_id) is not None and is_enrolled(agent_id)


def remote_capabilities(agent_id: str) -> Optional[Dict[str, Any]]:
    """Capabilities Agent đã báo cho Manager đang giữ nó (None nếu không biết)."""
    row = _remote(agent_id)
    caps = (row or {}).get("capabilities")
    return caps if isinstance(caps, dict) else None


def holder(agent_id: str) -> Optional[str]:
    """Tên Manager đang giữ Agent, để hiển thị/chẩn đoán."""
    if agent_id in _connections().authenticated_connections:
        return manager_id()
    row = _remote(agent_id)
    return row.get("manager_id") if row else None


# ── ghi/xóa dòng presence theo vòng đời kết nối ───────────────────────────────────────────────────────────────────
async def register(session_factory: Callable, agent_id: str, path: Optional[str] = None) -> int:
    """Kết nối đã xác thực vừa được thiết lập ở Manager này: chiếm dòng presence, trả ``conn_epoch`` mới.
    ``path`` là đường của kết nối ("lan" | "public" | "other"), do Manager suy từ header của Nginx."""
    me = manager_id()
    for attempt in (1, 2):
        try:
            async with session_factory() as session:
                row = await session.get(AgentPresence, agent_id, with_for_update=True)
                epoch = max(_epoch_now(), (int(row.conn_epoch) + 1) if row else 0)
                if row is None:
                    session.add(AgentPresence(agent_id=agent_id, manager_id=me, conn_epoch=epoch,
                                              connected_at=_now(), capabilities=None, conn_path=path))
                else:
                    row.manager_id, row.conn_epoch, row.connected_at, row.capabilities = me, epoch, _now(), None
                    row.conn_path = path
                await session.commit()
            _local_epochs[agent_id] = epoch
            _dirty_caps.pop(agent_id, None)
            _persisted.pop(agent_id, None)
            return epoch
        except IntegrityError:
            if attempt == 2:      # hai Manager cùng chèn dòng đầu tiên: lần hai sẽ thấy dòng và tăng epoch
                raise
    raise RuntimeError("unreachable")


async def unregister(session_factory: Callable, agent_id: str, epoch: Optional[int]) -> bool:
    """Kết nối đóng: xóa dòng presence CHỈ KHI nó vẫn là của chính kết nối này. Trả True nếu đã xóa."""
    if epoch is None:
        return False
    if _local_epochs.get(agent_id) == epoch:
        _local_epochs.pop(agent_id, None)
        _dirty_caps.pop(agent_id, None)
        _persisted.pop(agent_id, None)
    try:
        async with session_factory() as session:
            result = await session.execute(delete(AgentPresence).where(
                AgentPresence.agent_id == agent_id, AgentPresence.manager_id == manager_id(),
                AgentPresence.conn_epoch == epoch))
            await session.commit()
            return result.rowcount == 1
    except Exception:  # noqa: BLE001 — dòng mồ côi vô hại: last_seen sẽ cũ đi và Agent bị coi là không nối
        logger.warning("Không xóa được dòng presence của Agent '%s'", agent_id)
        return False


async def owns(session, agent_id: str, epoch: Optional[int]) -> bool:
    """Kết nối (Manager này, ``epoch``) có còn là kết nối hiện hành của Agent không. Hỏi thẳng cơ sở dữ liệu."""
    if epoch is None:
        return False
    row = (await session.execute(select(AgentPresence.manager_id, AgentPresence.conn_epoch).where(
        AgentPresence.agent_id == agent_id))).first()
    return row is not None and row[0] == manager_id() and int(row[1]) == int(epoch)


def note_facts(agent_id: str, *, items=None, reported_at: Optional[str] = None, platform: Optional[str] = None) -> None:
    """Agent vừa tự báo capabilities / platform trong heartbeat. Chỉ khi KHÁC lần đã ghi mới chờ ghi xuống dòng
    presence (không ghi theo từng heartbeat). Không làm gì khi cờ tắt hoặc kết nối không thuộc tiến trình này."""
    epoch = _local_epochs.get(agent_id) if shared() else None
    if epoch is None:
        return
    current = _dirty_caps.get(agent_id) or {}
    last = _persisted.get(agent_id) or (epoch, None, None)
    new_items = sorted(items) if items is not None else current.get("items", list(last[1]) if last[1] is not None else None)
    new_platform = platform if platform is not None else current.get("platform", last[2])
    key = (epoch, tuple(new_items) if new_items is not None else None, new_platform)
    if key == _persisted.get(agent_id):
        _dirty_caps.pop(agent_id, None)
        return
    _dirty_caps[agent_id] = {"items": new_items, "platform": new_platform,
                             "reported_at": reported_at or current.get("reported_at") or _now().isoformat()}


# ── bản sao trong RAM ─────────────────────────────────────────────────────────────────────────────────────────────
async def refresh_once(session_factory: Callable) -> None:
    """Ghi capabilities còn chờ, rồi đọc lại danh sách Agent đang nối. Lỗi → xóa bản sao."""
    global _snapshot, _snapshot_at
    try:
        async with session_factory() as session:
            pending = dict(_dirty_caps)
            for agent_id, caps in pending.items():
                epoch = _local_epochs.get(agent_id)
                if epoch is None:
                    continue
                await session.execute(update(AgentPresence).where(
                    AgentPresence.agent_id == agent_id, AgentPresence.manager_id == manager_id(),
                    AgentPresence.conn_epoch == epoch).values(capabilities=caps))
            if pending:
                await session.commit()
                for agent_id, caps in pending.items():
                    epoch = _local_epochs.get(agent_id)
                    if epoch is not None:
                        items = caps.get("items")
                        _persisted[agent_id] = (epoch, tuple(items) if items is not None else None, caps.get("platform"))
                    if _dirty_caps.get(agent_id) is caps:
                        _dirty_caps.pop(agent_id, None)
            rows = (await session.execute(
                select(AgentPresence.agent_id, AgentPresence.manager_id, AgentPresence.conn_epoch,
                       AgentPresence.capabilities)
                .join(Agent, Agent.id == AgentPresence.agent_id)
                .where(Agent.last_seen > _now() - timedelta(seconds=FRESH_SECONDS)))).all()
        _snapshot = {row[0]: {"manager_id": row[1], "conn_epoch": int(row[2]), "capabilities": row[3]} for row in rows}
        _snapshot_at = time.monotonic()
    except asyncio.CancelledError:
        raise
    except Exception as error:  # noqa: BLE001
        _snapshot, _snapshot_at = {}, 0.0
        logger.warning("Không đọc được agent_presence (%s) — coi như không biết Agent nào đang nối",
                       type(error).__name__)


async def _loop(session_factory: Callable) -> None:
    try:     # tiến trình vừa khởi động thì chưa giữ kết nối nào: dòng còn mang tên nó là của lần chạy trước
        async with session_factory() as session:
            await session.execute(delete(AgentPresence).where(AgentPresence.manager_id == manager_id()))
            await session.commit()
    except Exception:  # noqa: BLE001
        logger.warning("Không dọn được dòng presence cũ của Manager '%s'", manager_id())
    stopping = _stopping
    while stopping is not None and not stopping.is_set():
        await refresh_once(session_factory)
        try:     # ngủ một nhịp, hoặc dậy ngay khi được bảo dừng
            await asyncio.wait_for(stopping.wait(), REFRESH_SECONDS)
        except asyncio.TimeoutError:
            pass


def start(session_factory: Callable) -> Optional[asyncio.Task]:
    """Bật vòng làm mới (chỉ khi cờ bật). Gọi một lần lúc Manager khởi động."""
    global _task, _stopping
    if not shared():
        return _task
    if _task is not None and not _task.done() and _task.get_loop() is asyncio.get_running_loop():
        return _task
    logger.info("LARP_SHARED_PRESENCE bật — Manager '%s' dùng chung danh sách Agent đang nối", manager_id())
    _stopping = asyncio.Event()
    _task = asyncio.create_task(_loop(session_factory))
    return _task


async def stop(grace: float = 5.0) -> None:
    """Dừng vòng làm mới lúc Manager tắt. Để nó làm xong thao tác cơ sở dữ liệu đang dở rồi tự thoát (hủy ngang một
    thao tác đang chạy có thể để lại kết nối đóng dở); quá ``grace`` giây mới hủy."""
    global _task, _stopping
    task, stopping, _task, _stopping = _task, _stopping, None, None
    if task is None:
        return
    if stopping is not None:
        stopping.set()
    try:
        if task.get_loop() is asyncio.get_running_loop():
            done, _ = await asyncio.wait({task}, timeout=grace)
            if done:
                return
    except RuntimeError:
        pass
    task.cancel()


def reset_for_tests() -> None:
    global _snapshot, _snapshot_at
    _snapshot, _snapshot_at = {}, 0.0
    _local_epochs.clear()
    _dirty_caps.clear()
    _persisted.clear()
