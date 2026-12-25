"""Trạng thái máy chủ và dự phòng cho trang "Máy chủ và dự phòng" — CHỈ ĐỌC.

Không có việc nền: số liệu chỉ được hỏi khi có người gọi API, và được giữ tạm vài giây (``LOCAL_TTL``, ``PEER_TTL``,
đều không quá 5 giây) để nhiều trình duyệt cùng mở không hỏi dồn. Không ghi gì vào cơ sở dữ liệu của máy này hay máy
bên kia. Kết quả không bao giờ chứa token, mật khẩu, chuỗi kết nối hay địa chỉ: lỗi nào cũng chỉ thành "không hỏi được"
kèm giờ thử.

Bốn trạng thái của một ô trên trang:
  ``running``    đang chạy (đã hỏi và có trả lời)
  ``off_ready``  tắt có chủ ý, sẵn sàng bật
  ``error``      lẽ ra phải chạy mà không trả lời, hoặc trạng thái sai (ví dụ hai máy cùng là bản chính)
  ``unknown``    không hỏi được
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import select, text

LOCAL_TTL = 2.0          # giây giữ tạm số liệu của máy này (tiến trình, PostgreSQL, Agent)
PEER_TTL = 5.0           # giây giữ tạm câu trả lời của máy bên kia (mỗi lần hỏi là một kết nối qua Tailscale)
MEMBER_TIMEOUT = 1.0     # hạn gọi /health của từng tiến trình
PEER_TIMEOUT = 2.0       # hạn hỏi máy bên kia
MEMBER_PORT = 8000
EVENT_LIMIT = 10
SINGLE_MANAGER_NAME = "manager"   # tên dịch vụ trong docker-compose.yml và docker-compose.standby.yml
# Đường của một kết nối Agent (cột agent_presence.conn_path / connection_manager.connection_paths) → chữ hiển thị
PATH_LABELS = {"lan": "nội bộ (LAN, qua cổng TLS của Nginx)", "public": "công khai (Cloudflare Tunnel)",
               "other": "khác (không qua cổng TLS nội bộ, không qua Cloudflare)"}
STARTED_AT = datetime.now(timezone.utc)

NODE_LABELS = {"main": "Máy LAN (laptop)", "aws": "Máy AWS"}
PEER_OF = {"main": "aws", "aws": "main"}

# Cùng biểu thức, cùng điều kiện với scripts/standby/do_tre_ban_sao.sh, để số trên trang khớp số của script.
PRIMARY_REPLICATION_SQL = (
    "select state, sync_state, pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::bigint as lag_bytes, "
    "coalesce(round(extract(epoch from replay_lag)*1000)::text,'0') as replay_lag_ms "
    "from pg_stat_replication where application_name like 'larp_%' limit 1")
STANDBY_REPLICATION_SQL = (
    "select coalesce((select status from pg_stat_wal_receiver),'mat-ket-noi') as state, "
    "coalesce(pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn())::bigint::text,'?') as pending_bytes, "
    "coalesce(round(extract(epoch from now()-pg_last_xact_replay_timestamp()))::text,'?') as idle_seconds")
LOCK_HOLDER_SQL = (
    "select host(a.client_addr) from pg_locks l join pg_stat_activity a on a.pid = l.pid "
    "where l.locktype = 'advisory' and l.classid = :a and l.objid = :b and l.granted limit 1")
POSITION_SQL = ("select (case when pg_is_in_recovery() then pg_last_wal_replay_lsn() "
                "else pg_current_wal_lsn() end)::text")

logger = logging.getLogger("larp.topology")

_cache: Dict[str, Any] = {}
_locks: Dict[str, asyncio.Lock] = {}


def _iso(moment: Optional[datetime] = None) -> str:
    return (moment or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat(timespec="seconds")


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def node_name() -> str:
    return _env("LARP_NODE", "main") or "main"


def node_label(name: str) -> str:
    return NODE_LABELS.get(name, name)


def members_config() -> List[Dict[str, str]]:
    """Danh sách tiến trình của máy này, lấy từ ``LARP_CLUSTER_MEMBERS`` (do docker-compose.ha.yml đặt), dạng
    ``tên:vai,tên:vai`` với vai là ``web`` hoặc ``background``. Biến trống = chế độ một Manager: không có danh sách."""
    out: List[Dict[str, str]] = []
    for item in _env("LARP_CLUSTER_MEMBERS").split(","):
        name, _, role = item.strip().partition(":")
        if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name or ""):
            out.append({"name": name, "role": role.strip() if role.strip() in ("web", "background") else "web"})
    return out


def code_version() -> Dict[str, Optional[str]]:
    """Mã commit ngắn nếu có: biến ``LARP_COMMIT``, hoặc tệp ``.larp_version`` do scripts/ghi_phien_ban.sh ghi."""
    commit, recorded = _env("LARP_COMMIT"), None
    if not commit:
        try:
            parts = (Path(__file__).resolve().parents[3] / ".larp_version").read_text(encoding="utf-8").split()
            commit, recorded = (parts[0] if parts else ""), (parts[1] if len(parts) > 1 else None)
        except OSError:
            commit = ""
    if not re.fullmatch(r"[0-9a-f]{7,40}", commit or ""):
        return {"commit": None, "recorded_at": None}
    return {"commit": commit[:12], "recorded_at": recorded}


# ----------------------------------------------------------------------------------------------- hỏi từng nguồn

async def probe_member(name: str, host: str) -> Dict[str, Any]:
    """Gọi /health của một tiến trình qua tên dịch vụ trong mạng Docker, hạn 1 giây."""
    import httpx

    began = time.monotonic()

    async def ask() -> bool:
        async with httpx.AsyncClient(timeout=MEMBER_TIMEOUT) as client:
            return (await client.get(f"http://{host}:{MEMBER_PORT}/health")).status_code == 200

    try:
        alive = await asyncio.wait_for(ask(), MEMBER_TIMEOUT)
    except Exception:  # noqa: BLE001 — mọi lỗi đều là "không trả lời"
        alive = False
    return {"name": name, "alive": alive, "checked_at": _iso(),
            "response_ms": round((time.monotonic() - began) * 1000) if alive else None}


async def probe_members(targets: List[tuple]) -> List[Dict[str, Any]]:
    """Hỏi mọi tiến trình cùng lúc. Một tiến trình không trả lời thì tin ngay (một Manager chết phải đỏ nhanh).
    Từ hai tiến trình trở lên cùng không trả lời trong một lượt thì đáng ngờ là lượt hỏi bị nghẽn chứ không phải
    cả cụm chết (đã gặp ngày 25/12: lượt hỏi ngay sau khi Nginx chuyển yêu cầu khỏi Manager vừa bị giết báo chết cả
    ba): hỏi lại riêng các tiến trình đó một lần rồi mới kết luận."""
    results = list(await asyncio.gather(*(probe_member(name, host) for name, host in targets)))
    failed = [i for i, r in enumerate(results) if not r["alive"]]
    if len(failed) > 1:
        again = await asyncio.gather(*(probe_member(*targets[i]) for i in failed))
        for i, r in zip(failed, again):
            results[i] = r
        rescued = [targets[i][0] for i, r in zip(failed, again) if r["alive"]]
        if rescued:
            logger.info("topology: hỏi lại /health, %s trả lời ở lần hai", ", ".join(rescued))
    return results


async def _resolve(name: str) -> List[str]:
    try:
        infos = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(name, None), 0.5)
        return sorted({info[4][0] for info in infos})
    except Exception:  # noqa: BLE001
        return []


async def local_facts(session_factory: Callable, shared: bool) -> Dict[str, Any]:
    """Mọi thứ đọc từ PostgreSQL của máy này trong một phiên: vai trò, sao chép, khóa việc nền, Agent, nhật ký."""
    from app.models.agent import Agent
    from app.models.agent_presence import AgentPresence
    from app.models.failover_event import FailoverEvent
    from app.models.incident import Incident
    from app.services.core import background_lock, presence
    from sqlalchemy import func

    facts: Dict[str, Any] = {"ok": True, "checked_at": _iso()}
    try:
        async with session_factory() as db:
            postgres = db.get_bind().dialect.name == "postgresql"
            facts["postgres"] = postgres
            facts["db_role"] = "primary"
            if postgres:
                facts["db_role"] = "standby" if await db.scalar(text("select pg_is_in_recovery()")) else "primary"
            facts["incidents"] = int(await db.scalar(select(func.count()).select_from(Incident)) or 0)
            facts["replication"] = None
            facts["lock_holder_addr"] = None
            if postgres:
                sql = PRIMARY_REPLICATION_SQL if facts["db_role"] == "primary" else STANDBY_REPLICATION_SQL
                row = (await db.execute(text(sql))).mappings().first()
                facts["replication"] = dict(row) if row else None
                if shared:
                    a, b = background_lock.LOCK_KEYS
                    facts["lock_holder_addr"] = await db.scalar(text(LOCK_HOLDER_SQL), {"a": a, "b": b})
            rows = (await db.execute(
                select(Agent, AgentPresence).outerjoin(AgentPresence, AgentPresence.agent_id == Agent.id)
                .where(Agent.decommissioned_at.is_(None)).order_by(Agent.id))).all()
            now = datetime.now(timezone.utc)
            agents = []
            for agent, row in rows:
                seen = agent.last_seen
                if seen is not None and seen.tzinfo is None:
                    seen = seen.replace(tzinfo=timezone.utc)
                age = (now - seen).total_seconds() if seen else None
                connected_at = row.connected_at if row is not None else None
                if connected_at is not None and connected_at.tzinfo is None:
                    connected_at = connected_at.replace(tzinfo=timezone.utc)
                agents.append({
                    "id": agent.id, "hostname": agent.hostname,
                    "status": str(getattr(agent.status, "value", agent.status) or "").lower(),
                    "presence_manager": row.manager_id if row is not None else None,
                    "presence_path": getattr(row, "conn_path", None) if row is not None else None,
                    "connected_at": _iso(connected_at) if connected_at else None,
                    "last_seen": _iso(seen) if seen else None,
                    "heartbeat_age_seconds": round(age, 1) if age is not None else None,
                    "fresh": bool(age is not None and age <= presence.FRESH_SECONDS),
                })
            facts["agents"] = agents
            events = (await db.scalars(
                select(FailoverEvent).order_by(FailoverEvent.occurred_at.desc()).limit(EVENT_LIMIT))).all()
            facts["failover_events"] = [{
                "id": e.id,
                "occurred_at": _iso(e.occurred_at.replace(tzinfo=timezone.utc) if e.occurred_at.tzinfo is None
                                    else e.occurred_at),
                "direction": e.direction, "web_outage_seconds": e.web_outage_seconds,
                "agent_reconnect_seconds": e.agent_reconnect_seconds, "incidents_before": e.incidents_before,
                "incidents_after": e.incidents_after, "note": e.note,
            } for e in events]
    except Exception:  # noqa: BLE001 — không đưa chi tiết lỗi (có thể chứa chuỗi kết nối) ra ngoài
        return {"ok": False, "checked_at": _iso()}
    return facts


def _peer_database_name() -> str:
    tail = _env("DATABASE_URL").rsplit("/", 1)[-1].split("?", 1)[0]
    return tail if re.fullmatch(r"[A-Za-z0-9_]{1,63}", tail or "") else "larpdb"


async def _ask_peer() -> Dict[str, Any]:
    """Một kết nối, một câu hỏi, tới PostgreSQL máy bên kia — cùng tài khoản và cổng role_guard.py đang dùng."""
    import asyncpg

    began = time.monotonic()
    conn = await asyncpg.connect(host=_env("PEER_TAILSCALE_IP"), port=5432, user=_env("REPL_USER", "larp_repl"),
                                 password=_env("REPL_PASSWORD"), database="postgres", timeout=PEER_TIMEOUT)
    connect_ms = round((time.monotonic() - began) * 1000)
    try:
        row = await conn.fetchrow(
            "select pg_is_in_recovery() as standby, "
            "(case when pg_is_in_recovery() then pg_last_wal_replay_lsn() else pg_current_wal_lsn() end)::text as lsn, "
            "(select numbackends from pg_stat_database where datname = $1) as app_connections",
            _peer_database_name())
    finally:
        await conn.close()
    return {"db_role": "standby" if row["standby"] else "primary", "lsn": row["lsn"],
            "app_connections": row["app_connections"], "connect_ms": connect_ms}


async def peer_facts(session_factory: Callable, ask: Optional[Callable] = None) -> Dict[str, Any]:
    """Hỏi máy bên kia (hạn 2 giây). Số sự cố của nó không đọc thẳng được (tài khoản sao chép không vào được cơ sở dữ
    liệu ứng dụng), nên được suy ra: máy này đếm, ghi vị trí WAL lúc đếm, và nếu bản sao đã phát lại tới vị trí đó thì
    nó có đúng số ấy."""
    from app.models.incident import Incident
    from sqlalchemy import func

    if not _env("PEER_TAILSCALE_IP"):
        return {"configured": False, "checked_at": _iso()}
    facts: Dict[str, Any] = {"configured": True, "reachable": False, "checked_at": _iso()}
    counted: Optional[int] = None
    position: Optional[str] = None
    local_primary = False
    try:
        async with session_factory() as db:
            if db.get_bind().dialect.name == "postgresql":
                local_primary = not await db.scalar(text("select pg_is_in_recovery()"))
                counted = int(await db.scalar(select(func.count()).select_from(Incident)) or 0)
                position = await db.scalar(text(POSITION_SQL))
    except Exception:  # noqa: BLE001
        counted = position = None
    try:
        answer = await asyncio.wait_for((ask or _ask_peer)(), PEER_TIMEOUT)
    except Exception:  # noqa: BLE001 — mật khẩu nằm trong tham số kết nối: không ghi lại lỗi dưới bất kỳ dạng nào
        return facts
    facts.update(reachable=True, db_role=answer["db_role"], connect_ms=answer.get("connect_ms"),
                 app_connections=answer.get("app_connections"), incidents=None, incidents_basis=None)
    if local_primary and answer["db_role"] == "standby" and position and answer.get("lsn") and counted is not None:
        try:
            async with session_factory() as db:
                # Hai lần cast: asyncpg không tự mã hóa chuỗi thành pg_lsn (lỗi DataError nếu cast thẳng).
                caught_up = await db.scalar(text("select cast(cast(:peer as text) as pg_lsn) "
                                                 ">= cast(cast(:mine as text) as pg_lsn)"),
                                            {"peer": answer["lsn"], "mine": position})
            if caught_up:
                facts.update(incidents=counted, incidents_basis="wal_position")
        except Exception:  # noqa: BLE001
            pass
    return facts


# --------------------------------------------------------------------------------------------------- ghép kết quả

def assemble(*, node: str, mode: str, manager_id: str, background_mode: str, version: Dict[str, Any],
             members: List[Dict[str, Any]], local: Dict[str, Any], peer: Dict[str, Any],
             connected_here: Optional[set] = None, lock_holder: Optional[str] = None,
             connected_paths: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Ghép các câu trả lời thành một JSON và gán trạng thái cho từng ô. Hàm thuần: kiểm thử được cho cả ba trường
    hợp (một Manager, chia tải, máy AWS đang là máy chính) mà không cần PostgreSQL hay máy bên kia."""
    now = _iso()
    local_ok = bool(local.get("ok"))
    db_role = local.get("db_role") if local_ok else None
    peer_name = PEER_OF.get(node, "peer")
    peer_configured = bool(peer.get("configured"))
    peer_reachable = bool(peer.get("reachable"))
    peer_role = peer.get("db_role") if peer_reachable else None

    out_members = [{
        "name": m["name"], "role": m.get("role", "web"), "self": m["name"] == manager_id or bool(m.get("self")),
        "alive": bool(m.get("alive")), "response_ms": m.get("response_ms"), "checked_at": m.get("checked_at") or now,
        "state": "running" if m.get("alive") else "error",
    } for m in members]

    # Việc nền
    if mode == "ha":
        background = {"mode": "lock", "holder": lock_holder,
                      "state": "unknown" if not local_ok else ("running" if lock_holder else "error"),
                      "detail": (f"{lock_holder} đang giữ khóa việc nền" if lock_holder
                                 else "không hỏi được" if not local_ok
                                 else "không tiến trình nào trong danh sách đang giữ khóa việc nền")}
    else:
        runs_here = background_mode == "on"
        background = {"mode": "in_manager", "holder": manager_id if runs_here else None,
                      "state": "running" if runs_here else "off_ready",
                      "detail": ("việc nền chạy ngay trong Manager (chế độ một Manager, không dùng khóa)" if runs_here
                                 else "tiến trình này không chạy việc nền")}

    # Agent
    dead_members = {m["name"] for m in out_members if not m["alive"]}
    agents = []
    for a in (local.get("agents") or []) if local_ok else []:
        if mode == "ha":
            manager = a.get("presence_manager")
            # Dòng agent_presence còn đó tới khi Agent nối sang Manager khác; Manager giữ nó đã chết thì không còn nối.
            connected = bool(manager and a.get("fresh") and manager not in dead_members)
            path = a.get("presence_path")
        else:
            connected = a["id"] in (connected_here or set())
            manager = manager_id if connected else None
            path = (connected_paths or {}).get(a["id"])
        path = path if connected and path in PATH_LABELS else None
        agents.append({
            "id": a["id"], "hostname": a.get("hostname"), "status": a.get("status"), "manager": manager,
            # Đường của kết nối đang giữ, do Manager suy từ header của Nginx (không phải Agent tự khai).
            "path": path, "path_label": PATH_LABELS.get(path),
            "connected": connected, "connected_at": a.get("connected_at") if mode == "ha" else None,
            "last_seen": a.get("last_seen"), "heartbeat_age_seconds": a.get("heartbeat_age_seconds"),
            "fresh": bool(a.get("fresh")),
            "heartbeat": "tươi" if a.get("fresh") else ("cũ" if a.get("last_seen") else "chưa có"),
        })

    # Sao chép dữ liệu (nhìn từ máy này)
    row = local.get("replication") if local_ok else None
    replication: Dict[str, Any] = {"checked_at": local.get("checked_at") or now, "side": db_role,
                                   "streaming": None, "sync_state": None, "lag_bytes": None, "replay_lag_ms": None}
    if not local_ok:
        replication.update(state="unknown", detail="không hỏi được")
    elif not local.get("postgres", True) or not peer_configured:
        replication.update(state="off_ready", detail="máy này không khai báo máy dự phòng")
    elif db_role == "primary":
        if row is None:
            replication.update(state="error", streaming=False, detail="bản sao không kết nối")
        else:
            streaming = row.get("state") == "streaming"
            replication.update(
                state="running" if streaming else "error", streaming=streaming, wal_state=row.get("state"),
                sync_state=row.get("sync_state"), lag_bytes=_int(row.get("lag_bytes")),
                replay_lag_ms=_int(row.get("replay_lag_ms")),
                detail=("đang streaming, " + ("đồng bộ" if row.get("sync_state") == "sync" else "không đồng bộ"))
                if streaming else f"bản sao ở trạng thái {row.get('state')}")
    else:   # máy này là bản sao
        state = (row or {}).get("state")
        streaming = state == "streaming"
        replication.update(state="running" if streaming else "error", streaming=streaming, wal_state=state,
                           pending_bytes=_int((row or {}).get("pending_bytes")),
                           idle_seconds=_int((row or {}).get("idle_seconds")),
                           detail="máy này là bản sao, đang nhận WAL" if streaming else "máy này là bản sao, mất kết nối")

    # Máy bên kia
    other: Dict[str, Any] = {"name": peer_name, "label": node_label(peer_name), "configured": peer_configured,
                             "checked_at": peer.get("checked_at") or now, "db_role": peer_role,
                             "connect_ms": peer.get("connect_ms") if peer_reachable else None,
                             "app_connections": peer.get("app_connections") if peer_reachable else None}
    if not peer_configured:
        other.update(state="off_ready", manager_state="off_ready", detail="không khai báo máy bên kia")
    elif not peer_reachable:
        other.update(state="unknown", manager_state="unknown", detail="không hỏi được")
    else:
        both_primary = db_role == "primary" and peer_role == "primary"
        other["state"] = "error" if both_primary else "running"
        other["detail"] = ("CẢ HAI MÁY đều tự nhận là bản chính" if both_primary
                           else "bản sao, chỉ đọc" if peer_role == "standby" else "bản chính, đang nhận ghi")
        connections = peer.get("app_connections")
        if connections is None:
            other["manager_state"] = "unknown"
        elif connections == 0:
            other["manager_state"] = "off_ready"     # không tiến trình nào nối vào cơ sở dữ liệu ứng dụng ở máy đó
        else:
            other["manager_state"] = "running"

    # Ai đang là máy chính
    if db_role == "primary":
        primary = {"node": node, "label": node_label(node), "state": "running"}
    elif peer_role == "primary":
        primary = {"node": peer_name, "label": node_label(peer_name), "state": "running"}
    else:
        primary = {"node": None, "label": None, "state": "unknown"}
    if db_role == "primary" and peer_role == "primary":
        primary["state"] = "error"

    return {
        "generated_at": now,
        "node": {"name": node, "label": node_label(node), "db_role": db_role, "mode": mode,
                 "manager_id": manager_id, "background_mode": background_mode,
                 "commit": version.get("commit"), "commit_recorded_at": version.get("recorded_at"),
                 "started_at": _iso(STARTED_AT), "checked_at": local.get("checked_at") or now,
                 "state": "running" if local_ok else "unknown"},
        "members": out_members,
        "background": background,
        "agents": agents,
        "replication": replication,
        "peer": other,
        "incidents": {"local": local.get("incidents") if local_ok else None,
                      "peer": peer.get("incidents") if peer_reachable else None,
                      "peer_basis": peer.get("incidents_basis") if peer_reachable else None},
        "primary": primary,
        "failover_events": (local.get("failover_events") or []) if local_ok else [],
    }


def _int(value: Any) -> Optional[int]:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------------------------------------------- bộ đệm

async def _cached(key: str, ttl: float, produce: Callable) -> Any:
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < ttl:
        return hit[1]
    lock = _locks.setdefault(key, asyncio.Lock())
    async with lock:
        hit = _cache.get(key)
        if hit and time.monotonic() - hit[0] < ttl:
            return hit[1]
        value = await produce()
        _cache[key] = (time.monotonic(), value)
        return value


def reset_cache() -> None:
    _cache.clear()
    _locks.clear()


async def snapshot(session_factory: Callable) -> Dict[str, Any]:
    """Trạng thái hiện tại. Chỉ đọc; mỗi nguồn được hỏi lại nhiều nhất một lần trong thời gian giữ tạm của nó."""
    from app.core import runtime_mode
    from app.services.core import presence
    from app.websocket.connection_manager import connection_manager

    shared = presence.shared()
    configured = members_config()
    mode = "ha" if (shared and configured) else "single"
    # Một Manager không đặt LARP_MANAGER_ID nên presence.manager_id() là mã container (chuỗi hex khó đọc):
    # hiện tên dịch vụ trong Compose, thứ người vận hành gõ trong `docker compose logs manager`.
    manager_id = presence.manager_id() if (mode == "ha" or _env("LARP_MANAGER_ID")) else SINGLE_MANAGER_NAME

    async def local_part() -> Dict[str, Any]:
        if mode == "ha":
            probes = await probe_members([(m["name"], m["name"]) for m in configured])
            members = [{**m, **p} for m, p in zip(configured, probes)]
        else:   # một Manager: chỉ có chính tiến trình này, hỏi qua cổng nội bộ của nó
            probe = await probe_member(manager_id, "127.0.0.1")
            members = [{**probe, "role": "web", "self": True}]
        local = await local_facts(session_factory, shared)
        holder = None
        address = local.get("lock_holder_addr") if local.get("ok") else None
        if mode == "ha" and address:
            for _attempt in range(2):
                for member in configured:
                    if address in await _resolve(member["name"]):
                        holder = member["name"]
                        break
                if holder:
                    break
        return {"members": members, "local": local, "holder": holder}

    here, peer = await asyncio.gather(_cached("local", LOCAL_TTL, local_part),
                                      _cached("peer", PEER_TTL, lambda: peer_facts(session_factory)))
    return assemble(node=node_name(), mode=mode, manager_id=manager_id,
                    background_mode=runtime_mode.background_mode(), version=code_version(),
                    members=here["members"], local=here["local"], peer=peer,
                    connected_here=set(connection_manager.active_connections), lock_holder=here["holder"],
                    connected_paths=dict(getattr(connection_manager, "connection_paths", {})))
