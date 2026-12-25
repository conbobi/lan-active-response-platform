"""Chế độ nhiều tiến trình (chia tải): LARP_BACKGROUND, LARP_SCHEMA_INIT, khóa việc nền, migrate, cổng gác báo một
lần. Không ca nào chạm larpdb thật."""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app import main as app_main
from app import migrate, role_guard
from app.core import runtime_mode
from app.services.core import background_lock, presence

pytestmark = pytest.mark.asyncio

KEYS = SimpleNamespace(JWT_SECRET_KEY="j" * 40, OPERATOR_SESSION_KEY="o" * 40)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("LARP_BACKGROUND", "LARP_SCHEMA_INIT", "LARP_SHARED_PRESENCE", "LARP_CLUSTER_EVENTS",
                 "LARP_MANAGER_ID", "ROLE_GUARD_NOTIFY_ONCE", "ROLE_STATUS_NAME"):
        monkeypatch.delenv(name, raising=False)
    yield


# ── runtime_mode ─────────────────────────────────────────────────────────────────────────────────────────────────
async def test_defaults_are_the_single_manager_system():
    assert runtime_mode.background_mode() == "on"
    assert runtime_mode.schema_init() is True
    assert runtime_mode.multi_process() is False
    runtime_mode.require_shared_keys(SimpleNamespace(JWT_SECRET_KEY=None, OPERATOR_SESSION_KEY=None))   # không đòi gì


async def test_bad_background_value_stops_startup(monkeypatch):
    monkeypatch.setenv("LARP_BACKGROUND", "maybe")
    with pytest.raises(SystemExit) as stop:
        runtime_mode.background_mode()
    assert "LARP_BACKGROUND" in str(stop.value)


@pytest.mark.parametrize("flag,value", [("LARP_BACKGROUND", "off"), ("LARP_BACKGROUND", "only"),
                                        ("LARP_SHARED_PRESENCE", "1"), ("LARP_SCHEMA_INIT", "off")])
async def test_missing_shared_key_stops_startup_and_names_only_the_variable(monkeypatch, flag, value):
    monkeypatch.setenv(flag, value)
    secret = "s3cr3t-value-that-must-never-be-printed-0000"
    with pytest.raises(SystemExit) as stop:
        runtime_mode.require_shared_keys(SimpleNamespace(JWT_SECRET_KEY=secret, OPERATOR_SESSION_KEY=None))
    assert "OPERATOR_SESSION_KEY" in str(stop.value) and "JWT_SECRET_KEY" not in str(stop.value)
    assert secret not in str(stop.value)
    runtime_mode.require_shared_keys(KEYS)      # đủ cả hai thì qua


# ── lifespan theo từng chế độ ────────────────────────────────────────────────────────────────────────────────────
class _Lifespan:
    """Chạy lifespan của app với mọi việc nặng được thay bằng bộ đếm."""

    def __init__(self, monkeypatch):
        self.calls = []
        self.scheduler = MagicMock()
        monkeypatch.setattr(app_main, "settings", SimpleNamespace(**vars(KEYS)), raising=False)
        monkeypatch.setattr(app_main, "create_schema", self._record("schema"))
        monkeypatch.setattr(app_main, "seed_data", self._record("seed"))
        monkeypatch.setattr(app_main, "start_jobs", self._record("jobs", self.scheduler))
        monkeypatch.setattr(app_main, "uses_ephemeral_key", lambda: False)
        from app.services.ai import ollama_json
        from app.services.vuln_intel import assessment
        monkeypatch.setattr(ollama_json, "start_warmup", lambda: None)

        async def recover(_factory, *, only_stale=False):
            self.calls.append("recover_stale" if only_stale else "recover_all")
            return {}

        monkeypatch.setattr(assessment, "recover_interrupted", recover)
        monkeypatch.setattr(presence, "start", lambda _factory: self.calls.append("presence"))

    def _record(self, name, result=None):
        async def call(*_args, **_kwargs):
            self.calls.append(name)
            return result
        return call

    async def run(self, settle=0.0):
        async with app_main.lifespan(app_main.app):
            await asyncio.sleep(settle)
            started = list(self.calls)
        return started


async def test_mode_on_starts_everything_in_the_old_order(monkeypatch):
    life = _Lifespan(monkeypatch)
    assert await life.run() == ["schema", "recover_all", "seed", "jobs", "presence"]
    life.scheduler.stop_all.assert_called_once()


async def test_mode_off_runs_no_background_work_and_no_recovery(monkeypatch):
    monkeypatch.setenv("LARP_BACKGROUND", "off")
    monkeypatch.setenv("LARP_SCHEMA_INIT", "off")
    life = _Lifespan(monkeypatch)
    assert await life.run() == ["presence"]
    life.scheduler.stop_all.assert_not_called()


async def test_mode_only_runs_jobs_behind_the_lock_with_stale_only_recovery(monkeypatch):
    monkeypatch.setenv("LARP_BACKGROUND", "only")
    monkeypatch.setenv("LARP_SCHEMA_INIT", "off")
    life = _Lifespan(monkeypatch)
    started = await life.run(settle=0.05)       # SQLite: không có khóa, chạy thẳng
    assert started == ["presence", "recover_stale", "jobs"]
    await asyncio.sleep(0.05)
    life.scheduler.stop_all.assert_called_once()      # tắt worker → dừng việc nền


def _served(application, path, kind="http", method="GET"):
    """Ứng dụng có tuyến nào nhận đường dẫn này không (kể cả tuyến nằm trong router được gắn vào)."""
    from starlette.routing import Match
    scope = {"type": kind, "path": path, "root_path": "", "method": method, "headers": [], "query_string": b""}
    return any(route.matches(scope)[0] != Match.NONE for route in application.routes)


async def test_worker_has_no_api_and_no_agent_socket(monkeypatch):
    import importlib
    monkeypatch.setenv("LARP_BACKGROUND", "only")
    try:
        worker = importlib.reload(app_main)
        assert _served(worker.app, "/health") and _served(worker.app, "/healthz")
        assert not _served(worker.app, "/ws/agent", "websocket")
        assert not _served(worker.app, "/ws/dashboard", "websocket")
        assert not _served(worker.app, "/api/v1/auth/login", method="POST")
        assert not _served(worker.app, "/api/v1/access-control/blocks")
        assert not _served(worker.app, "/api/v1/incidents")
    finally:
        monkeypatch.delenv("LARP_BACKGROUND")
        normal = importlib.reload(app_main)
    assert _served(normal.app, "/ws/agent", "websocket") and _served(normal.app, "/ws/dashboard", "websocket")
    assert _served(normal.app, "/api/v1/access-control/blocks") and _served(normal.app, "/api/v1/auth/login", method="POST")


# ── khóa việc nền ────────────────────────────────────────────────────────────────────────────────────────────────
class _FakeConn:
    def __init__(self, engine):
        self.engine, self.closed = engine, False

    async def execution_options(self, **_):
        return self

    async def execute(self, statement, _params=None):
        sql = str(statement)
        if "pg_try_advisory_lock" in sql:
            got = self.engine.holder is None
            if got:
                self.engine.holder = self
            return SimpleNamespace(scalar=lambda: got)
        if self.engine.broken and self.engine.holder is self:
            raise ConnectionError("server closed the connection")
        return SimpleNamespace(scalar=lambda: 1)

    async def close(self):
        self.closed = True
        if self.engine.holder is self:
            self.engine.holder = None


class _FakeEngine:
    dialect = SimpleNamespace(name="postgresql")

    def __init__(self):
        self.holder, self.broken = None, False

    async def connect(self):
        return _FakeConn(self)


async def _spin(seconds=0.08):
    await asyncio.sleep(seconds)


async def test_second_worker_waits_while_the_first_holds_the_lock():
    engine, log = _FakeEngine(), []

    def worker(name):
        async def start():
            log.append(f"{name}:start")
            return name
        return asyncio.create_task(background_lock.hold_and_run(
            engine, start, lambda handle: log.append(f"{handle}:stop"), retry_seconds=0.02, ping_seconds=0.02))

    first = worker("w1")
    await _spin()
    second = worker("w2")
    await _spin()
    assert log == ["w1:start"]                         # worker thứ hai đứng chờ, không chạy việc nền

    first.cancel()
    await asyncio.gather(first, return_exceptions=True)
    await _spin()
    assert log == ["w1:start", "w1:stop", "w2:start"]  # worker đầu tắt → worker thứ hai nhận khóa và chạy
    second.cancel()
    await asyncio.gather(second, return_exceptions=True)
    assert log[-1] == "w2:stop" and engine.holder is None


async def test_losing_the_lock_connection_stops_the_jobs_then_reacquires():
    engine, log = _FakeEngine(), []

    async def start():
        log.append("start")
        return "w"

    task = asyncio.create_task(background_lock.hold_and_run(
        engine, start, lambda _handle: log.append("stop"), retry_seconds=0.02, ping_seconds=0.02))
    await _spin()
    engine.broken = True                               # PostgreSQL khởi động lại / chuyển máy
    await _spin()
    assert log[:2] == ["start", "stop"]
    engine.broken = False
    await _spin()
    assert log[:3] == ["start", "stop", "start"]
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


# ── migrate ──────────────────────────────────────────────────────────────────────────────────────────────────────
async def test_migrate_refuses_a_standby_database(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@db:5432/x")
    monkeypatch.setattr(role_guard, "local_role", AsyncMock(return_value="standby"))
    created = AsyncMock()
    monkeypatch.setattr(app_main, "create_schema", created)
    assert await migrate.run() == 3
    created.assert_not_called()


async def test_migrate_refuses_when_the_role_guard_holds(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@db:5432/x")
    monkeypatch.setenv("ROLE_GUARD_ENABLED", "true")
    monkeypatch.setattr(role_guard, "local_role", AsyncMock(return_value="primary"))
    monkeypatch.setattr(role_guard, "observe", AsyncMock(return_value=(
        role_guard.Decision(False, "peer_is_primary"), "primary", "primary")))
    created = AsyncMock()
    monkeypatch.setattr(app_main, "create_schema", created)
    assert await migrate.run() == 4
    created.assert_not_called()


async def test_migrate_creates_schema_and_seed_on_a_primary(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@db:5432/x")
    monkeypatch.delenv("ROLE_GUARD_ENABLED", raising=False)
    monkeypatch.setattr(role_guard, "local_role", AsyncMock(return_value="primary"))
    created, seeded = AsyncMock(), AsyncMock()
    monkeypatch.setattr(app_main, "create_schema", created)
    monkeypatch.setattr(app_main, "seed_data", seeded)
    assert await migrate.run() == 0
    created.assert_awaited_once()
    seeded.assert_awaited_once()


# ── cổng gác: ba container, một tin Telegram ─────────────────────────────────────────────────────────────────────
async def test_role_guard_alert_is_sent_once_for_three_containers(monkeypatch, tmp_path):
    monkeypatch.setenv("ROLE_DIR", str(tmp_path))
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123:abc")
    monkeypatch.setenv("TELEGRAM_ADMIN_CHAT_ID", "42")
    monkeypatch.setenv("ROLE_GUARD_NOTIFY_ONCE", "1")
    sent = []
    monkeypatch.setattr(role_guard.urllib.request, "urlopen",
                        lambda url, data=None, timeout=None: sent.append(data) or MagicMock())
    for _container in ("manager", "manager2", "worker"):
        role_guard.notify("Máy bên kia ĐANG LÀ MÁY CHÍNH.")
    assert len(sent) == 1
    role_guard.notify("Dừng Manager đang chạy.")           # nội dung khác thì vẫn báo
    assert len(sent) == 2
    assert "123:abc" not in (tmp_path / "last_notify.json").read_text()


async def test_role_guard_alert_is_not_deduplicated_without_the_flag(monkeypatch, tmp_path):
    monkeypatch.setenv("ROLE_DIR", str(tmp_path))
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123:abc")
    monkeypatch.setenv("TELEGRAM_ADMIN_CHAT_ID", "42")
    sent = []
    monkeypatch.setattr(role_guard.urllib.request, "urlopen",
                        lambda url, data=None, timeout=None: sent.append(data) or MagicMock())
    role_guard.notify("x")
    role_guard.notify("x")
    assert len(sent) == 2 and not (tmp_path / "last_notify.json").exists()     # như trước khi có chia tải


async def test_each_container_writes_its_own_status_file(monkeypatch, tmp_path):
    monkeypatch.setenv("ROLE_DIR", str(tmp_path))
    decision = role_guard.Decision(True, "peer_is_standby")
    role_guard.write_status("running", decision, "primary", "standby", 0.0)
    monkeypatch.setenv("ROLE_STATUS_NAME", "status.worker.json")
    role_guard.write_status("running", decision, "primary", "standby", 0.0)
    assert sorted(p.name for p in tmp_path.glob("status*.json")) == ["status.json", "status.worker.json"]
