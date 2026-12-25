"""/healthz chỉ trả trạng thái — không lộ thông tin cơ sở dữ liệu, và báo 503 khi không phục vụ được."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from sqlalchemy.ext.asyncio import create_async_engine

from app.api import healthz


class BrokenEngine:
    def connect(self):
        raise ConnectionRefusedError("could not connect to server at db:5432 user=larp password=hunter2")


class HangingEngine:
    def connect(self):
        class Ctx:
            async def __aenter__(self):
                await asyncio.sleep(30)

            async def __aexit__(self, *exc):
                return False
        return Ctx()


async def test_ok_when_the_database_answers():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    response = await healthz.health_response(engine)
    await engine.dispose()
    assert response.status_code == 200
    assert json.loads(response.body) == {"status": "ok"}              # nothing else: no version, no pool, no DSN
    assert response.headers["cache-control"] == "no-store"


async def test_503_and_no_details_when_the_database_is_down():
    response = await healthz.health_response(BrokenEngine())
    assert response.status_code == 503
    assert json.loads(response.body) == {"status": "unavailable"}
    assert b"db:5432" not in response.body and b"hunter2" not in response.body


async def test_a_hung_database_counts_as_unavailable_quickly():
    assert await healthz.database_answers(HangingEngine(), timeout=0.05) is False


def test_nginx_health_goes_to_the_manager_not_to_the_web_page():
    conf = (Path(__file__).resolve().parents[3] / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    block = conf[conf.index("location = /health"):conf.index("location @health_down")]
    assert "proxy_pass $manager_upstream/healthz;" in block and "try_files" not in block
    assert conf.index("location = /health") < conf.index("location /api/")
    assert """return 503 '{"status":"unavailable"}';""" in conf
