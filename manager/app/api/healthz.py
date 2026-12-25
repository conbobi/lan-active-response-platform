"""/healthz — câu trả lời "Manager có đang phục vụ được không" cho bên ngoài (Nginx /health, script chuyển máy).

Chỉ trả {"status": "ok"} hoặc {"status": "unavailable"}: không tên dự án, không phiên bản, không thông tin
về cơ sở dữ liệu. (/health nội bộ của Manager vẫn giữ nguyên cho healthcheck của Docker.)
"""
from __future__ import annotations

import asyncio

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

router = APIRouter()
NO_STORE = {"Cache-Control": "no-store"}


async def database_answers(engine, timeout: float = 3.0) -> bool:
    async def ping() -> None:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))

    try:
        await asyncio.wait_for(ping(), timeout)
        return True
    except Exception:  # noqa: BLE001 — mọi lỗi đều là "không phục vụ được"; không đưa chi tiết ra ngoài
        return False


async def health_response(engine) -> JSONResponse:
    ok = await database_answers(engine)
    return JSONResponse({"status": "ok" if ok else "unavailable"}, status_code=200 if ok else 503, headers=NO_STORE)


@router.get("/healthz", include_in_schema=False)
async def healthz() -> JSONResponse:
    from app.core.database import async_engine

    return await health_response(async_engine)
