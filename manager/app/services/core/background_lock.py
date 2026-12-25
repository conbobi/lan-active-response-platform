"""Khóa "chỉ một tiến trình chạy việc nền" bằng advisory lock của PostgreSQL (chỉ dùng ở LARP_BACKGROUND=only).

Nếu ai đó lỡ bật hai worker, cả hai sẽ cùng gửi cảnh báo Telegram, cùng quét hết hạn, cùng đồng bộ CVE. Khóa này
được giữ trên MỘT kết nối riêng suốt thời gian worker chạy: worker thứ hai không lấy được khóa thì ghi log rồi đứng
chờ, thử lại định kỳ. Kết nối giữ khóa đứt (PostgreSQL khởi động lại, chuyển máy) thì dừng việc nền và xin lại khóa.
Cơ sở dữ liệu không phải PostgreSQL (SQLite khi thử) thì không có khóa: chạy thẳng.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Awaitable, Callable, Optional

from sqlalchemy import text

logger = logging.getLogger("larp.background_lock")

LOCK_KEYS = (823001, 1)        # cặp số cố định của "việc nền LARP"; không trùng khóa nào khác trong hệ thống
RETRY_SECONDS = 10.0
PING_SECONDS = 10.0


async def _try_lock(conn) -> bool:
    return bool((await conn.execute(text("select pg_try_advisory_lock(:a, :b)"),
                                    {"a": LOCK_KEYS[0], "b": LOCK_KEYS[1]})).scalar())


async def hold_and_run(engine, start: Callable[[], Awaitable[object]], stop: Callable[[object], None], *,
                       retry_seconds: float = RETRY_SECONDS, ping_seconds: float = PING_SECONDS) -> None:
    """Chạy mãi: xin khóa → ``start()`` → giữ khóa (ping) → mất khóa thì ``stop()`` và xin lại. Hủy task là dừng."""
    waiting_logged = False
    while True:
        conn, handle, running = None, None, False
        try:
            if engine.dialect.name != "postgresql":
                handle, running = await start(), True
                await asyncio.Event().wait()            # không có khóa để giữ: chạy tới khi bị hủy
            conn = await engine.connect()
            conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
            if not await _try_lock(conn):
                if not waiting_logged:
                    logger.warning("Một worker khác đang giữ khóa việc nền — worker này ĐỨNG CHỜ, không chạy việc nền.")
                    waiting_logged = True
                await conn.close()
                conn = None
                await asyncio.sleep(retry_seconds)
                continue
            waiting_logged = False
            logger.info("Đã giữ khóa việc nền — bắt đầu chạy việc nền.")
            handle, running = await start(), True
            while True:
                await asyncio.sleep(ping_seconds)
                await conn.execute(text("select 1"))    # kết nối giữ khóa còn sống không
        except asyncio.CancelledError:
            raise
        except Exception as error:  # noqa: BLE001
            logger.warning("Mất kết nối giữ khóa việc nền (%s) — dừng việc nền, sẽ xin lại khóa.", type(error).__name__)
        finally:
            if running:
                try:
                    stop(handle)
                except Exception:  # noqa: BLE001
                    logger.exception("Dừng việc nền lỗi")
            if conn is not None:
                try:
                    await asyncio.shield(conn.close())   # đóng kết nối = nhả khóa
                except BaseException:  # noqa: BLE001
                    pass
        await asyncio.sleep(retry_seconds)


def start(engine, start_jobs: Callable[[], Awaitable[object]], stop_jobs: Callable[[object], None]) -> Optional[asyncio.Task]:
    return asyncio.create_task(hold_and_run(engine, start_jobs, stop_jobs))
