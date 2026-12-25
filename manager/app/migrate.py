"""``python -m app.migrate`` — tạo bảng và nạp dữ liệu gốc MỘT LẦN rồi thoát (service ``migrate`` của chế độ chia tải).

Hai Manager khởi động cùng lúc trên cơ sở dữ liệu trống sẽ cùng tạo bảng và một cái chết. Ở chế độ chia tải việc này
do đúng một tiến trình làm; ``manager``, ``manager2``, ``worker`` chỉ khởi động sau khi nó thoát với mã 0 và không tự
tạo bảng (``LARP_SCHEMA_INIT=off``).

Không bao giờ chạy trên một PostgreSQL đang là bản sao, và không chạy khi cổng gác vai trò không cho máy này làm máy
chính (máy bên kia đang là chính, hoặc không hỏi được). Mã thoát: 0 xong · 3 máy này là bản sao · 4 cổng gác không cho
· 5 PostgreSQL không trả lời.
"""
from __future__ import annotations

import asyncio
import os
import sys


def say(text: str) -> None:
    print(f"[migrate] {text}", flush=True)


async def run() -> int:
    from app import role_guard

    if (os.environ.get("DATABASE_URL") or "").startswith("postgresql"):
        role = "down"
        for _ in range(30):
            role = await role_guard.local_role()
            if role != "down":
                break
            await asyncio.sleep(2)
        if role == "down":
            say("PostgreSQL của máy này không trả lời sau 60 giây — không làm gì.")
            return 5
        if role == "standby":
            say("PostgreSQL của máy này đang là BẢN SAO chỉ đọc — không tạo bảng trên bản sao.")
            return 3
        if role_guard.enabled():
            decision, _, _ = await role_guard.observe()
            if not decision.start:
                say(f"Cổng gác vai trò không cho máy này chạy ({decision.code}): {decision.message}")
                return 4
    from app.main import create_schema, seed_data

    await create_schema()
    await seed_data()
    say("Xong: bảng và dữ liệu gốc đã sẵn sàng.")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(run()))
