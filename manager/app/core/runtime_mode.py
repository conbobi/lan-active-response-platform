"""Vai của một tiến trình Manager khi chạy nhiều tiến trình (chia tải). Mặc định mọi thứ như hệ thống một Manager.

``LARP_BACKGROUND``
    ``on``   (mặc định) nhận Agent + web và chạy việc nền — như trước nay.
    ``off``  chỉ nhận Agent và web: không chạy lịch việc nền, không lịch CVE, không bot Telegram, không gọi
             ``recover_interrupted`` lúc khởi động.
    ``only`` chỉ chạy việc nền (và bot Telegram); chỉ mở ``/health`` và ``/healthz``, không nhận Agent, không có API.
``LARP_SCHEMA_INIT``
    ``on`` (mặc định) tự tạo bảng và nạp dữ liệu gốc lúc khởi động. ``off``: không — việc đó do service ``migrate``
    làm một lần, để hai Manager khởi động cùng lúc không cùng tạo bảng.
"""
from __future__ import annotations

import os

_FALSE = {"0", "false", "no", "off"}
MODES = ("on", "off", "only")
SHARED_KEYS = ("JWT_SECRET_KEY", "OPERATOR_SESSION_KEY")


def background_mode() -> str:
    value = (os.environ.get("LARP_BACKGROUND") or "on").strip().lower()
    if value not in MODES:
        raise SystemExit(f"LARP_BACKGROUND không hợp lệ: chỉ nhận {', '.join(MODES)}.")
    return value


def schema_init() -> bool:
    return (os.environ.get("LARP_SCHEMA_INIT") or "on").strip().lower() not in _FALSE


def multi_process() -> bool:
    """Tiến trình này là một phần của hệ nhiều tiến trình (có Manager khác dùng chung cơ sở dữ liệu)."""
    from app.services.core import presence
    return presence.shared() or background_mode() != "on" or not schema_init()


def missing_shared_keys(settings) -> list[str]:
    """Tên các biến bắt buộc phải GIỐNG NHAU giữa các tiến trình mà đang trống. Không bao giờ trả giá trị."""
    return [name for name in SHARED_KEYS if not getattr(settings, name, None)]


def require_shared_keys(settings) -> None:
    """Nhiều tiến trình mà mỗi tiến trình tự sinh khóa ký riêng thì phiên đăng nhập ở Manager này bị Manager kia từ
    chối. Thiếu khóa thì dừng khởi động và nêu TÊN biến thiếu."""
    if not multi_process():
        return
    missing = missing_shared_keys(settings)
    if missing:
        raise SystemExit("Chế độ nhiều Manager cần các biến sau trong .env (hiện đang trống): " + ", ".join(missing))
