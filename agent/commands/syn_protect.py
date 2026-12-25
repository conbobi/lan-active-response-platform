"""syn_protect / syn_unprotect: bật/gỡ giảm nhẹ SYN flood theo từng IP nguồn.

Chạy đồng bộ dưới firewall_lock trong thread riêng (như block_ip). Sau khi bật,
hẹn giờ tự gỡ sau TTL ngay trong Agent; nếu Agent tắt trước khi hết giờ thì
syn_protect.recover() lúc khởi động sẽ dọn nốt (xem agent khởi động)."""
import asyncio
import logging
import os

from firewall_control import firewall_lock
from network_sources import CollectionError
from syn_protect import DEFAULT_TTL_SECONDS, SynProtect

from .base import BaseCommand

logger = logging.getLogger(__name__)

_AUTO_REMOVE_TASKS = set()  # giữ tham chiếu để task không bị thu gom


def _manager_ip_fallback():
    """Suy ra IP Manager từ MANAGER_URL (chỉ dùng khi lệnh không kèm manager_ip)."""
    url = os.getenv("MANAGER_URL", "")
    try:
        from urllib.parse import urlparse
        host = urlparse(url).hostname
        return host
    except (ValueError, ImportError):
        return None


def _manager_ips():
    """Địa chỉ của CẢ HAI đường tới Manager (công khai: các địa chỉ tên miền phân giải ra; nội bộ: LAN_MANAGER_URL),
    bất kể Agent đang đi đường nào. Không phân giải được thì trả danh sách rỗng, không làm hỏng lệnh."""
    try:
        import manager_path
        return [str(address) for address, _port, _path in manager_path.resolved_endpoints()]
    except Exception:  # noqa: BLE001
        return []


class SynProtectCommand(BaseCommand):
    name = "syn_protect"

    async def execute(self, params, websocket):
        protect_id = params.get("protect_id") or params.get("action_id") or params.get("command_id")
        manager_ip = params.get("manager_ip") or _manager_ip_fallback()
        sources = params.get("sources") or ([params["ip"]] if params.get("ip") else [])
        ttl = int(params.get("ttl_seconds") or DEFAULT_TTL_SECONDS)
        manager_ips = _manager_ips()

        def apply():
            with firewall_lock():
                return SynProtect().enable(protect_id, manager_ip, sources,
                                           syn_limit=params.get("syn_limit"),
                                           burst=params.get("burst"), ttl_seconds=ttl,
                                           manager_ips=manager_ips)
        try:
            receipt = await asyncio.to_thread(apply)
        except (CollectionError, OSError, ValueError) as error:
            return {"status": "failed", "message": str(error),
                    "receipt": {"status": "failed", "code": "EXECUTION_ERROR", "message": str(error)}}

        if receipt.get("status") in ("applied", "already_applied"):
            self._schedule_auto_remove(protect_id, ttl)
            return {"status": "success", "message": "Đã bật syn_protect (tự gỡ sau %ds)" % ttl,
                    "receipt": receipt}
        return {"status": "failed", "message": "Không bật được syn_protect", "receipt": receipt}

    def _schedule_auto_remove(self, protect_id, ttl):
        async def remove_later():
            try:
                await asyncio.sleep(ttl)
                def undo():
                    with firewall_lock():
                        return SynProtect().disable(protect_id)
                await asyncio.to_thread(undo)
                logger.info("syn_protect %s: đã tự gỡ sau TTL", protect_id)
            except Exception as error:  # chỉ ghi log, không làm hỏng Agent
                logger.warning("syn_protect %s: tự gỡ thất bại: %s", protect_id, error)
        task = asyncio.ensure_future(remove_later())
        _AUTO_REMOVE_TASKS.add(task)
        task.add_done_callback(_AUTO_REMOVE_TASKS.discard)


class SynUnprotectCommand(BaseCommand):
    name = "syn_unprotect"

    async def execute(self, params, websocket):
        def undo():
            with firewall_lock():
                return SynProtect().disable(params.get("protect_id"))
        try:
            receipt = await asyncio.to_thread(undo)
            return {"status": "success", "message": "Đã gỡ syn_protect", "receipt": receipt}
        except (CollectionError, OSError, ValueError) as error:
            return {"status": "failed", "message": str(error),
                    "receipt": {"status": "failed", "code": "EXECUTION_ERROR", "message": str(error)}}
