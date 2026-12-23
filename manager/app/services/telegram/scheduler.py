"""In-process Telegram alert loop, inside the Manager process (no webhook, no public URL, no extra package).

Reuses the Manager's own asyncio Scheduler for cancellation at shutdown. Everything is gated by
TELEGRAM_ALERT_ENABLED; with the flag off (the default) nothing is scheduled and no token is touched.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Callable, Optional

from app.core.config import settings

logger = logging.getLogger("larp.telegram")


def register(scheduler, session_factory: Callable) -> Optional[asyncio.Task]:
    """Schedule the single alert+poll loop when enabled and configured. Returns the task, or None."""
    if not settings.TELEGRAM_ALERT_ENABLED:
        logger.info("Telegram alerts disabled (TELEGRAM_ALERT_ENABLED=false): no bot loop scheduled.")
        return None
    token = settings.TELEGRAM_BOT_TOKEN
    admin_chat_id = settings.TELEGRAM_ADMIN_CHAT_ID
    if not token or not admin_chat_id:
        # Never log the token; just say which knobs are missing.
        logger.warning("Telegram alerts enabled but TELEGRAM_BOT_TOKEN/TELEGRAM_ADMIN_CHAT_ID not set: staying dormant.")
        return None

    from app.services.telegram import alerts
    from app.services.telegram.bot import TelegramBot

    bot = TelegramBot(token)
    admin = str(admin_chat_id)
    interval = settings.TELEGRAM_POLL_INTERVAL_SECONDS

    async def loop():
        await asyncio.sleep(10)  # let startup settle
        try:
            await bot.set_my_commands(alerts.BOT_COMMANDS)
        except Exception:  # noqa: BLE001
            pass
        logger.info("Telegram alert bot started (poll every %ss).", interval)
        while True:
            try:
                await alerts.send_new_incident_alerts(session_factory, bot, admin)
                await alerts.process_updates(session_factory, bot, admin)
            except asyncio.CancelledError:
                logger.info("Telegram alert loop cancelled.")
                break
            except Exception:  # noqa: BLE001 - a bad cycle must not kill the loop
                logger.exception("Telegram alert cycle failed")
            try:
                await asyncio.sleep(interval)
            except asyncio.CancelledError:
                break

    task = asyncio.create_task(loop())
    try:
        scheduler._tasks.append(task)  # reuse the Manager Scheduler's cancellation at shutdown
    except Exception:  # noqa: BLE001
        pass
    return task
