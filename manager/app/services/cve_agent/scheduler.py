"""In-process periodic CVE/KEV load, inside the Manager process (no host crontab, no shell script).

Uses the Manager's own asyncio Scheduler (app.services.core.scheduler) so it needs no extra package and ships
with a plain ``docker compose down && up -d`` — no image rebuild. Everything is gated by AI_CVE_AGENT_ENABLED.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Callable, Optional

from app.core.config import settings

logger = logging.getLogger("larp.cve_agent.scheduler")


def register(scheduler, session_factory: Callable) -> Optional[asyncio.Task]:
    """Schedule the periodic load when the feature flag is on. Returns the asyncio task (or None when disabled).

    The task is appended to the Manager Scheduler's task list so the existing shutdown path cancels it.
    """
    if not settings.AI_CVE_AGENT_ENABLED:
        logger.info("CVE agent disabled (AI_CVE_AGENT_ENABLED=false): no CVE/KEV load scheduled.")
        return None
    from app.services.cve_agent import sync

    interval = max(1, settings.AI_CVE_SYNC_INTERVAL_HOURS) * 3600

    async def loop():
        await asyncio.sleep(45)  # let startup settle, then first load
        while True:
            try:
                await sync.run_sync(session_factory, trigger="schedule")
            except asyncio.CancelledError:
                logger.info("CVE agent load cancelled.")
                break
            except Exception:  # noqa: BLE001 - a bad load must not kill the loop
                logger.exception("CVE agent scheduled load failed")
            try:
                await asyncio.sleep(interval)
            except asyncio.CancelledError:
                break

    task = asyncio.create_task(loop())
    try:
        scheduler._tasks.append(task)  # reuse the Manager Scheduler's cancellation at shutdown
    except Exception:  # noqa: BLE001
        pass
    logger.info("CVE agent: CVE/KEV load every %sh (first run in 45s).", settings.AI_CVE_SYNC_INTERVAL_HOURS)
    return task
