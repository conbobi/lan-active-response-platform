import asyncio
import logging
from typing import Callable, Any, List, Optional
from datetime import datetime, timezone

from app.core.config import settings
from app.core.database import AsyncSessionLocal

logger = logging.getLogger(__name__)


class Scheduler:
    """
    Background Task Scheduler managing periodic asynchronous jobs.
    """
    def __init__(self):
        self._tasks: List[asyncio.Task] = []
        self._running = False

    def schedule_task(self, interval_seconds: float, func: Callable, *args: Any, **kwargs: Any) -> asyncio.Task:
        """Schedule a function to run periodically at fixed interval_seconds."""
        async def loop():
            logger.info(f"Scheduled task '{func.__name__}' started with interval {interval_seconds}s.")
            while True:
                try:
                    await asyncio.sleep(interval_seconds)
                    if asyncio.iscoroutinefunction(func):
                        await func(*args, **kwargs)
                    else:
                        func(*args, **kwargs)
                except asyncio.CancelledError:
                    logger.info(f"Scheduled task '{func.__name__}' cancelled.")
                    break
                except Exception as e:
                    logger.error(f"Error in scheduled task '{func.__name__}': {e}", exc_info=True)

        task = asyncio.create_task(loop())
        self._tasks.append(task)
        return task

    def stop_all(self):
        """Cancel all running background tasks."""
        for task in self._tasks:
            if not task.done():
                task.cancel()
        self._tasks.clear()


async def start_background_tasks(scheduler: Optional[Scheduler] = None) -> Scheduler:
    """
    Initialize and start all application background tasks:
    - Dead agent sweep (periodic)
    - Threat feed sync (periodic)
    - ML anomaly baseline retrain (periodic)
    - Auto-rollback verification (periodic)
    """
    if scheduler is None:
        scheduler = Scheduler()

    logger.info("Dead Agent Sweep background task started")
    logger.info("Threat Feed Sync started")
    logger.info("ML Anomaly Training started")
    logger.info("Auto-Rollback background task started")

    # 1. Dead Agent Sweep (periodic)
    async def periodic_dead_agent_sweep():
        async with AsyncSessionLocal() as session:
            try:
                from app.services.agent.agent_service import AgentService
                agent_svc = AgentService(session)
                await agent_svc.sweep_dead_agents(
                    threshold_seconds=settings.DEAD_AGENT_TIMEOUT_SECONDS
                )
                await session.commit()
            except Exception as e:
                await session.rollback()
                logger.error(f"Error in dead agent sweep job: {e}", exc_info=True)

    scheduler.schedule_task(
        interval_seconds=settings.SWEEP_INTERVAL_SECONDS,
        func=periodic_dead_agent_sweep
    )

    # 2. Threat Feed Sync (every 6 hours)
    async def periodic_feed_sync():
        try:
            from app.services.detection.threat_intelligence_service import ThreatIntelligenceService
            async with AsyncSessionLocal() as session:
                ti_svc = ThreatIntelligenceService(session)
                await ti_svc.sync_all_feeds()
        except Exception as e:
            logger.error(f"Error in periodic threat feed sync: {e}")

    scheduler.schedule_task(21600, periodic_feed_sync)

    # 2b. CVE intelligence sync: checked every 5 minutes, runs when the admin-configured interval has elapsed
    #     (default off: a sync makes outbound requests to NVD / OSV / CISA KEV).
    async def periodic_vuln_intel_sync():
        from app.services.vuln_intel import assessment, monitor
        try:  # inventory tasks the Agent never answered → TIMEOUT (the onboarding check backs off and retries)
            await assessment.sweep(AsyncSessionLocal)
            await assessment.recover_interrupted(AsyncSessionLocal, only_stale=True)  # dead tasks never stay RUNNING
        except Exception:
            logger.exception("inventory request sweep failed")
        async with AsyncSessionLocal() as session:
            is_due = await monitor.due(session)
            await session.commit()
        if is_due:
            await monitor.run_sync(AsyncSessionLocal, trigger="schedule", actor="scheduler")

    scheduler.schedule_task(300, periodic_vuln_intel_sync)

    # 3. ML Anomaly Baseline Retrain (every 24 hours)
    async def periodic_ml_retrain():
        try:
            from app.repositories.agent_repository import AgentRepository
            from app.services.detection.ml_anomaly_service import MLAnomalyService
            async with AsyncSessionLocal() as session:
                agent_repo = AgentRepository(session)
                ml_svc = MLAnomalyService(session)
                agents = await agent_repo.list()
                for ag in agents:
                    await ml_svc.train_agent_baseline(ag.id)
        except Exception as e:
            logger.error(f"Error in periodic ML baseline retrain: {e}")

    scheduler.schedule_task(86400, periodic_ml_retrain)

    # 4. Auto-Rollback check (every 5 seconds)
    async def periodic_auto_rollback():
        try:
            from app.repositories.response_action_repository import ResponseActionRepository
            from app.services.response.rollback_service import RollbackService
            from app.services.common.setting_service import SettingService

            now = datetime.now(timezone.utc)
            async with AsyncSessionLocal() as session:
                setting_svc = SettingService(session)
                app_settings = await setting_svc.get_auto_rollback_settings()
                if not app_settings.get("enabled", True):
                    return

                action_repo = ResponseActionRepository(session)
                expired = await action_repo.get_expired_actions(now)
                if not expired:
                    return

                rollback_svc = RollbackService(session)
                for act in expired:
                    try:
                        logger.info(f"Auto-rollback triggering for action '{act.id}' (expired at {act.auto_rollback_at}).")
                        await rollback_svc.rollback_action(
                            action_id=act.id,
                            reason=f"Auto-rollback timeout expired (scheduled for {act.auto_rollback_at})",
                            actor="system"
                        )
                    except Exception as err:
                        logger.error(f"Error during auto-rollback of action '{act.id}': {err}")
        except Exception as e:
            logger.error(f"Error in periodic auto-rollback loop: {e}")

    scheduler.schedule_task(5, periodic_auto_rollback)

    from app.services.response.assist_worker import reconcile_pending
    scheduler.schedule_task(10, reconcile_pending)

    # 5. Network allowlist expiry sweep: disables entries past expires_at and logs the change.
    async def periodic_allowlist_expiry():
        try:
            from app.services.common.network_allowlist_service import NetworkAllowlistService
            async with AsyncSessionLocal() as session:
                expired = await NetworkAllowlistService(session).expire_due(actor="system")
                await session.commit()
                if expired:
                    logger.info(f"Network allowlist: {expired} entry(ies) auto-disabled on expiry.")
        except Exception as e:
            logger.error(f"Error in periodic network allowlist expiry sweep: {e}")

    scheduler.schedule_task(settings.NETWORK_ALLOWLIST_SWEEP_INTERVAL_SECONDS, periodic_allowlist_expiry)

    # 6. AI Q&A retention: log rows older than QA_LOG_RETENTION_DAYS (and expired cached answers).
    async def periodic_qa_purge():
        try:
            from app.services.ai.qa_store import purge_expired
            async with AsyncSessionLocal() as session:
                removed = await purge_expired(session)
                if any(removed.values()):
                    logger.info(f"AI Q&A retention: removed {removed}.")
        except Exception as e:
            logger.error(f"Error in AI Q&A retention sweep: {e}")

    scheduler.schedule_task(6 * 3600, periodic_qa_purge)

    # 7. Auto-block TTL sweep: IP blocks created by Full Auto past their expires_at are auto-unblocked.
    async def periodic_block_expiry():
        try:
            from app.services.response import access_control
            async with AsyncSessionLocal() as session:
                removed = await access_control.expire_due_blocks(session, actor="system")
                await session.commit()
                if removed:
                    logger.info(f"Auto-block TTL: {removed} IP block(s) auto-unblock requested on expiry.")
        except Exception as e:
            logger.error(f"Error in periodic auto-block expiry sweep: {e}")

    scheduler.schedule_task(60, periodic_block_expiry)
    return scheduler
