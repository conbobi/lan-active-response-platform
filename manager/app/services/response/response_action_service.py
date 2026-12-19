import logging
import math
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.response_action import ResponseAction
from app.core.network_security import is_reserved_action
from app.core.response_safety import CONFIRMATION_REQUIRED, KILL_ACTIONS, VERIFIED_KILL_COMMANDS
from app.models.command import Command
from app.schemas.enums import CommandStatus, AgentStatus
from app.repositories.response_action_repository import ResponseActionRepository
from app.repositories.agent_repository import AgentRepository
from app.repositories.command_repository import CommandRepository
from app.services.core.command_dispatcher import command_dispatcher
from app.services.response.snapshot_service import SnapshotService
from app.services.common.audit_log_service import ActionAuditLogService
from app.services.common.setting_service import SettingService
from app.core.exceptions import (
    NotFoundError,
    BadRequestError,
    PolicyDeniedError,
    FlappingCooldownError
)

logger = logging.getLogger(__name__)

# ===== ACTION CLASSIFICATION =====
# Stateful actions — cần cooldown + auto-rollback (có thể toggle qua lại)
COOLDOWN_ACTIONS = {"isolate", "unisolate", "quarantine", "remove_registry"}

# One-shot actions — KHÔNG cooldown, KHÔNG auto-rollback (không thể undo).
NO_ROLLBACK_ACTIONS = {"kill_process", "kill_process_tree", "block_ip"}

# syn_protect: stateful, có auto-rollback. Manager hẹn gỡ sau TTL (mặc định 600s) →
# gửi syn_unprotect và chuyển trạng thái sang "đã tự gỡ"; Agent cũng tự gỡ như lớp an toàn.


class ResponseActionService:
    """
    Service quản lý toàn bộ vòng đời của Response Action:
    Capture snapshot -> Apply Action -> Dispatch Command -> Audit Log.
    """

    def __init__(self, session: AsyncSession):
        self.session = session
        self.action_repo = ResponseActionRepository(session)
        self.agent_repo = AgentRepository(session)
        self.cmd_repo = CommandRepository(session)
        self.snapshot_service = SnapshotService(session)
        self.audit_service = ActionAuditLogService(session)
        self.setting_service = SettingService(session)

    async def create_and_apply_action(
        self,
        agent_id: str,
        action_type: str,
        action_params: Optional[Dict[str, Any]] = None,
        incident_id: Optional[str] = None,
        actor: str = "analyst",
        auto_rollback_seconds: Optional[int] = None
    ) -> ResponseAction:
        """
        Tạo và áp dụng response action với snapshot bảo toàn trạng thái.
        """
        if incident_id and action_type not in {"unisolate", "restore_file", "restore_registry"}:
            from app.models.incident import Incident
            from app.services.response.http_investigation import http_behavior
            incident = await self.session.get(Incident, incident_id)
            if incident and http_behavior(incident):
                raise PolicyDeniedError(
                    "HTTP incidents use evidence-scoped proposals in AI Response Assist; host containment "
                    "requires verified process or socket evidence.", extra={"use": "response_assist"})
        if is_reserved_action(action_type):
            raise BadRequestError("Use the authenticated network action endpoint")
        action_params = dict(action_params or {})
        if action_type in {"kill", *VERIFIED_KILL_COMMANDS}:
            raise BadRequestError("Use kill_process or kill_process_tree with a verified target")
        if action_type in CONFIRMATION_REQUIRED and (action_params.get("confirmed") is not True
                or actor in {"system", "policy_engine", "risk_assessment"}):
            raise BadRequestError("Explicit operator confirmation is required")
        now = datetime.now(timezone.utc)

        # 1. Kiểm tra Agent tồn tại
        agent = await self.agent_repo.get(agent_id)
        if not agent:
            raise NotFoundError(f"Agent with ID '{agent_id}' was not found.")

        if action_type in KILL_ACTIONS:
            pid = action_params.get("pid")
            start = action_params.get("process_start_time")
            exe = action_params.get("exe_path")
            ppid = action_params.get("parent_pid")
            is_valid_exe = isinstance(exe, str) and (
                exe.startswith("/") or (len(exe) >= 3 and exe[1] == ":" and exe[2] in ("\\", "/"))
            )
            if (type(pid) is not int or pid <= 2 or type(ppid) is not int or ppid <= 0
                    or type(start) not in (int, float) or not math.isfinite(start) or start <= 0
                    or not is_valid_exe):
                raise BadRequestError("PID, start time, executable and parent PID are required")

            from app.repositories.process_info_repository import ProcessInfoRepository
            from app.services.common.agent_protection import check_agent_kill_protection
            procs = await ProcessInfoRepository(self.session).find_by_agent(agent_id)
            allowed, reason = check_agent_kill_protection(procs, pid)
            if not allowed:
                raise BadRequestError(f"Action rejected: {reason}")

        # 2. Kiểm tra Anti-Flapping Cooldown
        # Chỉ check cooldown cho stateful actions
        # Kill/block_ip là one-shot → không cần flapping protection
        if action_type in COOLDOWN_ACTIONS:
            cooldown_action = await self.action_repo.get_active_cooldown(agent_id, action_type, now)
            if (cooldown_action 
                and cooldown_action.cooldown_until 
                and cooldown_action.cooldown_until > now):
                diff_secs = int((cooldown_action.cooldown_until - now).total_seconds())
                raise FlappingCooldownError(
                    f"Agent '{agent_id}' is in response cooldown for '{action_type}' "
                    f"until {cooldown_action.cooldown_until.isoformat()} ({diff_secs}s remaining). "
                    "Action rejected to prevent flapping."
                )

        # 3. Chụp Snapshot trạng thái agent trước khi can thiệp
        snapshot = await self.snapshot_service.capture_snapshot(agent_id, action_type, action_params)

        # 4. Tính toán thời điểm Auto-Rollback & Cooldown
        settings = await self.setting_service.get_auto_rollback_settings()
        auto_rollback_at: Optional[datetime] = None
        cooldown_until: Optional[datetime] = None

        # Kill/block_ip KHÔNG có auto-rollback — không thể undo process đã chết
        if action_type in NO_ROLLBACK_ACTIONS:
            auto_rollback_at = None
            cooldown_until = None
            logger.info(
                f"[AUTO-ROLLBACK] Skipped for {action_type} (one-shot action)"
            )
        else:
            # Chỉ stateful actions mới có auto-rollback & cooldown
            if auto_rollback_seconds is not None:
                if auto_rollback_seconds > 0:
                    auto_rollback_at = now + timedelta(seconds=auto_rollback_seconds)
            elif settings.get("enabled", True):
                timeout_secs = settings.get("timeout_seconds", 300)
                if timeout_secs > 0:
                    auto_rollback_at = now + timedelta(seconds=timeout_secs)

            cooldown_secs = settings.get("cooldown_seconds", 600)
            if cooldown_secs > 0:
                cooldown_until = now + timedelta(seconds=cooldown_secs)

        # 5. Tạo bản ghi ResponseAction (status="pending", chưa áp dụng cho đến khi có ACK)
        action_id = f"act_{uuid.uuid4().hex[:12]}"
        cmd_id = f"cmd_{uuid.uuid4().hex[:12]}"

        # Link command_id vào action_params
        action_params = dict(action_params or {})
        action_params["command_id"] = cmd_id

        action = ResponseAction(
            id=action_id,
            incident_id=incident_id,
            agent_id=agent_id,
            action_type=action_type,
            action_params=action_params,
            status="pending",
            snapshot=snapshot,
            auto_rollback_at=auto_rollback_at,
            cooldown_until=cooldown_until,
            created_at=now,
            updated_at=now
        )
        await self.action_repo.add(action)

        # Ghi audit log tạo action
        await self.audit_service.record_event(
            action_id=action_id,
            event="created",
            actor=actor,
            reason=action_params.get("reason", f"Initiated {action_type} response"),
            metadata={
                "action_type": action_type, "incident_id": incident_id, "target_pid": action_params.get("pid"),
                "command_id": cmd_id, "validation": "pending_agent" if action_type in KILL_ACTIONS else "confirmed",
                "auto_rollback_at": auto_rollback_at.isoformat() if auto_rollback_at else None,
            }
        )

        # 6. Dispatch command xuống agent — KHÔNG cập nhật agent state ở đây (tránh optimistic DB bug)
        cmd_action = action_type
        if action_type in KILL_ACTIONS:
            cmd_action = f"{action_type}_verified"
        if action_type == "auto_isolate":
            cmd_action = "isolate"

        cmd_payload = dict(action_params)
        cmd_payload["action_id"] = action_id
        cmd_payload["incident_id"] = incident_id

        cmd = Command(
            id=cmd_id,
            agent_id=agent_id,
            action=cmd_action,
            payload=cmd_payload,
            status=CommandStatus.PENDING,
            max_retries=0 if action_type in CONFIRMATION_REQUIRED else 3,
        )
        await self.cmd_repo.add(cmd)
        await command_dispatcher.push_command(cmd.id, agent_id)

        # KHÔNG set agent.isolate() hay action.status = "applied" ở đây
        # Agent state và action.status sẽ được cập nhật trong _handle_command_ack khi nhận ACK thật
        await self.session.commit()
        await self.session.refresh(action)
        logger.info(f"Queued response action '{action_id}' ({action_type}) with command '{cmd_id}' for agent '{agent_id}' (status=pending).")
        return action

    async def get_action(self, action_id: str) -> Optional[ResponseAction]:
        from app.services.response.http_investigation import ASSIST_TYPES
        row = await self.action_repo.get(action_id)
        return row if row and row.action_type not in ASSIST_TYPES else None

    async def list_actions_by_agent(self, agent_id: str, limit: int = 50, offset: int = 0) -> List[ResponseAction]:
        return await self.action_repo.get_by_agent(agent_id, limit=limit, offset=offset)

    async def list_actions_by_incident(self, incident_id: str) -> List[ResponseAction]:
        return await self.action_repo.get_by_incident(incident_id)

    async def list_all_actions(
        self,
        agent_id: Optional[str] = None,
        action_type: Optional[str] = None,
        status: Optional[str] = None,
        skip: int = 0,
        limit: int = 50,
        allowed_agents: set[str] | None = None
    ) -> List[ResponseAction]:
        return await self.action_repo.list_all(
            allowed_agents=allowed_agents,
            agent_id=agent_id,
            action_type=action_type,
            status=status,
            skip=skip,
            limit=limit
        )
