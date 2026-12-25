import asyncio
import logging
from typing import Dict, List, Optional
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value
from app.repositories.command_repository import CommandRepository
from app.schemas.command_ack import CommandAckDTO
from app.schemas.enums import CommandStatus
from app.models.command import Command
from app.core.network_security import is_reserved_action
from app.core.response_safety import KILL_ACTIONS, PROTECTED_COMMANDS
from app.services.core import presence

logger = logging.getLogger(__name__)


class CommandDispatcher:
    """
    CommandDispatcher implements an Observer/Queue pattern for managing agent commands.
    """
    def __init__(self):
        self.pending_queue: asyncio.Queue = asyncio.Queue()
        # In-memory mapping of agent_id -> list of command_ids
        self._agent_queues: Dict[str, List[str]] = {}

    async def push_command(self, command_id: str, agent_id: str) -> None:
        """Push command into queue for dispatching."""
        if agent_id not in self._agent_queues:
            self._agent_queues[agent_id] = []
        self._agent_queues[agent_id].append(command_id)
        await self.pending_queue.put(command_id)
        logger.info(f"Command '{command_id}' queued for agent '{agent_id}'.")

    async def pull_pending_commands(self, agent_id: str, session: AsyncSession) -> List[Command]:
        """Pull and mark pending commands for a specific agent."""
        repo = CommandRepository(session)
        pending = []
        for cmd in await repo.get_pending_by_agent(agent_id):
            if is_reserved_action(cmd.action):
                continue
            payload = cmd.payload or {}
            if cmd.action in PROTECTED_COMMANDS and (
                cmd.action in KILL_ACTIONS | {"kill"}
                or payload.get("confirmed") is not True or not payload.get("action_id")
            ):
                cmd.acknowledge(CommandStatus.FAILED, "Legacy or unconfirmed response blocked")
                continue
            if presence.shared():
                # Nhiều Manager: NHẬN lệnh bằng một câu UPDATE có điều kiện. Hai Manager cùng lấy thì cơ sở dữ liệu
                # chỉ cho đúng một bên đổi PENDING → SENT; bên còn lại nhận 0 dòng và không gửi. Tắt cờ: như trước.
                if not await self._claim(session, cmd):
                    continue
            else:
                cmd.send_to_agent()
            pending.append(cmd)
        await session.flush()
        # Clear in-memory queue for this agent
        self._agent_queues.pop(agent_id, None)
        return pending

    @staticmethod
    async def _claim(session: AsyncSession, cmd: Command) -> bool:
        """PENDING → SENT chỉ khi lệnh vẫn đang PENDING trong cơ sở dữ liệu. Trả True nếu tiến trình này nhận được."""
        result = await session.execute(
            update(Command).where(Command.id == cmd.id, Command.status == CommandStatus.PENDING)
            .values(status=CommandStatus.SENT).execution_options(synchronize_session=False))
        if result.rowcount != 1:
            return False
        set_committed_value(cmd, "status", CommandStatus.SENT)   # đối tượng trong RAM khớp với dòng vừa đổi
        return True

    async def verify_execution(self, ack_data: CommandAckDTO, session: AsyncSession) -> Optional[Command]:
        """Verify command execution acknowledgement from agent."""
        repo = CommandRepository(session)
        cmd = await repo.get(ack_data.command_id)
        if not cmd or is_reserved_action(cmd.action):
            logger.warning(f"Ack received for unknown command '{ack_data.command_id}'.")
            return None

        cmd.acknowledge(ack_data.status, ack_data.error_message)
        if ack_data.status == CommandStatus.FAILED:
            logger.warning(f"Command '{cmd.id}' failed on agent '{cmd.agent_id}'. Checking retry...")
            if cmd.action not in PROTECTED_COMMANDS:
                await self.schedule_retry(cmd, session)
        else:
            logger.info(f"Command '{cmd.id}' executed successfully on agent '{cmd.agent_id}'.")

        await session.flush()
        return cmd

    async def schedule_retry(self, cmd: Command, session: AsyncSession) -> bool:
        """Schedule a retry for a failed command if retries remain."""
        if cmd.retry():
            logger.info(f"Retrying command '{cmd.id}' (Attempt {cmd.retry_count}/{cmd.max_retries}).")
            await self.push_command(cmd.id, cmd.agent_id)
            return True
        else:
            logger.error(f"Command '{cmd.id}' exceeded max retries. Marked FAILED.")
            return False


command_dispatcher = CommandDispatcher()
