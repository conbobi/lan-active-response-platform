import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.action_audit_log import ActionAuditLog
from app.models.ip_block import IpBlock
from app.models.response_action import ResponseAction
from app.models.response_policy import ResponsePolicy
from app.repositories.response_policy_repository import ResponsePolicyRepository
from app.repositories.agent_group_repository import AgentGroupRepository
from app.core.exceptions import NotFoundError, BadRequestError

logger = logging.getLogger(__name__)


class ResponsePolicyService:
    """
    Service quản lý cấu hình các Response Policy và thực hiện tìm kiếm (matching)
    policy dựa trên risk_score và agent/group context.
    """

    def __init__(self, session: AsyncSession):
        self.session = session
        self.policy_repo = ResponsePolicyRepository(session)
        self.group_repo = AgentGroupRepository(session)

    async def list_policies(self) -> List[ResponsePolicy]:
        """Lấy danh sách tất cả policies sắp xếp theo priority giảm dần."""
        return await self.policy_repo.list_all_ordered()

    async def get_policy(self, policy_id: str) -> Optional[ResponsePolicy]:
        """Lấy chi tiết 1 policy."""
        return await self.policy_repo.get_by_id_with_group(policy_id)

    async def create_policy(
        self,
        name: str,
        min_score: float,
        max_score: float,
        action_type: str,
        scope: str = "agent",
        target_group_id: Optional[str] = None,
        description: Optional[str] = None,
        action_params: Optional[Dict[str, Any]] = None,
        auto_rollback_seconds: Optional[int] = None,
        priority: int = 0,
        is_active: bool = True
    ) -> ResponsePolicy:
        """Tạo mới một Response Policy."""
        if min_score > max_score:
            raise BadRequestError(f"min_score ({min_score}) cannot be greater than max_score ({max_score}).")

        if scope not in ("agent", "group"):
            raise BadRequestError(f"Invalid scope '{scope}'. Allowed scopes are 'agent' or 'group'.")

        if target_group_id:
            group = await self.group_repo.get(target_group_id)
            if not group:
                raise NotFoundError(f"Target AgentGroup '{target_group_id}' was not found.")

        policy_id = f"pol_{uuid.uuid4().hex[:12]}"
        policy = ResponsePolicy(
            id=policy_id,
            name=name.strip(),
            description=description,
            min_score=min_score,
            max_score=max_score,
            action_type=action_type.strip(),
            scope=scope,
            target_group_id=target_group_id,
            action_params=action_params or {},
            auto_rollback_seconds=auto_rollback_seconds,
            priority=priority,
            is_active=is_active
        )
        await self.policy_repo.add(policy)
        await self.session.commit()
        await self.session.refresh(policy)
        logger.info(f"Created ResponsePolicy '{policy.name}' ({policy.id}) for score range {min_score}-{max_score}.")
        return policy

    async def update_policy(
        self,
        policy_id: str,
        name: Optional[str] = None,
        description: Optional[str] = None,
        min_score: Optional[float] = None,
        max_score: Optional[float] = None,
        action_type: Optional[str] = None,
        scope: Optional[str] = None,
        target_group_id: Optional[str] = None,
        action_params: Optional[Dict[str, Any]] = None,
        auto_rollback_seconds: Optional[int] = None,
        priority: Optional[int] = None,
        is_active: Optional[bool] = None
    ) -> ResponsePolicy:
        """Cập nhật chính sách phản ứng."""
        policy = await self.policy_repo.get(policy_id)
        if not policy:
            raise NotFoundError(f"ResponsePolicy with ID '{policy_id}' was not found.")

        new_min = min_score if min_score is not None else policy.min_score
        new_max = max_score if max_score is not None else policy.max_score
        if new_min > new_max:
            raise BadRequestError(f"min_score ({new_min}) cannot be greater than max_score ({new_max}).")

        if scope is not None:
            if scope not in ("agent", "group"):
                raise BadRequestError(f"Invalid scope '{scope}'. Allowed scopes are 'agent' or 'group'.")
            policy.scope = scope

        if target_group_id is not None:
            if target_group_id != "":
                group = await self.group_repo.get(target_group_id)
                if not group:
                    raise NotFoundError(f"Target AgentGroup '{target_group_id}' was not found.")
                policy.target_group_id = target_group_id
            else:
                policy.target_group_id = None

        if name is not None:
            policy.name = name.strip()
        if description is not None:
            policy.description = description
        if min_score is not None:
            policy.min_score = min_score
        if max_score is not None:
            policy.max_score = max_score
        if action_type is not None:
            policy.action_type = action_type.strip()
        if action_params is not None:
            policy.action_params = action_params
        if auto_rollback_seconds is not None:
            policy.auto_rollback_seconds = auto_rollback_seconds
        if priority is not None:
            policy.priority = priority
        if is_active is not None:
            policy.is_active = is_active

        await self.session.commit()
        await self.session.refresh(policy)
        logger.info(f"Updated ResponsePolicy '{policy.id}' ({policy.name}).")
        return policy

    async def delete_policy(self, policy_id: str) -> None:
        """Xóa một chính sách phản ứng."""
        policy = await self.policy_repo.get(policy_id)
        if not policy:
            raise NotFoundError(f"ResponsePolicy with ID '{policy_id}' was not found.")

        await self.policy_repo.delete(policy.id)
        await self.session.commit()
        logger.info(f"Deleted ResponsePolicy '{policy_id}'.")

    async def match_policy(
        self,
        score: float,
        group_ids: Optional[List[str]] = None
    ) -> Optional[ResponsePolicy]:
        """
        Tìm policy phù hợp nhất theo score và danh sách nhóm của agent.
        Trả về policy có priority cao nhất.
        """
        policies = await self.policy_repo.find_matching_policies(score, group_ids)
        return policies[0] if policies else None

    async def get_policy_stats(self, policy_ids: List[str]) -> Dict[str, Dict[str, Any]]:
        """
        Tổng hợp số liệu kích hoạt (triggered, success, failed, pending, last_triggered_at, last_status)
        cho từng ResponsePolicy từ ip_blocks, response_actions và action_audit_logs.
        """
        stats: Dict[str, Dict[str, Any]] = {
            pid: {
                "triggered_count": 0,
                "success_count": 0,
                "failed_count": 0,
                "pending_count": 0,
                "last_triggered_at": None,
                "last_status": None,
            }
            for pid in policy_ids
        }
        if not policy_ids:
            return stats

        pid_set = set(policy_ids)

        def _norm_dt(val: Optional[datetime]) -> Optional[datetime]:
            if val is None:
                return None
            return val if val.tzinfo else val.replace(tzinfo=timezone.utc)

        def _record(pid: str, bucket: str, status_label: str, ts: Optional[datetime]):
            if pid not in pid_set:
                return
            entry = stats[pid]
            entry["triggered_count"] += 1
            if bucket == "success":
                entry["success_count"] += 1
            elif bucket == "failed":
                entry["failed_count"] += 1
            elif bucket == "pending":
                entry["pending_count"] += 1
            norm_ts = _norm_dt(ts)
            prev_ts = _norm_dt(entry["last_triggered_at"])
            if norm_ts is not None and (prev_ts is None or norm_ts >= prev_ts):
                entry["last_triggered_at"] = norm_ts
                entry["last_status"] = status_label

        # 1. Tổng hợp từ ip_blocks (Full Auto / block_ip policy qua evidence.policy_id)
        try:
            blocks = (await self.session.scalars(select(IpBlock))).all()
            for b in blocks:
                ev = b.evidence if isinstance(b.evidence, dict) else {}
                pid = ev.get("policy_id")
                if not pid or pid not in pid_set:
                    continue
                st = str(b.status or "").upper()
                eff = str(b.effective_state or "").upper()
                if st in ("VERIFIED", "SUCCEEDED") or eff in ("BLOCKED", "PARTIALLY_BLOCKED"):
                    bucket = "success"
                    status_label = "verified" if st == "VERIFIED" else "succeeded"
                elif st in ("FAILED", "VERIFICATION_FAILED", "REJECTED", "TIMEOUT"):
                    bucket = "failed"
                    status_label = st.lower()
                else:
                    bucket = "pending"
                    status_label = st.lower() or "pending"
                _record(pid, bucket, status_label, b.created_at or b.updated_at)
        except Exception as exc:
            logger.debug("Failed to aggregate ip_blocks stats for policies: %s", exc)

        # 2. Tổng hợp từ response_actions (action_params.policy_id)
        seen_action_ids: set[str] = set()
        try:
            actions = (await self.session.scalars(select(ResponseAction))).all()
            for act in actions:
                params = act.action_params if isinstance(act.action_params, dict) else {}
                pid = params.get("policy_id")
                if not pid or pid not in pid_set:
                    continue
                seen_action_ids.add(act.id)
                st = str(act.status or "").lower()
                if st in ("applied", "completed", "succeeded", "verified", "reverted", "success"):
                    bucket = "success"
                elif st in ("failed", "rejected", "error", "timeout"):
                    bucket = "failed"
                else:
                    bucket = "pending"
                _record(pid, bucket, st or "pending", act.created_at or act.updated_at)
        except Exception as exc:
            logger.debug("Failed to aggregate response_actions stats for policies: %s", exc)

        # 3. Tổng hợp từ action_audit_logs (cho các bản ghi không có response_action, vd monitor_only / would_dispatch)
        try:
            logs = (await self.session.scalars(select(ActionAuditLog))).all()
            for log in logs:
                if log.action_id and log.action_id in seen_action_ids:
                    continue
                meta = log.metadata_json if isinstance(getattr(log, "metadata_json", None), dict) else (
                    log.meta if isinstance(getattr(log, "meta", None), dict) else {}
                )
                params = meta.get("params") if isinstance(meta.get("params"), dict) else {}
                pid = meta.get("policy_id") or params.get("policy_id")
                if not pid or pid not in pid_set:
                    continue
                ev_name = str(log.event or "").lower()
                if ev_name in ("applied", "verified", "succeeded", "completed"):
                    bucket = "success"
                elif ev_name in ("failed", "rejected", "error"):
                    bucket = "failed"
                else:
                    bucket = "pending"
                _record(pid, bucket, ev_name or "triggered", log.created_at)
        except Exception as exc:
            logger.debug("Failed to aggregate action_audit_logs stats for policies: %s", exc)

        return stats
