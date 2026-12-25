import ipaddress
import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import ConfigValidationError, NotFoundError
from app.models.agent import Agent
from app.models.agent_group import AgentGroup, AgentGroupMember
from app.models.config_audit_log import ConfigAuditLog
from app.models.network_allowlist import NetworkAllowlistEntry, NetworkAllowlistHit
from app.repositories.network_allowlist_repository import NetworkAllowlistRepository
from app.repositories.threat_indicator_repository import ThreatIndicatorRepository
from app.schemas.network_allowlist import (
    NetworkAllowlistEntryCreate,
    NetworkAllowlistEntryUpdate,
    is_public_ip,
    is_wide_range,
)
from app.services.core.base import AbstractService

logger = logging.getLogger(__name__)


class NetworkAllowlistService(AbstractService[NetworkAllowlistRepository]):
    """Quản lý allowlist mạng: CRUD, cache trong bộ nhớ, và khớp luật khi tính điểm rủi ro.

    Cache ở mức class (chia sẻ giữa mọi instance/request) để tránh truy vấn DB trên mỗi lần
    đánh giá rủi ro; làm mới định kỳ (NETWORK_ALLOWLIST_CACHE_TTL_SECONDS) hoặc ngay khi có
    thay đổi qua invalidate_cache().
    """

    _cache: List[NetworkAllowlistEntry] = []
    _cache_loaded_at: float = 0.0

    def __init__(self, session: AsyncSession):
        repo = NetworkAllowlistRepository(session)
        super().__init__(repository=repo)
        self.session = session

    @classmethod
    def invalidate_cache(cls) -> None:
        cls._cache_loaded_at = 0.0
        from app.services.core import cluster_events
        cluster_events.invalidate("allowlist")       # nhiều Manager (LARP_CLUSTER_EVENTS); tắt cờ: không làm gì

    async def _active_entries(self) -> List[NetworkAllowlistEntry]:
        now = time.monotonic()
        if now - type(self)._cache_loaded_at > settings.NETWORK_ALLOWLIST_CACHE_TTL_SECONDS:
            type(self)._cache = await self.repository.list_enabled_unexpired()
            type(self)._cache_loaded_at = now
        return type(self)._cache

    # ------------------------------------------------------------------ CRUD

    async def list_entries(self, skip: int = 0, limit: int = 100) -> List[NetworkAllowlistEntry]:
        return await self.repository.list(skip=skip, limit=limit)

    async def get_entry(self, entry_id: str) -> NetworkAllowlistEntry:
        entry = await self.repository.get(entry_id)
        if not entry:
            raise NotFoundError(f"Allowlist entry '{entry_id}' không tồn tại.")
        return entry

    async def _validate_scope(self, scope_type: str, scope_id: Optional[str]) -> None:
        if scope_type == "group":
            if not await self.session.get(AgentGroup, scope_id):
                raise ConfigValidationError(f"Nhóm máy '{scope_id}' không tồn tại.")
        elif scope_type == "agent":
            if not await self.session.get(Agent, scope_id):
                raise ConfigValidationError(f"Máy '{scope_id}' không tồn tại.")

    def _warnings(self, cidr: str) -> List[str]:
        warnings: List[str] = []
        if is_public_ip(cidr):
            warnings.append("Đây là IP công cộng, không thuộc dải mạng nội bộ (RFC 1918).")
        if is_wide_range(cidr):
            warnings.append("Dải mạng rộng: sẽ bỏ qua luật cho rất nhiều địa chỉ IP.")
        return warnings

    async def create_entry(self, dto: NetworkAllowlistEntryCreate, actor: str) -> tuple[NetworkAllowlistEntry, List[str]]:
        await self._validate_scope(dto.scope_type, dto.scope_id)
        entry = NetworkAllowlistEntry(
            cidr=dto.cidr, rule_ids=list(dto.rule_ids), scope_type=dto.scope_type, scope_id=dto.scope_id,
            reason=dto.reason, expires_at=dto.expires_at, enabled=True, created_by=actor,
        )
        entry = await self.repository.add(entry)
        type(self).invalidate_cache()
        await self._audit(actor, "network_allowlist.create", entry.id, old=None, new=self._snapshot(entry))
        return entry, self._warnings(entry.cidr)

    async def update_entry(self, entry_id: str, dto: NetworkAllowlistEntryUpdate, actor: str) -> NetworkAllowlistEntry:
        entry = await self.get_entry(entry_id)
        before = self._snapshot(entry)
        if dto.rule_ids is not None:
            entry.rule_ids = list(dto.rule_ids)
        if dto.reason is not None:
            entry.reason = dto.reason
        if dto.expires_at is not None:
            expires_at = dto.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            max_allowed_days = settings.NETWORK_ALLOWLIST_MAX_EXPIRY_DAYS
            if (expires_at - datetime.now(timezone.utc)).days > max_allowed_days:
                raise ConfigValidationError(f"Hạn dùng không được quá {max_allowed_days} ngày kể từ hôm nay.")
            entry.expires_at = expires_at
        elif dto.confirm_permanent:
            entry.expires_at = None
        if dto.enabled is not None:
            entry.enabled = dto.enabled
        entry.updated_by = actor
        await self.session.flush()
        await self.session.refresh(entry)
        type(self).invalidate_cache()
        await self._audit(actor, "network_allowlist.update", entry.id, old=before, new=self._snapshot(entry))
        return entry

    async def delete_entry(self, entry_id: str, actor: str) -> None:
        entry = await self.get_entry(entry_id)
        before = self._snapshot(entry)
        await self.repository.delete(entry_id)
        type(self).invalidate_cache()
        await self._audit(actor, "network_allowlist.delete", entry_id, old=before, new=None)

    async def list_hits(self, entry_id: str, skip: int = 0, limit: int = 100) -> List[NetworkAllowlistHit]:
        return await self.repository.list_hits(entry_id, skip=skip, limit=limit)

    async def expire_due(self, actor: str = "system") -> int:
        """Đánh dấu enabled=false cho các entry đã hết hạn. Gọi định kỳ bởi scheduler."""
        now = datetime.now(timezone.utc)
        due = await self.repository.list_due_for_expiry(now)
        for entry in due:
            before = self._snapshot(entry)
            entry.enabled = False
            await self._audit(actor, "network_allowlist.auto_expire", entry.id, old=before, new=self._snapshot(entry))
        if due:
            await self.session.flush()
            type(self).invalidate_cache()
        return len(due)

    def _snapshot(self, entry: NetworkAllowlistEntry) -> Dict[str, Any]:
        return {
            "cidr": entry.cidr, "rule_ids": entry.rule_ids, "scope_type": entry.scope_type,
            "scope_id": entry.scope_id, "reason": entry.reason,
            "expires_at": entry.expires_at.isoformat() if entry.expires_at else None,
            "enabled": entry.enabled,
        }

    async def _audit(self, actor: str, action: str, target: Optional[str], *, old, new) -> None:
        self.session.add(ConfigAuditLog(actor=actor, action=action, target=target, detail={"old": old, "new": new}))
        await self.session.flush()

    # ------------------------------------------------------------- Matching

    async def _scope_matches(self, entry: NetworkAllowlistEntry, agent_id: Optional[str]) -> bool:
        if entry.scope_type == "all":
            return True
        if not agent_id:
            return False
        if entry.scope_type == "agent":
            return entry.scope_id == agent_id
        if entry.scope_type == "group":
            row = await self.session.execute(
                select(AgentGroupMember.agent_id).where(
                    AgentGroupMember.group_id == entry.scope_id, AgentGroupMember.agent_id == agent_id
                )
            )
            return row.first() is not None
        return False

    async def match(self, *, agent_id: Optional[str], rule_id: str, src_ip: str) -> Optional[NetworkAllowlistEntry]:
        """Tìm allowlist entry (đang bật, chưa hết hạn) khớp rule_id + src_ip + phạm vi máy."""
        try:
            ip_obj = ipaddress.ip_address(src_ip)
        except ValueError:
            return None
        now = datetime.now(timezone.utc)
        for entry in await self._active_entries():
            if not entry.enabled or rule_id not in (entry.rule_ids or []):
                continue
            expires_at = entry.expires_at
            if expires_at and expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at and expires_at <= now:
                continue
            try:
                network = ipaddress.ip_network(entry.cidr, strict=False)
            except ValueError:
                continue
            if ip_obj not in network:
                continue
            if not await self._scope_matches(entry, agent_id):
                continue
            return entry
        return None

    async def is_known_threat_ip(self, ip: str) -> bool:
        """Kiểm tra IOC cục bộ (không gọi API ngoài) — IP có trong Threat Intel thì KHÔNG bao giờ bỏ qua."""
        existing = await ThreatIndicatorRepository(self.session).lookup(ip, indicator_type="ip")
        return bool(existing and existing.confidence >= 50.0)

    async def record_hit(self, entry_id: str, *, agent_id: Optional[str], rule_id: str, src_ip: str,
                          would_be_score: float) -> None:
        entry = await self.repository.get(entry_id)
        if not entry:
            return
        entry.hit_count = (entry.hit_count or 0) + 1
        entry.last_hit_at = datetime.now(timezone.utc)
        await self.repository.add_hit(NetworkAllowlistHit(
            allowlist_id=entry_id, agent_id=agent_id, rule_id=rule_id, src_ip=src_ip,
            would_be_score=would_be_score,
        ))
        await self.session.flush()
