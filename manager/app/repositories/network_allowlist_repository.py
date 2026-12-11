from datetime import datetime
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.network_allowlist import NetworkAllowlistEntry, NetworkAllowlistHit
from app.repositories.base import SqlAlchemyRepository


class NetworkAllowlistRepository(SqlAlchemyRepository[NetworkAllowlistEntry]):
    def __init__(self, session: AsyncSession):
        super().__init__(session, NetworkAllowlistEntry)

    async def list_enabled_unexpired(self) -> List[NetworkAllowlistEntry]:
        stmt = select(NetworkAllowlistEntry).where(NetworkAllowlistEntry.enabled.is_(True))
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def list_due_for_expiry(self, now: datetime) -> List[NetworkAllowlistEntry]:
        stmt = select(NetworkAllowlistEntry).where(
            NetworkAllowlistEntry.enabled.is_(True),
            NetworkAllowlistEntry.expires_at.is_not(None),
            NetworkAllowlistEntry.expires_at <= now,
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def list_hits(self, allowlist_id: str, skip: int = 0, limit: int = 100) -> List[NetworkAllowlistHit]:
        stmt = (
            select(NetworkAllowlistHit)
            .where(NetworkAllowlistHit.allowlist_id == allowlist_id)
            .order_by(NetworkAllowlistHit.created_at.desc())
            .offset(skip)
            .limit(limit)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def add_hit(self, hit: NetworkAllowlistHit) -> NetworkAllowlistHit:
        self.session.add(hit)
        await self.session.flush()
        return hit
