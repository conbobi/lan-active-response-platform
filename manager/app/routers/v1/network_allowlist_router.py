from typing import List, Optional

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.deps import get_db
from app.schemas.network_allowlist import (
    ALLOWLIST_ELIGIBLE_RULES,
    NetworkAllowlistEntryCreate,
    NetworkAllowlistEntryOut,
    NetworkAllowlistEntryUpdate,
    NetworkAllowlistHitOut,
    NetworkAllowlistTestRequest,
    NetworkAllowlistTestResult,
)
from app.services.common.network_allowlist_service import NetworkAllowlistService

router = APIRouter(tags=["Network Allowlist"])


def _actor(request: Request) -> str:
    return getattr(request.state, "operator", None) or "admin"


def _to_out(entry, warnings: Optional[List[str]] = None) -> NetworkAllowlistEntryOut:
    return NetworkAllowlistEntryOut(
        id=entry.id, cidr=entry.cidr, rule_ids=entry.rule_ids, scope_type=entry.scope_type,
        scope_id=entry.scope_id, reason=entry.reason, expires_at=entry.expires_at, enabled=entry.enabled,
        created_by=entry.created_by, updated_by=entry.updated_by, hit_count=entry.hit_count,
        last_hit_at=entry.last_hit_at, created_at=entry.created_at, updated_at=entry.updated_at,
        warnings=warnings or [],
    )


@router.get("/rules")
async def list_eligible_rules():
    """Danh sách các luật có IP nguồn, có thể chọn để bỏ qua trong allowlist."""
    return [{"rule_id": rule_id, "label": label} for rule_id, label in ALLOWLIST_ELIGIBLE_RULES.items()]


@router.post("/test", response_model=NetworkAllowlistTestResult)
async def test_allowlist_match(dto: NetworkAllowlistTestRequest, db: AsyncSession = Depends(get_db)):
    """Kiểm tra thử: IP/luật/máy này có khớp mục allowlist nào không (không ghi log bỏ qua)."""
    service = NetworkAllowlistService(db)
    entry = await service.match(agent_id=dto.agent_id, rule_id=dto.rule_id, src_ip=dto.src_ip)
    if entry:
        return NetworkAllowlistTestResult(
            matched=True, entry=_to_out(entry),
            message=f"Sẽ bỏ qua – khớp mục {entry.cidr} ({entry.reason})",
        )
    return NetworkAllowlistTestResult(matched=False, entry=None, message="Không khớp mục nào – vẫn tạo cảnh báo.")


@router.get("", response_model=List[NetworkAllowlistEntryOut], include_in_schema=False)
@router.get("/", response_model=List[NetworkAllowlistEntryOut])
async def list_allowlist_entries(skip: int = 0, limit: int = 100, db: AsyncSession = Depends(get_db)):
    service = NetworkAllowlistService(db)
    entries = await service.list_entries(skip=skip, limit=limit)
    return [_to_out(entry) for entry in entries]


@router.post("", response_model=NetworkAllowlistEntryOut, status_code=status.HTTP_201_CREATED, include_in_schema=False)
@router.post("/", response_model=NetworkAllowlistEntryOut, status_code=status.HTTP_201_CREATED)
async def create_allowlist_entry(dto: NetworkAllowlistEntryCreate, request: Request, db: AsyncSession = Depends(get_db)):
    service = NetworkAllowlistService(db)
    entry, warnings = await service.create_entry(dto, actor=_actor(request))
    return _to_out(entry, warnings)


@router.patch("/{entry_id}", response_model=NetworkAllowlistEntryOut)
async def update_allowlist_entry(
    entry_id: str, dto: NetworkAllowlistEntryUpdate, request: Request, db: AsyncSession = Depends(get_db)
):
    service = NetworkAllowlistService(db)
    entry = await service.update_entry(entry_id, dto, actor=_actor(request))
    return _to_out(entry)


@router.delete("/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_allowlist_entry(entry_id: str, request: Request, db: AsyncSession = Depends(get_db)):
    service = NetworkAllowlistService(db)
    await service.delete_entry(entry_id, actor=_actor(request))
    return None


@router.get("/{entry_id}/hits", response_model=List[NetworkAllowlistHitOut])
async def list_allowlist_hits(entry_id: str, skip: int = 0, limit: int = 100, db: AsyncSession = Depends(get_db)):
    service = NetworkAllowlistService(db)
    await service.get_entry(entry_id)  # 404 if missing
    return await service.list_hits(entry_id, skip=skip, limit=limit)
