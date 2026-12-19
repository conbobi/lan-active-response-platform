from fastapi import APIRouter, Depends, status, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.deps import get_db
from app.core.config import settings
from app.schemas.attack import AttackRequestDTO
from app.services.incident.attack_service import AttackService
from app.schemas.command import CommandOut

router = APIRouter(tags=["Attack"])

# Thông điệp từ chối khi tính năng mô phỏng tấn công đang TẮT (ATTACK_SIM_ENABLED=false).
_DISABLED_DETAIL = ("Tính năng mô phỏng tấn công đang tắt. Bật ATTACK_SIM_ENABLED để dùng "
                    "(chỉ trong môi trường lab được phép).")


@router.get("/status")
async def attack_sim_status():
    """Cho frontend biết tính năng mô phỏng tấn công đang bật hay tắt."""
    return {"enabled": bool(settings.ATTACK_SIM_ENABLED)}


@router.post("/syn-flood", response_model=CommandOut, status_code=status.HTTP_202_ACCEPTED)
async def launch_syn_flood(dto: AttackRequestDTO, db: AsyncSession = Depends(get_db)):
    if not settings.ATTACK_SIM_ENABLED:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_DISABLED_DETAIL)
    service = AttackService(db)
    command = await service.launch_syn_flood(dto)
    return command
