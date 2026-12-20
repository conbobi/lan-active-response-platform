"""Router riêng cho Core Risk Rules (bảng detection_rules).

Tách khỏi rule_router và gắn ở tiền tố cụ thể /api/v1/rules/detection, đăng ký TRƯỚC
ai_rules_router trong main.py, để path literal /rules/detection không bị route
/rules/{rule_id} (ép UUID) của AI/Sigma rules bắt nhầm. Route /{rule_id} ở đây nằm
dưới /rules/detection/{rule_id} nên không đụng tới /rules/{rule_id} của AI rules.
"""
from typing import List
from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.deps import get_db
from app.schemas.detection_rule import DetectionRuleCreate, DetectionRuleUpdate, DetectionRuleOut
from app.services.detection.detection_rule_service import DetectionRuleService

router = APIRouter(tags=["Detection Rules"])


@router.get("", response_model=List[DetectionRuleOut], include_in_schema=False)
@router.get("/", response_model=List[DetectionRuleOut])
async def list_detection_rules(skip: int = 0, limit: int = 100, db: AsyncSession = Depends(get_db)):
    """Liệt kê luật phát hiện lõi (registry phủ trạng thái từ bảng detection_rules)."""
    service = DetectionRuleService(db)
    return await service.list_rules(skip=skip, limit=limit)


@router.post("", response_model=DetectionRuleOut, status_code=status.HTTP_201_CREATED, include_in_schema=False)
@router.post("/", response_model=DetectionRuleOut, status_code=status.HTTP_201_CREATED)
async def create_detection_rule(dto: DetectionRuleCreate, db: AsyncSession = Depends(get_db)):
    """Thêm một luật phát hiện động."""
    service = DetectionRuleService(db)
    return await service.create_rule(dto)


@router.get("/{rule_id}", response_model=DetectionRuleOut)
async def get_detection_rule(rule_id: str, db: AsyncSession = Depends(get_db)):
    """Lấy chi tiết một luật phát hiện theo rule_id."""
    service = DetectionRuleService(db)
    return await service.get_rule(rule_id)


@router.put("/{rule_id}", response_model=DetectionRuleOut)
async def update_detection_rule(rule_id: str, dto: DetectionRuleUpdate, db: AsyncSession = Depends(get_db)):
    """Cập nhật cấu hình, trạng thái bật/tắt hoặc trọng số của luật."""
    service = DetectionRuleService(db)
    return await service.update_rule(rule_id, dto)


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_detection_rule(rule_id: str, db: AsyncSession = Depends(get_db)):
    """Xóa một luật phát hiện."""
    service = DetectionRuleService(db)
    await service.delete_rule(rule_id)
