import logging
from typing import List
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.detection_rule import DetectionRule
from app.schemas.detection_rule import DetectionRuleCreate, DetectionRuleUpdate
from app.repositories.detection_rule_repository import DetectionRuleRepository
from app.services.detection.risk_rules import create_default_registry, RiskRuleRegistry
from app.core.exceptions import AppException

logger = logging.getLogger(__name__)


class DetectionRuleService:
    """Service for managing database-driven detection rules and registry sync."""

    def __init__(self, session: AsyncSession):
        self.session = session
        self.repo = DetectionRuleRepository(session)

    async def list_rules(self, skip: int = 0, limit: int = 100) -> List[DetectionRule]:
        """Trả danh sách luật phát hiện lõi.

        Backfill idempotent: bổ sung các luật trong registry (code) còn THIẾU trong
        bảng detection_rules, kể cả khi bảng đã có dòng — để trang Core Risk Rules
        hiện đủ luật. KHÔNG ghi đè dòng đã tồn tại (giữ nguyên enabled/weight/... mà
        người dùng đã chỉnh, ví dụ ddos_syn_flood_ml đang bật). Luật backfill vào giữ
        trạng thái enabled mặc định của chúng trong code.
        """
        await self._backfill_registry_rules()
        return await self.repo.list(skip=skip, limit=limit)

    async def _backfill_registry_rules(self) -> None:
        # Lấy toàn bộ rule_id hiện có (không phân trang) để biết luật nào còn thiếu.
        try:
            existing = await self.repo.list(skip=0, limit=10_000)
        except Exception as exc:  # pragma: no cover - lỗi DB hiếm gặp
            logger.warning("Không đọc được detection_rules để backfill: %s", exc)
            return
        existing_ids = {r.rule_id for r in existing}

        # Dựng registry; nếu một luật nào đó lỗi lúc khởi tạo (ví dụ sau này có luật
        # nạp mô hình ngay trong __init__), bọc lỗi để không làm vỡ cả danh sách.
        try:
            registry = create_default_registry()
            reg_rules = registry.get_all_rules()
        except Exception as exc:
            logger.warning("Không dựng được registry luật mặc định để backfill: %s", exc)
            return

        added = False
        for r in reg_rules:
            rid = getattr(r, "rule_id", None)
            if not rid or rid in existing_ids:
                continue  # giữ nguyên dòng đã có, không ghi đè
            try:
                db_rule = DetectionRule(
                    rule_id=rid,
                    name=r.name,
                    description=r.description,
                    enabled=getattr(r, "enabled", True),
                    weight=getattr(r, "weight", 1.0),
                    base_score=getattr(r, "base_score", 1.0),
                    category=getattr(r, "category", "os"),
                    config=getattr(r, "config", {}) or {},
                )
                await self.repo.add(db_rule)
                existing_ids.add(rid)
                added = True
            except Exception as exc:
                logger.warning("Bỏ qua backfill luật '%s' (lỗi khởi tạo): %s", rid, exc)

        if added:
            await self.session.commit()

    async def get_rule(self, rule_id: str) -> DetectionRule:
        rule = await self.repo.get_by_rule_id(rule_id)
        if not rule:
            # Fallback check by primary key ID
            rule = await self.repo.get(rule_id)
        if not rule:
            raise AppException(f"Detection rule '{rule_id}' not found.", status_code=404)
        return rule

    async def create_rule(self, dto: DetectionRuleCreate) -> DetectionRule:
        existing = await self.repo.get_by_rule_id(dto.rule_id)
        if existing:
            raise AppException(f"Detection rule with rule_id '{dto.rule_id}' already exists.", status_code=400)

        db_rule = DetectionRule(
            rule_id=dto.rule_id,
            name=dto.name,
            description=dto.description,
            enabled=dto.enabled,
            weight=dto.weight,
            base_score=dto.base_score,
            category=dto.category,
            config=dto.config
        )
        await self.repo.add(db_rule)
        await self.session.commit()
        return db_rule

    async def update_rule(self, rule_id: str, dto: DetectionRuleUpdate) -> DetectionRule:
        rule = await self.get_rule(rule_id)
        updated = await self.repo.update(rule.id, dto)
        await self.session.commit()
        return updated or rule

    async def delete_rule(self, rule_id: str) -> None:
        rule = await self.get_rule(rule_id)
        await self.repo.delete(rule.id)
        await self.session.commit()

    async def sync_registry(self, registry: RiskRuleRegistry) -> RiskRuleRegistry:
        """Fetch all detection rules from DB and update rule registry settings."""
        try:
            db_rules = await self.repo.list()
            if isinstance(db_rules, list):
                registry.sync_from_db_records(db_rules)
            else:
                logger.warning("repo.list() returned non-list value")
        except Exception as e:
            logger.debug(f"Could not sync risk rules from DB: {e}")
        return registry
