"""Mức quan trọng hiệu lực của một máy (Feature A): dùng chung cho tính điểm rủi ro,
phản ứng tự động, và mọi nơi khác cần biết máy này "đáng" bao nhiêu.

Thứ tự ưu tiên: ghi đè riêng cho máy > mức cao nhất trong các nhóm máy thuộc về > mặc định "normal".
"""
import time
from typing import Dict, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent
from app.models.agent_group import AgentGroup, AgentGroupMember

LEVELS = ("low", "normal", "high", "critical")
MULTIPLIERS: Dict[str, float] = {"low": 0.7, "normal": 1.0, "high": 1.25, "critical": 1.5}
DEFAULT_LEVEL = "normal"

_CACHE_TTL_SECONDS = 30.0
# agent_id -> (loaded_at_monotonic, level, multiplier, source)
_cache: Dict[str, Tuple[float, str, float, str]] = {}


def invalidate(agent_id: Optional[str] = None) -> None:
    """Xóa cache: cho một máy cụ thể (ghi đè của nó vừa đổi), hoặc toàn bộ (một nhóm vừa đổi
    mức quan trọng hoặc thành viên, ảnh hưởng tới nhiều máy mà ta không muốn dò từng cái)."""
    if agent_id is None:
        _cache.clear()
    else:
        _cache.pop(agent_id, None)
    from app.services.core import cluster_events
    cluster_events.invalidate("criticality")         # nhiều Manager (LARP_CLUSTER_EVENTS); tắt cờ: không làm gì


def _highest(levels) -> Optional[str]:
    ranked = [level for level in levels if level in LEVELS]
    if not ranked:
        return None
    return max(ranked, key=LEVELS.index)


async def get_effective_criticality(session: AsyncSession, agent_id: Optional[str]) -> Tuple[str, float, str]:
    """Trả về (level, multiplier, source) cho agent_id. source là "máy", "nhóm "<tên>"", hoặc "mặc định"."""
    if not agent_id:
        return DEFAULT_LEVEL, MULTIPLIERS[DEFAULT_LEVEL], "mặc định"

    cached = _cache.get(agent_id)
    if cached and time.monotonic() - cached[0] < _CACHE_TTL_SECONDS:
        return cached[1], cached[2], cached[3]

    agent = await session.get(Agent, agent_id)
    if agent is not None and agent.criticality_override:
        level, source = agent.criticality_override, "máy"
    else:
        rows = (await session.execute(
            select(AgentGroup.criticality, AgentGroup.name)
            .join(AgentGroupMember, AgentGroup.id == AgentGroupMember.group_id)
            .where(AgentGroupMember.agent_id == agent_id)
        )).all()
        if rows:
            best_level = _highest(level for level, _name in rows)
            best_name = next((name for level, name in rows if level == best_level), None)
            level, source = best_level or DEFAULT_LEVEL, f'nhóm "{best_name}"' if best_name else "mặc định"
        else:
            level, source = DEFAULT_LEVEL, "mặc định"

    multiplier = MULTIPLIERS.get(level, 1.0)
    _cache[agent_id] = (time.monotonic(), level, multiplier, source)
    return level, multiplier, source
