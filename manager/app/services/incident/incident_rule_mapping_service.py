"""Bảng "Rule liên quan" của một sự cố.

Hai nhóm tách bạch, vì ý nghĩa khác nhau:
  - fired:   rule đã THỰC SỰ khớp và góp vào sự cố này (rule AI harvest, rule lõi, rule đang giám sát).
  - related: rule AI harvest chỉ CÙNG kỹ thuật MITRE với bằng chứng AI — gợi ý, không phải nguyên nhân.
"""
import uuid
from typing import Any, Dict, Iterable, List, Optional, Set

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundError
from app.models.ai_analysis import AIAnalysis
from app.models.detection_rule import DetectionRule
from app.models.incident import Incident
from app.models.rule_candidate import RuleCandidate
from app.models.rule_monitor_hit import RuleMonitorHit

RELATED_LIMIT = 10
# rule_id của sự cố do risk engine tạo là nguồn phát hiện chung, không phải một rule cụ thể.
_NON_RULE_IDS = {"risk_assessment", "criticality", "total_score", "score", "_scores"}


def _as_uuid(value: Any) -> Optional[uuid.UUID]:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return None


def _technique_ids(items: Iterable[Any]) -> List[str]:
    out = []
    for item in items or []:
        tid = item.get("id") if isinstance(item, dict) else item
        if isinstance(tid, str) and tid.upper().startswith("T"):
            out.append(tid.upper().removeprefix("ATTACK."))
    return list(dict.fromkeys(out))


def _base(technique: str) -> str:
    return technique.split(".")[0]


def _ai_rule(record: RuleCandidate, **extra) -> Dict[str, Any]:
    return {
        "kind": "ai_rule",
        "rule_id": str(record.id),
        "name": record.rule_name,
        "status": record.status,
        "severity": record.severity,
        "mitre_techniques": _technique_ids(record.mitre_techniques),
        "link": f"/ai-dashboard/rules/{record.id}",
        **extra,
    }


class IncidentRuleMappingService:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def related_rules(self, incident_id: str) -> Dict[str, Any]:
        incident = await self.session.get(Incident, incident_id)
        if incident is None:
            raise NotFoundError(f"Incident '{incident_id}' was not found.")
        evidence = incident.detection_evidence or {}

        fired = await self._fired_rules(incident, evidence)
        techniques = await self._evidence_techniques(incident_id, evidence, fired)
        fired_ids = {item["rule_id"] for item in fired}
        related = await self._related_rules(techniques, exclude=fired_ids)

        covered: Set[str] = set()
        for item in fired + related:
            covered.update(item.get("mitre_techniques") or [])
        covered_bases = {_base(t) for t in covered}
        uncovered = [t for t in techniques if t not in covered and _base(t) not in covered_bases]

        return {
            "incident_id": incident_id,
            "techniques": techniques,
            "fired": fired,
            "related": related,
            "uncovered_techniques": uncovered,
        }

    async def _fired_rules(self, incident: Incident, evidence: Dict[str, Any]) -> List[Dict[str, Any]]:
        rule_ids: List[str] = []
        if evidence.get("rule_id"):
            rule_ids.append(str(evidence["rule_id"]))
        for factor in evidence.get("factors") or []:
            if isinstance(factor, dict) and factor.get("rule"):
                rule_ids.append(str(factor["rule"]))
        rule_ids = [rid for rid in dict.fromkeys(rule_ids) if rid not in _NON_RULE_IDS]

        results: List[Dict[str, Any]] = []
        candidate_ids = [u for u in (_as_uuid(rid) for rid in rule_ids) if u is not None]
        candidates = {}
        if candidate_ids:
            rows = await self.session.scalars(select(RuleCandidate).where(RuleCandidate.id.in_(candidate_ids)))
            candidates = {str(r.id): r for r in rows}

        core_keys = [rid for rid in rule_ids if _as_uuid(rid) is None]
        core = {}
        if core_keys:
            rows = await self.session.scalars(select(DetectionRule).where(DetectionRule.rule_id.in_(core_keys)))
            core = {r.rule_id: r for r in rows}

        for rid in rule_ids:
            if rid in candidates:
                results.append(_ai_rule(candidates[rid], match="fired"))
            elif rid in core:
                rule = core[rid]
                results.append({
                    "kind": "core_rule", "rule_id": rid, "name": rule.name, "status": "active" if rule.enabled else "disabled",
                    "severity": None, "mitre_techniques": [], "link": f"/rules/detection?rule={rid}", "match": "fired",
                })
            else:
                # Rule cứng trong code (vd. phân loại web/SQLi) — không có trang riêng để mở.
                results.append({
                    "kind": "builtin", "rule_id": rid, "name": rid.replace("_", " ").capitalize(), "status": "active",
                    "severity": None, "mitre_techniques": [], "link": None, "match": "fired",
                })

        results.extend(await self._monitor_hits(incident, evidence, exclude={r["rule_id"] for r in results}))
        return results

    async def _monitor_hits(self, incident: Incident, evidence: Dict[str, Any], exclude: Set[str]) -> List[Dict[str, Any]]:
        behavior = evidence.get("behavior") or {}
        evidence_ids = {str(x) for x in (behavior.get("source_event_ids") or []) if x}
        if behavior.get("evidence_id"):
            evidence_ids.add(str(behavior["evidence_id"]))
        if not evidence_ids or not incident.agent_id:
            return []
        rows = (await self.session.execute(
            select(RuleCandidate, RuleMonitorHit.evidence_id)
            .join(RuleMonitorHit, RuleMonitorHit.rule_id == RuleCandidate.id)
            .where(RuleMonitorHit.agent_id == incident.agent_id, RuleMonitorHit.evidence_id.in_(evidence_ids))
        )).all()
        seen: Dict[str, Dict[str, Any]] = {}
        for record, evidence_id in rows:
            key = str(record.id)
            if key in exclude:
                continue
            item = seen.setdefault(key, _ai_rule(record, kind="monitor_rule", match="monitor", evidence_ids=[]))
            item["evidence_ids"].append(evidence_id)
        return list(seen.values())

    async def _evidence_techniques(self, incident_id: str, evidence: Dict[str, Any], fired: List[Dict[str, Any]]) -> List[str]:
        analysis = await self.session.scalar(
            select(AIAnalysis)
            .where(AIAnalysis.incident_id == incident_id, AIAnalysis.mitre_techniques.is_not(None))
            .order_by(AIAnalysis.created_at.desc())
            .limit(1)
        )
        techniques = _technique_ids(analysis.mitre_techniques if analysis else [])
        techniques += _technique_ids(evidence.get("mitre_techniques") or [])
        for item in fired:
            techniques += item.get("mitre_techniques") or []
        return list(dict.fromkeys(techniques))

    async def _related_rules(self, techniques: List[str], exclude: Set[str]) -> List[Dict[str, Any]]:
        if not techniques:
            return []
        wanted = set(techniques)
        wanted_bases = {_base(t) for t in techniques}
        rows = await self.session.scalars(
            select(RuleCandidate).where(RuleCandidate.status != "rejected", RuleCandidate.mitre_techniques.is_not(None))
        )
        scored = []
        for record in rows:
            if str(record.id) in exclude:
                continue
            rule_techniques = _technique_ids(record.mitre_techniques)
            exact = [t for t in rule_techniques if t in wanted]
            parent = [t for t in rule_techniques if t not in wanted and _base(t) in wanted_bases]
            if not exact and not parent:
                continue
            scored.append((
                (len(exact), len(parent), record.status == "active"),
                _ai_rule(record, match="exact" if exact else "parent", matched_techniques=exact or parent),
            ))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [item for _, item in scored[:RELATED_LIMIT]]
