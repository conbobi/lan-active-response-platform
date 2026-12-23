"""PHẦN 7/8: commit a CVE-agent draft rule into AI Harvest + Policies (one transaction), and the alert/block mode.

- A rule can be committed WITHOUT any past attack (preventive): Agent B need only pass at the syntax + engine
  level; 0 matches in old logs is INCONCLUSIVE, not a failure, and still commits.
- Every committed rule MUST carry a source link (CVE/advisory), attached by code from the draft/chat — a rule
  with no source is refused.
- The model never writes or enables a rule here; only an admin action calls these. New rules are ALERT-ONLY by
  default; enabling auto-block is a separate admin action (enable_autoblock) that only edits a Policy row.
"""
from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import yaml
from sqlalchemy import select

from app.models.cve_agent import CveAgentRule
from app.models.response_policy import ResponsePolicy
from app.models.rule_candidate import RuleCandidate
from app.services.cve_agent import tools as T

logger = logging.getLogger("larp.cve_agent.commit")

# Severity -> alert policy lower bound (LARP incident thresholds: 50 create, 70 high, 85 critical).
_SCORE_BAND = {"low": 50.0, "medium": 50.0, "high": 70.0, "critical": 85.0}
AUTOBLOCK_ACTIONS = ("block_ip", "isolate")


class CommitError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _now() -> datetime:
    return datetime.now(timezone.utc)


def rule_links(rule: Dict[str, Any], citations: Any = None) -> List[str]:
    """Source links for the rule: references in the YAML plus chat citations, kept only if allowlisted https."""
    hosts = T.advisory_hosts()
    out: List[str] = []
    for url in list(rule.get("references") or []) + list(citations or []):
        url = str(url)
        parts = urlsplit(url)
        if parts.scheme == "https" and (parts.hostname or "").lower().rstrip(".") in hosts and url not in out:
            out.append(url)
    return out[:10]


def fingerprint(rule: Dict[str, Any]) -> str:
    norm = json.dumps({"title": rule.get("title"), "detection": rule.get("detection"),
                       "logsource": rule.get("logsource")}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


async def commit_rule(
    db,
    draft_yaml: str,
    *,
    actor: str,
    citations: Any = None,
    validate=None,
    job: Optional[CveAgentRule] = None,
    allow_without_links: bool = False,
) -> Dict[str, Any]:
    """Admin commit. One transaction across RuleCandidate (AI Harvest) + ResponsePolicy (Policies) + mapping.

    ``validate`` is injectable for tests; by default it is the existing Agent B (ValidationService.validate_rule).
    When ``job`` is supplied (from Phase B harvest job approval), updates that CveAgentRule row in place.
    """
    if validate is None:
        from app.services.ai.validation_service import ValidationService
        validate = ValidationService().validate_rule

    try:
        rule = yaml.safe_load(draft_yaml)
    except yaml.YAMLError as exc:
        raise CommitError(f"YAML không hợp lệ: {exc.__class__.__name__}")
    if not isinstance(rule, dict) or not rule.get("title"):
        raise CommitError("Rule thiếu title hoặc sai định dạng")

    # Agent B: syntax + engine translatability. 0 match in old logs (INCONCLUSIVE) is acceptable for commit.
    verdict = await validate(draft_yaml)
    if not verdict.get("engine_supported"):
        raise CommitError(f"Agent B: Detection Engine không dịch được rule — {verdict.get('reason')}")
    if verdict.get("verdict") not in ("PASSED", "INCONCLUSIVE"):
        raise CommitError(f"Agent B từ chối: {verdict.get('reason')}")

    links = rule_links(rule, citations)
    if not links and not allow_without_links:
        raise CommitError("Rule thiếu link nguồn (CVE/tài liệu) — không cho chốt.")

    fp = fingerprint(rule)
    existing = await db.scalar(select(CveAgentRule).where(CveAgentRule.fingerprint == fp))
    if existing is not None and existing.rule_candidate_id and existing.status == "active":
        return {"status": "ALREADY_COMMITTED", "commit_id": existing.id,
                "rule_candidate_id": existing.rule_candidate_id, "policy_id": existing.policy_id,
                "mode": existing.mode, "source_links": existing.source_links}

    now = _now()
    severity = str(rule.get("level") or "medium").lower()
    title = str(rule["title"])[:255]
    source_note = ("Nguồn: " + ", ".join(links)) if links else "Mô tả trực tiếp từ SOC Analyst"
    try:
        candidate = RuleCandidate(
            id=uuid.uuid4(), rule_yaml=draft_yaml, rule_name=title, source="cve_agent", status="active",
            severity=severity if severity in _SCORE_BAND else "medium", validation_result=verdict,
            fpr=verdict.get("fpr"), precision=verdict.get("precision"), recall=verdict.get("recall"),
            mitre_techniques=[str(t).split(".", 1)[-1].upper() for t in rule.get("tags") or []
                              if str(t).lower().startswith("attack.t")],
            created_at=now, validated_at=now, activated_at=now, created_by=actor, approved_by=actor,
            notes=f"Chốt từ CVE agent (phòng trước). {source_note}")
        db.add(candidate)

        policy = ResponsePolicy(
            id=f"pol_{uuid.uuid4().hex[:12]}",
            name=f"[CVE-agent] {title}"[:128],
            description=f"Alert-only cho rule CVE agent. {links[0] if links else source_note}"[:256],
            min_score=_SCORE_BAND.get(severity, 50.0), max_score=100.0,
            action_type="alert",                   # PHẦN 8 default: chỉ cảnh báo, không tự chặn
            scope="agent", action_params={"response_mode": "monitor", "source_rule_id": str(candidate.id)},
            is_active=True, priority=0)
        db.add(policy)

        target_row = job or existing
        if target_row is not None:
            target_row.rule_candidate_id = str(candidate.id)
            target_row.policy_id = policy.id
            target_row.rule_name = title
            target_row.source_links = links
            target_row.draft_yaml = draft_yaml
            target_row.validation_result = verdict
            target_row.status = "active"
            target_row.mode = "alert_only"
            target_row.committed_by = actor
            target_row.committed_at = now
            target_row.updated_at = now
            mapping = target_row
        else:
            mapping = CveAgentRule(
                id=uuid.uuid4().hex, fingerprint=fp, rule_candidate_id=str(candidate.id), policy_id=policy.id,
                rule_name=title, source_links=links, mode="alert_only", status="active",
                draft_yaml=draft_yaml, validation_result=verdict,
                committed_by=actor, committed_at=now, created_by=actor, created_at=now, updated_at=now)
            db.add(mapping)
        await db.commit()                          # 7b: single transaction for both AI Harvest and Policies
    except Exception:
        await db.rollback()                        # any failure mid-transaction leaves nothing half-written
        raise

    try:
        from app.services.rule_engine import rule_engine
        rule_engine.invalidate_cache()
    except Exception:  # noqa: BLE001 - cache reload failure must not undo a committed rule
        logger.warning("rule_engine cache invalidate failed after CVE-agent commit")

    return {"status": "COMMITTED", "commit_id": mapping.id, "rule_candidate_id": str(candidate.id),
            "policy_id": policy.id, "rule_name": title, "mode": "alert_only", "source_links": links,
            "verdict": verdict.get("verdict"), "engine_supported": True,
            "message": "Đã chốt: rule hiện ở AI Harvest (active, chỉ cảnh báo) và Policies (alert)."}


async def enable_autoblock(db, commit_id: str, *, actor: str, action: str = "block_ip") -> Dict[str, Any]:
    """PHẦN 8c: a separate admin action turns a committed rule from alert-only to auto-block (edits the Policy only)."""
    if action not in AUTOBLOCK_ACTIONS:
        raise CommitError(f"Hành động tự chặn không hợp lệ: {action} (cho phép: {', '.join(AUTOBLOCK_ACTIONS)})")
    mapping = await db.get(CveAgentRule, commit_id)
    if mapping is None:
        raise CommitError("Không tìm thấy rule đã chốt")
    if mapping.mode == "auto_block":
        return {"status": "ALREADY_AUTOBLOCK", "commit_id": commit_id, "mode": mapping.mode}
    policy = await db.get(ResponsePolicy, mapping.policy_id) if mapping.policy_id else None
    if policy is None:
        raise CommitError("Không tìm thấy policy liên kết")
    policy.action_type = action                    # config only; block_ip execution code is untouched
    policy.auto_rollback_seconds = policy.auto_rollback_seconds or 1800
    mapping.mode = "auto_block"
    mapping.autoblock_by = actor
    mapping.autoblock_at = _now()
    await db.commit()
    return {"status": "AUTOBLOCK_ENABLED", "commit_id": commit_id, "mode": mapping.mode,
            "policy_id": policy.id, "action_type": action,
            "message": "Đã bật tự chặn cho rule (thao tác admin riêng). Thực thi vẫn qua chế độ phản ứng/phê duyệt."}
