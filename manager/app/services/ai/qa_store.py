"""Storage of the three-tier Q&A: the exact-key answer cache (tier 2), log retention, similar-question hints."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

from sqlalchemy import delete, select

logger = logging.getLogger("larp.ai.qa_store")


def _int_env(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except ValueError:
        return default


def log_retention_days() -> int:
    """QA_LOG_RETENTION_DAYS, default 90."""
    return _int_env("QA_LOG_RETENTION_DAYS", 90)


def cache_ttl_days() -> int:
    """QA_CACHE_TTL_DAYS, default 7."""
    return _int_env("QA_CACHE_TTL_DAYS", 7)


def _sha(parts: Iterable[Any]) -> str:
    return hashlib.sha256(json.dumps(list(parts), ensure_ascii=False, sort_keys=True, default=str)
                          .encode("utf-8")).hexdigest()


def evidence_hash(*, evidence_ids: Iterable[str], score: Any, rule_ids: Iterable[str],
                  actions: Optional[Sequence[Dict[str, Any]]], fact_statements: Sequence[str]) -> str:
    """Fingerprint of the data an answer rests on: new evidence, another score, a new or changed response action or
    any changed fact gives another hash, so an answer cached on older data is never served."""
    action_list = sorted(f"{a.get('kind')}:{a.get('status')}" for a in actions or []) if actions is not None else None
    return _sha(["evidence", sorted({str(e) for e in evidence_ids}), score, sorted({str(r) for r in rule_ids}),
                 action_list, list(fact_statements)])


def cache_key(*, incident_id: str, evidence: str, question_normalized: str, model_version: str, tree_version: str,
              chain: Sequence[str] = ()) -> str:
    return _sha([incident_id, evidence, question_normalized, model_version, tree_version, list(chain)])


async def cache_get(session, key: str, now: Optional[datetime] = None):
    """The cached answer under exactly this key, unless it has expired."""
    from app.models.qa_answer import QaAnswerCache
    now = now or datetime.now(timezone.utc)
    row = await session.get(QaAnswerCache, key)
    if row is None:
        return None
    expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    return row if expires > now else None


async def cache_put(session, *, key: str, incident_id: str, evidence: str, question_normalized: str,
                    model_version: str, tree_version: str, run_id: str, answer: Dict[str, Any]) -> None:
    """Store a verified model answer. Callers pass only answers that passed every verifier check."""
    from app.models.qa_answer import QaAnswerCache
    now = datetime.now(timezone.utc)
    row = await session.get(QaAnswerCache, key)
    if row is None:
        row = QaAnswerCache(key=key)
        session.add(row)
    row.incident_id, row.evidence_hash, row.question_normalized = incident_id, evidence, question_normalized[:2000]
    row.model_version, row.tree_version, row.source_run_id, row.answer = model_version, tree_version, run_id, answer
    row.hits, row.created_at, row.expires_at = 0, now, now + timedelta(days=cache_ttl_days())
    await session.commit()


async def purge_expired(session, now: Optional[datetime] = None) -> dict:
    """Delete log rows older than the retention period and expired cached answers."""
    from app.models.qa_answer import QaAnswerCache, QaAnswerLog
    now = now or datetime.now(timezone.utc)
    logs = await session.execute(delete(QaAnswerLog).where(
        QaAnswerLog.created_at < now - timedelta(days=log_retention_days())))
    cache = await session.execute(delete(QaAnswerCache).where(QaAnswerCache.expires_at < now))
    await session.commit()
    return {"logs": logs.rowcount or 0, "cache": cache.rowcount or 0}


_WORD = re.compile(r"\w+", re.U)


def _tokens(text: str) -> set:
    from app.services.ai.question_intent import strip_accents
    return {w for w in _WORD.findall(strip_accents((text or "").lower())) if len(w) > 1}


async def similar_questions(session, incident_id: str, question: str, *, limit: int = 3,
                            threshold: float = 0.5) -> List[Dict[str, Any]]:
    """Earlier questions on this incident that look like ``question`` (word overlap). Shown as hints only: they are
    never used to answer, because a near-identical question ("không phải SQLi") can ask the opposite."""
    from app.models.decision_trace import AIAnalysisRun
    from app.services.ai.question_intent import normalize_question
    target, wanted = _tokens(question), normalize_question(question)
    if not target:
        return []
    rows = (await session.execute(
        select(AIAnalysisRun.id, AIAnalysisRun.question, AIAnalysisRun.created_at)
        .where(AIAnalysisRun.incident_id == incident_id, AIAnalysisRun.task_type == "risk_question")
        .order_by(AIAnalysisRun.created_at.desc()).limit(200))).all()
    found, seen = [], set()
    for run_id, text, created in rows:
        norm = normalize_question(text or "")
        if not norm or norm == wanted or norm in seen:
            continue
        words = _tokens(norm)
        score = len(target & words) / len(target | words) if words else 0.0
        if score >= threshold:
            seen.add(norm)
            found.append({"run_id": run_id, "question": text, "similarity": round(score, 2),
                          "asked_at": created.isoformat() if created else None})
    return sorted(found, key=lambda f: -f["similarity"])[:limit]


# ── statistics for the Admin page ─────────────────────────────────────────────────────────────────────────────
TIERS = ("1", "2", "3", "fallback")
MODEL_ATTEMPT_REASONS = {"llm_timeout", "llm_error", "llm_unavailable", "verification_failed", "cancelled"}


def _p95(values: List[int]) -> Optional[int]:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, int(round(0.95 * len(ordered) + 0.5)) - 1))]


def summarize(rows: Sequence[Any], days: int) -> Dict[str, Any]:
    """Counts, share and latency (mean, p95) per tier, timeout and verifier-reject rates, and the questions that
    needed the model (no tree branch), grouped by normalised question. ``rows`` are qa_answer_log rows."""
    total = len(rows)
    tiers: Dict[str, Any] = {}
    for tier in TIERS:
        latencies = [r.latency_ms for r in rows if r.tier == tier]
        tiers[tier] = {"count": len(latencies), "share": round(len(latencies) / total, 4) if total else 0.0,
                       "avg_ms": round(sum(latencies) / len(latencies)) if latencies else None,
                       "p95_ms": _p95(latencies)}
    model_tried = [r for r in rows if r.tier == "3" or (r.tier == "fallback" and r.fallback_reason in MODEL_ATTEMPT_REASONS)]
    verified_or_rejected = [r for r in rows if r.tier == "3" or r.fallback_reason == "verification_failed"]
    timeouts = sum(1 for r in rows if r.fallback_reason == "llm_timeout")
    rejected = sum(1 for r in rows if r.fallback_reason == "verification_failed")
    unmatched: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        if r.tier == "1":
            continue  # answered by the tree
        item = unmatched.setdefault(r.question_normalized, {"question": r.question_normalized, "count": 0,
                                                            "last_asked": None, "tiers": {}})
        item["count"] += 1
        item["tiers"][r.tier] = item["tiers"].get(r.tier, 0) + 1
        asked = r.created_at.isoformat() if r.created_at else None
        if asked and (item["last_asked"] is None or asked > item["last_asked"]):
            item["last_asked"] = asked
    return {
        "window_days": days, "total": total, "tiers": tiers,
        "timeout_rate": round(timeouts / len(model_tried), 4) if model_tried else 0.0,
        "verifier_reject_rate": round(rejected / len(verified_or_rejected), 4) if verified_or_rejected else 0.0,
        "model_attempts": len(model_tried),
        "unmatched_questions": sorted(unmatched.values(), key=lambda i: (-i["count"], i["question"]))[:100],
    }


async def qa_stats(session, days: int, now: Optional[datetime] = None) -> Dict[str, Any]:
    from app.models.qa_answer import QaAnswerLog
    now = now or datetime.now(timezone.utc)
    rows = (await session.scalars(select(QaAnswerLog).where(QaAnswerLog.created_at >= now - timedelta(days=days))))
    return summarize(list(rows.all()), days)


def stats_csv(stats: Dict[str, Any]) -> str:
    """The statistics as CSV for reports: one block per tier, the rates, then the questions without a branch."""
    import csv
    import io
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Thống kê hỏi–đáp", f"{stats['window_days']} ngày", f"Tổng {stats['total']} câu hỏi"])
    w.writerow(["Tầng", "Số câu", "Tỉ lệ", "Trung bình (ms)", "p95 (ms)"])
    for tier, item in stats["tiers"].items():
        w.writerow([tier, item["count"], item["share"], item["avg_ms"] if item["avg_ms"] is not None else "",
                    item["p95_ms"] if item["p95_ms"] is not None else ""])
    w.writerow(["Tỉ lệ hết giờ", stats["timeout_rate"]])
    w.writerow(["Tỉ lệ câu AI bị bộ kiểm tra loại", stats["verifier_reject_rate"]])
    w.writerow([])
    w.writerow(["Câu hỏi chưa có nhánh", "Số lần hỏi", "Lần hỏi gần nhất"])
    for item in stats["unmatched_questions"]:
        w.writerow([item["question"], item["count"], item["last_asked"] or ""])
    return out.getvalue()
