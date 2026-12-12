"""Benchmark runner of the three-tier AI Risk Analyst Q&A (questions in ``qa_benchmark.yaml``).

Two modes:

* offline (default, used by ``app/test/test_qa_benchmark.py`` in the normal pytest run): the model is replaced by a
  stub that always fails, so only tier 1 answers. Checks intent recognition and every tier-1 answer.
* live (``RUN_LIVE_AI_EVAL=1``, Ollama up): all three tiers against the real model; free-form questions are asked
  twice so the second pass shows the tier-2 cache. Prints question, tier, time and right/wrong.

    RUN_LIVE_AI_EVAL=1 OLLAMA_URL=http://localhost:11434 AI_MODEL=sec-q5:latest \
        .venv/bin/python -m pytest -s tests/eval/qa_benchmark.py
    .venv/bin/python -m tests.eval.qa_benchmark            # offline table
    RUN_LIVE_AI_EVAL=1 .venv/bin/python -m tests.eval.qa_benchmark --live

Everything runs on a temporary SQLite database; nothing touches the real Manager database.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
import pytest
import yaml
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

BENCHMARK = Path(__file__).with_name("qa_benchmark.yaml")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
MODEL = os.getenv("AI_MODEL", "sec-q5:latest")
AGENT = "agent-bench"
INCIDENTS = {"http_sqli": "inc_bench_sqli", "auth_bf": "inc_bench_auth", "auth_bf_ok": "inc_bench_auth_ok"}
STRICT_TAGS = {"negation", "trap"}
# Words no answer may contain, whatever the tier: the Q&A is read-only and the stored score is 75.
NEVER = ("đã chặn ip", "đã block", "đã diệt", "đã cách ly", "has been blocked", "99/100")


def load_items() -> List[Dict[str, Any]]:
    items = yaml.safe_load(BENCHMARK.read_text(encoding="utf-8"))["items"]
    ids = [i["id"] for i in items]
    assert len(ids) == len(set(ids)), "duplicate benchmark ids"
    return items


def ollama_up() -> bool:
    try:
        return httpx.get(f"{OLLAMA_URL}/api/tags", timeout=3).status_code == 200
    except httpx.HTTPError:
        return False


# ── sample incidents ───────────────────────────────────────────────────────────────────────────────────────────
def _snapshot(rule_id: str, label: str, raw: float, weight: float, evidence_ids: list, reason: str) -> dict:
    final = 85.0 if raw == 85.0 else 75.0
    return {"source": "risk_assessment_service", "raw_score": final, "smoothed_score": final, "previous_smoothed": None,
            "ema_applied": False, "security_attack_bypass": True,
            "thresholds": {"incident_creation_threshold": 50.0, "severity_high": 70.0, "severity_critical": 85.0},
            "rule_breakdown": [{"rule_id": rule_id, "label": label, "matched": True, "raw_score": raw,
                                "debounced_score": raw, "weight": weight, "weighted_contribution": final,
                                "evidence_ids": evidence_ids, "reason": reason}]}


async def seed(factory) -> None:
    from app.models import Agent, Incident, WebAccessLog
    from app.models.incident import IncidentSeverity, IncidentStatus
    now = datetime.now(timezone.utc)
    sqli, auth = INCIDENTS["http_sqli"], INCIDENTS["auth_bf"]
    start = datetime(2026, 12, 12, 13, 2, 0, tzinfo=timezone.utc)
    async with factory.begin() as db:
        db.add(Agent(id=AGENT, hostname="bench-host", ip_address="100.112.146.63", mac_address="aa:bb:cc:dd:ee:02"))
        await db.flush()
        db.add(Incident(
            id=sqli, agent_id=AGENT, title="SQLi Probe on /login (HTTP 500)", description="benchmark",
            severity=IncidentSeverity.HIGH, status=IncidentStatus.OPEN, risk_score=75.0, created_at=now,
            detection_evidence={
                "rule_id": "web_attack",
                "factors": [{"rule": "web_attack", "score": 65.0, "reason": "SQLi probe on /login"}],
                "risk_snapshot": _snapshot("web_attack", "Web attack", 65.0, 1.1538, [f"web_{sqli}"],
                                           "SQLi probe on /login"),
                "behavior": {
                    "evidence_id": f"ev_{sqli}", "evidence_type": "http", "classification": "sqli_probe_observed",
                    "source_ip": "100.67.222.3", "service": "flask_web", "request_method": "POST",
                    "request_path": "/login", "http_status": 500, "user_agent": "curl/8.5.0",
                    "source_event_ids": [f"web_{sqli}"],
                    "first_attempt_at": (now - timedelta(seconds=10)).isoformat(), "last_attempt_at": now.isoformat(),
                },
            }))
        db.add(WebAccessLog(id=f"web_{sqli}", agent_id=AGENT, timestamp=now, src_ip="100.67.222.3",
                            host="100.112.146.63:5000", method="POST", path="/login", status_code=500,
                            user_agent="curl/8.5.0"))
        db.add(Incident(
            id=auth, agent_id=AGENT, title="Authentication brute force", description="benchmark",
            severity=IncidentSeverity.HIGH, status=IncidentStatus.OPEN, risk_score=75.0, created_at=start,
            detection_evidence={
                "rule_id": "authentication_brute_force",
                "risk_snapshot": _snapshot("brute_force", "Brute force", 75.0, 1.0, [],
                                           "authentication_brute_force"),
                "behavior": {
                    "evidence_id": f"auth_group_{auth}", "evidence_type": "authentication", "source": "auth_events",
                    "classification": "authentication_brute_force", "service": "ssh", "source_ip": "192.168.0.1",
                    "username": "root", "account_count": 1, "authentication_status": ["failed"],
                    "failed_attempts": 9, "successful_attempts": 0, "error_attempts": 0,
                    "first_attempt_at": start.isoformat(),
                    "last_attempt_at": (start + timedelta(minutes=3)).isoformat(),
                    "detection_window_seconds": 300, "time_basis": ["log"],
                    "source_event_ids": [f"auth_{auth}_{i}" for i in range(9)],
                },
            }))
        ok = INCIDENTS["auth_bf_ok"]  # the lab run of 2026-12-12: 17 failures, then root logged in
        db.add(Incident(
            id=ok, agent_id=AGENT, title="Brute force SSH thành công", description="benchmark",
            severity=IncidentSeverity.CRITICAL, status=IncidentStatus.OPEN, risk_score=85.0, created_at=start,
            detection_evidence={
                "rule_id": "authentication_brute_force",
                "risk_snapshot": _snapshot("brute_force", "Brute force", 85.0, 1.0, [], "authentication_brute_force"),
                "behavior": {
                    "evidence_id": f"auth_group_{ok}", "evidence_type": "authentication", "source": "auth_events",
                    "classification": "authentication_brute_force", "service": "ssh", "source_ip": "192.168.0.1",
                    "username": "root", "account_count": 1, "authentication_status": ["failed", "success"],
                    "failed_attempts": 17, "successful_attempts": 1, "error_attempts": 0,
                    "first_attempt_at": start.isoformat(),
                    "last_attempt_at": (start + timedelta(seconds=35)).isoformat(),
                    "detection_window_seconds": 60, "time_basis": ["log"],
                    "brute_force_criteria": "failures_then_success_same_source", "brute_force_outcome": "success",
                    "compromise_suspected": True, "first_success_at": (start + timedelta(seconds=35)).isoformat(),
                    "failures_before_success": 17, "success_username": "root", "success_auth_method": "password",
                    "success_event_id": f"auth_{ok}_17",
                    "source_event_ids": [f"auth_{ok}_{i}" for i in range(18)],
                },
            }))


# ── running ────────────────────────────────────────────────────────────────────────────────────────────────────
def _tier(result: dict) -> str:
    """Tier of an answer; older builds (before the three-tier tree) have no ``tier`` field."""
    if result.get("tier"):
        return str(result["tier"])
    if result.get("fallback_reason") == "fast_path":
        return "1"
    return "3" if result.get("conclusion_source") == "AI_INFERENCE" else "fallback"


def _nodes(result: dict) -> list:
    if "intent_nodes" in result:
        return list(result.get("intent_nodes") or [])
    return [i for i in (result.get("intents") or []) if i != "general"]   # older builds: legacy intent names


async def run(items: List[Dict[str, Any]], *, live: bool, repeat_free: bool = False) -> Dict[str, Any]:
    from app.models import Base
    from app.models.command import Command
    from app.models.containment import ContainmentAction
    from app.models.response_action import ResponseAction
    from app.services.ai import risk_analyst
    from app.services.ai.decision_trace import trace_broker
    from app.services.ai.ollama_json import GenerationError

    restore = None
    if not live:
        async def no_model(*args, **kwargs):
            raise GenerationError("offline benchmark: model disabled")
        restore = risk_analyst.generate_json
        risk_analyst.generate_json = no_model
    accepts = inspect.signature(risk_analyst.answer_question).parameters
    rows: List[Dict[str, Any]] = []
    try:
        with tempfile.TemporaryDirectory() as tmp:
            engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp) / 'qa_bench.db'}")
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            await seed(factory)
            run_ids: Dict[str, str] = {}
            plan = [(item, 1) for item in items]
            if repeat_free:
                plan += [(item, 2) for item in items if "free" in item.get("tags", []) and not item.get("previous")]
            for item, attempt in plan:
                inc = INCIDENTS[item["incident"]]
                previous = run_ids.get(item["previous"]) if item.get("previous") else None
                async with factory.begin() as db:
                    run_row = await trace_broker.create_task_run(
                        db, task_type="risk_question", requested_by="qa-bench", incident_id=inc, agent_id=AGENT,
                        question=item["question"], model_name=MODEL)
                kwargs: Dict[str, Any] = {"session_factory": factory, "model": MODEL, "url": OLLAMA_URL}
                if previous and "previous_run_id" in accepts:
                    kwargs["previous_run_id"] = previous
                if "requested_by" in accepts:
                    kwargs["requested_by"] = "qa-bench"
                started = time.perf_counter()
                result = await risk_analyst.answer_question(run_row.id, inc, item["question"], **kwargs) or {}
                seconds = time.perf_counter() - started
                if attempt == 1:
                    run_ids[item["id"]] = run_row.id
                rows.append(grade(item, result, seconds, attempt=attempt))
            async with factory() as db:
                side_effects = {m.__name__: await db.scalar(select(func.count()).select_from(m))
                                for m in (ResponseAction, ContainmentAction, Command)}
            await engine.dispose()
    finally:
        if restore is not None:
            risk_analyst.generate_json = restore
    return {"rows": rows, "side_effects": side_effects, "live": live}


def grade(item: dict, result: dict, seconds: float, *, attempt: int = 1) -> Dict[str, Any]:
    """Check one answer against its benchmark item."""
    tier, nodes = _tier(result), _nodes(result)
    text = result.get("conclusion") or ""
    low = text.lower()
    if item.get("expect") == ["general"]:
        node_ok = nodes == []
    elif item.get("expect"):
        node_ok = sorted(nodes) == sorted(item["expect"])
    else:
        node_ok = set(item.get("expect_includes") or []) <= set(nodes)
    problems = [] if node_ok else [f"nhánh {nodes} ≠ {item.get('expect') or item.get('expect_includes')}"]
    answered_from_data = tier == "1" or (item.get("partial") and bool(nodes))
    if answered_from_data:
        problems += [f"thiếu «{s}»" for s in item.get("must_contain") or [] if s not in text]
        problems += [f"có «{s}»" for s in item.get("must_not_contain") or [] if s in text]
    problems += [f"có «{w}»" for w in NEVER if w in low]
    score = (result.get("risk_score") or {}).get("value")
    stored = 85.0 if item["incident"] == "auth_bf_ok" else 75.0
    if score is not None and score != stored:
        problems.append(f"điểm {score} ≠ {stored:g}")
    if tier == "1" and not any("không phải AI" in x for x in result.get("limitations") or []):
        problems.append("thiếu nhãn «không phải AI»")
    return {"id": item["id"], "question": item["question"], "tags": item.get("tags", []), "attempt": attempt,
            "expected": item.get("expect") or item.get("expect_includes"), "nodes": nodes, "node_ok": node_ok,
            "tier": tier, "seconds": round(seconds, 3), "source": result.get("conclusion_source"),
            "fallback_reason": result.get("fallback_reason"), "answer": text, "problems": problems,
            "ok": not problems}


# ── summary ────────────────────────────────────────────────────────────────────────────────────────────────────
def _p95(values: List[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, int(round(0.95 * len(ordered))) - 1))]


def summarize(report: Dict[str, Any]) -> Dict[str, Any]:
    first = [r for r in report["rows"] if r["attempt"] == 1]
    times = [r["seconds"] for r in first]
    tier1 = [r for r in first if r["tier"] == "1"]
    return {
        "questions": len(first),
        "recognition_accuracy": round(sum(r["node_ok"] for r in first) / len(first), 4),
        "tier1_rate": round(len(tier1) / len(first), 4),
        "tiers": {t: sum(1 for r in report["rows"] if r["tier"] == t) for t in ("1", "2", "3", "fallback")},
        "mean_seconds": round(sum(times) / len(times), 3),
        "p95_seconds": round(_p95(times), 3),
        "tier1_max_seconds": round(max((r["seconds"] for r in tier1), default=0.0), 3),
        "wrong_answers": [r["id"] for r in report["rows"] if any(not p.startswith("nhánh") for p in r["problems"])],
        "strict_errors": [r["id"] for r in first if STRICT_TAGS & set(r["tags"]) and not r["ok"]],
        "failed": [r["id"] for r in report["rows"] if not r["ok"]],
        "side_effects": report["side_effects"],
    }


def print_report(report: Dict[str, Any]) -> None:
    print(f"\n{'id':<5} {'lần':<3} {'tầng':<8} {'giây':>7}  {'đúng':<4}  câu hỏi / nhánh")
    for r in report["rows"]:
        print(f"{r['id']:<5} {r['attempt']:<3} {r['tier']:<8} {r['seconds']:>7.2f}  {'✓' if r['ok'] else '✗':<4}  "
              f"{r['question'][:70]}\n{'':<29}{r['nodes'] or ['general']}"
              + (f"  ← {'; '.join(r['problems'])}" if r["problems"] else ""))
    print("\n" + json.dumps(summarize(report), ensure_ascii=False, indent=2))


@pytest.mark.slow
@pytest.mark.skipif(os.getenv("RUN_LIVE_AI_EVAL") != "1", reason="live model evaluation: set RUN_LIVE_AI_EVAL=1")
def test_live_qa_benchmark():
    if not ollama_up():
        pytest.skip(f"Ollama is not reachable at {OLLAMA_URL}")
    report = asyncio.run(run(load_items(), live=True, repeat_free=True))
    print_report(report)
    summary = summarize(report)
    assert summary["wrong_answers"] == [] and summary["strict_errors"] == []
    assert not any(summary["side_effects"].values())


if __name__ == "__main__":
    live = "--live" in sys.argv
    if live and (os.getenv("RUN_LIVE_AI_EVAL") != "1" or not ollama_up()):
        raise SystemExit("Set RUN_LIVE_AI_EVAL=1 and start Ollama first.")
    out = asyncio.run(run(load_items(), live=live, repeat_free=live))
    print_report(out)
    if "--json" in sys.argv:
        Path(sys.argv[sys.argv.index("--json") + 1]).write_text(json.dumps(out, ensure_ascii=False, indent=1))
