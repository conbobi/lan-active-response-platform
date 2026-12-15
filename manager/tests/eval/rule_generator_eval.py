"""Quality measurement of the AI Rule Generator (for the thesis report; run by hand, not an API).

For each example in rule_generator_cases.yaml the full production turn runs
(``rule_generator.run_turn``: requirement check → grounding → model → hard checks → compiler), scripted
answers are given to the clarifying questions, and the compiled Sigma rule is executed by the Detection
Engine matcher (``sigma_runtime.matching_events``, same safe-process policy as live detection) on every
example's attack and benign logs.

Metrics (pooled over all examples' logs, as in Bertiger 2025, "Evaluating LLM Generated Detection Rules"):
    TP, FP        attack / benign log events the rule matches
    Precision     TP / (TP + FP)            (0 when the rule matches nothing)
    UniqueTP      attack events this rule matches and no other rule of the set matches
    Score         0.5 * (Precision + UniqueTP / (TP + FP))
    Recall(own)   share of the example's own attack events the rule matches
Examples marked ``expect: unsupported`` must be refused; they are reported separately, not scored.

Modes:
    offline (default)  the model answer is the example's ``model_stub``; no Ollama needed.
    --live             real model (needs RUN_LIVE_AI_EVAL=1 and Ollama with AI_MODEL, default sec-q5:latest).

    .venv/bin/python -m tests.eval.rule_generator_eval                 # offline
    RUN_LIVE_AI_EVAL=1 .venv/bin/python -m tests.eval.rule_generator_eval --live --json out.json

Everything runs on a temporary SQLite database; the live PostgreSQL database is never touched.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest
import yaml

CASES_PATH = Path(__file__).with_name("rule_generator_cases.yaml")
MAX_TURNS = 5


def load_cases(path: Path = CASES_PATH) -> List[Dict[str, Any]]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["cases"]


def _event(record: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.detection import sigma_runtime
    process, parent = record["process"], record.get("parent") or {}
    return sigma_runtime.normalize_event({**process, "parent_name": parent.get("name"),
                                         "parent_exe": parent.get("exe"), "parent_cmdline": parent.get("cmdline")})


def _stub_answer(case: Dict[str, Any]) -> Dict[str, Any]:
    answer = {"platform": "unknown", "parent": [], "parent_hint": "", "child": [], "command": [], "chaining": False,
              "severity": "medium", "mitre": [], "title": ""}
    answer.update(case.get("model_stub") or {})
    return answer


def _answer_for(question: Dict[str, Any], case: Dict[str, Any]) -> Optional[Any]:
    from app.services.ai import rule_grounding
    answers = case.get("answers") or {}
    if question["slot"] in answers:
        value = answers[question["slot"]]
        if value == "keep_all":  # the analyst confirms every value suggested by the reference rule
            options = question.get("options") or []
            keep = next((o for o in options if str(o).startswith(rule_grounding.KEEP_ALL)), None)
            return keep or next((o for o in options if o != rule_grounding.SKIP), None)
        return value
    if rule_grounding.SKIP in (question.get("options") or []):
        return rule_grounding.SKIP   # reference suggestions are never accepted without the analyst
    return None


async def generate(case: Dict[str, Any], factory) -> Dict[str, Any]:
    """Run the production turn loop for one example; returns the final turn plus bookkeeping."""
    from app.api.routes.rules import AssistantAnswer, AssistantRequest
    from app.services.ai import rule_generator

    started = time.perf_counter()
    async with factory() as db:
        reply = await rule_generator.run_turn(db, "eval", AssistantRequest(message=case["description"]))
        await db.commit()
    turns, unanswered = 1, None
    while reply["questions"] and turns < MAX_TURNS:
        question = reply["questions"][0]
        value = _answer_for(question, case)
        if value is None:
            unanswered = question["text"]
            break
        async with factory() as db:
            reply = await rule_generator.run_turn(db, "eval", AssistantRequest(
                conversation_id=reply["conversation_id"], revision=reply["revision"],
                answer=AssistantAnswer(slot=question["slot"], value=value, replace=question.get("replace"))))
            await db.commit()
        turns += 1
    return {"reply": reply, "turns": turns, "unanswered": unanswered,
            "seconds": round(time.perf_counter() - started, 2)}


def score(results: List[Dict[str, Any]], cases: List[Dict[str, Any]]) -> None:
    """Fill TP/FP/Precision/UniqueTP/Score on every result that produced a rule (pooled logs)."""
    from app.services.detection import sigma_runtime
    attacks = [(c["id"], i, _event(r)) for c in cases for i, r in enumerate(c.get("attack") or [])]
    benign = [_event(r) for c in cases for r in c.get("benign") or []]
    caught: Dict[str, set] = {}
    for result in results:
        rule = result.get("rule")
        if not rule:
            continue
        mitre = [str(t).split(".", 1)[-1].upper() for t in rule.get("tags") or []]
        name = str(rule.get("title") or "")

        def hits(events):
            return sigma_runtime.matching_events(rule, events, mitre=mitre, name=name)
        matched = {(cid, i) for cid, i, e in attacks if hits([e])}
        caught[result["id"]] = matched
        result["tp"], result["fp"] = len(matched), sum(1 for e in benign if hits([e]))
        own = [(cid, i) for cid, i, _ in attacks if cid == result["id"]]
        result["recall_own"] = round(len(matched & set(own)) / len(own), 3) if own else None
    for result in results:
        if result["id"] not in caught:
            continue
        others = set().union(*(v for k, v in caught.items() if k != result["id"]))
        result["unique_tp"] = len(caught[result["id"]] - others)
        alerts = result["tp"] + result["fp"]
        result["precision"] = round(result["tp"] / alerts, 3) if alerts else 0.0
        result["score"] = round(0.5 * (result["precision"] + (result["unique_tp"] / alerts if alerts else 0.0)), 3)


async def evaluate(live: bool = False, cases: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    import app.main  # noqa: F401  (registers every model on the metadata, as the lab test fixture does)
    from app.models.base import Base
    from app.services.ai import rule_assistant

    cases = cases or load_cases()
    original = rule_assistant.generate_json
    results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp) / 'rule_eval.db'}")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        try:
            for case in cases:
                if not live:
                    async def stub(url, model, system, user, schema, _case=case, **kwargs):
                        return _stub_answer(_case)
                    rule_assistant.generate_json = stub
                run = await generate(case, factory)
                reply = run["reply"]
                rule = yaml.safe_load(reply["sigma_yaml"]) if reply.get("sigma_yaml") else None
                refused = reply["classification"] in {"UNSUPPORTED_REQUIREMENT", "INSUFFICIENT_TELEMETRY"}
                outcome = ("RULE" if rule else "REFUSED" if refused else "NO_RULE")
                results.append({
                    "id": case["id"], "scenario": case["scenario"], "expect": case["expect"], "outcome": outcome,
                    "correct": (outcome == "RULE") if case["expect"] == "rule" else (outcome == "REFUSED"),
                    "grounding": (reply.get("grounding") or {}).get("file"), "turns": run["turns"],
                    "seconds": run["seconds"], "unanswered": run["unanswered"], "error": reply.get("error"),
                    "rule": rule, "classification": reply["classification"]})
        finally:
            rule_assistant.generate_json = original
            await engine.dispose()
    score(results, cases)
    scored = [r for r in results if "score" in r]
    summary = {
        "mode": "live" if live else "offline", "cases": len(results),
        "rules": len(scored), "expected_rules": sum(r["expect"] == "rule" for r in results),
        "correct_refusals": sum(r["correct"] for r in results if r["expect"] == "unsupported"),
        "expected_refusals": sum(r["expect"] == "unsupported" for r in results),
        "grounded": sum(bool(r["grounding"]) for r in results),
        "mean_precision": round(sum(r["precision"] for r in scored) / len(scored), 3) if scored else None,
        "mean_score": round(sum(r["score"] for r in scored) / len(scored), 3) if scored else None,
    }
    return {"summary": summary, "results": results}


def table(report: Dict[str, Any]) -> str:
    head = (f"{'Ví dụ':<22} {'Kết quả':<8} {'Grounding (SigmaHQ)':<36} {'TP':>3} {'FP':>3} {'Uniq':>4} "
            f"{'Recall':>6} {'Prec.':>6} {'Score':>6} {'Lượt':>4} {'Giây':>6}")
    lines = [head, "-" * len(head)]
    for r in report["results"]:
        ground = (r["grounding"] or "-").replace("proc_creation_lnx_", "").replace(".yml", "")
        nums = (f"{r['tp']:>3} {r['fp']:>3} {r['unique_tp']:>4} {str(r['recall_own']):>6} {r['precision']:>6} "
                f"{r['score']:>6}" if "score" in r else f"{'':>3} {'':>3} {'':>4} {'':>6} {'':>6} {'':>6}")
        flag = r["outcome"] if r["correct"] else r["outcome"] + "!"
        lines.append(f"{r['id']:<22} {flag:<8} {ground:<36} {nums} {r['turns']:>4} {r['seconds']:>6}")
        if r["unanswered"] or (r["error"] and not r["correct"]):
            lines.append(f"{'':<22} ↳ {r['unanswered'] or r['error']}")
    s = report["summary"]
    lines += ["", f"Chế độ: {s['mode']} · rule tạo được {s['rules']}/{s['expected_rules']} · từ chối đúng "
                  f"{s['correct_refusals']}/{s['expected_refusals']} · có grounding {s['grounded']}/{s['cases']}",
              f"Precision trung bình: {s['mean_precision']} · Score trung bình: {s['mean_score']}",
              "('!' = kết quả khác kỳ vọng)"]
    return "\n".join(lines)


# --- pytest entry points (tests/eval is not in the default testpaths) ------------------------------------

@pytest.mark.asyncio
async def test_offline_rule_generator_eval():
    report = await evaluate(live=False)
    print("\n" + table(report))
    known = {c["id"] for c in load_cases() if c.get("known_issue")}
    wrong = [r["id"] for r in report["results"] if not r["correct"]]
    assert set(wrong) == known, f"unexpected: {set(wrong) - known}; fixed known issues: {known - set(wrong)}"


@pytest.mark.slow
@pytest.mark.skipif(os.getenv("RUN_LIVE_AI_EVAL") != "1", reason="set RUN_LIVE_AI_EVAL=1 with Ollama running")
@pytest.mark.asyncio
async def test_live_rule_generator_eval():
    report = await evaluate(live=True)
    print("\n" + table(report))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--live", action="store_true", help="call the real model (needs RUN_LIVE_AI_EVAL=1)")
    parser.add_argument("--json", type=Path, help="also write the full report as JSON")
    args = parser.parse_args(argv)
    if args.live and os.getenv("RUN_LIVE_AI_EVAL") != "1":
        print("Chế độ --live cần RUN_LIVE_AI_EVAL=1 và Ollama đang chạy.", file=sys.stderr)
        return 2
    report = asyncio.run(evaluate(live=args.live))
    print(table(report))
    if args.json:
        args.json.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
