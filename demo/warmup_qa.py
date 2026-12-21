"""Warm-up hỏi–đáp AI Risk Analyst trước buổi bảo vệ.

Chạy BÊN TRONG container manager (có sẵn package `app`):
    docker compose exec -T manager python - < demo/warmup_qa.py

Việc nó làm:
  1. Ghim model trong Ollama (keep_alive dài) + nạp sẵn để tránh cold-load ~10 giây.
  2. Với mỗi kịch bản, tự chọn incident tiêu biểu gần nhất (ưu tiên mức độ cao, điểm cao, mới),
     rồi chạy trước bộ câu hỏi demo qua ĐÚNG pipeline UI gọi:
        trace_broker.create_task_run(task_type="risk_question") -> answer_question(...)
     Nhờ đó câu nào ra tầng 3 (model) sẽ được kiểm chứng + lưu cache (tầng 2) để lúc demo
     hỏi lại trên cùng incident trả tức thì.
  3. In bảng: kịch bản | câu hỏi | incident | tầng | thời gian | đạt kiểm chứng | trích câu trả lời,
     và một dòng JSON (prefix RESULT_JSON=) để script bao ngoài thu lại.

KHÔNG sửa điểm, KHÔNG tạo incident, KHÔNG đổi logic kiểm chứng. Chỉ đọc + hỏi (read-only Q&A).
"""
from __future__ import annotations

import asyncio
import json
import os
import time

import httpx
from sqlalchemy import desc, select

from app.core.database import AsyncSessionLocal
from app.models.incident import Incident
from app.services.ai.ai_client import OLLAMA_URL, ai_client
from app.services.ai.ai_triage_service import AITriageService
from app.services.ai.alert_context_projector import evidence_version
from app.services.ai.decision_trace import trace_broker
from app.services.ai.risk_analyst import answer_question

KEEP_ALIVE = os.getenv("WARMUP_KEEP_ALIVE", "2h")
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

SCENARIOS = [
    {"key": "scan", "label": "Quét cổng (nmap)", "rule_ids": ["network_service_scanning"],
     "questions": ["đây là kiểu tấn công gì", "quét từ IP nào, bao nhiêu cổng",
                   "vì sao incident này có điểm này", "còn thiếu dữ liệu gì để kết luận"]},
    {"key": "brute", "label": "Brute-force đăng nhập", "rule_ids": ["authentication_brute_force"],
     "questions": ["vì sao đây là tấn công dò mật khẩu", "tấn công từ IP nào",
                   "hệ thống đã phản ứng gì"]},
    {"key": "ddos", "label": "DDoS SYN flood", "rule_ids": ["ddos_syn_flood", "ddos_syn_flood_ml"],
     "questions": ["đây là kiểu tấn công gì", "vì sao incident này có điểm này",
                   "hệ thống đã phản ứng gì"]},
    {"key": "web_rce", "label": "Web RCE → reverse shell", "rule_ids": ["web_compromise_chain"],
     "questions": ["chuỗi tiến trình nào đáng ngờ", "có thực thi mã hoặc kết nối ra ngoài không",
                   "vì sao mức độ là CRITICAL"]},
]


def _rule_id(incident) -> str:
    return str((incident.detection_evidence or {}).get("rule_id") or "")


def _sev(incident) -> str:
    return getattr(incident.severity, "value", str(incident.severity)).upper()


async def pick_incident(rule_ids):
    """Incident tiêu biểu nhất của loại này: ưu tiên mức độ cao, rồi điểm cao, rồi mới nhất."""
    async with AsyncSessionLocal() as s:
        rows = (await s.scalars(
            select(Incident).order_by(desc(Incident.created_at)).limit(300))).all()
    cand = [i for i in rows if _rule_id(i) in rule_ids]
    if not cand:
        return None
    cand.sort(key=lambda i: (SEVERITY_RANK.get(_sev(i), 0), float(i.risk_score or 0), i.created_at),
              reverse=True)
    return cand[0]


async def warm_model():
    payload = {"model": ai_client.model, "prompt": "ok", "stream": False,
               "keep_alive": KEEP_ALIVE, "options": {"num_predict": 1, "temperature": 0}}
    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(180.0)) as client:
            r = await client.post(f"{OLLAMA_URL}/api/generate", json=payload)
            r.raise_for_status()
        return {"ok": True, "seconds": round(time.perf_counter() - t0, 1), "keep_alive": KEEP_ALIVE}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": type(exc).__name__, "seconds": round(time.perf_counter() - t0, 1)}


async def warm_triage(incident):
    """Seed Threat Memory for the "Phân tích AI" (triage) box. manual=True is uncapped, so the CPU
    model can finish and a verified verdict is stored under this scenario's (now stable) fingerprint;
    at demo an identical scenario then returns from Threat Memory (EXACT) in well under a second."""
    t0 = time.perf_counter()
    try:
        ana = await AITriageService().analyze_incident(incident.id, manual=True)
        return {"ok": True, "seconds": round(time.perf_counter() - t0, 1),
                "model_name": getattr(ana, "model_name", None)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "seconds": round(time.perf_counter() - t0, 1),
                "error": type(exc).__name__, "detail": str(exc)[:160]}


async def ask(incident, question):
    async with AsyncSessionLocal() as s:
        run = await trace_broker.create_task_run(
            s, task_type="risk_question", requested_by="warmup", incident_id=incident.id,
            agent_id=incident.agent_id, question=question, model_name=ai_client.model,
            evidence_version=evidence_version(incident))
        await s.commit()
        run_id = run.id
    t0 = time.perf_counter()
    result = await answer_question(run_id, incident.id, question, session_factory=AsyncSessionLocal,
                                   model=ai_client.model, requested_by="warmup")
    secs = round(time.perf_counter() - t0, 2)
    result = result or {}
    tier = str(result.get("tier") or "?")
    source = result.get("conclusion_source") or "?"
    reason = result.get("fallback_reason")
    conclusion = (result.get("conclusion") or "").strip().replace("\n", " ")
    # ĐẠT kiểm chứng: tầng 1/2 luôn đạt (tất định / cache đã kiểm chứng); tầng 3 đạt vì chỉ câu
    # qua verifier mới được trả là AI. "fallback" do model lỗi/timeout/bị loại -> KHÔNG đạt.
    FAIL_REASONS = {"llm_timeout", "llm_error", "verification_failed", "cancelled", "system_error"}
    verified = tier in {"1", "2", "3"} and reason not in FAIL_REASONS
    instant = secs < 2.0
    # Phân loại an toàn để hỏi live:
    if tier in {"1", "2"} and verified:
        verdict = "AN TOÀN (tức thì)"
    elif tier == "3" and verified:
        verdict = "ĐẠT nhưng CHẬM (sau warm-up hỏi lại -> tầng 2 tức thì)"
    else:
        verdict = "TRÁNH hỏi live"
    return {"question": question, "tier": tier, "seconds": secs, "source": source,
            "fallback_reason": reason, "verified": verified, "instant": instant,
            "verdict": verdict, "run_id": run_id, "excerpt": conclusion[:200]}


async def main():
    out = {"model": ai_client.model, "keep_alive": KEEP_ALIVE, "scenarios": []}
    print(f"[warm-up] Ghim model {ai_client.model} (keep_alive={KEEP_ALIVE}) ...", flush=True)
    out["warm"] = await warm_model()
    print(f"[warm-up] {out['warm']}", flush=True)

    for sc in SCENARIOS:
        inc = await pick_incident(sc["rule_ids"])
        block = {"key": sc["key"], "label": sc["label"], "rule_ids": sc["rule_ids"]}
        if inc is None:
            block["incident"] = None
            block["note"] = "Không tìm thấy incident loại này — bỏ qua (hãy chạy kịch bản tấn công trước)."
            out["scenarios"].append(block)
            print(f"\n### {sc['label']}: KHÔNG có incident phù hợp — bỏ qua.", flush=True)
            continue
        block["incident"] = {"id": inc.id, "severity": _sev(inc), "risk_score": float(inc.risk_score or 0),
                             "rule_id": _rule_id(inc), "title": (inc.title or "")[:80]}
        print(f"\n### {sc['label']}  ->  {inc.id} [{_sev(inc)} {inc.risk_score}]  rule={_rule_id(inc)}", flush=True)
        block["triage_warm"] = await warm_triage(inc)
        print(f"  [seed triage] {block['triage_warm']}", flush=True)
        block["answers"] = []
        for q in sc["questions"]:
            print(f"  • hỏi: {q!r} ...", flush=True)
            try:
                res = await ask(inc, q)
            except Exception as exc:  # noqa: BLE001
                res = {"question": q, "tier": "ERR", "seconds": None, "verified": False,
                       "verdict": "LỖI", "error": type(exc).__name__, "excerpt": str(exc)[:160]}
            block["answers"].append(res)
            print(f"    -> tầng {res['tier']} | {res['seconds']}s | {res['verdict']} | "
                  f"{res.get('excerpt', '')[:120]}", flush=True)
        out["scenarios"].append(block)

    print("\nRESULT_JSON=" + json.dumps(out, ensure_ascii=False), flush=True)


asyncio.run(main())
