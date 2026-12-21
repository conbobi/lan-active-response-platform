"""Đo 3 tác nhân AI cho MỘT sự cố (chỉ đề xuất, KHÔNG phê duyệt/thực thi; KHÔNG bật rule).
Biến môi trường: INCIDENT, SCENARIO, QUESTIONS (phân tách |), RULE_DESC.
"""
import asyncio, os, time
from app.core.database import AsyncSessionLocal
from app.services.ai.ai_client import OLLAMA_URL, DEFAULT_MODEL
from app.services.ai.ai_triage_service import AITriageService
from app.services.ai.risk_analyst import answer_question
from app.services.ai.decision_trace import trace_broker
from app.services.ai.alert_context_projector import evidence_version
from app.services.ai import rule_assistant as RA, rule_extract_cache as C
from app.services.ai.validation_service import validation_service
from app.services.response import containment as ct
from app.models.incident import Incident
from sqlalchemy import select

INC = os.environ["INCIDENT"]; SCEN = os.getenv("SCENARIO", "?")
QS = [q for q in os.getenv("QUESTIONS", "").split("|") if q.strip()]
RULE_DESC = os.getenv("RULE_DESC", "").strip()

def tier_tri(secs, mn):
    if mn == "threat-memory": return "Threat Memory reuse"
    if mn == "rule-based": return "rule-based/fallback"
    if mn and secs > 8: return "model (gọi mô hình)"
    return f"reuse/nhanh ({mn})"

async def main():
    print(f"\n################ {SCEN}  |  {INC} ################")
    async with AsyncSessionLocal() as s:
        inc = (await s.execute(select(Incident).where(Incident.id == INC))).scalar_one_or_none()
        if not inc: print("  !! không thấy incident"); return
        agent_id = inc.agent_id

    # (b1) AI Analyst — Phân tích AI (triage), cho phép reuse Threat Memory/fingerprint
    t0 = time.perf_counter()
    try:
        ana = await AITriageService().analyze_incident(INC, manual=False)
        dt = time.perf_counter() - t0; mn = getattr(ana, "model_name", None)
        print(f"[b-triage]   Phân tích AI     : {dt:6.1f}s | model_name={mn} | {tier_tri(dt, mn)}")
    except Exception as e:
        print(f"[b-triage]   LỖI: {type(e).__name__}: {str(e)[:90]}")

    # (a) Đề xuất phản ứng — containment plan TẤT ĐỊNH (các hành động UI hiện). CHỈ đề xuất.
    t0 = time.perf_counter()
    try:
        async with AsyncSessionLocal() as db:
            inc2 = (await db.execute(select(Incident).where(Incident.id == INC))).scalar_one()
            view = await ct.overview(db, inc2)
        steps = ct.plan(view)
        dt = time.perf_counter() - t0
        kinds = [(s.get("kind") or s.get("label")) for s in (steps or []) if isinstance(s, dict)]
        print(f"[a-response] Đề xuất (tất định): {dt:6.2f}s | {len(kinds)} đề xuất: {kinds}")
    except Exception as e:
        print(f"[a-response] LỖI: {type(e).__name__}: {str(e)[:110]}")

    # (b2) AI Analyst — hỏi đáp Tầng 1 + 1 câu tự do
    for q in QS:
        async with AsyncSessionLocal() as s:
            inc3 = (await s.execute(select(Incident).where(Incident.id == INC))).scalar_one()
            run = await trace_broker.create_task_run(
                s, task_type="risk_question", requested_by="measure", incident_id=INC,
                agent_id=agent_id, question=q, model_name=DEFAULT_MODEL,
                evidence_version=evidence_version(inc3))
            await s.commit(); run_id = run.id
        t0 = time.perf_counter()
        r = await answer_question(run_id, INC, q, session_factory=AsyncSessionLocal,
                                  model=DEFAULT_MODEL, requested_by="measure") or {}
        dt = time.perf_counter() - t0
        print(f"[b-QA] tầng {str(r.get('tier') or '?'):>1} | {dt:6.2f}s | src={r.get('conclusion_source') or '?':<10}"
              f"| '{q[:44]}' -> {str(r.get('conclusion') or '')[:66]}")

    # (c) Tạo rule — extract + compile + Agent B. KHÔNG bật rule.
    if RULE_DESC:
        C.clear()
        t0 = time.perf_counter()
        try:
            intent, _, _ = await RA.extract_grounded(RULE_DESC, RA.blank_intent())
            dt_ex = time.perf_counter() - t0
            src = "DB-hit" if dt_ex < 2 else ("model" if dt_ex > 8 else "nhanh")
            try:
                yaml_txt, rule = RA.compile_rule(intent, RULE_DESC); compiled = "OK"
            except Exception as ce:
                yaml_txt, compiled = "", f"hỏi thêm"
            verdict = "-"
            if yaml_txt:
                async with AsyncSessionLocal() as db:
                    val = await validation_service.validate_rule(rule_yaml=yaml_txt, db_session=db)
                verdict = (val or {}).get("verdict") or (val or {}).get("status") or "?"
            print(f"[c-rule]     extract {dt_ex:6.1f}s ({src}) | compile={compiled} | Agent B={verdict} "
                  f"| parent={intent['parent']} child={intent['child']}")
        except Exception as e:
            print(f"[c-rule]     LỖI: {type(e).__name__}: {str(e)[:100]}")

asyncio.run(main())
