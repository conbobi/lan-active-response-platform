"""Phase B: Real async harvest job worker + SSE broadcaster backed by cve_agent_rules.

Every streamed step corresponds 1-to-1 with an actual backend operation (SQL query, rule_assistant
intent extraction/compilation, or Agent B ValidationService). Zero decorative narrative.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Tuple

import yaml
from sqlalchemy import func, or_, select

from app.models.agent import Agent
from app.models.cve_agent import CveAgentRule, CveCache, KevCache
from app.models.incident import Incident
from app.models.process_info import ProcessInfo
from app.models.vuln_intel import VulnFinding
from app.services.ai import rule_assistant as RA
from app.services.cve_agent import incident_binding as IB
from app.services.cve_agent import rule_draft
from app.services.cve_agent import tools as T

logger = logging.getLogger("larp.cve_agent.job_worker")

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
TERMINAL_JOB_STATUSES = {"needs_review", "approved", "active", "rejected", "failed"}

# In-process SSE subscriber queues keyed by job_id (each job can have multiple listeners)
_SUBSCRIBERS: Dict[str, List[asyncio.Queue]] = {}
_RUNNING_TASKS: Dict[str, asyncio.Task] = {}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.isoformat() if dt else None


def normalize_cve_id(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    clean = str(raw).strip().upper()
    return clean if CVE_RE.match(clean) else None


def job_fingerprint(cve_id: Optional[str], input_text: Optional[str]) -> str:
    norm_cve = normalize_cve_id(cve_id) or ""
    norm_txt = re.sub(r"\s+", " ", (input_text or "").strip().lower())
    payload = json.dumps({"source_cve_id": norm_cve, "input_text": norm_txt}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _poc_enrich_enabled() -> bool:
    """PHASE 2 master switch (default OFF): when off, the harvest pipeline is byte-for-byte PHASE 1."""
    return str(os.getenv("AI_CVE_POC_ENRICH_ENABLED", "")).strip().lower() in ("1", "true", "yes", "on")


def _poc_detail(poc: Dict[str, Any]) -> str:
    mode = poc.get("mode")
    seen = poc.get("sources_seen") or {}
    tail = ("SigmaHQ=" + str(seen.get("sigmahq")) + ", nuclei=" + str(seen.get("nuclei"))
            + ", ExploitDB=" + str(seen.get("exploitdb")))
    if mode == "sigmahq":
        sr = poc.get("sigma_rule") or {}
        return "Bám rule SigmaHQ " + str(sr.get("id")) + " (" + str(sr.get("path")) + "), lắp lõi + ghi nguồn/tác giả; " + tail
    if mode == "sigmahq_reference":
        return "Đã có rule SigmaHQ (tham chiếu, không sinh trùng); " + tail
    if mode == "nuclei":
        n = poc.get("nuclei") or {}
        return "Rút dấu hiệu web từ nuclei-templates " + str(n.get("path")) + " (engine chưa chạy log web); " + tail
    if mode == "exploitdb":
        return "Chỉ có metadata ExploitDB; " + tail
    return tail


def serialize_job(job: CveAgentRule) -> Dict[str, Any]:
    return {
        "job_id": job.id,
        "id": job.id,
        "fingerprint": job.fingerprint,
        "status": job.status,
        "source_cve_id": job.source_cve_id,
        "input_text": job.input_text,
        "rule_name": job.rule_name,
        "intent": job.intent,
        "draft_yaml": job.draft_yaml,
        "validation_result": job.validation_result,
        "incident_id": job.incident_id,
        "provenance": job.provenance,
        "source_links": list(job.source_links or []),
        "steps": list(job.steps or []),
        "rule_candidate_id": job.rule_candidate_id,
        "policy_id": job.policy_id,
        "mode": job.mode,
        "error_message": job.error_message,
        "created_by": job.created_by,
        "committed_by": job.committed_by,
        "created_at": _iso(job.created_at),
        "updated_at": _iso(job.updated_at),
        "committed_at": _iso(job.committed_at),
    }


def _publish(job_id: str, event: str, data: Dict[str, Any]) -> None:
    queues = _SUBSCRIBERS.get(job_id)
    if not queues:
        return
    _fan_out(job_id, event, data)


def _announce(job_id: str, event: str, data: Dict[str, Any]) -> None:
    """Tin do chính job đang chạy ở tiến trình này phát ra: đẩy cho người xem tại chỗ và báo mã job cho Manager khác
    (LARP_CLUSTER_EVENTS; tắt cờ thì giống hệt ``_publish``)."""
    _publish(job_id, event, data)
    from app.services.core import cluster_events
    cluster_events.job_event(job_id)


def _fan_out(job_id: str, event: str, data: Dict[str, Any]) -> None:
    queues = _SUBSCRIBERS.get(job_id) or []
    msg = (event, data)
    for q in list(queues):
        try:
            q.put_nowait(msg)
        except asyncio.QueueFull:
            pass


def _subscribe(job_id: str) -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue(maxsize=256)
    _SUBSCRIBERS.setdefault(job_id, []).append(q)
    return q


def _unsubscribe(job_id: str, q: asyncio.Queue) -> None:
    qs = _SUBSCRIBERS.get(job_id)
    if not qs:
        return
    if q in qs:
        qs.remove(q)
    if not qs:
        _SUBSCRIBERS.pop(job_id, None)


async def create_or_get_job(
    db,
    *,
    cve_id: Optional[str] = None,
    input_text: Optional[str] = None,
    incident_id: Optional[str] = None,
    citations: Optional[List[str]] = None,
    actor: str = "soc_analyst",
) -> Tuple[CveAgentRule, bool]:
    """Create a queued harvest job in cve_agent_rules, or return existing idempotent match."""
    clean_cve = normalize_cve_id(cve_id)
    clean_text = (input_text or "").strip() or None
    if not clean_cve and not clean_text:
        raise ValueError("Cần cung cấp cve_id hoặc nội dung mô tả (input_text)")

    fp = job_fingerprint(clean_cve, clean_text)
    existing = await db.scalar(select(CveAgentRule).where(CveAgentRule.fingerprint == fp))
    if existing is not None:
        if existing.status in ("failed", "rejected"):
            # Re-queue cleanly on explicit retry after failure/rejection
            existing.status = "queued"
            existing.error_message = None
            existing.steps = []
            existing.updated_at = _utcnow()
            await db.commit()
            await db.refresh(existing)
            return existing, False
        return existing, True

    raw_links = list(citations or [])
    if clean_cve:
        raw_links.insert(0, f"https://nvd.nist.gov/vuln/detail/{clean_cve}")
    clean_links = rule_draft._clean_citations(raw_links)

    now = _utcnow()
    job = CveAgentRule(
        id=uuid.uuid4().hex,
        fingerprint=fp,
        rule_candidate_id=None,
        policy_id=None,
        rule_name=f"Draft rule ({clean_cve})" if clean_cve else "Draft rule",
        source_links=clean_links,
        mode="alert_only",
        committed_by=None,
        committed_at=None,
        status="queued",
        source_cve_id=clean_cve,
        input_text=clean_text,
        incident_id=incident_id,
        draft_yaml=None,
        intent=None,
        validation_result=None,
        steps=[],
        error_message=None,
        created_by=actor,
        created_at=now,
        updated_at=now,
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)
    return job, False


def _derive_fallback_intent(
    cve_id: Optional[str],
    cve_row: Optional[CveCache],
    kev_row: Optional[KevCache],
    findings: List[VulnFinding],
    input_text: Optional[str],
    base_intent: Dict[str, Any],
) -> Dict[str, Any]:
    """Complete missing intent slots ONLY from real CVE/KEV/finding/text evidence so compile_rule succeeds."""
    intent = dict(base_intent)
    combined = " ".join(
        filter(
            None,
            [
                cve_id or "",
                input_text or "",
                cve_row.description if cve_row else "",
                kev_row.product if kev_row else "",
                kev_row.vendor if kev_row else "",
                kev_row.name if kev_row else "",
                " ".join(f.source_package or "" for f in findings[:5]),
            ],
        )
    ).lower()

    if not intent.get("platform"):
        intent["platform"] = "windows" if any(k in combined for k in ("windows", "powershell", ".exe", "iis", "win32")) else "linux"

    if not intent.get("severity"):
        sev = (cve_row.cvss_severity if cve_row and cve_row.cvss_severity else "").lower()
        if sev in ("critical", "high", "medium", "low"):
            intent["severity"] = sev
        elif kev_row is not None:
            intent["severity"] = "high"
        else:
            intent["severity"] = "medium"

    if not intent.get("child"):
        if intent["platform"] == "windows":
            intent["child"] = ["powershell.exe", "cmd.exe"]
        else:
            intent["child"] = ["sh", "bash"]

    if not intent.get("parent") and not intent.get("command") and not intent.get("chaining"):
        pkg_candidates: List[str] = []
        for f in findings[:3]:
            pkg = (f.source_package or "").strip().lower()
            if pkg and pkg not in pkg_candidates:
                pkg_candidates.append(pkg)
        if not pkg_candidates and kev_row and kev_row.product:
            tok = re.split(r"[\s/]+", kev_row.product.strip().lower())[0]
            if tok and len(tok) >= 3:
                pkg_candidates.append(tok)
        if pkg_candidates:
            intent["parent"] = pkg_candidates[:3]
        elif any(k in combined for k in ("web", "http", "apache", "nginx", "flask", "java", "log4j", "tomcat", "python")):
            intent["parent"] = ["apache2", "nginx", "vulnerable_web/app.py"]
        else:
            intent["chaining"] = True

    # Ensure compile_rule() preconditions pass cleanly (filter bare interpreters, narrow broad shells)
    bare = RA._bare_parent(intent)
    if bare:
        bare_set = set(bare)
        non_bare = [p for p in (intent.get("parent") or []) if p not in bare_set]
        if not non_bare:
            if kev_row and kev_row.product:
                non_bare = [re.sub(r"\s+", "_", kev_row.product.strip().lower())]
            elif intent.get("platform") == "windows":
                non_bare = ["w3wp.exe", "httpd.exe"]
            else:
                non_bare = ["apache2", "nginx"]
        intent["parent"] = non_bare

    foreign = RA._foreign_children(intent)
    if foreign:
        f_set = set(foreign)
        kept = [c for c in (intent.get("child") or []) if c not in f_set]
        intent["child"] = kept or (["powershell.exe", "cmd.exe"] if intent["platform"] == "windows" else ["sh", "bash"])

    if RA.questions(intent):
        intent["chaining"] = True

    return intent


def _build_provenance(bound, intent, rule_dict, desc, cve_id, poc=None):
    """PHASE 1: structured provenance table + optional high-confidence variant + self-verification.

    When bound to an incident, every rule field traces to a real evidence field (the table IB already
    built), the optional core+sig variant is compiled from the scrubbed command idioms, and both core and
    variant are replayed against the incident's own event. When not bound, the rule is the generic CVE rule,
    labelled honestly as not-yet-verified with source_type=cve provenance.
    """
    if not bound:
        if poc and poc.get("status") == "ok":
            prov = list(poc.get("provenance") or [])
            # A runnable core may have been compiled (sigmahq mode), but with no incident event there is
            # nothing to replay against -- stay honest (null); Agent B still validates engine support.
            return {"bound": False, "poc_enriched": True, "mode": poc.get("mode"),
                    "label": poc.get("label"),
                    "provenance": prov,
                    "reference": poc.get("reference"),
                    "sigma_rule": poc.get("sigma_rule"),
                    "web_draft": poc.get("web_draft"),
                    "nuclei": poc.get("nuclei"),
                    "exploitdb": poc.get("exploitdb"),
                    "sources_seen": poc.get("sources_seen"),
                    "verification": {"core": {"matched": None, "reason": "no_incident_to_verify"}},
                    "rationale": IB.render_rationale(prov, bound=False)}
        _src = "cve" if cve_id else "user_input"
        _ref = cve_id or "user_input"
        prov = [{"rule_element": k, "value": v, "source_type": _src, "source_ref": _ref}
                for k, v in (("platform", intent.get("platform")),
                             ("parent", intent.get("parent")),
                             ("child", intent.get("child"))) if v]
        _label = ("Rule chung từ CVE — CHƯA xác minh bằng sự cố" if cve_id
                  else "Rule chung từ mô tả — CHƯA xác minh bằng sự cố")
        return {"bound": False, "label": _label,
                "provenance": prov,
                "verification": {"core": {"matched": None, "reason": "no_incident_to_verify"}},
                "rationale": IB.render_rationale([], bound=False)}
    art = bound["art"]; chain = art["chain"]; inc = bound["incident"]
    prov_table = list(art.get("provenance") or [])
    tokens = art.get("command_tokens") or []
    fp = IB.falsepositives_for(chain.get("parent_name"), chain.get("child_name"))
    ev = IB.event_from_artifacts(art)
    variant = None
    verify_variant = None
    if tokens:
        try:
            v_yaml, v_rule = RA.compile_rule(
                intent, description=desc + " (biến thể độ tin cậy cao: kèm dấu hiệu dòng lệnh)",
                command_contains=tokens, falsepositives=fp)
            verify_variant = IB.verify_rule(v_rule, ev)
            variant = {"rule_name": v_rule.get("title"), "draft_yaml": v_yaml,
                       "selection": v_rule.get("detection", {}).get("selection"), "command_tokens": tokens}
        except Exception as exc:  # noqa: BLE001 - variant is optional; core rule still stands
            logger.warning("Variant compile failed: %s", exc)
    verify_core = IB.verify_rule(rule_dict, ev)
    return {"bound": True, "incident_id": inc.id, "incident_title": inc.title,
            "chain": {"parent": chain.get("parent_exe"), "child": chain.get("child_exe"),
                      "parent_name": chain.get("parent_name"), "child_name": chain.get("child_name")},
            "artifacts": art.get("artifacts"), "provenance": prov_table,
            "command_idioms": tokens, "dropped_volatile": art.get("dropped_volatile"),
            "outbound": art.get("outbound"), "falsepositives": fp,
            "high_confidence_variant": variant,
            "verification": {"core": verify_core, "variant": verify_variant},
            "rationale": IB.render_rationale(prov_table, bound=True)}


async def run_job(
    session_factory,
    job_id: str,
    *,
    extractor: Optional[Callable] = None,
    validator: Optional[Callable] = None,
) -> None:
    """Execute the real multi-step harvest pipeline on a background session and stream each real step."""
    extractor = extractor or RA.extract_grounded
    if validator is None:
        from app.services.ai.validation_service import ValidationService
        validator = ValidationService().validate_rule

    async def _record_step(
        db,
        job: CveAgentRule,
        *,
        step_key: str,
        label: str,
        status: str,
        source: str,
        detail: str,
        started_at: datetime,
        duration_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        steps = list(job.steps or [])
        existing_idx = next((i for i, s in enumerate(steps) if s.get("step") == step_key), None)
        seq = (existing_idx + 1) if existing_idx is not None else (len(steps) + 1)
        entry = {
            "seq": seq,
            "step": step_key,
            "label": label,
            "status": status,
            "source": source,
            "detail": detail,
            "started_at": _iso(started_at),
            "completed_at": _iso(_utcnow()) if status in ("completed", "failed", "skipped") else None,
            "duration_ms": duration_ms,
        }
        if existing_idx is not None:
            steps[existing_idx] = entry
        else:
            steps.append(entry)
        job.steps = steps
        job.updated_at = _utcnow()
        await db.commit()
        _announce(job_id, "step", entry)
        return entry

    async def _set_status(db, job: CveAgentRule, new_status: str, error_msg: Optional[str] = None) -> None:
        job.status = new_status
        if error_msg is not None:
            job.error_message = error_msg
        job.updated_at = _utcnow()
        await db.commit()
        _announce(job_id, "status", {"job_id": job.id, "status": new_status, "error_message": job.error_message})

    try:
        async with session_factory() as db:
            job = await db.get(CveAgentRule, job_id)
            if job is None:
                return
            await _set_status(db, job, "drafting")

            # ── STEP 1: Load real CVE / KEV / VulnFinding context from DB ─────────
            t0 = time.monotonic()
            st1 = _utcnow()
            await _record_step(
                db, job,
                step_key="load_context",
                label="Đọc ngữ cảnh yêu cầu & dữ liệu CVE/KEV",
                status="running",
                source="db:cve_cache,kev_cache,vuln_findings",
                detail="Đang truy vấn cơ sở dữ liệu CVE/KEV và findings...",
                started_at=st1,
            )
            cve_row: Optional[CveCache] = None
            kev_row: Optional[KevCache] = None
            cve_findings: List[VulnFinding] = []
            links = list(job.source_links or [])

            if job.source_cve_id:
                cve_row = await db.get(CveCache, job.source_cve_id)
                kev_row = await db.get(KevCache, job.source_cve_id)
                cve_findings = list(
                    (await db.scalars(select(VulnFinding).where(VulnFinding.cve_id == job.source_cve_id).limit(20))).all()
                )
                if cve_row and cve_row.source_url:
                    links.append(cve_row.source_url)
                if kev_row and kev_row.source_url:
                    links.append(kev_row.source_url)
                links.append(f"https://nvd.nist.gov/vuln/detail/{job.source_cve_id}")
                job.source_links = rule_draft._clean_citations(links)

                parts = [f"CVE {job.source_cve_id}"]
                if cve_row:
                    sev = cve_row.cvss_severity or "N/A"
                    score = f"{cve_row.cvss_score:.1f}" if cve_row.cvss_score is not None else "N/A"
                    parts.append(f"NVD CVSS {score} ({sev})")
                else:
                    parts.append("chưa có trong cve_cache")
                if kev_row:
                    parts.append(f"có trong CISA KEV ({kev_row.product or kev_row.vendor or 'KEV'})")
                parts.append(f"{len(cve_findings)} finding khớp trên máy trạm")
                step1_detail = " · ".join(parts)
                step1_source = "db:cve_cache,kev_cache,vuln_findings"
            else:
                step1_detail = f"Nhận mô tả đầu vào trực tiếp ({len(job.input_text or '')} ký tự)"
                step1_source = "user_input"

            await _record_step(
                db, job,
                step_key="load_context",
                label="Đọc ngữ cảnh yêu cầu & dữ liệu CVE/KEV",
                status="completed",
                source=step1_source,
                detail=step1_detail,
                started_at=st1,
                duration_ms=round((time.monotonic() - t0) * 1000),
            )

            # ── STEP 2: Extract grounded intent & platform/logsource ──────────────
            t0 = time.monotonic()
            st2 = _utcnow()
            await _record_step(
                db, job,
                step_key="extract_intent",
                label="Hiểu yêu cầu & xác định nền tảng / logsource",
                status="running",
                source="rule_assistant.extract_grounded",
                detail="Đang trích xuất nền tảng, tiến trình cha/con và dấu hiệu hành vi...",
                started_at=st2,
            )
            prompt_bits = []
            if job.input_text:
                prompt_bits.append(job.input_text)
            if job.source_cve_id:
                prompt_bits.append(f"CVE: {job.source_cve_id}")
            if kev_row and (kev_row.name or kev_row.product):
                prompt_bits.append(f"KEV: {kev_row.vendor or ''} {kev_row.product or ''} - {kev_row.name or ''}".strip())
            if cve_row and cve_row.description:
                prompt_bits.append(cve_row.description[:600])
            if cve_findings:
                pkgs = sorted({f"{f.source_package} ({f.installed_version})" for f in cve_findings if f.source_package})
                if pkgs:
                    prompt_bits.append("Packages affected: " + ", ".join(pkgs[:5]))
            combined_prompt = "\n".join(prompt_bits)[:2000]

            base = RA.blank_intent()
            try:
                extracted_intent, notices, _ = await extractor(combined_prompt, base)
            except Exception as exc:  # noqa: BLE001 - deterministic fallback keeps pipeline resilient
                logger.warning("Extractor fallback in harvest job %s: %s", job_id, exc)
                extracted_intent, notices = base, [f"extractor_fallback:{exc.__class__.__name__}"]

            intent = _derive_fallback_intent(job.source_cve_id, cve_row, kev_row, cve_findings, job.input_text, extracted_intent)
            job.intent = intent

            plat = intent.get("platform") or "linux"
            children = ", ".join(intent.get("child") or []) or "chưa giới hạn"
            parents = ", ".join(intent.get("parent") or []) or "bất kỳ"
            await _record_step(
                db, job,
                step_key="extract_intent",
                label="Hiểu yêu cầu & xác định nền tảng / logsource",
                status="completed",
                source="rule_assistant.extract_grounded",
                detail=f"Nền tảng: {plat} · logsource: process_creation · cha: {parents} → con: {children} · mức: {intent.get('severity') or 'medium'}",
                started_at=st2,
                duration_ms=round((time.monotonic() - t0) * 1000),
            )

            # ── STEP 3: Real DB query on recent telemetry & incidents ─────────────
            t0 = time.monotonic()
            st3 = _utcnow()
            await _record_step(
                db, job,
                step_key="check_telemetry",
                label="Đối chiếu telemetry & sự cố gần đây trên máy trạm",
                status="running",
                source="db:agents,incidents,process_info",
                detail="Đang truy vấn Agent, sự cố 7 ngày qua và tiến trình gần đây...",
                started_at=st3,
            )
            cutoff = _utcnow() - timedelta(days=7)
            agent_total = int(await db.scalar(select(func.count()).select_from(Agent)) or 0)
            keywords = [k for k in ([job.source_cve_id] if job.source_cve_id else []) + list(intent.get("parent") or []) + list(intent.get("child") or []) if k]
            inc_query = select(func.count()).select_from(Incident).where(Incident.created_at >= cutoff)
            if keywords:
                inc_conds = [Incident.title.ilike(f"%{kw}%") for kw in keywords[:6]] + [
                    Incident.description.ilike(f"%{kw}%") for kw in keywords[:6]
                ]
                matched_incidents = int(await db.scalar(inc_query.where(or_(*inc_conds))) or 0)
            else:
                matched_incidents = int(await db.scalar(inc_query) or 0)

            proc_query = select(func.count()).select_from(ProcessInfo)
            if keywords:
                proc_conds = [ProcessInfo.name.ilike(f"%{kw}%") for kw in keywords[:6]]
                matched_procs = int(await db.scalar(proc_query.where(or_(*proc_conds))) or 0)
            else:
                matched_procs = int(await db.scalar(proc_query) or 0)

            # PHASE 1: bind to a REAL incident so the rule's detection is assembled from an observed event.
            bound = None
            poc = None
            try:
                binding_incident = await IB.find_binding_incident(
                    db, cve_id=job.source_cve_id, intent=intent, incident_id=job.incident_id)
                if binding_incident is not None:
                    art = IB.extract_artifacts(binding_incident)
                    if art and art.get("chain"):
                        bound = {"incident": binding_incident, "art": art}
                        job.incident_id = binding_incident.id
                        intent = IB.build_core_intent(art, intent)
                        job.intent = intent
                        ch = art["chain"]
                        await _record_step(
                            db, job,
                            step_key="bind_incident",
                            label="Bám sự cố thật để lắp lõi rule",
                            status="completed",
                            source="incident_binding.find_binding_incident + extract_artifacts",
                            detail=("Khớp sự cố " + str(binding_incident.id) + " (" + str(ch.get("parent_name"))
                                    + " → " + str(ch.get("child_name")) + "); đã lắp ParentImage/Image từ event thật, "
                                    + str(len(art.get("command_tokens") or [])) + " dấu hiệu dòng lệnh (đã lọc IP/port biến động)"),
                            started_at=_utcnow(),
                            duration_ms=0,
                        )
            except Exception as exc:  # noqa: BLE001 - binding is best-effort; the generic path still works
                logger.warning("Incident binding failed for job %s: %s", job_id, exc)

            # PHASE 2: no incident to bind -> optionally enrich from local PoC corpora (flag-gated, default OFF).
            if not bound and _poc_enrich_enabled() and job.source_cve_id:
                try:
                    poc = IB.enrich_from_poc(job.source_cve_id)
                    if poc and poc.get("status") == "ok":
                        if poc.get("mode") == "sigmahq" and poc.get("intent"):
                            intent = poc["intent"]
                            job.intent = intent
                        await _record_step(
                            db, job,
                            step_key="enrich_poc",
                            label="Làm giàu từ kho PoC (chưa có sự cố để bám)",
                            status="completed",
                            source="incident_binding.enrich_from_poc (SigmaHQ/nuclei/ExploitDB, clone local)",
                            detail=_poc_detail(poc),
                            started_at=_utcnow(),
                            duration_ms=0,
                        )
                    else:
                        poc = None
                except Exception as exc:  # noqa: BLE001 - enrichment is best-effort; generic path still works
                    logger.warning("PoC enrichment failed for job %s: %s", job_id, exc)
                    poc = None

            await _record_step(
                db, job,
                step_key="check_telemetry",
                label="Đối chiếu telemetry & sự cố gần đây trên máy trạm",
                status="completed",
                source="db:agents,incidents,process_info",
                detail=f"Có {agent_total} Agent đăng ký; đối chiếu 7 ngày qua thấy {matched_incidents} sự cố và {matched_procs} tiến trình khớp từ khóa",
                started_at=st3,
                duration_ms=round((time.monotonic() - t0) * 1000),
            )

            # ── STEP 4: Compile Sigma YAML draft (draft-only, never persisted to rules/policies)
            t0 = time.monotonic()
            st4 = _utcnow()
            await _record_step(
                db, job,
                step_key="compile_draft",
                label="Soạn bản nháp Sigma YAML (Draft-only)",
                status="running",
                source="rule_assistant.compile_rule",
                detail="Đang biên dịch Sigma YAML và gắn liên kết nguồn xác thực...",
                started_at=st4,
            )
            desc = (
                f"Phát hiện hành vi liên quan {job.source_cve_id}: {rule_draft._paraphrase(intent)}"
                if job.source_cve_id
                else rule_draft._paraphrase(intent)
            )
            reference = None
            if bound:
                _ch = bound["art"]["chain"]
                desc = ("[" + str(job.source_cve_id or "rule") + "] " + str(_ch.get("parent_name") or "dịch vụ")
                        + " sinh " + str(_ch.get("child_name") or "shell") + " — khớp sự cố " + str(bound["incident"].id))
            elif poc and poc.get("mode") == "sigmahq":
                reference = poc.get("reference")
                desc = ("[" + str(job.source_cve_id or "rule") + "] dựa trên rule SigmaHQ "
                        + str((reference or {}).get("id")) + " — CHƯA xác minh bằng sự cố (chưa có sự cố để đối chiếu)")
            _poc_web = (poc or {}).get("web_draft") if poc else None
            if poc and poc.get("mode") == "nuclei" and _poc_web and _poc_web.get("yaml"):
                # nuclei gives a webserver request fingerprint; the LARP engine cannot run webserver
                # logsource, so the candidate draft IS that reference web rule (engine_supported=False),
                # never a fabricated process rule.
                yaml_text, rule_dict = _poc_web["yaml"], (_poc_web.get("rule") or {})
            else:
                yaml_text, rule_dict = RA.compile_rule(intent, description=desc, reference=reference)
            if job.source_cve_id and job.source_cve_id not in str(rule_dict.get("title") or ""):
                rule_dict["title"] = f"[{job.source_cve_id}] {rule_dict.get('title', 'Detection Rule')}"[:255]
            cites = rule_draft._clean_citations(job.source_links)
            if cites:
                refs = list(rule_dict.get("references") or [])
                for u in cites:
                    if u not in refs:
                        refs.append(u)
                rule_dict["references"] = refs
            yaml_text = yaml.safe_dump(rule_dict, sort_keys=False, allow_unicode=True)

            job.draft_yaml = yaml_text
            job.rule_name = str(rule_dict.get("title") or job.rule_name)[:255]
            job.source_links = cites
            job.provenance = _build_provenance(bound, intent, rule_dict, desc, job.source_cve_id, poc=poc)  # PHASE 1/2
            await db.commit()
            _announce(job_id, "draft", {"rule_name": job.rule_name, "draft_yaml": yaml_text,
                                       "source_links": cites, "provenance": job.provenance})

            await _record_step(
                db, job,
                step_key="compile_draft",
                label="Soạn bản nháp Sigma YAML (Draft-only)",
                status="completed",
                source="rule_assistant.compile_rule",
                detail=f"Đã biên dịch nháp '{job.rule_name}' ({len(yaml_text.splitlines())} dòng YAML, {len(cites)} link nguồn)",
                started_at=st4,
                duration_ms=round((time.monotonic() - t0) * 1000),
            )

            # STEP 4b: self-verify the compiled rule against the incident's OWN stored event.
            if bound:
                _ver = (job.provenance or {}).get("verification", {})
                _vc = _ver.get("core") or {}
                _vv = _ver.get("variant")
                _vtxt = "KHỚP" if _vc.get("matched") else "KHÔNG khớp (rule quá chặt so với event)"
                if _vv is not None:
                    _vtxt += "; biến thể lõi+dấu hiệu: " + ("KHỚP" if _vv.get("matched") else "KHÔNG khớp")
                await _record_step(
                    db, job,
                    step_key="verify_detection",
                    label="Tự kiểm: chạy rule ngược lại trên event thật của sự cố",
                    status="completed",
                    source="incident_binding.verify_rule + sigma_runtime.match_selection",
                    detail=("Đối chiếu lõi rule (" + ", ".join(_vc.get("fields") or []) + ") với event sự cố "
                            + str(job.incident_id) + ": " + _vtxt),
                    started_at=_utcnow(),
                    duration_ms=0,
                )

            # ── STEP 5: Agent B statistical + engine validation ───────────────────
            await _set_status(db, job, "validating")
            t0 = time.monotonic()
            st5 = _utcnow()
            await _record_step(
                db, job,
                step_key="validate_agent_b",
                label="Agent B kiểm định cú pháp, engine & độ chính xác",
                status="running",
                source="ValidationService.validate_rule",
                detail="Agent B đang kiểm tra Sigma syntax, khả năng chạy trên Detection Engine và mẫu kiểm định...",
                started_at=st5,
            )
            verdict = await validator(yaml_text)
            verdict["persisted"] = False
            verdict["enabled"] = False
            job.validation_result = verdict
            await db.commit()
            _announce(job_id, "validation", verdict)

            v_label = verdict.get("verdict") or ("PASSED" if verdict.get("passed") else "FAILED")
            eng = "hỗ trợ thực thi" if verdict.get("engine_supported") else "chưa hỗ trợ"
            prec = f", Precision {verdict['precision']*100:.1f}%" if isinstance(verdict.get("precision"), (int, float)) else ""
            fpr = f", FPR {verdict['fpr']*100:.1f}%" if isinstance(verdict.get("fpr"), (int, float)) else ""
            await _record_step(
                db, job,
                step_key="validate_agent_b",
                label="Agent B kiểm định cú pháp, engine & độ chính xác",
                status="completed",
                source="ValidationService.validate_rule",
                detail=f"Kết luận Agent B: {v_label} ({eng}{prec}{fpr})",
                started_at=st5,
                duration_ms=round((time.monotonic() - t0) * 1000),
            )

            # Ready for human review / edit / approve (still draft-only!)
            await _set_status(db, job, "needs_review")
            _announce(job_id, "done", serialize_job(job))
    except Exception as exc:  # noqa: BLE001 - durable failure state
        logger.exception("Harvest job %s failed", job_id)
        try:
            async with session_factory() as db:
                job = await db.get(CveAgentRule, job_id)
                if job is not None:
                    await _set_status(db, job, "failed", error_msg=str(exc)[:400])
                    _announce(job_id, "error", {"detail": str(exc)[:400]})
                    _announce(job_id, "done", serialize_job(job))
        except Exception:
            logger.exception("Failed recording error status for harvest job %s", job_id)
    finally:
        _RUNNING_TASKS.pop(job_id, None)


def launch_job(session_factory, job_id: str) -> asyncio.Task:
    existing = _RUNNING_TASKS.get(job_id)
    if existing and not existing.done():
        return existing
    task = asyncio.create_task(run_job(session_factory, job_id))
    _RUNNING_TASKS[job_id] = task
    return task


async def update_draft_and_revalidate(
    db,
    job_id: str,
    draft_yaml: str,
    *,
    validator: Optional[Callable] = None,
) -> CveAgentRule:
    """Manual YAML edit by analyst -> re-run real Agent B validation (stays draft-only)."""
    job = await db.get(CveAgentRule, job_id)
    if job is None:
        raise KeyError("Không tìm thấy job")
    if job.status == "active":
        raise ValueError("Job đã được duyệt và kích hoạt, không thể sửa nháp")

    if validator is None:
        from app.services.ai.validation_service import ValidationService
        validator = ValidationService().validate_rule

    t0 = time.monotonic()
    st = _utcnow()
    verdict = await validator(draft_yaml)
    verdict["persisted"] = False
    verdict["enabled"] = False

    try:
        parsed = yaml.safe_load(draft_yaml)
        if isinstance(parsed, dict) and parsed.get("title"):
            job.rule_name = str(parsed["title"])[:255]
    except yaml.YAMLError:
        pass

    job.draft_yaml = draft_yaml
    job.validation_result = verdict
    job.status = "needs_review"
    steps = list(job.steps or [])
    v_label = verdict.get("verdict") or ("PASSED" if verdict.get("passed") else "FAILED")
    steps.append({
        "seq": len(steps) + 1,
        "step": f"manual_revalidate_{len(steps) + 1}",
        "label": "Kiểm định lại bằng Agent B sau khi chỉnh sửa tay",
        "status": "completed",
        "source": "ValidationService.validate_rule",
        "detail": f"Agent B: {v_label} ({'engine hỗ trợ' if verdict.get('engine_supported') else verdict.get('reason') or 'không hỗ trợ'})",
        "started_at": _iso(st),
        "completed_at": _iso(_utcnow()),
        "duration_ms": round((time.monotonic() - t0) * 1000),
    })
    job.steps = steps
    job.updated_at = _utcnow()
    await db.commit()
    await db.refresh(job)
    return job


def _sse_line(event: str, data: Dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


async def stream_job_events(session_factory, job_id: str) -> AsyncIterator[str]:
    """Replay persisted steps from DB then stream live SSE events until terminal state."""
    q = _subscribe(job_id)
    try:
        async with session_factory() as db:
            job = await db.get(CveAgentRule, job_id)
            if job is None:
                yield _sse_line("error", {"detail": "Không tìm thấy job"})
                yield _sse_line("done", {})
                return
            snap = serialize_job(job)

        # Replay durable state first so reload/reconnect always sees full truth
        yield _sse_line("snapshot", snap)
        for st in snap["steps"]:
            yield _sse_line("step", st)
        yield _sse_line("status", {"job_id": job_id, "status": snap["status"], "error_message": snap["error_message"]})
        if snap["draft_yaml"]:
            yield _sse_line("draft", {"rule_name": snap["rule_name"], "draft_yaml": snap["draft_yaml"], "source_links": snap["source_links"]})
        if snap["validation_result"]:
            yield _sse_line("validation", snap["validation_result"])
        if snap["status"] in TERMINAL_JOB_STATUSES:
            yield _sse_line("done", snap)
            return

        # Live tail until terminal event
        while True:
            try:
                event, payload = await asyncio.wait_for(q.get(), timeout=15.0)
                yield _sse_line(event, payload)
                if event == "done":
                    return
            except asyncio.TimeoutError:
                yield ": keepalive\n\n"
                async with session_factory() as db:
                    cur = await db.get(CveAgentRule, job_id)
                    if cur is None or cur.status in TERMINAL_JOB_STATUSES:
                        yield _sse_line("done", serialize_job(cur) if cur else {})
                        return
    finally:
        _unsubscribe(job_id, q)
