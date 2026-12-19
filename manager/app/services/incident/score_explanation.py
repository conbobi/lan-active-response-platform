"""Risk score của một sự cố được tính ra sao: phép tính từng bước, luật đóng góp, bằng chứng.

Chỉ dùng số đã lưu lúc chấm điểm (``risk_snapshot``, ``chain.score_breakdown``, mức severity của rule Sigma)
và chính công thức của Detection Engine. Phép tính được làm lại từ các số đó rồi ĐỐI CHIẾU với điểm đã lưu
(``reconciled``): khớp thì nói khớp, lệch thì nói lệch bao nhiêu — không bao giờ ghép số cho vừa.

``explain_score`` là hàm thuần (dùng cho Hỏi–đáp và API); ``build_score_explanation`` thêm liên kết tới rule
có thật và chi tiết bằng chứng đọc từ database.
"""
from __future__ import annotations

import uuid
from typing import Any, Dict, Iterable, List, Optional

# Khóa trong factors của risk engine không phải là luật (điểm tổng, bảng điểm, mức quan trọng của máy).
NON_RULE_FACTOR_KEYS = {"total_score", "score", "_scores", "criticality"}

# Hằng số công thức, giữ đúng giá trị trong detection/risk_assessment_service.py (test kiểm tra hai nơi khớp nhau).
EMA_ALPHA = 0.35
ANOMALY_CAP = 35.0
SIGMA_SEVERITY_SCORE = {"low": 30, "medium": 50, "high": 75, "critical": 95}
TOLERANCE = 0.05

RULE_LABELS = {
    "brute_force": "Xác thực bất thường / brute force",
    "web_attack": "Tấn công web",
    "network_service_scanning": "Quét dịch vụ mạng",
    "network_scan": "Quét mạng",
    "ddos_syn_flood": "Tấn công từ chối dịch vụ (SYN flood)",
    "suspicious_process": "Tiến trình đáng ngờ",
    "process_chain": "Chuỗi tiến trình bất thường",
    "network_connection": "Kết nối mạng đáng ngờ",
    "c2_communication": "Liên lạc C2",
    "credential_dumping": "Đánh cắp thông tin đăng nhập",
    "yara_match": "Khớp chữ ký YARA",
    "file_changes": "Thay đổi file",
    "cpu_spike": "CPU tăng đột biến",
    "ml_behavioral_anomaly": "Bất thường hành vi (ML)",
}

_AUTH_BASIS = {
    "failures_then_success_same_source": (85, "≥ {success_min_failures} lần thất bại rồi đăng nhập thành công từ cùng nguồn, "
                                              "cùng dịch vụ trong {window_seconds} giây → nghi ngờ brute force thành công"),
    "password_burst_same_account_source": (75, "≥ {critical_threshold} lần thất bại vào cùng tài khoản trong {window_seconds} giây "
                                               "(hoặc ≥ 8 lần trong 10 giây) → brute force mật khẩu"),
    "repeated_auth_failures": (55, "≥ {threshold} lần thất bại từ một nguồn trong {window_seconds} giây → đăng nhập thất bại lặp lại"),
    "sqli_probing": (75, "Đăng nhập mang chỉ báo SQL injection → dò SQLi qua form đăng nhập"),
}
_AUTH_DEFAULTS = {"threshold": 5, "critical_threshold": 15, "window_seconds": 60, "success_min_failures": 5}


def _num(value: Any) -> Optional[float]:
    return round(float(value), 2) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def fmt(value: Any) -> str:
    """75.0 → "75", 55.25 → "55.25"."""
    number = _num(value)
    return "?" if number is None else f"{number:g}"


def rule_label(rule_id: str) -> str:
    return RULE_LABELS.get(rule_id, rule_id.replace("_", " ").capitalize())


def auth_rule_basis(behavior: Dict[str, Any], config: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """Vì sao luật xác thực cho đúng số điểm đó: tiêu chí đã đạt và ngưỡng đang cấu hình."""
    if not isinstance(behavior, dict) or behavior.get("evidence_type") != "authentication":
        return None
    key = behavior.get("brute_force_criteria") or behavior.get("classification")
    if key not in _AUTH_BASIS:
        return None
    points, template = _AUTH_BASIS[key]
    cfg = {**_AUTH_DEFAULTS, **(config or {})}
    observed = []
    if behavior.get("failed_attempts") is not None:
        observed.append(f"{behavior['failed_attempts']} lần thất bại")
    if behavior.get("successful_attempts"):
        observed.append(f"{behavior['successful_attempts']} lần thành công")
    if behavior.get("source_ip"):
        observed.append(f"từ {behavior['source_ip']}")
    return {"criteria": key, "points": points, "condition": template.format(**cfg), "observed": ", ".join(observed)}


def _is_finding(evidence: Dict[str, Any], snapshot: Dict[str, Any]) -> bool:
    """Sự cố hành vi (brute force, web attack, quét dịch vụ): điểm là điểm của MỘT phát hiện, không cộng luật khác."""
    behavior = evidence.get("behavior")
    return (isinstance(behavior, dict) and bool(behavior.get("source_event_ids"))
            and snapshot.get("ema_applied") is False and _num(snapshot.get("smoothed_score")) == _num(snapshot.get("raw_score")))


def _contributions(snapshot: Dict[str, Any], only: Optional[str] = None) -> List[Dict[str, Any]]:
    out = []
    for row in snapshot.get("rule_breakdown") or []:
        if not isinstance(row, dict) or not row.get("matched") or not row.get("rule_id"):
            continue
        if only and row["rule_id"] != only:
            continue
        rid = str(row["rule_id"])
        out.append({
            "rule_id": rid, "label": rule_label(rid),
            "raw_score": _num(row.get("raw_score")), "debounced_score": _num(row.get("debounced_score")),
            "weight": _num(row.get("weight")), "contribution": _num(row.get("weighted_contribution")) or 0.0,
            "reason": str(row.get("reason") or ""), "evidence_ids": [str(e) for e in row.get("evidence_ids") or [] if e],
        })
    return out


def _category_cap(scores: Dict[str, float]) -> float:
    from app.services.detection.risk_assessment_service import apply_category_cap
    return apply_category_cap(scores)


def _step(key: str, label: str, formula: str, result: Any, note: str = "") -> Dict[str, Any]:
    return {"key": key, "label": label, "formula": formula, "result": _num(result), "note": note}


def _aggregate(snapshot: Dict[str, Any], contributions: List[Dict[str, Any]], notes: List[str]) -> tuple:
    steps = []
    scores = {c["rule_id"]: c["contribution"] for c in contributions}
    total = round(sum(scores.values()), 2)
    for c in contributions:
        debounce = ""
        if c["debounced_score"] is not None and c["raw_score"] is not None and c["debounced_score"] != c["raw_score"]:
            debounce = f" (giảm còn {fmt(c['debounced_score'])} vì chưa lặp đủ 2 chu kỳ)"
        c["formula"] = f"{fmt(c['debounced_score'] if c['debounced_score'] is not None else c['raw_score'])} × trọng số {fmt(c['weight'])}"
        c["formula_note"] = debounce
    parts = " + ".join(f"{fmt(c['contribution'])} ({c['label']})" for c in contributions)
    steps.append(_step("sum", "Cộng điểm các luật khớp trong chu kỳ chấm điểm",
                       f"{parts} = {fmt(total)}" if contributions else "Không luật nào khớp trong chu kỳ này → 0", total))
    capped = round(min(100.0, _category_cap(scores)), 2) if scores else 0.0
    if capped != total:
        steps.append(_step("cap", "Giới hạn nhóm và trần 100",
                           f"min(100, {fmt(total)} với nhóm bất thường tối đa {fmt(ANOMALY_CAP)}) = {fmt(capped)}", capped,
                           "Chỉ có tín hiệu bất thường (không IOC) nên tổng nhóm bất thường bị giới hạn."))
    raw = _num(snapshot.get("raw_score"))
    if raw is not None and abs(raw - capped) > TOLERANCE:
        notes.append(f"Điểm thô đã lưu {fmt(raw)} khác tổng tính lại {fmt(capped)}; dùng điểm thô đã lưu cho các bước sau.")
    current = raw if raw is not None else capped

    crit = snapshot.get("criticality") if isinstance(snapshot.get("criticality"), dict) else {}
    multiplier = _num(crit.get("effective_multiplier", crit.get("multiplier")))
    if multiplier is not None and multiplier != 1.0:
        adjusted = round(min(100.0, current * multiplier), 2)
        steps.append(_step("criticality", f"Nhân hệ số mức quan trọng của máy ({crit.get('level')})",
                           f"min(100, {fmt(current)} × {fmt(multiplier)}) = {fmt(adjusted)}", adjusted))
        current = adjusted
    elif _num(crit.get("multiplier")) not in (None, 1.0):
        steps.append(_step("criticality", f"Mức quan trọng của máy ({crit.get('level')}, hệ số ×{fmt(crit['multiplier'])})",
                           f"Không hạ điểm: tấn công thật không được giảm theo mức quan trọng → giữ {fmt(current)}", current))
    stored_adjusted = _num(snapshot.get("adjusted_score"))
    if stored_adjusted is not None:
        current = stored_adjusted

    previous = _num(snapshot.get("previous_smoothed"))
    if snapshot.get("security_attack_bypass"):
        steps.append(_step("ema", "Bỏ qua làm mượt EMA",
                           f"Luật bảo mật khớp với điểm ≥ 50 (hoặc điểm ≥ {fmt((snapshot.get('thresholds') or {}).get('critical_bypass_threshold', 85))}) "
                           f"→ dùng ngay {fmt(current)}", current))
    elif snapshot.get("ema_applied") and previous is not None:
        smoothed = round(EMA_ALPHA * current + (1 - EMA_ALPHA) * previous, 2)
        steps.append(_step("ema", "Làm mượt EMA với điểm của chu kỳ trước",
                           f"{EMA_ALPHA:g} × {fmt(current)} + {1 - EMA_ALPHA:g} × {fmt(previous)} = {fmt(smoothed)}", smoothed,
                           "EMA giữ lại 65% điểm chu kỳ trước để điểm không nhảy lên xuống theo từng gói telemetry."))
        current = smoothed
        if not contributions:
            notes.append(f"Chu kỳ này không có luật nào khớp: toàn bộ {fmt(current)} điểm là phần còn lại của điểm "
                         f"{fmt(previous)} ở chu kỳ trước, không có bằng chứng mới.")
    else:
        steps.append(_step("ema", "Không làm mượt EMA", f"Chưa có điểm chu kỳ trước → giữ {fmt(current)}", current))
    return steps, current


def explain_score(incident: Any) -> Dict[str, Any]:
    """Phép tính risk score của sự cố, làm lại từ số đã lưu và đối chiếu với điểm thật."""
    evidence = getattr(incident, "detection_evidence", None) or {}
    final = _num(getattr(incident, "risk_score", None))
    severity = getattr(getattr(incident, "severity", None), "value", getattr(incident, "severity", None))
    severity = str(severity).lower() if severity is not None else None
    snapshot = evidence.get("risk_snapshot") if isinstance(evidence.get("risk_snapshot"), dict) else {}
    chain = evidence.get("chain") if isinstance(evidence.get("chain"), dict) else {}
    notes: List[str] = []
    steps: List[Dict[str, Any]] = []
    contributions: List[Dict[str, Any]] = []
    computed: Optional[float] = None
    path = "unknown"

    if chain.get("conditions"):
        path = "web_chain"
        breakdown = chain.get("score_breakdown") or {}
        for cond in chain["conditions"]:
            if cond.get("status") != "OBSERVED" and not cond.get("contribution"):
                continue
            contributions.append({
                "rule_id": str(cond.get("id")), "label": cond.get("label") or cond.get("id"), "raw_score": _num(cond.get("weight")),
                "debounced_score": None, "weight": 1.0, "contribution": _num(cond.get("contribution")) or 0.0,
                "reason": str(cond.get("detail") or ""), "evidence_ids": [str(e) for e in cond.get("evidence_ids") or []],
                "formula": f"trọng số giai đoạn {fmt(cond.get('weight'))}", "formula_note": "",
            })
        total = round(sum(c["contribution"] for c in contributions), 2)
        steps.append(_step("sum", "Cộng trọng số các giai đoạn chuỗi tấn công web đã quan sát",
                           " + ".join(f"{fmt(c['contribution'])} ({c['label']})" for c in contributions) + f" = {fmt(total)}", total))
        capped = min(100.0, total)
        if capped != total:
            steps.append(_step("cap", "Trần 100", f"min(100, {fmt(total)}) = {fmt(capped)}", capped))
        computed = _num(breakdown.get("final")) if _num(breakdown.get("final")) is not None else capped
        if computed != capped:
            steps.append(_step("floor", "Điều chỉnh theo mức nghiêm trọng của chuỗi",
                               f"{chain.get('severity_reason') or breakdown.get('rule') or ''} → {fmt(computed)}", computed,
                               breakdown.get("rule") or ""))
    elif snapshot and _is_finding(evidence, snapshot):
        path = "behavior_finding"
        behavior = evidence["behavior"]
        rule_ids = [str(f.get("rule")) for f in evidence.get("factors") or [] if isinstance(f, dict)
                    and f.get("rule") and f.get("rule") not in NON_RULE_FACTOR_KEYS]
        rule_id = rule_ids[0] if rule_ids else None
        contributions = _contributions(snapshot, only=rule_id) if rule_id else []
        if not contributions and rule_id:
            factor = next(f for f in evidence["factors"] if f.get("rule") == rule_id)
            contributions = [{"rule_id": rule_id, "label": rule_label(rule_id), "raw_score": _num(factor.get("score")),
                              "debounced_score": None, "weight": 1.0, "contribution": _num(factor.get("score")) or 0.0,
                              "reason": str(factor.get("reason") or ""), "evidence_ids": []}]
        computed = _num(snapshot.get("raw_score"))
        basis = auth_rule_basis(behavior)
        for c in contributions:
            c["formula"] = f"{fmt(c['raw_score'])} × trọng số {fmt(c['weight'])}"
            c["formula_note"] = ""
            if basis:
                c["basis"] = basis
            if not c["evidence_ids"]:
                c["evidence_ids"] = [str(e) for e in behavior.get("source_event_ids") or []][:15]
        if basis:
            steps.append(_step("rule", f"Luật {rule_label(rule_id)} chấm theo tiêu chí đã đạt",
                               f"{basis['condition']} = {basis['points']} điểm", basis["points"],
                               f"Quan sát: {basis['observed']}." if basis["observed"] else ""))
        weight = contributions[0]["weight"] if contributions else 1.0
        steps.append(_step("finding", "Điểm sự cố = điểm phát hiện của luật này",
                           f"{fmt(contributions[0]['raw_score'] if contributions else computed)} × trọng số {fmt(weight)} = {fmt(computed)}", computed,
                           "Sự cố hành vi chấm theo một phát hiện cụ thể: không cộng luật khác, không làm mượt EMA."))
    elif snapshot.get("rule_breakdown") is not None and snapshot.get("source") == "risk_assessment_service":
        path = "risk_aggregate"
        contributions = _contributions(snapshot)
        steps, computed = _aggregate(snapshot, contributions, notes)
    elif evidence.get("rule_id") and not str(evidence.get("rule_version") or "").startswith("risk:"):
        path = "sigma_rule"
        sev = str(evidence.get("severity") or severity or "medium").lower()
        if _num(evidence.get("risk_score")) is not None:
            computed = _num(evidence["risk_score"])
            steps.append(_step("rule", "Điểm do luật phát hiện gán cho bằng chứng khớp",
                               f"{evidence.get('classification') or evidence.get('rule_id')} → {fmt(computed)}", computed))
        else:
            computed = float(SIGMA_SEVERITY_SCORE.get(sev, 50))
            steps.append(_step("rule", "Rule Sigma có điểm cố định theo mức nghiêm trọng",
                               f"severity {sev} → {fmt(computed)} (low 30, medium 50, high 75, critical 95)", computed))
        rid = str(evidence.get("rule_id") or "")
        if rid:
            if not evidence.get("evidence_ids") and isinstance(evidence.get("behavior"), dict):
                evidence = {**evidence, "evidence_ids": evidence["behavior"].get("source_event_ids") or []}
            contributions.append({"rule_id": rid, "label": evidence.get("rule_name") or rid, "raw_score": computed,
                                  "debounced_score": None, "weight": 1.0, "contribution": computed or 0.0,
                                  "reason": str(evidence.get("classification") or ""),
                                  "evidence_ids": [str(e) for e in evidence.get("evidence_ids") or []][:15],
                                  "formula": f"severity {sev}", "formula_note": ""})
    else:
        notes.append("Sự cố này không lưu phân rã điểm lúc chấm; không thể làm lại phép tính từng bước.")

    reconciled = computed is not None and final is not None and abs(computed - final) <= TOLERANCE
    if computed is not None and final is not None and not reconciled:
        notes.append(f"Phép tính từ dữ liệu đã lưu cho {fmt(computed)}, nhưng điểm sự cố là {fmt(final)} "
                     f"(lệch {fmt(abs(final - computed))}): điểm sự cố đã được cập nhật sau lần chấm có lưu chi tiết.")
    if steps and final is not None:
        steps.append(_step("final", "Điểm risk score của sự cố", f"= {fmt(final)}/100 ({severity})", final))
    return {
        "final_score": final, "severity": severity, "path": path, "steps": steps, "contributions": contributions,
        "computed_score": computed, "reconciled": reconciled, "notes": notes,
        "thresholds": snapshot.get("thresholds") or {},
        "summary": summary_text(final, severity, steps, reconciled, notes),
    }


def summary_text(final, severity, steps, reconciled, notes) -> str:
    if not steps:
        return (f"Risk score {fmt(final)}/100 ({severity}). " + " ".join(notes)).strip()
    body = "; ".join(f"{s['label']}: {s['formula']}" for s in steps if s["key"] != "final")
    tail = " Phép tính khớp điểm đã lưu." if reconciled else ""
    return f"Risk score {fmt(final)}/100 ({severity}). {body}.{tail} {' '.join(notes)}".strip()


# ---------------------------------------------------------------- dữ liệu từ database (liên kết rule, bằng chứng)

async def resolve_rules(session, rule_ids: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """rule_id → {name, kind, link, exists}. Chỉ trả link khi rule có thật (trong DB hoặc bộ luật lõi)."""
    from sqlalchemy import select
    from app.models.detection_rule import DetectionRule
    from app.models.rule_candidate import RuleCandidate
    from app.services.detection.risk_rules import create_default_registry

    ids = [str(r) for r in dict.fromkeys(rule_ids) if r]
    out: Dict[str, Dict[str, Any]] = {}
    uuids = {}
    for rid in ids:
        try:
            uuids[rid] = uuid.UUID(rid)
        except ValueError:
            pass
    if uuids:
        rows = await session.scalars(select(RuleCandidate).where(RuleCandidate.id.in_(list(uuids.values()))))
        for row in rows:
            out[str(row.id)] = {"name": row.rule_name, "kind": "ai_rule", "status": row.status,
                                "link": f"/ai-dashboard/rules/{row.id}", "exists": True}
    core_ids = [rid for rid in ids if rid not in uuids]
    if core_ids:
        rows = await session.scalars(select(DetectionRule).where(DetectionRule.rule_id.in_(core_ids)))
        for row in rows:
            out[row.rule_id] = {"name": row.name, "kind": "core_rule", "status": "active" if row.enabled else "disabled",
                                "link": f"/rules/detection?rule={row.rule_id}", "exists": True,
                                "weight": row.weight, "config": row.config or {}}
        registry = {r.rule_id: r for r in create_default_registry().get_all_rules()}
        for rid in core_ids:
            if rid not in out and rid in registry:
                # Luật lõi trong code; trang Detection Rules nạp chúng vào DB khi mở lần đầu.
                rule = registry[rid]
                out[rid] = {"name": rule.name, "kind": "core_rule", "status": "active" if rule.enabled else "disabled",
                            "link": f"/rules/detection?rule={rid}", "exists": True,
                            "weight": rule.weight, "config": getattr(rule, "config", {}) or {}}
    for rid in ids:
        out.setdefault(rid, {"name": rule_label(rid), "kind": "builtin", "status": "active", "link": None, "exists": False})
    return out


async def resolve_evidence(session, agent_id: Optional[str], evidence_ids: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """Mã bằng chứng → mô tả ngắn từ bản ghi gốc (sự kiện xác thực, request web). Mã không tra được thì bỏ qua."""
    from sqlalchemy import select
    from app.models.auth_event import AuthEvent
    from app.models.web_access_log import WebAccessLog

    ids = [str(e) for e in dict.fromkeys(evidence_ids) if e]
    out: Dict[str, Dict[str, Any]] = {}
    auth_ids = [e for e in ids if e.startswith("auth_")]
    if auth_ids:
        stmt = select(AuthEvent).where(AuthEvent.id.in_(auth_ids))
        if agent_id:
            stmt = stmt.where(AuthEvent.agent_id == agent_id)
        for row in await session.scalars(stmt):
            ts = row.timestamp.isoformat() if row.timestamp else None
            status = {"failed": "thất bại", "success": "thành công"}.get(row.status, row.status)
            times = f" ×{row.count}" if (row.count or 1) > 1 else ""
            out[row.id] = {"type": "auth_event", "time": ts,
                           "text": f"Đăng nhập {row.service} {status}{times}: tài khoản {row.username} từ {row.source_ip}",
                           "status": row.status}
    web_ids = [e for e in ids if e.startswith("wlog_")]
    if web_ids:
        stmt = select(WebAccessLog).where(WebAccessLog.id.in_(web_ids))
        if agent_id:
            stmt = stmt.where(WebAccessLog.agent_id == agent_id)
        for row in await session.scalars(stmt):
            out[row.id] = {"type": "web_request", "time": row.timestamp.isoformat() if row.timestamp else None,
                           "text": f"{row.method} {row.path} → {row.status_code} từ {row.src_ip}", "status": row.status_code}
    return out


async def build_score_explanation(session, incident) -> Dict[str, Any]:
    result = explain_score(incident)
    rules = await resolve_rules(session, [c["rule_id"] for c in result["contributions"]])
    all_evidence = [e for c in result["contributions"] for e in c["evidence_ids"]]
    details = await resolve_evidence(session, getattr(incident, "agent_id", None), all_evidence)
    for c in result["contributions"]:
        info = rules.get(c["rule_id"], {})
        c["rule"] = {k: info.get(k) for k in ("name", "kind", "status", "link", "exists")}
        if c["rule_id"] == "brute_force" and c.get("basis") and info.get("config"):
            behavior = (getattr(incident, "detection_evidence", None) or {}).get("behavior") or {}
            c["basis"] = auth_rule_basis(behavior, info["config"]) or c["basis"]
        c["evidence"] = [{"id": e, **details[e]} if e in details else {"id": e, "type": None, "text": None, "time": None}
                         for e in c["evidence_ids"]]
    result["incident_id"] = getattr(incident, "id", None)
    return result
