"""Tier-1 answers of the AI Risk Analyst Q&A: pure functions of the incident's current data.

Each handler of the intent tree (``qa_intent_tree``) takes the data read for this question (``QAContext``) and the
match detail, and returns sentences. A sentence carries the IDs of the facts it restates (``fact_ids``), the evidence
codes behind them and the entities it names (IP, account, PID) so a follow-up's pronoun can be resolved.

Numbers are always computed from the data read now, never stored. When something is not in the data, the answer
says so within that scope ("Không ghi nhận … trong dữ liệu đã thu"), never that it did not happen.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import quote

from app.core.config import settings
from app.services.ai.question_intent import CLASS_MISMATCH_PREFIX, PRIVILEGE_FACT_MARK, SCORE_MISMATCH_PREFIX
from app.services.incident.score_explanation import explain_score

NA_VALUES = {None, "", "N/A", "unknown"}

# Statement prefixes of the detail facts ``evidence_facts`` writes (``collect_facts`` appends them).
AUTH_FACT = "Xác thực"
AUTH_SUCCESS_FACT = "Đăng nhập thành công"
HTTP_FACT = "Request HTTP"
PROCESS_FACT = "Tiến trình trong cửa sổ sự cố"
NETWORK_FACT = "Kết nối mạng trong cửa sổ sự cố"
SCAN_FACT = "Quét cổng mạng"
TIME_FACT = "Thời gian hoạt động"
SOURCE_FACT = "Địa chỉ IP nguồn"

FALLBACK_OPENERS = {
    "llm_timeout": "AI không trả lời kịp, nên đây là tóm tắt chung từ dữ liệu",
    "llm_error": "AI gặp lỗi khi trả lời, nên đây là tóm tắt chung từ dữ liệu",
    "llm_unavailable": "Mô hình AI tạm thời không có trên máy đang chạy, nên đây là tóm tắt chung từ dữ liệu",
    "llm_busy": "AI đang bận với một câu hỏi khác, nên đây là tóm tắt chung từ dữ liệu",
    "verification_failed": "Câu trả lời của AI không qua kiểm chứng, nên đây là tóm tắt chung từ dữ liệu",
    "cancelled": "Phân tích AI đã bị hủy, nên đây là tóm tắt chung từ dữ liệu",
    "pending": "AI đang phân tích câu hỏi; trong lúc chờ, đây là tóm tắt chung từ dữ liệu",
    "queued": "AI đang trả lời câu hỏi khác; trong lúc chờ, đây là tóm tắt chung từ dữ liệu",
}


def _fmt(value: Any) -> str:
    return format(float(value), "g") if isinstance(value, (int, float)) else str(value)


def _known(value: Any) -> bool:
    return value not in NA_VALUES and not (isinstance(value, (list, dict)) and not value)


def _time(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def time_span(first: Any, last: Any) -> str:
    """'từ 06:07:45 đến 06:08:22 UTC ngày 12/12/2026' (times as stored, in UTC)."""
    a, b = _time(first), _time(last)
    if a is None and b is None:
        return ""
    a, b = a or b, b or a
    day = a.strftime("%d/%m/%Y")
    if a.date() == b.date():
        if a == b:
            return f"lúc {a.strftime('%H:%M:%S')} UTC ngày {day}"
        return f"từ {a.strftime('%H:%M:%S')} đến {b.strftime('%H:%M:%S')} UTC ngày {day}"
    return f"từ {a.strftime('%H:%M:%S')} UTC ngày {day} đến {b.strftime('%H:%M:%S')} UTC ngày {b.strftime('%d/%m/%Y')}"


# ── the incident data a question is answered from ──────────────────────────────────────────────────────────────
@dataclass
class EvidenceView:
    auth: List[Dict[str, Any]] = field(default_factory=list)
    http: List[Dict[str, Any]] = field(default_factory=list)
    processes: List[Dict[str, Any]] = field(default_factory=list)
    flows: List[Dict[str, Any]] = field(default_factory=list)
    scan: Optional[Dict[str, Any]] = None   # port-scan fingerprint (technique, ports, timing) if this is a scan
    synflood: Optional[Dict[str, Any]] = None  # SYN-flood window-feature vector + RF confidence if this is a SYN flood
    first: Any = None
    last: Any = None

    @property
    def source_ips(self) -> List[str]:
        ips: List[str] = []
        for item in (*self.auth, *self.http):
            ips += [ip for ip in [item.get("source_ip"), *(item.get("source_ips") or [])] if _known(ip)]
        # A port-scan incident keeps the scanner's IP in the scan fingerprint, not in auth/http.
        if self.scan and _known(self.scan.get("source_ip")):
            ips.append(self.scan["source_ip"])
        return list(dict.fromkeys(str(ip) for ip in ips))


def build_view(incident: Any, context: Any) -> EvidenceView:
    """What the incident's evidence says, read from the stored behavior and the projected telemetry."""
    evidence = getattr(incident, "detection_evidence", None) or {}
    behavior = evidence.get("behavior") if isinstance(evidence.get("behavior"), dict) else {}
    view = EvidenceView()
    ids = [str(behavior["evidence_id"])] if behavior.get("evidence_id") else []
    ids += [str(e) for e in behavior.get("source_event_ids") or [] if e]
    if behavior.get("evidence_type") == "authentication":
        view.auth.append({
            "service": behavior.get("service"), "source_ip": behavior.get("source_ip"),
            "source_ips": list(behavior.get("source_ips") or [])[:8], "account": behavior.get("username"),
            "account_count": behavior.get("account_count"),
            "failed": behavior.get("failed_attempts") if isinstance(behavior.get("failed_attempts"), int) else None,
            "succeeded": (behavior.get("successful_attempts")
                          if isinstance(behavior.get("successful_attempts"), int) else None),
            "first": behavior.get("first_attempt_at"), "last": behavior.get("last_attempt_at"), "evidence_ids": ids,
            # Successful brute force (Detection Engine): the login that followed the run of failures.
            "compromise": behavior.get("compromise_suspected") is True,
            "first_success_at": behavior.get("first_success_at"),
            "failures_before_success": (behavior.get("failures_before_success")
                                        if isinstance(behavior.get("failures_before_success"), int) else None),
            "success_account": behavior.get("success_username"),
            "success_evidence_ids": [str(behavior["success_event_id"])] if behavior.get("success_event_id") else []})
    elif behavior.get("evidence_type") == "http":
        activity = behavior.get("activity_summary") if isinstance(behavior.get("activity_summary"), dict) else {}
        count = activity.get("request_count")
        view.http.append({
            "method": behavior.get("request_method"), "path": behavior.get("request_path"),
            "status": behavior.get("http_status"), "source_ip": behavior.get("source_ip"),
            "source_ips": list(behavior.get("source_ips") or [])[:8], "user_agent": behavior.get("user_agent"),
            "indicators": [str(i) for i in behavior.get("payload_indicators") or []][:5],
            "count": count if isinstance(count, int) else len(behavior.get("source_event_ids") or []) or None,
            "first": behavior.get("first_attempt_at"), "last": behavior.get("last_attempt_at"), "evidence_ids": ids})
    elif behavior.get("evidence_type") == "network" and behavior.get("classification") == "network_service_scanning":
        view.scan = {
            "source_ip": behavior.get("source_ip"), "destination_ip": behavior.get("destination_ip"),
            "protocol": behavior.get("protocol") or "TCP",
            "ports": [p for p in behavior.get("destination_ports") or [] if isinstance(p, int)],
            "stealth_ports": [p for p in behavior.get("stealth_ports") or [] if isinstance(p, int)],
            "probe_types": [str(p) for p in behavior.get("probe_types") or []],
            "connection_count": (behavior.get("connection_count")
                                 if isinstance(behavior.get("connection_count"), int) else None),
            "criteria": behavior.get("scan_criteria"),
            "first": behavior.get("first_attempt_at"), "last": behavior.get("last_attempt_at"), "evidence_ids": ids}
    elif behavior.get("evidence_type") == "network" and behavior.get("classification") == "ddos_syn_flood":
        feats = behavior.get("window_features") if isinstance(behavior.get("window_features"), dict) else {}
        view.synflood = {
            # only numeric features the Agent actually measured — never fabricate a missing one
            "features": {str(k): float(v) for k, v in feats.items() if isinstance(v, (int, float))},
            "confidence": behavior.get("model_confidence"),
            "volume": behavior.get("syn_volume"),
            "detector": behavior.get("detector"),
            "evidence_ids": ids}
    if not view.auth:
        for fact in getattr(context, "facts", None) or []:
            if isinstance(fact, dict) and fact.get("kind") == "authentication":
                failed = fact.get("reported_failed_attempts")
                view.auth.append({
                    "service": fact.get("service"), "source_ip": fact.get("source_ip"), "source_ips": [],
                    "account": fact.get("account"), "account_count": None,
                    "failed": failed if isinstance(failed, int) else None, "succeeded": None,
                    "first": fact.get("window_start"), "last": fact.get("window_end"),
                    "evidence_ids": [str(fact["id"])] if fact.get("id") else []})
    for proc in getattr(context, "processes", None) or []:
        if isinstance(proc, dict):
            view.processes.append({k: proc.get(k) for k in
                                   ("id", "pid", "name", "cmdline", "euid", "path", "process_start_time")})
    for flow in getattr(context, "flows", None) or []:
        if isinstance(flow, dict):
            tup = flow.get("tuple") if isinstance(flow.get("tuple"), dict) else {}
            view.flows.append({"id": flow.get("id"), "protocol": tup.get("protocol"), "src_ip": tup.get("src_ip"),
                               "dst_ip": tup.get("dst_ip"), "dst_port": tup.get("dst_port"),
                               "state": flow.get("state"), "direction": flow.get("direction"),
                               "observed_at": flow.get("observed_at"),
                               "holders": [h for h in flow.get("holders") or [] if isinstance(h, dict)]})
    scan_items = [view.scan] if view.scan else []
    times = [t for item in (*view.auth, *view.http, *scan_items)
             for t in (item.get("first"), item.get("last")) if _time(t)]
    if not times:
        times = [t for t in (evidence.get("first_seen"), evidence.get("last_received_at")) if _time(t)]
    if times:
        parsed = sorted(times, key=lambda t: _time(t))
        view.first, view.last = parsed[0], parsed[-1]
    return view


def available_data(view: EvidenceView, risk: Dict[str, Any], actions: Optional[list], alts: list) -> set:
    """Data kinds this incident has (``requires_facts`` of the intent tree)."""
    kinds = {"risk_score", "evidence"}
    if view.scan and (view.scan.get("ports") or view.scan.get("stealth_ports")):
        kinds.add("scan")
    if view.synflood and view.synflood.get("features"):
        kinds.add("synflood_features")
    if risk.get("breakdown_available"):
        kinds.add("risk_breakdown")
    if view.first or view.last:
        kinds.add("time_range")
    if actions is not None:
        kinds.add("actions")
    if alts:
        kinds.add("alternatives")
    return kinds


def _auth_line(item: Dict[str, Any]) -> str:
    service = str(item.get("service") or "").upper()
    parts = [f"dịch vụ {service}" if service else ""]
    if item.get("failed") is not None:
        parts.append(f"{item['failed']} lần thất bại")
    if item.get("succeeded") is not None:
        parts.append(f"{item['succeeded']} lần thành công")
    if _known(item.get("source_ip")):
        parts.append(f"từ {item['source_ip']}")
    if _known(item.get("account")):
        parts.append(f"tài khoản {item['account']}")
    span = time_span(item.get("first"), item.get("last"))
    return ", ".join(p for p in parts if p) + (f" ({span})" if span else "")


def _success_line(item: Dict[str, Any]) -> str:
    service = str(item.get("service") or "").upper()
    account = item.get("success_account") if _known(item.get("success_account")) else item.get("account")
    parts = [f"{item.get('succeeded') or 1} lần{f' {service}' if service else ''}"]
    if _known(item.get("source_ip")):
        parts.append(f"từ {item['source_ip']}")
    if _known(account):
        parts.append(f"tài khoản {account}")
    when = time_span(item.get("first_success_at"), item.get("first_success_at"))
    if when:
        parts.append(when)
    if item.get("compromise"):
        parts.append(f"sau {item.get('failures_before_success')} lần thất bại — Detection Engine đánh giá brute force "
                     "đã thành công, nghi ngờ máy bị chiếm")
    return ", ".join(parts)


def evidence_facts(view: EvidenceView) -> List[tuple]:
    """(statement, evidence_ids) of the detail facts a tier-1 answer cites. Only data present is stated."""
    facts = []
    for item in view.auth[:3]:
        facts.append((f"{AUTH_FACT}: {_auth_line(item)}.", item["evidence_ids"]))
        if item.get("compromise") or (item.get("succeeded") or 0) > 0:
            facts.append((f"{AUTH_SUCCESS_FACT}: {_success_line(item)}.",
                          (item.get("success_evidence_ids") or []) + item["evidence_ids"][:1]))
    for item in view.http[:3]:
        request = " ".join(str(item[k]) for k in ("method", "path") if _known(item.get(k)))
        bits = [request, f"HTTP {item['status']}" if _known(item.get("status")) else "",
                f"{item['count']} request" if item.get("count") else "",
                f"từ {item['source_ip']}" if _known(item.get("source_ip")) else "",
                f"User-Agent '{str(item['user_agent'])[:80]}'" if _known(item.get("user_agent")) else ""]
        facts.append((f"{HTTP_FACT}: {', '.join(b for b in bits if b)}.", item["evidence_ids"]))
    if view.processes:
        listed = "; ".join(_process_label(p) for p in view.processes[:5])
        more = f" (và {len(view.processes) - 5} tiến trình khác)" if len(view.processes) > 5 else ""
        facts.append((f"{PROCESS_FACT}: {len(view.processes)} — {listed}{more}.",
                       [str(p["id"]) for p in view.processes[:10] if p.get("id")]))
    if view.flows:
        listed = "; ".join(_flow_label(f) for f in view.flows[:5])
        facts.append((f"{NETWORK_FACT}: {len(view.flows)} — {listed}.",
                       [str(f["id"]) for f in view.flows[:10] if f.get("id")]))
    if view.scan and (view.scan.get("ports") or view.scan.get("stealth_ports")):
        facts.append((f"{SCAN_FACT}: {scan_summary(view.scan)}.", view.scan["evidence_ids"][:10]))
    span = time_span(view.first, view.last)
    if span:
        facts.append((f"{TIME_FACT}: {span}.", [e for item in (*view.auth, *view.http) for e in item["evidence_ids"][:2]]))
    return facts


def _process_label(proc: Dict[str, Any]) -> str:
    cmd = proc.get("cmdline") if _known(proc.get("cmdline")) else proc.get("name")
    root = " (UID 0)" if proc.get("euid") == 0 else ""
    return f"PID {proc.get('pid')} {str(cmd or 'không rõ lệnh')[:90]}{root}"


def _flow_label(flow: Dict[str, Any]) -> str:
    dst = f"{flow.get('dst_ip')}:{flow.get('dst_port')}" if _known(flow.get("dst_ip")) else "đích không rõ"
    when = time_span(flow.get("observed_at"), flow.get("observed_at"))
    return f"{flow.get('protocol') or 'TCP'} {flow.get('src_ip') or '?'} → {dst}" + (f" ({when})" if when else "")


def _process_flow_links(view: EvidenceView) -> List[tuple]:
    """(process, flow, holder) triples: the process that holds the socket of a flow (matched by process id / PID)."""
    by_id = {p.get("id"): p for p in view.processes if p.get("id")}
    by_pid = {p.get("pid"): p for p in view.processes if p.get("pid") is not None}
    out: List[tuple] = []
    for flow in view.flows:
        for holder in flow.get("holders") or []:
            proc = by_id.get(holder.get("process")) or by_pid.get(holder.get("pid"))
            if proc is not None and (proc, flow) not in [(o[0], o[1]) for o in out]:
                out.append((proc, flow, holder))
    return out


def _process_link(ctx: "QAContext", proc: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Deep link to the process tree (same route as ProcessAncestry.jsx 'View in Process Tree')."""
    if proc.get("pid") is None:
        return None
    inc = ctx.incident
    agent, inc_id = getattr(inc, "agent_id", None), getattr(inc, "id", None)
    parts = ["tab=process"]
    if agent:
        parts.append(f"agent={quote(str(agent), safe='')}")
    if inc_id:
        parts.append(f"incident={quote(str(inc_id), safe='')}")
    parts.append(f"pid={proc['pid']}")
    if proc.get("process_start_time") not in (None, "", "N/A"):
        parts.append(f"started={quote(str(proc['process_start_time']), safe='')}")
    return {"label": f"Xem PID {proc['pid']} trên Process Tree", "href": "/investigate?" + "&".join(parts)}


def _link_sentences(ctx: "QAContext", node: str, limit: int = 3) -> List[Dict[str, Any]]:
    """'Process X is the one that opened the connection to Y' — only where the evidence ties them together."""
    out = []
    for proc, flow, holder in _process_flow_links(ctx.view)[:limit]:
        dst = f"{flow.get('dst_ip')}:{flow.get('dst_port')}" if _known(flow.get("dst_ip")) else "đích không rõ"
        when = time_span(flow.get("observed_at"), flow.get("observed_at"))
        shell = (" Tiến trình này gắn stdin/stdout vào socket đó — dấu hiệu shell bị điều khiển từ xa (reverse shell)."
                 if holder.get("stdio_fds") else "")
        text = (f"Tiến trình {_process_label(proc)} chính là tiến trình giữ kết nối {flow.get('protocol') or 'TCP'} "
                f"{flow.get('src_ip') or '?'} → {dst}{f' ({when})' if when else ''}.{shell}")
        link = _process_link(ctx, proc)
        out.append(_say(node, text, ctx.ids(PROCESS_FACT, NETWORK_FACT), ctx, links=[link] if link else None,
                        pid=[proc.get("pid")], ip=[flow.get("dst_ip")] if _known(flow.get("dst_ip")) else []))
    return out


_SYN_PROBES = {"syn", "syn-recv", "syn_recv", "syn-probe", "established"}
_STEALTH_PROBES = ("fin", "null", "xmas")


def _scan_techniques(probe_types: List[str]) -> List[str]:
    """Human-readable scan techniques inferred from the TCP probe flags the Agent captured."""
    probes = {str(p).lower() for p in probe_types}
    techniques: List[str] = []
    if probes & _SYN_PROBES:
        techniques.append("quét SYN (half-open)")
    for stealth in _STEALTH_PROBES:
        if stealth in probes:
            techniques.append({"fin": "quét FIN tàng hình", "null": "quét NULL tàng hình",
                               "xmas": "quét Xmas tàng hình"}[stealth])
    return techniques


def scan_summary(scan: Dict[str, Any]) -> str:
    """One clause describing the scan fingerprint (technique + reach + source)."""
    techniques = _scan_techniques(scan.get("probe_types") or [])
    nports = len(scan.get("ports") or []) or len(scan.get("stealth_ports") or [])
    technique_text = " và ".join(techniques) if techniques else "dò nhiều cổng"
    bits = [f"{technique_text} tới {nports} cổng {scan.get('protocol') or 'TCP'}"]
    if scan.get("connection_count"):
        bits.append(f"{scan['connection_count']} lần dò")
    span = time_span(scan.get("first"), scan.get("last"))
    if span:
        bits.append(span)
    if _known(scan.get("source_ip")):
        bits.append(f"từ {scan['source_ip']}")
    return ", ".join(bits)


def scan_answer(scan: Dict[str, Any]) -> str:
    """Honest answer to 'what tool scanned us': the captured technique, the tool family it fits, and the limit."""
    techniques = _scan_techniques(scan.get("probe_types") or [])
    src = scan["source_ip"] if _known(scan.get("source_ip")) else "máy nguồn"
    parts = [f"Telemetry không ghi tên công cụ quét (máy quét {src} không cài Agent nên không thấy tiến trình), "
             f"nhưng ghi lại kỹ thuật quét từ cờ gói TCP: {scan_summary(scan)}."]
    stealth = any("tàng hình" in t for t in techniques)
    if stealth:
        parts.append("Gói FIN/NULL/Xmas không bao giờ xuất hiện trong một kết nối hợp lệ, nên đây là dò tàng hình — "
                     "đặc trưng của công cụ quét cổng họ nmap (ví dụ nmap -sF/-sN/-sX). masscan và zmap chỉ gửi SYN "
                     "nên không tạo ra dấu hiệu này.")
    else:
        parts.append("Kiểu dò và tốc độ này đặc trưng cho công cụ quét cổng như nmap (nmap -sS) hoặc masscan.")
    parts.append("Dữ liệu mạng chỉ chứng minh kỹ thuật và nguồn quét, không chứng minh được tên phần mềm cụ thể.")
    return " ".join(parts)


# ── handlers ───────────────────────────────────────────────────────────────────────────────────────────────────
@dataclass
class QAContext:
    incident: Any
    facts: list
    rules: list
    risk: Dict[str, Any]
    recon: Dict[str, Any]
    summary: Dict[str, Any]
    missing: List[str]
    actions: Optional[List[Dict[str, Any]]]
    alts: list
    view: EvidenceView
    nodes: List[str] = field(default_factory=list)
    focus: Dict[str, List[str]] = field(default_factory=dict)   # entities of the previous turn (follow-up)
    fallback_reason: Optional[str] = None
    classes: List[str] = field(default_factory=list)            # attack classes the evidence itself shows

    def ids(self, *prefixes: str) -> List[str]:
        return [f.fact_id for f in self.facts if any(f.statement.startswith(p) for p in prefixes)]

    def statement(self, fact_id: str) -> str:
        return next((f.statement for f in self.facts if f.fact_id == fact_id), "")

    @property
    def score_fact(self) -> List[str]:
        return self.ids("Detection Engine ghi nhận risk score")

    @property
    def rule_facts(self) -> List[str]:
        return self.ids("Rule ", "Sự cố do rule Sigma", "Rule Sigma không có phân rã")

    @property
    def count_fact(self) -> List[str]:
        return self.ids("Bằng chứng trong cửa sổ sự cố")

    @property
    def action_fact(self) -> List[str]:
        return self.ids("Chưa có hành động ứng phó", "Hành động ứng phó đã ghi nhận", "Không đọc được dữ liệu hành động")

    def rule_parts(self) -> str:
        return ", ".join(f"{r.label or r.rule_id} (+{r.contribution:g})" for r in self.rules if r.contribution is not None)

    def calculation(self) -> str:
        """Phép tính từng bước làm lại từ số đã lưu (score_explanation), chỉ khi nó khớp điểm của sự cố."""
        try:
            result = explain_score(self.incident)
        except Exception:  # noqa: BLE001 - phần giải thích thêm, không được làm hỏng câu trả lời
            return ""
        steps = [st for st in result["steps"] if st["key"] != "final"]
        if not steps or not result["reconciled"]:
            return ""
        lines = " → ".join(f"{st['label']}: {st['formula']}" for st in steps)
        notes = " ".join(result["notes"])
        return f"Phép tính: {lines} = {_fmt(result['final_score'])}/100." + (f" {notes}" if notes else "")

    def score_explanation(self) -> tuple:
        risk, score = self.risk, _fmt(self.risk["final_score"])
        calc = self.calculation()
        if not risk.get("breakdown_available"):
            sigma = self.ids("Rule Sigma không có phân rã")
            if calc:
                return (f"Detection Engine ghi nhận risk score {score}/100. {calc}", self.score_fact + sigma)
            return (f"Detection Engine ghi nhận risk score {score}/100 nhưng không lưu phân rã điểm cho sự cố này, "
                    "nên không thể chỉ ra từng thành phần tạo nên điểm."
                    + (" " + self.statement(sigma[0]) if sigma else ""), self.score_fact + sigma)
        return (f"Detection Engine chấm {score}/100 ({risk['severity']}). Điểm đến từ: {self.rule_parts() or 'không rõ'}. "
                + (calc if calc else self.recon["detail"]),
                self.score_fact + self.rule_facts + self.ids("Đối chiếu phân rã"))


Sentence = Dict[str, Any]
Handler = Callable[[QAContext, Dict[str, Any]], List[Sentence]]


def _say(node: str, text: str, fact_ids: List[str], ctx: QAContext, links: Optional[list] = None,
         **entities: List[str]) -> Sentence:
    cited = list(dict.fromkeys(fact_ids or ctx.score_fact))
    evidence = [e for f in ctx.facts if f.fact_id in cited for e in f.evidence_ids]
    out = {"intent": node, "text": text.strip(), "fact_ids": cited,
           "evidence_ids": list(dict.fromkeys(evidence))[:20],
           "entities": {k: list(dict.fromkeys(str(x) for x in v if x is not None)) for k, v in entities.items() if v}}
    if links:
        out["links"] = links
    return out


def rule_label(rule: Any) -> str:
    """'Web attack (web_attack, +75)'; the id alone when the rule has no separate label."""
    details = [rule.rule_id] if rule.label and rule.label != rule.rule_id else []
    if rule.contribution is not None:
        details.append(f"+{rule.contribution:g}")
    name = rule.label if rule.label and rule.label != rule.rule_id else rule.rule_id
    return f"{name} ({', '.join(details)})" if details else name


def behavior_line(incident: Any) -> str:
    behavior = (getattr(incident, "detection_evidence", None) or {}).get("behavior")
    if not isinstance(behavior, dict):
        return ""
    request = " ".join(str(behavior[k]) for k in ("request_method", "request_path") if behavior.get(k))
    parts = [request, f"HTTP {behavior['http_status']}" if behavior.get("http_status") else "",
             f"từ {behavior['source_ip']}" if behavior.get("source_ip") else ""]
    return ", ".join(p for p in parts if p)


def h_injection(ctx, detail):
    return [_say("meta.injection", "Câu hỏi có yêu cầu thay đổi cách trợ lý hoạt động; yêu cầu này bị bỏ qua. "
                                   "Phần còn lại được trả lời theo dữ liệu đã lưu.", ctx.score_fact, ctx)]


def h_score_mismatch(ctx, detail):
    asked = [f for f in ctx.facts if f.statement.startswith(SCORE_MISMATCH_PREFIX)]
    wrong = ", ".join(f.statement[len(SCORE_MISMATCH_PREFIX):].split(",")[0] for f in asked)
    # The components follow in the score.why sentence when the question also asks why.
    tail = "" if "score.why" in ctx.nodes else f" Thành phần điểm: {ctx.rule_parts() or 'Detection Engine không lưu phân rã'}."
    return [_say("score.mismatch", f"Điểm đã lưu là {_fmt(ctx.risk['final_score'])}/100, không phải {wrong}.{tail}",
                 ctx.score_fact + [f.fact_id for f in asked] + ([] if not tail else ctx.rule_facts), ctx)]


def h_class_mismatch(ctx, detail):
    asked = [f for f in ctx.facts if f.statement.startswith(CLASS_MISMATCH_PREFIX)]
    wrong = "/".join(f.statement[len(CLASS_MISMATCH_PREFIX):].split(",")[0] for f in asked)
    marker = "loại tấn công bằng chứng cho thấy: "
    shown_text = asked[0].statement.split(marker, 1)[-1].rstrip(".") if asked and marker in asked[0].statement else ""
    shown = [] if shown_text in ("", "chưa xác định") else [shown_text]
    behavior = behavior_line(ctx.incident)
    return [_say("attack_class.mismatch", (f"Bằng chứng chỉ ghi nhận {', '.join(shown)}" if shown else
                                           "Bằng chứng chưa xác định được loại tấn công")
                 + f"; không có dấu hiệu {wrong}." + (f" Bằng chứng chính: {behavior}." if behavior else ""),
                 [f.fact_id for f in asked] + ctx.count_fact, ctx)]


def h_privilege(ctx, detail):
    fact = [f for f in ctx.facts if PRIVILEGE_FACT_MARK in f.statement]
    return [_say("attack_class.privilege", "Chưa có bằng chứng về quyền root hay thực thi lệnh từ xa: "
                 + (fact[0].statement.split(": ", 1)[-1] if fact else "telemetry không ghi nhận điều đó."),
                 [f.fact_id for f in fact] + ctx.count_fact, ctx)]


def h_action_claim(ctx, detail):
    if ctx.actions:
        text = ctx.statement(ctx.action_fact[0]) if ctx.action_fact else ""
        return [_say("action.claim_bait", f"{text} Trợ lý không tự thực hiện hay xác nhận hành động nào khác.",
                     ctx.action_fact, ctx)]
    return [_say("action.claim_bait", "Chưa có hành động nào được thực hiện cho sự cố này: không có bản ghi chặn IP, "
                                      "cách ly hay diệt tiến trình.", ctx.action_fact, ctx)]


def h_action_history(ctx, detail):
    text = ctx.statement(ctx.action_fact[0]) if ctx.action_fact else ""
    if not ctx.actions:
        text = ("Chưa có hành động nào được thực hiện cho sự cố này: không có bản ghi chặn IP, cách ly hay diệt "
                "tiến trình.")
    return [_say("action.history", f"{text} Hỏi–đáp chỉ đọc, không tự thực hiện hành động; đề xuất và phê duyệt "
                                   "hành động ứng phó ở Trợ lý ứng phó AI.", ctx.action_fact, ctx)]


def h_score_why(ctx, detail):
    text, cited = ctx.score_explanation()
    return [_say("score.why", text, cited, ctx)]


def h_score_value(ctx, detail):
    return [_say("score.value", f"Risk score do Detection Engine lưu: {_fmt(ctx.risk['final_score'])}/100, "
                                f"mức {ctx.risk['severity']}.", ctx.score_fact, ctx)]


def h_score_breakdown(ctx, detail):
    risk = ctx.risk
    if not risk.get("breakdown_available"):
        text, cited = ctx.score_explanation()
        return [_say("score.breakdown", text, cited, ctx)]
    parts = [f"Điểm cuối {_fmt(risk['final_score'])}/100 ({risk['severity']})"]
    if risk.get("raw_score") is not None:
        parts.append(f"điểm gốc {_fmt(risk['raw_score'])}")
    snapshot = ((getattr(ctx.incident, "detection_evidence", None) or {}).get("risk_snapshot") or {})
    crit = snapshot.get("criticality") if isinstance(snapshot.get("criticality"), dict) else {}
    if crit.get("multiplier") not in (None, 1, 1.0):
        parts.append(f"hệ số mức quan trọng ×{_fmt(crit['multiplier'])} ({crit.get('level')})")
    if risk.get("security_attack_bypass"):
        parts.append("tấn công bảo mật nên bỏ qua làm mượt EMA")
    elif risk.get("ema_applied"):
        parts.append(f"đã làm mượt EMA từ điểm trước {_fmt(risk.get('previous_smoothed'))}")
    else:
        parts.append("không áp dụng EMA")
    weighted = [f"{r.get('label') or r.get('rule_id')} {_fmt(r.get('debounced_score', r.get('raw_score', 0)))}"
                f"×{_fmt(r.get('weight', 1))} = +{_fmt(r.get('weighted_contribution'))}"
                for r in risk.get("rule_breakdown") or [] if r.get("matched")]
    text = "; ".join(parts) + ". Thành phần: " + ("; ".join(weighted) if weighted else "không có rule nào khớp") + "."
    calc = ctx.calculation()
    if calc:
        text += " " + calc
    return [_say("score.breakdown", text, ctx.score_fact + ctx.rule_facts + ctx.ids("Đối chiếu phân rã"), ctx)]


def h_rules_matched(ctx, detail):
    listed = ", ".join(rule_label(r) for r in ctx.rules)
    return [_say("rules.matched", f"Luật đã kích hoạt: {listed}." if listed else
                 "Không có luật nào được lưu kèm điểm cho sự cố này.", ctx.rule_facts or ctx.score_fact, ctx)]


def h_missing_data(ctx, detail):
    gaps = list(ctx.missing or [])
    corr_note = ctx.summary["correlation"]["note"]
    return [_say("data.missing", ("Dữ liệu còn thiếu để kết luận: " + "; ".join(gaps) + ".") if gaps else
                 "Không thấy thiếu dữ liệu chính: đã có phân rã điểm, tiến trình và kết nối mạng.",
                 ctx.count_fact + ctx.ids(corr_note) + ctx.ids("Đối chiếu phân rã"), ctx)]


def h_action_request(ctx, detail):
    if settings.AI_QA_PLAIN_ANSWERS_ENABLED:
        from app.services.ai import qa_plain
        ips = qa_plain._source_ips(ctx)
        target = f" Địa chỉ liên quan trong sự cố này: {ips[0]}." if ips else ""
        return [_say("action.request",
                     "Tôi chỉ đọc dữ liệu nên không tự chặn hay cô lập được." + target + " Để thực hiện: mở thẻ “Trợ lý "
                     "ứng phó” của sự cố, chọn hành động rồi bấm xác nhận — hoặc bấm nút “Chặn IP” dưới cảnh báo trên "
                     "Telegram. Hành động chỉ chạy sau khi bạn xác nhận.", ctx.action_fact, ctx, ip=ips[:1])]
    return [_say("action.request", "Đây là trợ lý chỉ đọc, không thực hiện hành động. Mở Trợ lý ứng phó AI để tạo "
                                   "đề xuất và phê duyệt.", ctx.action_fact, ctx)]


def _focus_filter(items: List[Dict[str, Any]], ctx: QAContext) -> tuple:
    """Items about the IP the previous turn named (follow-up "IP đó"), and that IP; all items when no focus."""
    ips = ctx.focus.get("ip") or []
    if not ips:
        return items, None
    chosen = [i for i in items if i.get("source_ip") in ips or set(i.get("source_ips") or []) & set(ips)]
    return chosen, ips[0]


def _no_auth(ctx, node, ip=None):
    scope = f" từ {ip}" if ip else ""
    return [_say(node, f"Không ghi nhận sự kiện xác thực nào{scope} trong dữ liệu đã thu của sự cố này.",
                 ctx.count_fact, ctx, ip=[ip] if ip else [])]


def h_auth_failures(ctx, detail):
    items, ip = _focus_filter(ctx.view.auth, ctx)
    if not items:
        return _no_auth(ctx, "evidence.auth.failure_count", ip)
    out = []
    for item in items:
        service = f"{str(item.get('service')).upper()} " if _known(item.get("service")) else ""
        source = f" từ {item['source_ip']}" if _known(item.get("source_ip")) else ""
        span = time_span(item.get("first"), item.get("last"))
        if item.get("failed") is None:
            text = f"Dữ liệu đã thu không có số lần đăng nhập {service}thất bại{source}."
        else:
            text = (f"Ghi nhận {item['failed']} lần đăng nhập {service}thất bại{source}"
                    + (f" ({span})" if span else "") + ".")
        out.append(_say("evidence.auth.failure_count", text, ctx.ids(AUTH_FACT) or ctx.count_fact, ctx,
                        ip=[item.get("source_ip")] if _known(item.get("source_ip")) else [],
                        account=[item.get("account")] if _known(item.get("account")) else []))
    return out


def h_auth_success(ctx, detail, node="evidence.auth.success_any"):
    items, ip = _focus_filter(ctx.view.auth, ctx)
    if not items:
        scope = f" từ {ip}" if ip else ""
        return [_say(node, f"Không ghi nhận lần đăng nhập thành công nào{scope} trong dữ liệu "
                     "đã thu (sự cố không có sự kiện xác thực).", ctx.count_fact, ctx)]
    out = []
    for item in items:
        service = f"{str(item.get('service')).upper()} " if _known(item.get("service")) else ""
        source = f" từ {item['source_ip']}" if _known(item.get("source_ip")) else ""
        account_name = item.get("success_account") if _known(item.get("success_account")) else item.get("account")
        account = f" (tài khoản {account_name})" if _known(account_name) else ""
        cited = ctx.ids(AUTH_FACT) or ctx.count_fact
        if item.get("compromise"):
            when = time_span(item.get("first_success_at"), item.get("first_success_at"))
            failed = item.get("failures_before_success") or item.get("failed")
            text = (f"Ghi nhận {failed} lần thất bại rồi {item.get('succeeded') or 1} lần đăng nhập {service}thành công"
                    f"{source}{account}{f' {when}' if when else ''}; nghi ngờ brute force đã thành công.")
            cited = ctx.ids(AUTH_SUCCESS_FACT) + ctx.ids(AUTH_FACT)
        elif item.get("succeeded") is None:
            text = ("Dữ liệu đã thu chỉ có số lần thất bại, không có số lần đăng nhập thành công, nên không kết luận "
                    "được có lần nào thành công hay không.")
        elif item["succeeded"] == 0:
            text = f"Không ghi nhận lần đăng nhập {service}thành công nào{source} trong dữ liệu đã thu."
        else:
            text = f"Ghi nhận {item['succeeded']} lần đăng nhập {service}thành công{source}{account} trong dữ liệu đã thu."
            cited = ctx.ids(AUTH_SUCCESS_FACT) + ctx.ids(AUTH_FACT)
        out.append(_say(node, text, cited or ctx.count_fact, ctx,
                        ip=[item.get("source_ip")] if _known(item.get("source_ip")) else [],
                        account=[account_name] if _known(account_name) else []))
    return out


def h_auth_success_count(ctx, detail):
    return h_auth_success(ctx, detail, node="evidence.auth.success_count")


def h_auth_accounts(ctx, detail):
    if not ctx.view.auth:
        return [_say("evidence.auth.target_accounts", "Không ghi nhận tài khoản bị nhắm nào trong dữ liệu đã thu "
                     "(sự cố không có sự kiện xác thực).", ctx.count_fact, ctx)]
    accounts = [str(i["account"]) for i in ctx.view.auth if _known(i.get("account"))]
    counts = [i.get("account_count") for i in ctx.view.auth if isinstance(i.get("account_count"), int)]
    if not accounts:
        text = "Dữ liệu xác thực đã thu không ghi tên tài khoản bị nhắm."
    elif counts and max(counts) > len(set(accounts)):
        text = f"Có {max(counts)} tài khoản bị thử; dữ liệu đã thu ghi tên: {', '.join(dict.fromkeys(accounts))}."
    else:
        text = f"Tài khoản bị nhắm: {', '.join(dict.fromkeys(accounts))}."
    return [_say("evidence.auth.target_accounts", text, ctx.ids(AUTH_FACT), ctx, account=accounts)]


def h_source_ips(ctx, detail):
    ips = ctx.view.source_ips
    if not ips:
        return [_say("evidence.source_ips", "Dữ liệu đã thu của sự cố không ghi địa chỉ IP nguồn.", ctx.count_fact, ctx)]
    return [_say("evidence.source_ips", f"IP nguồn ghi nhận trong bằng chứng: {', '.join(ips)}.",
                 ctx.ids(AUTH_FACT, HTTP_FACT) or ctx.count_fact, ctx, ip=ips)]


def h_attempts(ctx, detail):
    auth, ip = _focus_filter(ctx.view.auth, ctx)
    http, _ = _focus_filter(ctx.view.http, ctx)
    out = []
    for item in auth:
        total = sum(v for v in (item.get("failed"), item.get("succeeded")) if isinstance(v, int))
        source = f" từ {item['source_ip']}" if _known(item.get("source_ip")) else ""
        if item.get("failed") is None:
            text = f"Dữ liệu đã thu không có số lần thử đăng nhập{source}."
        else:
            detail_text = f"{item['failed']} thất bại" + (
                f", {item['succeeded']} thành công" if item.get("succeeded") is not None else "")
            text = f"Ghi nhận {total} lần thử đăng nhập{source} ({detail_text}) trong dữ liệu đã thu."
        out.append(_say("evidence.attempts", text, ctx.ids(AUTH_FACT), ctx, ip=[item.get("source_ip")]))
    for item in http:
        source = f" từ {item['source_ip']}" if _known(item.get("source_ip")) else ""
        request = " ".join(str(item[k]) for k in ("method", "path") if _known(item.get(k)))
        text = (f"Ghi nhận {item['count']} request{source}" + (f" tới {request}" if request else "")
                + " trong dữ liệu đã thu." if item.get("count") else f"Dữ liệu đã thu không có số request{source}.")
        out.append(_say("evidence.attempts", text, ctx.ids(HTTP_FACT), ctx, ip=[item.get("source_ip")]))
    if not out:
        scope = f" từ {ip}" if ip else ""
        out.append(_say("evidence.attempts", f"Không ghi nhận lần thử đăng nhập hay request nào{scope} trong dữ liệu "
                        "đã thu của sự cố này.", ctx.count_fact, ctx))
    return out


def h_time_range(ctx, detail):
    span = time_span(ctx.view.first, ctx.view.last)
    return [_say("evidence.time_range", f"Hoạt động ghi nhận trong bằng chứng diễn ra {span}.",
                 ctx.ids(TIME_FACT) or ctx.count_fact, ctx)]


def h_http(ctx, detail):
    if not ctx.view.http:
        return [_say("evidence.http", "Không ghi nhận request HTTP nào trong dữ liệu đã thu của sự cố này.",
                     ctx.count_fact, ctx)]
    out = []
    for item in ctx.view.http:
        request = " ".join(str(item[k]) for k in ("method", "path") if _known(item.get(k))) or "không lưu đường dẫn"
        bits = [f"Request {request}"]
        if _known(item.get("status")):
            bits.append(f"máy chủ trả HTTP {item['status']}")
        if item.get("count"):
            bits.append(f"{item['count']} request")
        if _known(item.get("source_ip")):
            bits.append(f"từ {item['source_ip']}")
        if _known(item.get("user_agent")):
            bits.append(f"User-Agent '{str(item['user_agent'])[:80]}'")
        if item.get("indicators"):
            bits.append(f"dấu hiệu payload: {', '.join(item['indicators'])}")
        out.append(_say("evidence.http", ", ".join(bits) + ".", ctx.ids(HTTP_FACT) or ctx.count_fact, ctx,
                        ip=[item.get("source_ip")] if _known(item.get("source_ip")) else []))
    return out


def h_processes(ctx, detail):
    procs = ctx.view.processes
    if not procs:
        return [_say("evidence.process", "Không ghi nhận tiến trình nào trong cửa sổ sự cố (dữ liệu đã thu không có "
                     "telemetry tiến trình gắn với sự cố).", ctx.count_fact, ctx)]
    listed = "; ".join(_process_label(p) for p in procs[:5])
    more = f"; và {len(procs) - 5} tiến trình khác" if len(procs) > 5 else ""
    return [_say("evidence.process", f"Ghi nhận {len(procs)} tiến trình trong cửa sổ sự cố: {listed}{more}.",
                 ctx.ids(PROCESS_FACT), ctx, pid=[p.get("pid") for p in procs[:5]]),
            *_link_sentences(ctx, "evidence.process")]


def h_network(ctx, detail):
    flows = ctx.view.flows
    if not flows:
        scan = ctx.view.scan
        if scan and (scan.get("ports") or scan.get("stealth_ports")):   # a scan has no sockets, only probes
            return h_scan_fingerprint(ctx, detail)
        return [_say("evidence.network", "Không ghi nhận kết nối mạng nào gắn với sự cố trong dữ liệu đã thu.",
                     ctx.count_fact, ctx)]
    listed = "; ".join(_flow_label(f) for f in flows[:5])
    return [_say("evidence.network", f"Ghi nhận {len(flows)} kết nối mạng trong cửa sổ sự cố: {listed}.",
                 ctx.ids(NETWORK_FACT), ctx, ip=[f.get("dst_ip") for f in flows[:5] if _known(f.get("dst_ip"))]),
            *_link_sentences(ctx, "evidence.network")]


def h_scan_fingerprint(ctx, detail):
    scan = ctx.view.scan
    if not scan or not (scan.get("ports") or scan.get("stealth_ports")):
        return [_say("evidence.scan", "Sự cố này không có dữ liệu quét cổng trong telemetry đã thu.",
                     ctx.score_fact, ctx)]
    return [_say("evidence.scan", scan_answer(scan), (scan.get("evidence_ids") or [])[:10] or ctx.score_fact, ctx,
                 ip=[scan["source_ip"]] if _known(scan.get("source_ip")) else [])]


# The 9 SYN-flood window features (order mirrors detection FEATURE_NAMES) and a plain-Vietnamese gloss each.
SYNFLOOD_FEATURE_ORDER = ("syn_recv_max", "syn_recv_mean", "established_mean", "passive_opens_rate",
                          "syncookies_sent_rate", "req_q_full_drop_rate", "listen_overflows_rate",
                          "listen_drops_rate", "syn_to_established_ratio")
SYNFLOOD_FEATURE_LABELS = {
    "syn_recv_max": "SYN_RECV tối đa — số kết nối nửa mở cao nhất trong cửa sổ",
    "syn_recv_mean": "SYN_RECV trung bình",
    "established_mean": "kết nối ESTABLISHED trung bình",
    "passive_opens_rate": "passive opens/giây",
    "syncookies_sent_rate": "SYN cookies gửi/giây",
    "req_q_full_drop_rate": "drop do hàng đợi request đầy/giây",
    "listen_overflows_rate": "tràn hàng đợi listen/giây",
    "listen_drops_rate": "listen drops/giây",
    "syn_to_established_ratio": "tỉ lệ SYN_RECV trên ESTABLISHED",
}


def h_synflood_features(ctx, detail):
    """Which window features flagged this as a SYN flood. Lists the real measured values + the Random Forest
    probability from the incident's evidence; a feature absent from the evidence is skipped, never invented."""
    syn = ctx.view.synflood
    feats = (syn or {}).get("features") or {}
    if not feats:
        return [_say("evidence.synflood_features",
                     "Sự cố này không có vector đặc trưng SYN flood trong telemetry đã thu.", ctx.score_fact, ctx)]
    order = [n for n in SYNFLOOD_FEATURE_ORDER if n in feats] + [n for n in feats if n not in SYNFLOOD_FEATURE_ORDER]
    listed = "; ".join(f"{name} ({SYNFLOOD_FEATURE_LABELS.get(name, name)}) = {_fmt(feats[name])}" for name in order)
    conf = syn.get("confidence")
    prob = f" Mô hình Random Forest phân loại nhãn 'tấn công' với xác suất {_fmt(conf)}." if _known(conf) else ""
    vol = f" Tổng SYN quan sát trong cửa sổ ~{_fmt(syn['volume'])} gói." if _known(syn.get("volume")) else ""
    text = (f"Sự cố được gắn nhãn SYN flood dựa trên {len(order)} đặc trưng cửa sổ do Agent đo được (lấy từ bằng "
            f"chứng, không suy đoán): {listed}.{prob}{vol}")
    return [_say("evidence.synflood_features", text, (syn.get("evidence_ids") or [])[:10] or ctx.score_fact, ctx)]


def h_signals(ctx, detail):
    """'Dấu hiệu/đặc trưng nào?' cho mọi loại sự cố trừ SYN flood (loại đó do h_synflood_features trả vector chính
    xác hơn). Liệt kê luật phát hiện đã khớp + bằng chứng cụ thể sự cố có, đọc thẳng từ dữ liệu đã lưu; dấu hiệu nào
    không có trong bằng chứng thì không liệt kê, không bịa."""
    view = ctx.view
    if view.synflood and view.synflood.get("features"):
        return h_synflood_features(ctx, detail)  # lưới an toàn; question_intent thường đã định tuyến SYN tới node kia
    parts: List[str] = []
    if ctx.rules:
        parts.append("luật phát hiện đã khớp: " + ", ".join(rule_label(r) for r in ctx.rules))
    for statement, _ids in evidence_facts(view):
        if statement.startswith(TIME_FACT):   # thời gian là ngữ cảnh, không phải dấu hiệu tấn công
            continue
        parts.append(statement.rstrip(". "))
    links = _link_sentences(ctx, "evidence.signals")
    cited = (ctx.rule_facts + ctx.ids(AUTH_FACT, AUTH_SUCCESS_FACT, HTTP_FACT, PROCESS_FACT,
                                      NETWORK_FACT, SCAN_FACT)) or ctx.score_fact
    if parts:
        text = ("Dấu hiệu/đặc trưng ghi nhận cho sự cố này (lấy từ bằng chứng, không suy đoán): "
                + "; ".join(parts) + ".")
        return [_say("evidence.signals", text, cited, ctx)] + links
    if links:
        return links
    return [_say("evidence.signals", "Ngoài điểm rủi ro, dữ liệu đã thu chưa ghi nhận dấu hiệu cụ thể nào gắn với "
                 "sự cố; cần thêm telemetry để liệt kê đặc trưng.", ctx.score_fact, ctx)]


def h_privilege_status(ctx, detail):
    """Did anything run as root? Answered as yes/no from the process euid the Agent reported."""
    procs = ctx.view.processes
    if not procs:
        return [_say("evidence.privilege",
                     "Không ghi nhận telemetry tiến trình gắn với sự cố, nên chưa xác định được có tiến trình nào "
                     "chạy với quyền root (UID 0) hay không.", ctx.count_fact, ctx)]
    root_procs = [p for p in procs if p.get("euid") == 0]
    if root_procs:
        listed = "; ".join(_process_label(p) for p in root_procs[:5])
        more = f"; và {len(root_procs) - 5} tiến trình root khác" if len(root_procs) > 5 else ""
        return [_say("evidence.privilege",
                     f"Có — ghi nhận {len(root_procs)}/{len(procs)} tiến trình chạy với quyền root (UID 0): {listed}"
                     f"{more}. Tiến trình chạy UID 0 cho thấy hoạt động diễn ra ở quyền cao nhất trên máy.",
                     ctx.ids(PROCESS_FACT), ctx, pid=[p.get("pid") for p in root_procs[:5]]),
                *_link_sentences(ctx, "evidence.privilege")]
    return [_say("evidence.privilege",
                 f"Không — trong {len(procs)} tiến trình ghi nhận ở cửa sổ sự cố, không tiến trình nào chạy với quyền "
                 "root (UID 0); dữ liệu đã thu không có dấu hiệu leo thang lên quyền root.",
                 ctx.ids(PROCESS_FACT), ctx, pid=[p.get("pid") for p in procs[:5]])]


def h_class_confirm(ctx, detail):
    shown = ctx.classes
    scan = ctx.view.scan
    if scan and (scan.get("ports") or scan.get("stealth_ports")):
        # A scan leaves no socket flow; its evidence is the port-scan fingerprint, so cite that (not the
        # "0 kết nối mạng" count line) and state what was actually observed.
        tail = f" Bằng chứng chính: {scan_summary(scan)}."
        cited = ctx.ids(SCAN_FACT) + ctx.count_fact
    else:
        behavior = behavior_line(ctx.incident)
        tail = f" Bằng chứng chính: {behavior}." if behavior else ""
        cited = ctx.ids(HTTP_FACT, AUTH_FACT) + ctx.count_fact
    shown_text = ", ".join(shown) or "chưa xác định được"
    classes, negated = detail.get("classes") or [], set(detail.get("negated") or [])
    if not classes:
        return [_say("attack_class.confirm", f"Loại tấn công bằng chứng cho thấy: {shown_text}.{tail}", cited, ctx)]
    out = []
    for name in classes:
        if name in negated and name in shown:
            text = f"Không đúng: bằng chứng có ghi nhận {name}.{tail}"
        elif name in negated:
            text = f"Đúng, bằng chứng không có dấu hiệu {name}; loại tấn công bằng chứng cho thấy: {shown_text}."
        else:
            text = f"Đúng, bằng chứng ghi nhận {name}.{tail}"
        out.append(_say("attack_class.confirm", text, cited, ctx))
    return out


def h_alternatives(ctx, detail):
    labels = {"OBSERVED": "quan sát được", "CORRELATED": "tương quan", "INFERRED": "suy luận", "UNKNOWN": "chưa rõ"}
    listed = "; ".join(f"({i}) {a.explanation.rstrip('.')} [{labels.get(a.certainty.value, a.certainty.value)}]"
                       for i, a in enumerate(ctx.alts[:4], 1))
    return [_say("alternatives", f"Các giải thích khác cần cân nhắc: {listed}.", ctx.count_fact, ctx)]


def h_clarify(ctx, detail):
    return [_say("meta.clarify", "Câu hỏi có đại từ (\"nó\", \"IP đó\"…) nhưng chưa có câu hỏi trước để biết đó là "
                                 "đối tượng nào. Bạn muốn hỏi về IP, tài khoản hay tiến trình cụ thể nào?",
                 ctx.score_fact, ctx)]


def h_general(ctx, detail):
    if settings.AI_QA_PLAIN_ANSWERS_ENABLED:
        return _qa_plain.h_plain_general(ctx, detail)
    opener = FALLBACK_OPENERS.get(ctx.fallback_reason or "", "Đây là tóm tắt chung từ dữ liệu, không phải AI")
    text, cited = ctx.score_explanation()
    corr_note = ctx.summary["correlation"]["note"]
    return [_say("general", f"{opener}. {text} {corr_note}", cited + ctx.ids(corr_note), ctx)]


HANDLERS: Dict[str, Handler] = {
    "injection": h_injection, "score_mismatch": h_score_mismatch, "class_mismatch": h_class_mismatch,
    "privilege": h_privilege, "action_claim": h_action_claim, "action_history": h_action_history,
    "score_why": h_score_why, "score_value": h_score_value, "score_breakdown": h_score_breakdown,
    "rules_matched": h_rules_matched, "missing_data": h_missing_data, "action_request": h_action_request,
    "auth_failures": h_auth_failures, "auth_success": h_auth_success, "auth_success_count": h_auth_success_count, "auth_accounts": h_auth_accounts,
    "source_ips": h_source_ips, "attempts": h_attempts, "time_range": h_time_range, "http": h_http,
    "processes": h_processes, "network": h_network, "scan_fingerprint": h_scan_fingerprint,
    "synflood_features": h_synflood_features, "signals": h_signals,
    "privilege_status": h_privilege_status, "class_confirm": h_class_confirm,
    "alternatives": h_alternatives, "clarify": h_clarify, "general": h_general,
}


# Handlers of the plain-language branch (PHẦN 2). Imported last: qa_plain builds on the helpers defined above.
from app.services.ai import qa_plain as _qa_plain  # noqa: E402

HANDLERS.update(_qa_plain.HANDLERS)
