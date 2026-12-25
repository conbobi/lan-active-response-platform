"""Trả lời THẲNG vào câu hỏi của quản trị viên không chuyên (PHẦN 2) — tầng 1, bằng mã, không gọi mô hình.

Bốn ý hỏi thường gặp nhất được ánh xạ sang bằng chứng của chính sự cố:
  "sự cố này là gì / hệ thống bị cái gì"  -> loại tấn công, nói ngắn gọn, kèm bằng chứng cụ thể;
  "nguy hiểm cỡ nào"                      -> mức độ + điểm + vì sao;
  "vào bằng đường nào"                    -> chuỗi tiến trình / điểm xâm nhập (nêu rõ đâu là suy luận);
  "nên làm gì"                            -> các bước ứng phó theo thứ tự (chỉ là đề xuất, người duyệt mới chạy).
Câu không phải về sự cố này (toàn hệ thống, tra lỗ hổng, tạo luật) được chỉ sang đúng chỗ; câu chỉ gồm từ thông
dụng thì hỏi lại. Mọi câu đều dựng từ dữ liệu đã lưu, tiếng Việt có dấu, và mang mã dữ kiện (fact id) như các
handler khác. Điểm rủi ro chỉ được nêu khi câu hỏi hỏi về mức độ.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.services.ai import plain_language as PL
from app.services.ai.qa_handlers import (AUTH_FACT, AUTH_SUCCESS_FACT, HTTP_FACT, NETWORK_FACT, PROCESS_FACT,
                                         SCAN_FACT, TIME_FACT, QAContext, _known, _process_flow_links, _say,
                                         _success_line, behavior_line, scan_summary)

WHAT, SEVERITY, ENTRY, NEXT, SCOPE, CLARIFY = ("plain.what", "plain.severity", "plain.entry", "plain.next_steps",
                                               "plain.scope", "plain.clarify")
ASK_EXAMPLES = ("Sự cố này là gì?", "Nó nguy hiểm cỡ nào?", "Kẻ tấn công vào bằng đường nào?", "Giờ tôi nên làm gì?")

# Tên dễ hiểu của các luật có sẵn (id luật do hệ thống đặt, tiếng Anh).
SIGNAL_VI = {
    "cpu_spike": "CPU tăng vọt",
    "suspicious_process": "có tiến trình đáng ngờ",
    "ml_behavioral_anomaly": "hành vi khác thường so với mọi ngày (mô hình học máy)",
    "builtin_linux_network_shell": "shell kết nối ra mạng (reverse shell)",
    "outbound_connection": "kết nối ra ngoài từ cây tiến trình",
    "web_spawned_shell": "tiến trình web sinh ra shell",
    "command_injection": "chèn lệnh qua trang web",
    "suspicious_upload": "tải tệp đáng ngờ lên máy chủ",
    "privileged_execution": "chạy lệnh với quyền cao nhất (root)",
}
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash"}
_DONE = {"applied", "executed", "verified", "dispatched", "completed", "approved"}


def _det(ctx: QAContext) -> Dict[str, Any]:
    det = getattr(ctx.incident, "detection_evidence", None)
    return det if isinstance(det, dict) else {}


def _host(ctx: QAContext) -> str:
    return str(getattr(ctx.incident, "agent_id", None) or "chưa rõ máy")


def _title(ctx: QAContext) -> str:
    return str(getattr(ctx.incident, "title", "") or "")


def _when(value: Any) -> str:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return ""
    if isinstance(value, (int, float)):
        value = datetime.fromtimestamp(value, tz=timezone.utc)
    return PL.vn_time(value) if isinstance(value, datetime) else ""


def _proc_name(proc: Dict[str, Any]) -> str:
    return f"{proc.get('name') or 'không rõ tên'} (PID {proc.get('pid')})"


def _is_shell(proc: Dict[str, Any]) -> bool:
    return str(proc.get("name") or "").lower() in _SHELLS


def _remote(ctx: QAContext) -> Optional[Dict[str, Any]]:
    """Kết nối ra ngoài đã ghi nhận (đích của kênh điều khiển), nếu có."""
    for flow in ctx.view.flows:
        if _known(flow.get("dst_ip")):
            return flow
    return None


def _source_ips(ctx: QAContext) -> List[str]:
    """Địa chỉ phía tấn công mà bằng chứng nêu: nguồn request web / đăng nhập, rồi đích của kết nối ra ngoài."""
    det = _det(ctx)
    ips: List[str] = [str(i) for i in ((det.get("chain") or {}).get("source_ips") or []) if _known(i)]
    behavior = det.get("behavior") if isinstance(det.get("behavior"), dict) else {}
    if _known(behavior.get("source_ip")):
        ips.append(str(behavior["source_ip"]))
    ips += [str(a["source_ip"]) for a in ctx.view.auth if _known(a.get("source_ip"))]
    ips += [str(h["source_ip"]) for h in ctx.view.http if _known(h.get("source_ip"))]
    if ctx.view.scan and _known(ctx.view.scan.get("source_ip")):
        ips.append(str(ctx.view.scan["source_ip"]))
    ips += [str(f["dst_ip"]) for f in ctx.view.flows if _known(f.get("dst_ip"))]
    return list(dict.fromkeys(ips))


def _signals(ctx: QAContext, limit: int = 4) -> List[tuple]:
    """(tên dễ hiểu, chi tiết gốc, fact_id) của các luật đã khớp, đọc lại từ dữ kiện "Rule … đóng góp …: …"."""
    out = []
    for rule in ctx.rules:
        label = rule.label if rule.label and rule.label != "Rule tạo sự cố" else None
        name = SIGNAL_VI.get(rule.rule_id) or label
        if not name:
            continue
        fact = next((f for f in ctx.facts if f.statement.startswith(f"Rule {rule.label or rule.rule_id} đóng góp")), None)
        detail = fact.statement.split(": ", 1)[1].rstrip(".") if fact is not None and ": " in fact.statement else ""
        out.append((name, detail, fact.fact_id if fact is not None else None))
    return out[:limit]


def _ancestry(ctx: QAContext) -> List[Dict[str, Any]]:
    """Chuỗi cha → con do Agent ghi (quan hệ parent_pid), bỏ init. Rỗng nếu sự cố không lưu quan hệ này."""
    det = _det(ctx)
    nodes = [p for p in (det.get("ancestry") or []) if isinstance(p, dict)]
    if isinstance(det.get("process"), dict):
        nodes.append(det["process"])
    by_pid = {p.get("pid"): p for p in nodes if p.get("pid") not in (None, 1)}
    if len(by_pid) < 2:
        return []
    children = {p.get("parent_pid") for p in by_pid.values()}
    leaf = next((p for p in by_pid.values() if p.get("pid") not in children), None)
    chain: List[Dict[str, Any]] = []
    while leaf is not None and leaf not in chain:
        chain.append(leaf)
        leaf = by_pid.get(leaf.get("parent_pid"))
    return list(reversed(chain))


def _blocked(ctx: QAContext) -> bool:
    return any("block" in str(a.get("kind") or "").lower() and str(a.get("status") or "").lower() in _DONE
               for a in ctx.actions or [])


def _isolated(ctx: QAContext) -> bool:
    return any("isolat" in str(a.get("kind") or "").lower() and str(a.get("status") or "").lower() in _DONE
               for a in ctx.actions or [])


def _kind(ctx: QAContext) -> str:
    kind = PL.incident_kind(_title(ctx))
    if kind:
        return kind
    if ctx.classes:
        return "Dấu hiệu tấn công: " + ", ".join(ctx.classes)
    return PL.plain_title(_title(ctx))


def _evidence_line(ctx: QAContext) -> Optional[tuple]:
    """Một câu bằng chứng cụ thể nhất của sự cố: (câu, fact_ids, entities)."""
    links = _process_flow_links(ctx.view)
    if links:
        proc, flow, holder = next((x for x in links if x[2].get("stdio_fds")), links[0])
        tail = (", và ô nhập/xuất lệnh của nó được nối thẳng vào kết nối này — bên kia gõ lệnh là máy thực hiện"
                if holder.get("stdio_fds") else "")
        return (f"Cụ thể: tiến trình {_proc_name(proc)} trên máy đang giữ một kết nối ra ngoài tới "
                f"{flow.get('dst_ip')}:{flow.get('dst_port')}{tail}.",
                ctx.ids(PROCESS_FACT, NETWORK_FACT), {"pid": [proc.get("pid")], "ip": [flow.get("dst_ip")]})
    flow = _remote(ctx)
    if flow:
        return (f"Cụ thể: máy có kết nối ra ngoài tới {flow.get('dst_ip')}:{flow.get('dst_port')}.",
                ctx.ids(NETWORK_FACT), {"ip": [flow.get("dst_ip")]})
    successes = [a for a in ctx.view.auth if a.get("succeeded")]
    if successes:
        return (f"Cụ thể: đã có đăng nhập thành công — {_success_line(successes[0])}.",
                ctx.ids(AUTH_SUCCESS_FACT, AUTH_FACT), {"ip": [successes[0].get("source_ip")]})
    if ctx.view.auth:
        a = ctx.view.auth[0]
        src = f" từ {a['source_ip']}" if _known(a.get("source_ip")) else ""
        return (f"Cụ thể: {a.get('failed') or 0} lần đăng nhập thất bại{src}"
                + (f" vào dịch vụ {str(a.get('service')).upper()}" if a.get("service") else "") + ".",
                ctx.ids(AUTH_FACT), {"ip": [a.get("source_ip")]})
    if ctx.view.scan:
        return (f"Cụ thể: {scan_summary(ctx.view.scan)}", ctx.ids(SCAN_FACT), {})
    line = behavior_line(ctx.incident)
    if line:
        return (f"Cụ thể: yêu cầu web {line}.", ctx.ids(HTTP_FACT), {})
    signals = _signals(ctx)
    if signals:
        listed = "; ".join(name for name, _, _ in signals)
        return (f"Dấu hiệu đã ghi nhận: {listed}.", [fid for _, _, fid in signals if fid], {})
    return None


def h_plain_what(ctx: QAContext, detail: Dict[str, Any]) -> List[Dict[str, Any]]:
    explanation = PL.incident_explanation(_title(ctx)) or ""
    first = f"{_kind(ctx)} — trên máy {_host(ctx)}." + (f" {explanation}" if explanation else "")
    out = [_say(WHAT, first, ctx.score_fact, ctx)]
    line = _evidence_line(ctx)
    if line:
        text, fact_ids, entities = line
        out.append(_say(WHAT, text, fact_ids or ctx.count_fact, ctx, **{k: v for k, v in entities.items()}))
    else:
        out.append(_say(WHAT, "Sự cố này không lưu kèm tiến trình, kết nối mạng hay log cụ thể nào, nên chưa nói "
                              "chi tiết hơn được.", ctx.count_fact, ctx))
    begun, last = _when(ctx.view.first), _when(ctx.view.last)
    if begun:
        still = f"; lần gần nhất còn thấy là {last}" if last and last != begun else ""
        out.append(_say(WHAT, f"Phát hiện lúc {begun}{still}.", ctx.ids(TIME_FACT), ctx))
    return out


def h_plain_severity(ctx: QAContext, detail: Dict[str, Any]) -> List[Dict[str, Any]]:
    risk = ctx.risk
    score = f"{float(risk['final_score']):g}"
    level = PL.severity_vi(risk.get("severity"))
    reasons: List[str] = []
    cited: List[str] = list(ctx.score_fact)
    impact = PL.incident_impact(_title(ctx))
    if impact:
        reasons.append(impact)
    links = _process_flow_links(ctx.view)
    flow = _remote(ctx)
    if links and any(h.get("stdio_fds") for _, _, h in links):
        reasons.append(f"kênh điều khiển tới {links[0][1].get('dst_ip')}:{links[0][1].get('dst_port')} đã được thiết lập")
        cited += ctx.ids(NETWORK_FACT)
    elif flow:
        reasons.append(f"máy đã kết nối ra ngoài tới {flow.get('dst_ip')}:{flow.get('dst_port')}")
        cited += ctx.ids(NETWORK_FACT)
    if any(p.get("euid") == 0 for p in ctx.view.processes):
        reasons.append("tiến trình liên quan chạy với quyền cao nhất (root)")
        cited += ctx.ids(PROCESS_FACT)
    if any(a.get("succeeded") for a in ctx.view.auth):
        reasons.append("đã có lần đăng nhập thành công sau khi dò mật khẩu")
        cited += ctx.ids(AUTH_SUCCESS_FACT, AUTH_FACT)
    if not reasons:
        signals = _signals(ctx, 3)
        if signals:
            reasons.append("hệ thống ghi nhận: " + ", ".join(name for name, _, _ in signals))
            cited += [fid for _, _, fid in signals if fid]
    head = f"Mức {level} — điểm rủi ro {score}/100."
    out = [_say(SEVERITY, head + (" Vì: " + "; ".join(reasons) + "." if reasons else ""), cited, ctx)]
    if ctx.actions is None:
        state = "Chưa đọc được dữ liệu hành động ứng phó, nên chưa biết sự cố đã được xử lý hay chưa."
    elif not ctx.actions:
        state = "Chưa có hành động ứng phó nào được ghi nhận, nên mối nguy vẫn còn nguyên."
    else:
        state = ctx.statement(ctx.action_fact[0]) if ctx.action_fact else ""
    if state:
        out.append(_say(SEVERITY, state, ctx.action_fact or ctx.score_fact, ctx))
    return out


def h_plain_entry(ctx: QAContext, detail: Dict[str, Any]) -> List[Dict[str, Any]]:
    det = _det(ctx)
    out: List[Dict[str, Any]] = []
    chain = det.get("chain") if isinstance(det.get("chain"), dict) else {}
    observed = [c for c in (chain.get("conditions") or []) if isinstance(c, dict) and c.get("status") == "OBSERVED"]
    if chain and observed:
        anchor = chain.get("anchor") if isinstance(chain.get("anchor"), dict) else {}
        app = f" (tiến trình {anchor.get('name')}, PID {anchor.get('pid')})" if anchor.get("pid") is not None else ""
        src = [str(i) for i in (chain.get("source_ips") or []) if _known(i)]
        # First clause of each stored detail only: the rest is rule-internal wording (flag names, exit states).
        steps = "; ".join(f"({i}) {c.get('label')} — {str(c.get('detail') or '').split(';')[0].strip().rstrip('.')[:110]}"
                          for i, c in enumerate(observed[:4], 1))
        out.append(_say(ENTRY, f"Qua ứng dụng web chạy trên máy{app}"
                               + (f", từ địa chỉ {', '.join(src[:3])}" if src else "") + ".",
                        ctx.rule_facts or ctx.count_fact, ctx, ip=src[:3]))
        out.append(_say(ENTRY, f"Diễn biến đã ghi nhận: {steps}.", ctx.rule_facts or ctx.count_fact, ctx))
        return out
    ancestry = _ancestry(ctx)
    if ancestry:
        root = ancestry[0]
        listed = " → ".join(f"{p.get('name')} (PID {p.get('pid')})" for p in ancestry[:6])
        out.append(_say(ENTRY, f"Chuỗi tiến trình ghi nhận trên máy: {listed}.", ctx.ids(PROCESS_FACT), ctx,
                        pid=[p.get("pid") for p in ancestry[:6]]))
        if not _is_shell(root):
            path = root.get("exe_path") or root.get("cmdline") or root.get("name")
            out.append(_say(ENTRY, f"Các shell này do dịch vụ {root.get('name')} ({path}) sinh ra, nên nhiều khả năng kẻ "
                                   f"tấn công đi vào qua chính dịch vụ đó. Đây là suy luận từ quan hệ cha–con của tiến "
                                   f"trình; sự cố không lưu gói tin của lượt khai thác.",
                            ctx.ids(PROCESS_FACT), ctx))
        flow = _remote(ctx)
        if flow:
            out.append(_say(ENTRY, f"Máy nhận kết nối điều khiển ở phía bên kia: {flow.get('dst_ip')}:"
                                   f"{flow.get('dst_port')}.", ctx.ids(NETWORK_FACT), ctx, ip=[flow.get("dst_ip")]))
        return out
    successes = [a for a in ctx.view.auth if a.get("succeeded")]
    if successes:
        return [_say(ENTRY, f"Qua đăng nhập bằng mật khẩu: {_success_line(successes[0])}.",
                     ctx.ids(AUTH_SUCCESS_FACT, AUTH_FACT), ctx, ip=[successes[0].get("source_ip")])]
    if ctx.view.auth:
        a = ctx.view.auth[0]
        src = f" từ {a['source_ip']}" if _known(a.get("source_ip")) else ""
        return [_say(ENTRY, f"Chưa có dấu hiệu đã vào được máy: mới ghi nhận {a.get('failed') or 0} lần đăng nhập "
                            f"thất bại{src}, chưa có lần nào thành công trong dữ liệu của sự cố.",
                     ctx.ids(AUTH_FACT), ctx, ip=[a.get("source_ip")])]
    if ctx.view.scan:
        return [_say(ENTRY, "Chưa có dấu hiệu đã vào được máy: đây mới là hoạt động dò quét từ bên ngoài. "
                            + scan_summary(ctx.view.scan), ctx.ids(SCAN_FACT), ctx)]
    line = behavior_line(ctx.incident)
    if line:
        return [_say(ENTRY, f"Qua dịch vụ web của máy: yêu cầu {line}. Dữ liệu của sự cố chưa cho thấy lệnh nào đã "
                            f"chạy được trên máy.", ctx.ids(HTTP_FACT), ctx)]
    procs = [p for p in ctx.view.processes if p.get("pid") not in (None, 1)]
    if procs:
        return [_say(ENTRY, "Chưa xác định được đường vào: sự cố có ghi tiến trình "
                            f"({', '.join(_proc_name(p) for p in procs[:3])}) nhưng không lưu quan hệ cha–con, log web "
                            "hay log đăng nhập để biết chúng được khởi chạy từ đâu.", ctx.ids(PROCESS_FACT), ctx)]
    return [_say(ENTRY, "Chưa xác định được đường vào: sự cố này không lưu log web, log đăng nhập, tiến trình hay kết "
                        "nối mạng nào để lần ra điểm xâm nhập.", ctx.count_fact, ctx)]


def next_steps(ctx: QAContext) -> List[str]:
    """Các bước nên làm theo thứ tự, chỉ dựa trên thứ sự cố thật sự có. Là đề xuất — người duyệt mới chạy."""
    host, steps = _host(ctx), []
    severity = str(ctx.risk.get("severity") or "").lower()
    ips = _source_ips(ctx)
    links = _process_flow_links(ctx.view)
    scan_only = bool(ctx.view.scan) and not ctx.view.processes and not ctx.view.flows
    if ips and not _blocked(ctx):
        steps.append(f"Chặn địa chỉ {ips[0]} để cắt liên lạc của kẻ tấn công với máy {host}.")
    elif ips:
        steps.append(f"Địa chỉ {ips[0]} đã có lệnh chặn — kiểm tra ở trang Chặn IP xem lệnh đã có hiệu lực chưa.")
    shells = [p for p in ctx.view.processes if _is_shell(p) and p.get("pid") not in (None, 1)]
    ancestry = _ancestry(ctx)
    if len(ancestry) >= 2 and not _is_shell(ancestry[0]):
        target = ancestry[1]          # the first process the service spawned: stopping its tree stops the shells
    else:
        target = links[0][0] if links else shells[0] if shells else None
    if target is not None:
        steps.append(f"Thu bằng chứng tiến trình {_proc_name(target)} trước, rồi dừng cây tiến trình bắt đầu từ nó.")
    if severity in {"high", "critical"} and not scan_only and not _isolated(ctx) and (links or shells or
                                                                                      any(a.get("succeeded") for a in ctx.view.auth)):
        steps.append(f"Nếu chưa chắc đã cắt hết, cô lập máy {host} khỏi mạng cho tới khi kiểm tra xong.")
    det = _det(ctx)
    chain = det.get("chain") if isinstance(det.get("chain"), dict) else {}
    upload = next((c.get("upload_path") for c in (chain.get("conditions") or [])
                   if isinstance(c, dict) and c.get("upload_path")), None)
    if upload:
        steps.append(f"Sau khi đã cắt: xoá tệp lạ {upload} và sửa chỗ ứng dụng web cho phép tải tệp, chèn lệnh.")
    elif ancestry and not _is_shell(ancestry[0]):
        steps.append(f"Sau khi đã cắt: dừng hoặc cập nhật dịch vụ {ancestry[0].get('name')} — nơi shell được sinh ra — "
                     f"trước khi mở lại.")
    if any(a.get("succeeded") for a in ctx.view.auth):
        account = next((a.get("success_account") or a.get("account") for a in ctx.view.auth if a.get("succeeded")), None)
        steps.append("Đổi mật khẩu" + (f" tài khoản {account}" if _known(account) else " tài khoản đã bị đăng nhập")
                     + " và xem tài khoản đó đã làm gì sau khi đăng nhập.")
    elif ctx.view.auth and not steps[1:]:
        steps.append("Kiểm tra mật khẩu của tài khoản bị dò có đủ mạnh không; nếu việc dò còn tiếp diễn thì giữ lệnh chặn.")
    if scan_only:
        steps.append("Đây mới là dò quét: theo dõi thêm, và đóng các cổng dịch vụ không cần mở ra ngoài.")
    if not steps:
        steps.append(f"Sự cố này chưa có địa chỉ hay tiến trình cụ thể để chặn. Mở trang Sự cố xem các sự cố khác của "
                     f"máy {host} cùng thời điểm để tìm nguyên nhân.")
        steps.append("Tiếp tục theo dõi; nếu dấu hiệu lặp lại hoặc nặng thêm thì cô lập máy để kiểm tra.")
    return steps[:5]


def h_plain_next_steps(ctx: QAContext, detail: Dict[str, Any]) -> List[Dict[str, Any]]:
    steps = next_steps(ctx)
    cited = ctx.ids(PROCESS_FACT, NETWORK_FACT, AUTH_FACT, AUTH_SUCCESS_FACT, SCAN_FACT) + ctx.action_fact
    listed = " ".join(f"{i}) {s}" for i, s in enumerate(steps, 1))
    out = [_say(NEXT, f"Nên làm theo thứ tự: {listed}", cited or ctx.count_fact, ctx)]
    out[0]["steps"] = steps
    out.append(_say(NEXT, "Các thao tác chặn, thu bằng chứng, cô lập nằm ở thẻ “Trợ lý ứng phó” của sự cố (hoặc nút bấm "
                          "dưới cảnh báo Telegram); hành động chỉ chạy khi bạn bấm xác nhận.", ctx.action_fact, ctx))
    out[-1]["hint"] = "where_to_act"
    return out


def h_plain_scope(ctx: QAContext, detail: Dict[str, Any]) -> List[Dict[str, Any]]:
    kind, host = _kind(ctx), _host(ctx)
    here = f"Ô hỏi đáp này chỉ đọc bằng chứng của sự cố đang mở ({kind}, máy {host})"
    about = detail.get("about")
    if about == "rule":
        hints = []
        links = _process_flow_links(ctx.view)
        ancestry = _ancestry(ctx)
        if ancestry:
            hints.append("chuỗi tiến trình " + " → ".join(str(p.get("name")) for p in ancestry[:5]))
        if links:
            hints.append(f"kết nối ra {links[0][1].get('dst_ip')}:{links[0][1].get('dst_port')}")
        hints += [name for name, _, _ in _signals(ctx, 3)]
        text = (f"{here}, không tạo luật. Để tạo luật phát hiện kiểu tấn công này: mở trang “Soạn Rule AI” và mô tả "
                f"hành vi đã thấy" + (f" — ví dụ: {'; '.join(dict.fromkeys(hints))}" if hints else "")
                + ". Luật mới chỉ chạy sau khi bạn duyệt.")
        return [_say(SCOPE, text, ctx.ids(PROCESS_FACT, NETWORK_FACT) or ctx.count_fact, ctx)]
    if about == "vuln":
        related = [p for p in ctx.view.processes
                   if any(t in str(p.get("cmdline") or p.get("path") or "").lower() for t in detail.get("terms") or [])]
        extra = (f" Có liên quan: sự cố này ghi nhận tiến trình {_proc_name(related[0])} "
                 f"({str(related[0].get('cmdline') or related[0].get('path'))[:80]})." if related else "")
        return [_say(SCOPE, f"{here}, không tra cứu lỗ hổng phần mềm. Hãy hỏi câu này ở trợ lý của trang “Lỗ hổng & "
                            f"CVE”.{extra}", ctx.ids(PROCESS_FACT) if related else ctx.count_fact, ctx)]
    level = PL.severity_vi(ctx.risk.get("severity"))
    return [_say(SCOPE, f"Câu này hỏi về toàn hệ thống. {here}; sự cố này ở mức {level}. Để xem toàn hệ thống: mở trang "
                        f"Tổng quan, hoặc hỏi trợ lý ở trang “Lỗ hổng & CVE” (ví dụ “Máy nào đang nguy cơ cao nhất?”).",
                 ctx.score_fact, ctx)]


def h_plain_clarify(ctx: QAContext, detail: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_say(CLARIFY, f"Chưa rõ câu hỏi liên quan thế nào tới sự cố đang mở ({_kind(ctx)}, máy {_host(ctx)}). "
                          f"Bạn có thể hỏi: " + " · ".join(ASK_EXAMPLES), ctx.score_fact, ctx)]


PLAIN_FALLBACK_OPENERS = {
    "llm_timeout": "Trợ lý chưa trả lời kịp câu này",
    "llm_error": "Trợ lý gặp lỗi khi trả lời câu này",
    "llm_unavailable": "Mô hình AI tạm thời không có trên máy đang chạy",
    "llm_busy": "Trợ lý đang bận trả lời một câu khác",
    "queued": "Trợ lý đang bận trả lời một câu khác",
    "verification_failed": "Tôi chưa trả lời chắc được câu này từ bằng chứng của sự cố",
    "cancelled": "Bạn đã dừng lượt phân tích",
    "pending": "Trợ lý đang đọc câu hỏi; trong lúc chờ",
}


def h_plain_general(ctx: QAContext, detail: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Câu hỏi không nhánh nào nhận ra và mô hình không cho câu trả lời dùng được: nói thẳng điều đó, tóm tắt
    lại sự cố bằng lời dễ hiểu (không mở đầu bằng điểm số), rồi gợi ý cách hỏi."""
    opener = PLAIN_FALLBACK_OPENERS.get(ctx.fallback_reason or "", "Tôi chưa có câu trả lời riêng cho câu này")
    what = h_plain_what(ctx, {})
    head = dict(what[0])
    head["text"] = f"{opener}, nên tóm tắt lại sự cố: {head['text']}"
    hint = _say(CLARIFY, "Bạn có thể hỏi: " + " · ".join(ASK_EXAMPLES), ctx.score_fact, ctx)
    return [head] + list(what[1:]) + [hint]


HANDLERS = {"plain_what": h_plain_what, "plain_severity": h_plain_severity, "plain_entry": h_plain_entry,
            "plain_next_steps": h_plain_next_steps, "plain_scope": h_plain_scope, "plain_clarify": h_plain_clarify}
