"""Markdown vulnerability report for one Agent, built from stored findings (deterministic) plus the latest
verified AI analysis, labelled by source. Text that came from the Internet is escaped so it cannot inject
Markdown/HTML or links into the report."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from sqlalchemy import select

from app.models.decision_trace import AIAnalysisRun
from app.models.incident import Incident
from app.models.agent import Agent
from app.models.vuln_intel import HostInventory, HostWeakness, IntelSyncRun, SoftwareComponent, VulnAssessment, VulnFinding
from app.services.vuln_intel.ai_analyst import AFFECTED, CLASS_VI, TECHNIQUE

PATCH_VI = {"FIX_AVAILABLE": "Có bản vá", "FIX_ESM_ONLY": "Bản vá chỉ có qua Ubuntu Pro/ESM", "NO_FIX_YET": "Chưa có bản vá", "FIXED_IN_INSTALLED": "Bản cài đã vá",
            "NOT_APPLICABLE": "Không áp dụng", "UNKNOWN": "Chưa rõ"}
EXPOSURE_VI = {"LISTENING": "Đang lắng nghe cổng mạng", "RUNNING": "Đang chạy", "INSTALLED_ONLY": "Chỉ cài đặt",
               "UNKNOWN": "Chưa rõ"}


def md(value, limit: int = 300) -> str:
    """Escape untrusted text for a Markdown table cell / paragraph."""
    text = re.sub(r"[\r\n\t]+", " ", str(value if value is not None else "—"))[:limit]
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")  # no raw HTML in any renderer
    text = text.replace("\\", "\\\\")
    for ch in "|`*_[]#!":
        text = text.replace(ch, "\\" + ch)
    return text or "—"


def code(value, limit: int = 64) -> str:
    """Inline code span: only identifier-like characters survive (backslash escapes would show literally)."""
    return "`" + (re.sub(r"[^A-Za-z0-9._:+~@/-]", "", str(value or ""))[:limit] or "-") + "`"


def _sources(run: Optional[IntelSyncRun]) -> str:
    if run is None:
        return "—"
    return ", ".join(f"{name}: {(state or {}).get('status')}" for name, state in (run.source_status or {}).items()) or "—"


def _cvss(f: VulnFinding) -> str:
    return "—" if f.cvss_score is None else f"{f.cvss_score:g} {f.severity or ''}".strip()


def _when(value: Optional[datetime]) -> str:
    if value is None:
        return "—"
    value = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


async def build_markdown(db, agent_id: str, *, include_not_affected: bool = False) -> str:
    now = datetime.now(timezone.utc)
    inventory = await db.get(HostInventory, agent_id)
    findings: List[VulnFinding] = (await db.scalars(select(VulnFinding).where(
        VulnFinding.agent_id == agent_id, VulnFinding.resolved_at.is_(None)).order_by(VulnFinding.priority.desc()))).all()
    shown = [f for f in findings if include_not_affected or f.classification != "NOT_AFFECTED"]
    rejected = [f for f in findings if f.classification == "NOT_AFFECTED"]
    last_sync = await db.scalar(select(IntelSyncRun).where(IntelSyncRun.trigger != "inventory")
                                .order_by(IntelSyncRun.started_at.desc()).limit(1))
    incidents = (await db.scalars(select(Incident).where(Incident.agent_id == agent_id,
                                                         Incident.created_at >= now - timedelta(days=30)))).all()
    analysis = await db.scalar(select(AIAnalysisRun).where(
        AIAnalysisRun.task_type.in_(("vulnerability_analysis", "vulnerability_assessment")), AIAnalysisRun.agent_id == agent_id,
        AIAnalysisRun.status == "COMPLETED").order_by(AIAnalysisRun.created_at.desc()).limit(1))

    from app.services.vuln_intel import assessment as A  # late: assessment imports this module's callers
    agent = await db.get(Agent, agent_id)
    latest = await A.latest_assessment(db, agent_id)
    view = A.assessment_view(latest)
    done = latest is not None and view["status"] in A.DONE
    assessed = await A.latest_assessment(db, agent_id, finished=True)
    intel = await A.intelligence_state(db, agent_id)
    inv_state = A.inventory_state(inventory, await A.latest_request(db, agent_id), A.PLATFORMS.get(agent_id))
    title = "Báo cáo lỗ hổng" if assessed else "Báo cáo trạng thái đánh giá lỗ hổng"
    out = [f"# {title} — Agent {md(agent_id, 64)}", ""]
    if not assessed:
        out += ["> Chưa có lượt đánh giá lỗ hổng nào hoàn tất cho Agent này. Đây là báo cáo trạng thái và giới hạn, "
                "**không phải** báo cáo đánh giá: không kết luận máy có hay không có lỗ hổng.", ""]
    elif not done:
        out += [f"> Lượt đánh giá gần nhất: {md(view['status'])} ({md(view['reason'], 300)}). Nội dung dưới đây là kết quả "
                f"của lượt hoàn tất gần nhất ({_when(assessed.finished_at)}).", ""]
    summary_at = len(out)  # the executive summary is inserted here once every section is known
    out += ["## Thông tin Agent", "", "| Mục | Giá trị |", "|---|---|",
            f"| Agent | {md(agent_id, 64)} ({md(agent.hostname if agent else 'chưa đăng ký', 64)}) |",
            f"| Thời điểm lập báo cáo | {_when(now)} |",
            f"| Hệ điều hành | {md(inv_state['os'])} · {md(inventory.ecosystem if inventory else None)} |",
            f"| Kernel / kiến trúc | {md(inventory.kernel_release if inventory else None)} / {md(inventory.arch if inventory else None)} |",
            f"| Trạng thái inventory | {md(inv_state['state'])}: {md(inv_state['reason'], 300)} |",
            f"| Inventory thu thập lúc | {_when(inventory.collected_at or inventory.received_at) if inventory else 'Chưa có inventory'} |",
            f"| Số package đã cài | {inventory.package_count if inventory else 0} |",
            f"| Chỉ mục gói (apt lists) cập nhật lúc | {_when(inventory.package_lists_updated_at) if inventory else '—'} |",
            ""]
    from app.services.vuln_intel import software as sw
    rows = await sw.coverage_table(db, agent_id)
    comps = {c.id: c for c in (await db.scalars(select(SoftwareComponent).where(SoftwareComponent.agent_id == agent_id))).all()}
    weaknesses = (await db.scalars(select(HostWeakness).where(HostWeakness.agent_id == agent_id,
                                                             HostWeakness.resolved_at.is_(None)))).all()
    services = list((inventory.listening_services if inventory else None) or [])
    svc_rows = [r for r in rows if r["kind"] == "service"]
    if svc_rows:
        out += ["## Kiểm kê dịch vụ", "",
                "| Dịch vụ | Cổng | Executable | Package | Phiên bản | Trạng thái CVE | Findings | Evidence |",
                "|---|---|---|---|---|---|---|---|"]
        for r in svc_rows:
            ports = ", ".join(f"{p.get('address') or '*'}:{p['port']}" for p in r["ports"])
            found = ", ".join(f"{CLASS_VI.get(k, k)} {v}" for k, v in sorted(r["findings"].items())) or "0"
            out.append(f"| {md(r['product'] or r['service'], 48)} | {md(ports, 80)} | {code(r['executable'], 96)} | "
                       f"{md(r['package'] or 'không thuộc dpkg', 48)} | {md(r['version'], 40)} | {code(r['status'], 40)} | "
                       f"{md(found, 120)} | {', '.join(code(i, 32) for i in r['evidence_ids'])} |")
        out.append("")
    elif services:
        out += ["## Dịch vụ đang lắng nghe (lúc thu thập)", "", "| Cổng | Tiến trình | Package |", "|---|---|---|"]
        out += [f"| {s.get('port')} | {code(s.get('process'), 96)} | {md(s.get('package') or 'không thuộc dpkg (chưa đánh giá)', 64)} |"
                for s in sorted(services, key=lambda s: s.get("port") or 0)[:60]]
        out.append("")
    unmanaged = [c for c in comps.values() if c.kind == "unmanaged"]
    jars = [c for c in comps.values() if c.kind == "jar"]
    if unmanaged or jars:
        out += ["## Phần mềm ngoài trình quản lý gói", ""]
        for c in sorted(unmanaged, key=lambda c: c.exe_path or ""):
            ev = [e for e in (c.facts or {}).get("evidence") or [] if e.get("kind") == "version_header"][:2]
            build = (c.facts or {}).get("build") or {}
            out += [f"### {md(c.product or 'Chưa nhận diện', 48)} {md(c.version or '', 32)} — {code(c.exe_path, 120)}", "",
                    f"- Evidence ID: {code(c.id)} · SHA-256 {code(c.sha256)} · trạng thái {code((c.assessment or {}).get('status'), 40)}",
                    "- Định danh: " + ("; ".join(f"{code(e['path'], 120)}:{e.get('line')} `{md(e.get('text'), 120)}`" for e in ev)
                                       or "không có bằng chứng phiên bản (chưa đánh giá CVE)")]
            if build:
                out.append(f"- Build option: {md(', '.join(build.get('options') or []) or 'không có', 200)}; DSO "
                           f"{'bật' if build.get('dso') else 'tắt'}; module tĩnh: {md(', '.join(build.get('static_modules') or []), 400)}")
                out.append(f"- Chỉ thị module trong cấu hình đã đọc: {len(build.get('config_directives') or [])} "
                           "(module tĩnh không cần LoadModule).")
            out.append("")
        with_coords = [c for c in jars if c.product]
        out += [f"Thư viện Java: {len(jars)} JAR, {len(with_coords)} có Maven coordinates (pom.properties); "
                f"{len(jars) - len(with_coords)} không có coordinates nên chưa đánh giá (không đoán từ tên file).", ""]
        vulnerable = sorted({(c.product, c.version, c.id) for c in with_coords if (c.assessment or {}).get("findings")})
        if vulnerable:
            out += ["| Artifact | Phiên bản | Findings | Evidence |", "|---|---|---|---|"]
            out += [f"| {code(p, 96)} | {md(v, 40)} | {md(', '.join(f'{CLASS_VI.get(k, k)} {n}' for k, n in sorted(comps[i].assessment['findings'].items())), 120)} | {code(i)} |"
                    for p, v, i in vulnerable[:60]]
            out.append("")
    suspicious = [w for w in weaknesses if w.kind == "SUSPICIOUS_CODE"]
    if suspicious:
        out += ["## Dấu hiệu mã nguồn/binary đáng ngờ", ""]
        for w in suspicious:
            out += [f"### {md(w.title, 200)}", "", f"- Mức: **{md(w.status)}** (không phải xác nhận khai thác). Evidence ID: {code(w.id)}"]
            out += [f"- {md(e.get('detail'), 400)}" for e in (w.evidence or [])[:8]]
            out += [f"- Khuyến nghị: {md(w.remediation, 300)}", ""]
    others = [w for w in weaknesses if w.kind != "SUSPICIOUS_CODE"]
    if others:
        out += ["## Điểm yếu cấu hình (không phải CVE)", "", "| Loại | Mức | Mô tả | Khuyến nghị | Evidence |", "|---|---|---|---|---|"]
        out += [f"| {code(w.kind, 32)} | {md(w.severity)} | {md(w.title, 160)}: {md(w.detail, 200)} | {md(w.remediation, 200)} | {code(w.id)} |"
                for w in sorted(others, key=lambda w: w.kind)]
        out.append("")
    scope = assessed or latest
    out += ["## Phạm vi đánh giá", "", "| Mục | Giá trị |", "|---|---|",
            f"| Trạng thái đánh giá | {md(view['status'])}: {md(view['reason'], 300)} |",
            f"| Mã đánh giá (evidence) | {code(scope.id if scope else None)} · sync {code(scope.sync_run_id if scope else None)} |",
            f"| Nguồn dữ liệu đối chiếu | {md(', '.join(scope.ecosystems or []) if scope else None)} (OSV: Debian/Ubuntu security "
            "tracker, DSA/DLA/USN), NVD, CISA KEV |",
            f"| Source package đã đánh giá | {scope.source_packages_evaluated if scope else 0}/{scope.source_packages if scope else 0} "
            f"({scope.packages_total if scope else 0} package) |",
            f"| Finding ảnh hưởng / đã loại | {scope.findings_affected if scope else 0} / {scope.findings_not_affected if scope else 0} |",
            f"| Trạng thái intelligence | {md(intel['state'])}: {md(intel['reason'], 200)} |",
            f"| Đồng bộ intelligence gần nhất | {_when(last_sync.started_at) if last_sync else 'Chưa đồng bộ'} "
            f"({last_sync.status if last_sync else '—'}) |",
            f"| Nguồn | {_sources(last_sync)} |",
            ""]
    unchecked = list((scope.unchecked if scope else None) or [])
    total_unchecked = ((scope.counts or {}).get("unchecked_total", len(unchecked))) if scope else 0
    if unchecked:
        out += [f"## Package chưa kiểm tra ({total_unchecked})", "",
                "Chưa có dữ liệu intelligence cho các source package sau tại thời điểm đánh giá:", ""]
        out += [f"- {code(u, 96)}" for u in unchecked[:50]]
        if total_unchecked > len(unchecked):
            out.append(f"- … và {total_unchecked - len(unchecked)} package khác")
        out.append("")
    sw_cov = ((scope.counts or {}).get("software") or {}).get("coverage") if scope else None
    limits = ["Package dpkg được đối chiếu với distro tracker/NVD/CISA KEV; phần mềm ngoài dpkg chỉ được đánh giá khi "
              "định danh có bằng chứng file (version header, pom.properties), qua NVD (CPE) và OSV (Maven).",
              "Điều kiện ảnh hưởng chỉ được kiểm tra khi advisory nêu rõ (ví dụ module); không gửi lệnh tới dịch vụ, không "
              "khai thác thử, nên 'xác minh' nghĩa là điều kiện có mặt chứ không phải đã bị khai thác.",
              "Không có CVE phù hợp không có nghĩa là máy không có lỗ hổng.",
              "Không quét chủ động, không chạy exploit; dịch vụ/cổng là ảnh chụp lúc Agent thu thập inventory."]
    if any(":Pro:" in e for e in (scope.ecosystems if scope else None) or []):
        limits.append("Bản phát hành đã hết hỗ trợ chuẩn: bản vá chỉ phát hành qua Ubuntu Pro/ESM; finding "
                      "'Bản vá chỉ có qua Ubuntu Pro/ESM' cần đăng ký ESM để cài.")
    if intel["state"] != "INTELLIGENCE_READY":
        limits.append(md(intel["reason"], 200))
    if sw_cov and sw_cov.get("unassessed"):
        limits.append(f"{len(sw_cov['unassessed'])} thành phần ngoài dpkg chưa đánh giá: " + "; ".join(
            f"{u['path']} ({u['status']})" for u in sw_cov["unassessed"][:12])
            + (" …" if len(sw_cov["unassessed"]) > 12 else ""))
    out += ["## Giới hạn và phần chưa đánh giá", ""] + [f"- {md(item, 1500)}" for item in limits] + [""]
    if not assessed:
        out += ["## Khuyến nghị", "", "- " + md(A.no_findings_reason(inv_state, intel, view), 300), ""]
        return "\n".join(out)
    counts = {c: sum(f.classification == c for f in findings) for c in CLASS_VI}
    out += ["## Tóm tắt", "",
            "| Phân loại | Số CVE |", "|---|---|"] + [f"| {CLASS_VI[c]} | {n} |" for c, n in counts.items()] + [""]
    out += [f"CVE trong CISA KEV (đang mở): {', '.join(f.cve_id for f in shown if f.kev and f.classification in AFFECTED) or 'không có'}.",
            "", "> Một CVE được công bố hoặc nằm trong KEV không có nghĩa là máy này đã bị khai thác.", ""]

    software_first = sorted(shown, key=lambda f: (f.component_type not in ("unmanaged", "maven"), -(f.priority or 0)))
    shown = [f for f in software_first if f.component_type in ("unmanaged", "maven")] + [
        f for f in software_first if f.component_type not in ("unmanaged", "maven")][:200]
    out += ["## Danh sách CVE liên quan", "",
            "| CVE | Package / phần mềm | Phiên bản cài | Bản vá | Phân loại | Xác minh | CVSS | KEV | Phơi nhiễm | Công bố | Cập nhật |",
            "|---|---|---|---|---|---|---|---|---|---|---|"]
    for f in shown[:400]:
        out.append(f"| {f.cve_id} | {md(f.source_package, 64)}{' (ngoài dpkg)' if f.component_type in ('unmanaged', 'maven') else ''} | "
                   f"{md(f.installed_version, 64)} | "
                   f"{md(f.fixed_version or PATCH_VI.get(f.patch_status), 64)} | {CLASS_VI[f.classification]} | "
                   f"{md(f.verification or 'distro tracker', 32)} | {_cvss(f)} | "
                   f"{'Có (' + (f.kev_date_added or '') + ')' if f.kev else 'Không'} | {EXPOSURE_VI.get(f.exposure, f.exposure)} | "
                   f"{_when(f.cve_published_at)[:10]} | {_when(f.cve_modified_at)[:10]} |")
    if len(shown) > 200:
        out.append(f"\n_… và {len(shown) - 200} CVE khác (xem trang CVE Monitoring)._")
    out.append("")

    out += ["## Bằng chứng đối chiếu", ""]
    for f in [f for f in shown if f.classification in AFFECTED or f.component_type in ("unmanaged", "maven")][:30]:
        out += [f"### {f.cve_id} — {md(f.source_package, 64)} {md(f.installed_version, 64)}", "",
                f"- Phân loại: **{CLASS_VI[f.classification]}** (phương pháp {code(f.method, 48)})",
                f"- Mức khẩn cấp của distro: {md(f.distro_urgency)}"]
        if f.component_type in ("unmanaged", "maven"):
            out.append(f"- Phần mềm ngoài dpkg: {code(f.install_path, 120)} · evidence {code(f.component_id)} · xác minh "
                       f"**{md(f.verification)}** · CWE {md(', '.join(f.cwe or []) or '—')}")
            out += [f"- Điều kiện `{md(p.get('name'), 48)}`: {md(p.get('state'))} — {md(p.get('detail'), 300)}"
                    for p in (f.preconditions or [])[:5]]
        for step in f.evidence or []:
            out.append(f"- {code(step.get('step'), 40)} → {md(step.get('result'), 60)} "
                       f"({md(step.get('source'), 24)}): {md(step.get('detail'), 400)}")
        out.append("- Nguồn advisory: " + (", ".join(
            f"{md(s.get('source'), 16)} {md(s.get('id'), 48)} <{s['url']}>" for s in f.sources or []
            if isinstance(s.get("url"), str) and s["url"].startswith("https://")) or "—"))
        if f.summary:
            out.append(f"- Mô tả từ nguồn (nguyên văn, chưa kiểm chứng): {md(f.summary, 400)}")
        out.append("")

    out += ["## Dấu hiệu khai thác thực tế trên máy", ""]
    techniques = sorted({t for i in incidents for t in TECHNIQUE.findall(i.description or "")})
    if incidents:
        out += [f"- Incident {md(i.id, 40)}: {md(i.title, 160)} ({_when(i.created_at)})" for i in incidents[:10]]
        out += ["", "MITRE ATT&CK (chỉ từ incident có bằng chứng hành vi): " + (", ".join(techniques) or "không có"),
                "", "Các incident trên không được tự động coi là khai thác CVE nào; cần phân tích viên liên kết."]
    else:
        out += ["Không có incident nào trên Agent trong 30 ngày qua: không quan sát thấy dấu hiệu khai thác. "
                "Không nêu kỹ thuật MITRE ATT&CK vì không có bằng chứng hành vi."]
    out.append("")

    out += ["## Khuyến nghị vá lỗi", ""]
    fixable = [f for f in shown if f.classification in AFFECTED and f.patch_status in ("FIX_AVAILABLE", "FIX_ESM_ONLY")]
    for f in fixable[:30]:
        out.append(f"- Nâng cấp {code(f.source_package)} từ {code(f.installed_version)} lên {code(f.fixed_version)} "
                   f"({f.cve_id}{', KEV' if f.kev else ''}"
                   f"{'; bản vá chỉ có qua Ubuntu Pro/ESM' if f.patch_status == 'FIX_ESM_ONLY' else ''}).")
    if not fixable:
        out.append("- Chưa có bản vá distro cho các CVE đang mở; theo dõi security tracker của distro." if shown else
                   "- Không có CVE phù hợp cần vá trong phạm vi đã đánh giá; giữ lịch đồng bộ và đánh giá lại định kỳ.")
    out += ["", "Hệ thống không tự vá package hay thay đổi firewall; mọi thay đổi do quản trị viên thực hiện.", ""]

    if analysis and isinstance(analysis.result, dict):
        res = analysis.result
        checks = res.get("validation_results") or []
        label = ("AI Foundation-Sec, đã qua kiểm chứng "
                 f"{sum(c.get('passed') for c in checks)}/{len(checks)}" if res.get("conclusion_source") == "AI_INFERENCE"
                 else "do hệ thống tổng hợp (không phải AI)")
        out += [f"## Phân tích ({label}) — {_when(analysis.created_at)}", "", md(res.get("conclusion"), 1200), "",
                f"Ảnh hưởng: {md(res.get('impact'), 600)}", ""]
        out += [f"- {md(r.get('text'), 300)} _(cần phê duyệt)_" for r in res.get("recommendations") or []]
        out += [""] + [f"- Kiểm chứng an toàn: {md(s, 300)}" for s in res.get("verification_steps") or []] + [""]

    out += ["## Các kết luận chưa xác minh", ""]
    unverified = [f for f in shown if f.classification in ("POSSIBLY_AFFECTED", "UNKNOWN")]
    out += [f"- {f.cve_id} ({md(f.source_package, 64)}): {CLASS_VI[f.classification]} — chỉ khớp khoảng phiên bản upstream "
            "hoặc thiếu dữ liệu distro; cần đối chiếu security tracker của distro." for f in unverified[:30]]
    if not [f for f in shown if f.cvss_score is not None] and shown:
        out.append("- Chưa lấy được CVSS từ NVD cho các finding (giới hạn tốc độ NVD); điểm sẽ bổ sung ở lần đồng bộ sau.")
    elif any(f.cvss_score is None for f in shown if f.classification in AFFECTED):
        out.append(f"- {sum(f.cvss_score is None for f in shown if f.classification in AFFECTED)} finding chưa có CVSS "
                   "từ NVD (giới hạn tốc độ); sẽ bổ sung ở lần đồng bộ sau.")
    if not unverified:
        out.append("- Không có.")
    refs = sorted({(s.get("source"), s.get("id"), s["url"]) for f in shown for s in f.sources or []
                   if isinstance(s.get("url"), str) and s["url"].startswith("https://")})
    refs += sorted({("Advisory", r.get("id") or "", r["url"]) for w in weaknesses for r in w.references or []
                    if isinstance(r.get("url"), str) and r["url"].startswith("https://")})
    out += ["## Tham chiếu advisory", ""] + [f"- {md(src, 16)} {md(rid, 48)} <{url}>" for src, rid, url in refs[:120]] + [""]
    out += ["", "Mã finding (evidence): " + (", ".join(code(f.id) for f in shown[:40]) or "không có"),
            "", f"_Đã loại {len(rejected)} CVE vì distro đã backport bản vá hoặc phiên bản nằm ngoài khoảng ảnh hưởng "
                "(NOT_AFFECTED)._", ""]
    sw_findings = [f for f in findings if f.component_type in ("unmanaged", "maven")]
    confirmed = [f for f in findings if f.classification == "CONFIRMED_AFFECTED"]
    kev_open = sorted({f.cve_id for f in findings if f.kev and f.classification in AFFECTED})
    cov = ((scope.counts or {}).get("software") or {}).get("coverage") if scope else None
    executive = ["## Tóm tắt điều hành", "",
                 f"- {sum(f.classification in AFFECTED for f in findings)} CVE ảnh hưởng ({len(confirmed)} xác nhận điều kiện), trong đó "
                 f"{sum(f.classification in AFFECTED for f in sw_findings)} thuộc phần mềm ngoài dpkg.",
                 f"- CISA KEV: {', '.join(kev_open[:12]) or 'không có'} (KEV không có nghĩa máy này đã bị khai thác).",
                 f"- Điểm yếu không phải CVE: {len(weaknesses)}"
                 + (f" (gồm {len(suspicious)} dấu hiệu mã nguồn/binary đáng ngờ)" if suspicious else "") + ".",
                 (f"- Độ phủ phần mềm ngoài dpkg: {cov.get('assessed')}/{cov.get('total')} thành phần đã đánh giá; "
                  f"{len(cov.get('unassessed') or [])} chưa đánh giá — kết quả không bao quát phần còn lại." if cov else
                  "- Agent chưa gửi kiểm kê dịch vụ/phần mềm ngoài dpkg: phần mềm cài thủ công chưa được đánh giá."),
                 "- MITRE ATT&CK chỉ được nêu khi có incident với hành vi quan sát được (xem mục dấu hiệu khai thác).", ""]
    out[summary_at:summary_at] = executive
    return "\n".join(out)
