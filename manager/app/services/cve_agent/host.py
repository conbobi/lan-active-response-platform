"""Answers about ONE monitored host ("metasploitable3 đang dính CVE ircd nào"), built by CODE from the Manager DB.

No model is called here, on purpose: agent A may be a cloud model, and host names, installed software and
findings are internal data that must not leave the Manager. Nothing is guessed; missing data is named.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from sqlalchemy import func, or_, select

from app.models.agent import Agent
from app.models.cve_agent import CveCache, KevCache
from app.models.vuln_intel import HostWeakness, KevEntry, SoftwareComponent, VulnFinding

NVD = "https://nvd.nist.gov/vuln/detail/{}"
TOP = 8
_HOST_TOKEN = re.compile(r"[a-z0-9][a-z0-9_.\-]*[a-z0-9]")


async def find_host(db, question: str) -> Optional[Dict[str, Any]]:
    """The monitored host named in the question: its full id/hostname, or an unambiguous first part of it
    ("metasploitable3" for "metasploitable3-ub1404")."""
    tokens = set(_HOST_TOKEN.findall(question.lower()))
    agents = (await db.execute(select(Agent.id, Agent.hostname).where(Agent.decommissioned_at.is_(None)))).all()
    partial = []
    for agent_id, hostname in agents:
        names = {str(n).lower() for n in (agent_id, hostname) if n}
        hit = names & tokens
        if hit:
            return {"id": agent_id, "hostname": hostname, "tokens": hit}
        hit = {t for t in tokens if len(t) >= 5 and any(re.match(re.escape(t) + r"[-_.]", n) for n in names)}
        if hit:
            partial.append({"id": agent_id, "hostname": hostname, "tokens": hit})
    return partial[0] if len(partial) == 1 else None


def _like(columns, terms: List[str]):
    return or_(*(col.ilike(f"%{t[:80]}%") for col in columns for t in terms))


def _label(row) -> str:
    finding, score, severity = row
    grade = f"CVSS {score} {severity or ''}".strip() if score is not None else "chưa có điểm CVSS trong dữ liệu"
    packages = finding.package if len(finding.package) <= 50 else finding.package[:50] + "…"
    return (f"- {finding.cve_id} — {packages} {finding.installed_version} · {finding.classification} · {grade} · "
            f"{finding.exposure}{' · CISA KEV' if finding.kev else ''}")


async def _component_cves(db, component) -> List[CveCache]:
    """Cached CVEs whose description names this exact product AND version."""
    if not component.product or not component.version:
        return []
    needle = f"{component.product} {component.version}"
    rows = (await db.scalars(select(CveCache).where(CveCache.description.ilike(f"%{needle}%")).limit(20))).all()
    exact = re.compile(re.escape(needle) + r"(?![\w]|\.\d)", re.I)
    return [r for r in rows if exact.search(r.description or "")]


async def host_answer(db, host: Dict[str, Any], terms: List[str], *, wants_kev: bool) -> Dict[str, Any]:
    """Deterministic answer in the same shape as ``agent.gather_evidence`` plus a ready ``answer``."""
    aid = host["id"]
    lines: List[str] = [f"Máy {host['id']} (tính trực tiếp từ dữ liệu kiểm kê của Manager, không qua model)"]
    cves: List[str] = []
    missing: List[str] = []
    rows = 0

    # Software the Agent found outside the package manager, and weaknesses seen on the host itself.
    if terms:
        comp_where = [_like((SoftwareComponent.product, SoftwareComponent.exe_path), terms)]
        weak_where = [_like((HostWeakness.title, HostWeakness.detail), terms)]
    else:
        comp_where = [SoftwareComponent.kind == "unmanaged"]
        weak_where = [HostWeakness.severity == "CRITICAL"]
    components = [] if wants_kev and not terms else (await db.scalars(
        select(SoftwareComponent).where(SoftwareComponent.agent_id == aid, SoftwareComponent.version.is_not(None),
                                        *comp_where).order_by(SoftwareComponent.product).limit(TOP))).all()
    weaknesses = [] if wants_kev and not terms else (await db.scalars(
        select(HostWeakness).where(HostWeakness.agent_id == aid, HostWeakness.resolved_at.is_(None), *weak_where)
        .limit(TOP))).all()

    software = []
    for comp in components:
        matched = await _component_cves(db, comp)
        if not terms and not matched:
            continue
        rows += 1
        software.append(f"- {comp.product} {comp.version} ({comp.exe_path or comp.install_path or 'không rõ đường dẫn'})")
        for cve in matched:
            rows += 1
            cves.append(cve.cve_id)
            grade = f"CVSS {cve.cvss_score} {cve.cvss_severity or ''}".strip() if cve.cvss_score is not None else "chưa có CVSS"
            software.append(f"  - {cve.cve_id} ({grade}): mô tả trên NVD nêu đúng tên và phiên bản này")
    if software:
        lines += ["", "Phần mềm trên máy:", *software]
    if weaknesses:
        rows += len(weaknesses)
        lines += ["", "Điểm yếu Agent quan sát được:",
                  *(f"- [{w.severity}] {w.title}" for w in weaknesses)]

    # Package findings. The CVSS score comes from the finding, else from the NVD cache.
    base = [VulnFinding.agent_id == aid, VulnFinding.resolved_at.is_(None),
            VulnFinding.classification.in_(("CONFIRMED_AFFECTED", "LIKELY_AFFECTED"))]
    if terms:
        base.append(_like((VulnFinding.package, VulnFinding.source_package, VulnFinding.summary), terms))
    if wants_kev:
        base.append(VulnFinding.kev.is_(True))
    total = await db.scalar(select(func.count()).select_from(VulnFinding).where(*base)) or 0
    score = func.coalesce(VulnFinding.cvss_score, CveCache.cvss_score)
    severity = func.coalesce(VulnFinding.severity, CveCache.cvss_severity)
    findings = (await db.execute(
        select(VulnFinding, score, severity).outerjoin(CveCache, CveCache.cve_id == VulnFinding.cve_id).where(*base)
        .order_by(score.desc().nullslast(), VulnFinding.priority.desc(), VulnFinding.cve_id).limit(TOP))).all()
    if findings:
        rows += len(findings)
        cves += [f.cve_id for f, _, _ in findings]
        lines += ["", f"CVE theo gói đã cài: {total} kết quả, {len(findings)} mục xếp đầu theo điểm CVSS:",
                  *(_label(r) for r in findings)]
        unscored = await db.scalar(select(func.count()).select_from(VulnFinding)
                                   .outerjoin(CveCache, CveCache.cve_id == VulnFinding.cve_id)
                                   .where(*base, score.is_(None))) or 0
        if unscored:
            lines.append(f"Lưu ý: {unscored}/{total} kết quả chưa có điểm CVSS, nên thứ tự trên chỉ xếp trong phần đã có điểm.")
            missing.append(f"điểm CVSS của {unscored} kết quả")

    if wants_kev:
        catalog = (await db.scalar(select(func.count()).select_from(KevEntry)) or 0) \
            + (await db.scalar(select(func.count()).select_from(KevCache)) or 0)
        if not catalog:
            missing.append("danh mục CISA KEV")
            lines += ["", "Chưa kết luận được về CISA KEV: danh mục KEV chưa tải được (0 mục). "
                          "Điều này KHÔNG có nghĩa là máy không có lỗ hổng KEV."]
        elif not total:
            lines += ["", "Không có kết quả nào trên máy này được đánh dấu CISA KEV."]
    elif not rows:
        what = f" khớp “{', '.join(terms)}”" if terms else ""
        lines += ["", f"Không có phần mềm, điểm yếu hay CVE nào{what} trong dữ liệu kiểm kê của máy này."]
        missing.append("dữ liệu kiểm kê khớp câu hỏi")

    if cves or software:
        lines += ["", "Đây là kết quả đối chiếu phiên bản, chưa phải bằng chứng máy đã bị khai thác."]
    return {"observations": [], "citations": [NVD.format(c) for c in dict.fromkeys(cves)], "grounding": "[]",
            "sufficient": rows > 0 and not missing, "missing": missing, "rows": rows, "answer": "\n".join(lines)}
