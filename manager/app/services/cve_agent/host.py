"""Answers about ONE monitored host ("metasploitable3 đang dính CVE ircd nào"), built by CODE from the Manager DB.

No model is called here, on purpose: agent A may be a cloud model, and host names, installed software and
findings are internal data that must not leave the Manager. Nothing is guessed; missing data is named.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

from sqlalchemy import func, or_, select

from app.core.config import settings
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


_LOW_URGENCY = {"unimportant", "end-of-life", "negligible", "low"}
# Display-order hint for the demo (CVEs of the victim-lab services). NOT a status claim — each row still shows its
# real classification and exposure. Override or extend with the env var AI_CVE_DEMO_RELEVANT (comma-separated).
_DEMO_RELEVANT_DEFAULT = ("CVE-2010-2075", "CVE-2011-2523", "CVE-2007-2447", "CVE-2017-7494",
                          "CVE-2015-3306", "CVE-2004-2687", "CVE-2024-3094")


def _demo_relevant() -> set:
    extra = {c.strip().upper() for c in (os.getenv("AI_CVE_DEMO_RELEVANT") or "").split(",") if c.strip()}
    return {c.upper() for c in _DEMO_RELEVANT_DEFAULT} | extra


def _plain() -> bool:
    """Wording for a non-technical administrator (same flag as the intent router). Off = the original wording."""
    return bool(settings.AI_CVE_INTENT_ROUTER_ENABLED)


_CLASS_VI = {"CONFIRMED_AFFECTED": "đã xác nhận máy bị ảnh hưởng", "LIKELY_AFFECTED": "nhiều khả năng bị ảnh hưởng"}
_EXPOSURE_VI = {"LISTENING": "dịch vụ đang mở cổng mạng", "RUNNING": "đang chạy trên máy",
                "INSTALLED_ONLY": "chỉ mới cài, chưa thấy chạy"}
_PATCH_VI = {"FIX_AVAILABLE": "đã có bản vá", "FIX_ESM_ONLY": "bản vá chỉ có trong gói hỗ trợ mở rộng (ESM)",
             "NO_FIX_YET": "chưa có bản vá"}


def _rank(finding, score, severity, in_kev: Optional[bool] = None) -> Dict[str, Any]:
    """Honest priority tier + low-confidence flag for a host finding, so real evidence outranks a bare CPE match.
    ``in_kev``: the CVE is in a loaded CISA KEV catalog (scanner flag OR the assistant's kev_cache)."""
    cls = finding.classification or ""
    exp = finding.exposure or ""
    ver = finding.verification or ""
    kev = bool(finding.kev) if in_kev is None else bool(in_kev)
    if ver == "MODIFIED_BUILD_VERIFIED":
        tier, tlabel = 10, "bằng chứng: binary đã bị sửa, đang trên máy"
    elif ver == "PRECONDITIONS_VERIFIED":
        tier, tlabel = 11, "bằng chứng: đủ điều kiện khai thác trên máy"
    elif exp == "LISTENING":
        tier, tlabel = 12, "bằng chứng: dịch vụ đang lắng nghe trên máy"
    elif exp == "RUNNING":
        tier, tlabel = 13, "quan sát: tiến trình đang chạy trên máy"
    elif kev:
        tier, tlabel = 20, "CISA KEV: bị khai thác ngoài thực tế"
    elif finding.cve_id in _demo_relevant():
        tier, tlabel = 30, "liên quan kịch bản demo"
    elif cls == "CONFIRMED_AFFECTED" and score is not None:
        tier, tlabel = 40, ""
    else:
        tier, tlabel = 50, ""
    weak = (cls == "LIKELY_AFFECTED" or exp == "INSTALLED_ONLY" or ver == "VERSION_MATCH"
            or score is None or (finding.distro_urgency or "").lower() in _LOW_URGENCY)
    # LIKELY / INSTALLED_ONLY / version-only / unscored are ALWAYS flagged low-confidence (VIỆC 3); a CISA-KEV hit
    # stays trustworthy. The tier still decides the display order — low_conf only sinks ties within a tier.
    low_conf = weak and not kev
    key = (tier, 1 if low_conf else 0, 0 if kev else 1,
           -(score if score is not None else -1.0), -(finding.priority or 0.0), finding.cve_id or "")
    return {"finding": finding, "score": score, "severity": severity, "kev": kev,
            "tier": tier, "tier_label": tlabel, "low_conf": low_conf, "key": key}


def _label(e) -> str:
    finding, score, severity = e["finding"], e["score"], e["severity"]
    grade = f"CVSS {score} {severity or ''}".strip() if score is not None else "chưa có điểm CVSS trong dữ liệu"
    packages = finding.package if len(finding.package) <= 50 else finding.package[:50] + "…"
    tags = []
    if e["tier_label"] and not (_plain() and "demo" in e["tier_label"]):
        tags.append(e["tier_label"])
    if e.get("kev", finding.kev) and "KEV" not in e["tier_label"]:
        tags.append("CISA KEV: bị khai thác ngoài thực tế" if _plain() else "CISA KEV")
    if e["low_conf"]:
        tags.append("⚠ độ tin cậy thấp: chỉ đối chiếu phiên bản")
    suffix = (" · " + " · ".join(tags)) if tags else ""
    if _plain():
        # Plain words instead of raw enum values; the exposure is skipped when the evidence tag already says it.
        parts = [_CLASS_VI.get(finding.classification or "", finding.classification or "chưa phân loại")]
        if score is not None:
            parts.append(grade)
        if not e["tier_label"].startswith(("bằng chứng: dịch vụ", "quan sát:")):
            parts.append(_EXPOSURE_VI.get(finding.exposure or "", finding.exposure or ""))
        parts.append(_PATCH_VI.get(finding.patch_status or "", ""))
        return (f"- {finding.cve_id} — {packages} {finding.installed_version} · "
                + " · ".join(x for x in parts if x) + suffix)
    return (f"- {finding.cve_id} — {packages} {finding.installed_version} · {finding.classification} · {grade} · "
            f"{finding.exposure}{suffix}")


async def _component_cves(db, component) -> List[CveCache]:
    """Cached CVEs whose description names this exact product AND version."""
    if not component.product or not component.version:
        return []
    needle = f"{component.product} {component.version}"
    rows = (await db.scalars(select(CveCache).where(CveCache.description.ilike(f"%{needle}%")).limit(20))).all()
    exact = re.compile(re.escape(needle) + r"(?![\w]|\.\d)", re.I)
    return [r for r in rows if exact.search(r.description or "")]


async def host_cve_status(db, aid: str, cve_id: str) -> str:
    """One honest line: whether this host's package inventory records cve_id (version match, not exploitation proof)."""
    n = await db.scalar(select(func.count()).select_from(VulnFinding).where(
        VulnFinding.agent_id == aid, VulnFinding.cve_id == cve_id, VulnFinding.resolved_at.is_(None)))
    if n:
        return ("CVE này trên máy " + aid + ": CÓ trong kiểm kê gói "
                "(đối chiếu phiên bản, chưa phải bằng chứng đã bị khai thác).")
    if _plain():
        # The package scan only covers software installed through the package manager; a hand-built program
        # (e.g. UnrealIRCd under /opt) is recorded as a software component / host weakness instead.
        number = cve_id.upper()
        related = await db.scalar(select(func.count()).select_from(HostWeakness).where(
            HostWeakness.agent_id == aid, HostWeakness.resolved_at.is_(None),
            or_(HostWeakness.title.ilike(f"%{number}%"), HostWeakness.detail.ilike(f"%{number}%")))) or 0
        cached = await db.get(CveCache, number)
        named = []
        if cached is not None and cached.description:
            for comp in (await db.scalars(select(SoftwareComponent).where(
                    SoftwareComponent.agent_id == aid, SoftwareComponent.version.is_not(None)).limit(200))).all():
                if comp.product and re.search(re.escape(f"{comp.product} {comp.version}") + r"(?![\w]|\.\d)",
                                              cached.description, re.I):
                    named.append(f"{comp.product} {comp.version}")
        observed = []
        if cached is not None and cached.description:
            # A weakness the Agent recorded on the host that names the same product AND version as the CVE text
            # (e.g. "… unrealircd 3.2.8.1: VERIFIED_MODIFIED_BUILD").
            # Open records first; a closed one is still reported, but as history, never as the current state.
            for weak in (await db.scalars(select(HostWeakness).where(HostWeakness.agent_id == aid)
                                          .order_by(HostWeakness.resolved_at.is_not(None),
                                                    HostWeakness.last_seen_at.desc()).limit(200))).all():
                for product, version in re.findall(r"([A-Za-z][\w+\-]{2,}) (\d+(?:\.\d+)+)", weak.title or ""):
                    if re.search(re.escape(f"{product} {version}") + r"(?![\w]|\.\d)", cached.description, re.I):
                        observed.append(weak)
                        break
        if observed and observed[0].resolved_at is None:
            return (f"CVE này trên máy {aid}: máy trạm đã ghi nhận điểm yếu “{observed[0].title}” — đúng phần mềm và phiên "
                    f"bản mà mô tả của lỗ hổng nêu, nên máy này nhiều khả năng bị ảnh hưởng. Xem chi tiết ở trang “Lỗ hổng & CVE”.")
        if observed:
            from app.services.ai.plain_language import vn_time
            return (f"CVE này trên máy {aid}: máy trạm TỪNG ghi nhận điểm yếu “{observed[0].title}” — đúng phần mềm và phiên "
                    f"bản mà mô tả của lỗ hổng nêu (thấy lần cuối {vn_time(observed[0].last_seen_at)}; mục này hiện đã "
                    f"đóng trong dữ liệu quét). Nên quét lại máy để biết tình trạng hiện tại.")
        if named:
            return (f"CVE này trên máy {aid}: máy đang có {', '.join(sorted(set(named))[:3])} — đúng tên và phiên bản mà "
                    f"mô tả của lỗ hổng nêu. Đây là đối chiếu phiên bản, chưa phải bằng chứng đã bị khai thác.")
        if related:
            return f"CVE này trên máy {aid}: có điểm yếu do máy trạm ghi nhận nhắc tới mã này — xem trang “Lỗ hổng & CVE”."
        return (f"CVE này trên máy {aid}: kết quả quét gói phần mềm không ghi nhận mã này. Lưu ý bản quét chỉ xét phần "
                f"mềm cài qua trình quản lý gói, nên chưa thể khẳng định máy không bị ảnh hưởng.")
    return "CVE này trên máy " + aid + ": KHÔNG thấy trong dữ liệu kiểm kê gói của máy."


async def host_answer(db, host: Dict[str, Any], terms: List[str], *, wants_kev: bool) -> Dict[str, Any]:
    """Deterministic answer in the same shape as ``agent.gather_evidence`` plus a ready ``answer``."""
    aid = host["id"]
    lines: List[str] = [f"Máy {host['id']} — theo kết quả quét phần mềm của hệ thống:" if _plain() else
                        f"Máy {host['id']} (tính trực tiếp từ dữ liệu kiểm kê của Manager, không qua model)"]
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
    # KEV membership: the scanner's flag OR the catalog the assistant loaded (kev_cache). The scanner's own KEV
    # table can be empty when its CISA download failed, which used to give a false "no KEV findings".
    in_kev = or_(VulnFinding.kev.is_(True), VulnFinding.cve_id.in_(select(KevCache.cve_id)))
    if wants_kev:
        base.append(in_kev)
    total = await db.scalar(select(func.count()).select_from(VulnFinding).where(*base)) or 0
    score = func.coalesce(VulnFinding.cvss_score, CveCache.cvss_score)
    severity = func.coalesce(VulnFinding.severity, CveCache.cvss_severity)
    # Fetch wider than TOP, then re-rank in Python by honest priority tiers (on-host evidence > CISA KEV >
    # demo-relevant > CONFIRMED+scored > rest) before slicing. The old SQL .limit(TOP) ordered by CVSS first, so a
    # recent kernel CVE matched only by a CPE version range could outrank a lower-CVSS finding with real evidence.
    fetched = (await db.execute(
        select(VulnFinding, score, severity).outerjoin(CveCache, CveCache.cve_id == VulnFinding.cve_id).where(*base)
        .order_by(VulnFinding.kev.desc(), VulnFinding.priority.desc(), score.desc().nullslast(),
                  VulnFinding.cve_id).limit(max(TOP * 24, 200)))).all()
    kev_hits = set((await db.scalars(select(VulnFinding.cve_id).where(*base, in_kev).distinct())).all())
    ranked = sorted((_rank(f, sc, sv, bool(f.kev) or f.cve_id in kev_hits) for f, sc, sv in fetched),
                    key=lambda e: e["key"])
    findings = ranked[:TOP]
    if findings:
        rows += len(findings)
        cves += [e["finding"].cve_id for e in findings]
        low_n = sum(1 for e in findings if e["low_conf"])
        head = (f"Lỗ hổng theo gói đã cài: {total} kết quả, dưới đây là {len(findings)} mục nên xem trước (ưu tiên: có "
                f"bằng chứng trên máy → thuộc CISA KEV → đã xác nhận; mục chỉ khớp phiên bản xếp cuối):" if _plain() else
                f"CVE theo gói đã cài: {total} kết quả, {len(findings)} mục xếp đầu — ưu tiên bằng chứng trên "
                f"máy → CISA KEV → liên quan demo → CONFIRMED có điểm CVSS; mục chỉ khớp phiên bản xếp cuối:")
        lines += ["", head, *(_label(e) for e in findings)]
        unscored = await db.scalar(select(func.count()).select_from(VulnFinding)
                                   .outerjoin(CveCache, CveCache.cve_id == VulnFinding.cve_id)
                                   .where(*base, score.is_(None))) or 0
        if unscored and _plain():
            lines.append(f"Lưu ý: {unscored}/{total} kết quả chưa có điểm CVSS trong dữ liệu, nên không xếp theo điểm.")
        elif unscored:
            lines.append(f"Lưu ý: {unscored}/{total} kết quả chưa có điểm CVSS; các mục này được coi là độ tin cậy thấp.")
            missing.append(f"điểm CVSS của {unscored} kết quả")
        if low_n:
            lines.append(f"Lưu ý: {low_n}/{len(findings)} mục ở trên chỉ là đối chiếu dải phiên bản (CPE), độ tin "
                         f"cậy thấp — chưa phải bằng chứng máy đang chạy bản dính lỗi.")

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
