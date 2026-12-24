"""Câu hỏi về MÔI TRƯỜNG của quản trị viên (nhóm b của PHẦN 1) — trả lời bằng MÃ từ dữ liệu nội bộ của Manager.

"Máy nào nguy cơ cao nhất", "lỗ hổng nào cần vá gấp", "có sự cố nghiêm trọng nào không", "hệ thống có an toàn
không": các câu này KHÔNG tra CVE theo từ khoá. Dữ liệu (tên máy, sự cố, gói phần mềm) là dữ liệu nội bộ nên
không có gì ở đây được đưa cho mô hình — câu trả lời được dựng sẵn và phát thẳng cho người dùng.
Mọi con số đều đếm từ cơ sở dữ liệu tại thời điểm hỏi; thiếu dữ liệu thì nói rõ là thiếu.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import case, func, or_, select

from app.models.agent import Agent
from app.models.cve_agent import KevCache
from app.models.incident import Incident
from app.models.vuln_intel import HostWeakness, VulnFinding
from app.schemas.enums import AgentStatus, IncidentSeverity, IncidentStatus
from app.services.ai.plain_language import plain_title, vn_time
from app.services.cve_agent import intent as I

NVD = "https://nvd.nist.gov/vuln/detail/{}"
_CLOSED = (IncidentStatus.RESOLVED, IncidentStatus.CLOSED, IncidentStatus.FALSE_POSITIVE)
_ONLINE_WINDOW = timedelta(minutes=15)
TOP_GROUPS = 5

_KERNEL = re.compile(r"^linux-(image|modules|headers)")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _n(value: int) -> str:
    """12329 -> '12.329' (cách viết số của tiếng Việt)."""
    return f"{int(value):,}".replace(",", ".")


def _ev(kind: str, lines: List[str], *, citations: Optional[List[str]] = None, rows: int = 1,
        suggestions: Optional[List[str]] = None, missing: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"observations": [], "citations": citations or [], "grounding": "[]", "sufficient": not missing,
            "missing": missing or [], "rows": max(1, rows), "answer": "\n".join(lines), "intent": kind,
            "suggestions": suggestions or []}


def _open_incidents():
    return Incident.status.notin_(_CLOSED)


async def _agents(db) -> List[Agent]:
    return list((await db.scalars(select(Agent).where(Agent.decommissioned_at.is_(None)))).all())


def _is_online(agent: Agent, now: datetime) -> bool:
    seen = agent.last_seen
    if seen is None or agent.status in (AgentStatus.DEAD, AgentStatus.INACTIVE):
        return False
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=timezone.utc)
    return now - seen <= _ONLINE_WINDOW


async def _incident_stats(db) -> Dict[str, Dict[str, Any]]:
    """Theo từng máy: số sự cố đang mở, theo mức độ, điểm rủi ro cao nhất."""
    def _count(sev):
        return func.sum(case((Incident.severity == sev, 1), else_=0))
    rows = (await db.execute(
        select(Incident.agent_id, func.count(), _count(IncidentSeverity.CRITICAL), _count(IncidentSeverity.HIGH),
               _count(IncidentSeverity.MEDIUM), func.max(Incident.risk_score))
        .where(_open_incidents(), Incident.agent_id.is_not(None)).group_by(Incident.agent_id))).all()
    return {aid: {"open": int(n or 0), "critical": int(c or 0), "high": int(h or 0), "medium": int(m or 0),
                  "max_score": float(s or 0.0)} for aid, n, c, h, m, s in rows}


async def _top_incident(db, agent_id: Optional[str] = None) -> Optional[Incident]:
    stmt = select(Incident).where(_open_incidents())
    if agent_id:
        stmt = stmt.where(Incident.agent_id == agent_id)
    return (await db.scalars(stmt.order_by(Incident.risk_score.desc(), Incident.created_at.desc()).limit(1))).first()


def _incident_line(inc: Incident, *, with_host: bool = True) -> str:
    host = f" — máy {inc.agent_id}" if with_host and inc.agent_id else ""
    return (f"{plain_title(inc.title)}{host}, điểm rủi ro {float(inc.risk_score or 0):.0f}/100, "
            f"lúc {vn_time(inc.created_at)} (mã {inc.id})")


def _severity_breakdown(stat: Dict[str, Any]) -> str:
    parts = [f"{stat[k]} {label}" for k, label in (("critical", "nghiêm trọng"), ("high", "cao"),
                                                   ("medium", "trung bình")) if stat.get(k)]
    return ", ".join(parts) if parts else "không có sự cố mức cao"


async def _kev_cves_on_hosts(db) -> Dict[str, set]:
    """agent_id -> tập mã CVE của máy thuộc danh mục CISA KEV. Đối chiếu bằng cờ của kết quả quét HOẶC bảng KEV
    mà trợ lý đã tải (kev_cache) — bảng KEV của bộ quét có thể rỗng khi lần tải từ CISA thất bại."""
    kev_ids = select(KevCache.cve_id)
    rows = (await db.execute(
        select(VulnFinding.agent_id, VulnFinding.cve_id).where(
            VulnFinding.resolved_at.is_(None), or_(VulnFinding.kev.is_(True), VulnFinding.cve_id.in_(kev_ids)))
        .distinct())).all()
    out: Dict[str, set] = {}
    for aid, cve in rows:
        out.setdefault(aid, set()).add(cve)
    return out


async def default_host(db) -> Optional[str]:
    """Tên một máy đang giám sát để đưa vào câu gợi ý: máy có nhiều sự cố đang mở nhất, else máy bất kỳ."""
    stats = await _incident_stats(db)
    if stats:
        return max(stats.items(), key=lambda kv: (kv[1]["max_score"], kv[1]["open"]))[0]
    agents = await _agents(db)
    return agents[0].id if agents else None


# --- (b) máy nào nguy cơ cao nhất -----------------------------------------------------------------------------
async def risk_ranking(db) -> Dict[str, Any]:
    now = _now()
    agents = await _agents(db)
    if not agents:
        return _ev(I.ENV_RISK_RANKING, ["Chưa có máy trạm nào được giám sát nên chưa xếp hạng được."],
                   missing=["máy trạm"])
    stats = await _incident_stats(db)
    kev = await _kev_cves_on_hosts(db)
    ranked = sorted(agents, key=lambda a: (-(stats.get(a.id, {}).get("max_score", 0.0)),
                                           -(stats.get(a.id, {}).get("critical", 0)),
                                           -(stats.get(a.id, {}).get("open", 0)), -len(kev.get(a.id, ())), a.id))
    top = ranked[0]
    top_stat = stats.get(top.id)
    lines: List[str] = []
    if not top_stat:
        lines.append("Hiện không máy nào có sự cố đang mở, nên chưa có máy nào nổi lên là nguy cơ cao nhất.")
        if kev:
            host, cves = max(kev.items(), key=lambda kv: len(kv[1]))
            lines.append(f"Về lỗ hổng: máy {host} có {len(cves)} lỗ hổng thuộc danh mục đang bị khai thác ngoài "
                         f"thực tế (CISA KEV) — nên xem trước.")
    else:
        lines.append(f"Máy đang có nguy cơ cao nhất: {top.id}.")
        lines.append(f"• {_n(top_stat['open'])} sự cố đang mở ({_severity_breakdown(top_stat)}); điểm rủi ro cao "
                     f"nhất {top_stat['max_score']:.0f}/100.")
        worst = await _top_incident(db, top.id)
        if worst is not None:
            lines.append(f"• Sự cố nặng nhất: {_incident_line(worst, with_host=False)}.")
        if kev.get(top.id):
            lines.append(f"• {len(kev[top.id])} lỗ hổng trên máy này thuộc danh mục đang bị khai thác ngoài thực "
                         f"tế (CISA KEV).")
        if not _is_online(top, now):
            lines.append(f"• Lưu ý: máy này hiện không gửi dữ liệu về (lần cuối {vn_time(top.last_seen)}).")
    others = []
    for a in ranked[1:6]:
        st = stats.get(a.id)
        state = "" if _is_online(a, now) else ", đang mất kết nối"
        if st:
            others.append(f"• {a.id}: {_n(st['open'])} sự cố đang mở, điểm cao nhất {st['max_score']:.0f}/100{state}")
        else:
            others.append(f"• {a.id}: không có sự cố đang mở{state}")
    if others:
        lines += ["", "Các máy còn lại:"] + others
    lines += ["", "Nên làm trước: mở trang Sự cố và xem sự cố nặng nhất của máy đứng đầu; hỏi tôi “Lỗ hổng nào cần "
                  "vá gấp?” để biết nên vá gì trước.",
              f"(Xếp theo điểm rủi ro cao nhất rồi tới số sự cố đang mở của từng máy; số liệu của hệ thống lúc "
              f"{vn_time(now, with_date=False)}.)"]
    return _ev(I.ENV_RISK_RANKING, lines, rows=len(agents),
               suggestions=["Lỗ hổng nào cần vá gấp?", f"Máy {top.id} có lỗ hổng gì?", "Có sự cố nghiêm trọng nào không?"])


# --- (b) lỗ hổng nào cần vá gấp -------------------------------------------------------------------------------
def _version_key(version: str) -> Tuple:
    return tuple(int(p) if p.isdigit() else p for p in re.findall(r"\d+|[a-zA-Z]+", version or ""))


def _package_label(package: str) -> str:
    names = [p.strip() for p in (package or "").split(",") if p.strip()]
    if not names:
        return "gói không rõ tên"
    label = "nhân Linux (" + names[0] + ")" if _KERNEL.match(names[0]) else names[0]
    return label + (f" và {len(names) - 1} gói đi kèm" if len(names) > 1 else "")


_EXPOSURE_VI = {"LISTENING": "dịch vụ này đang mở cổng mạng", "RUNNING": "phần mềm này đang chạy trên máy"}
_EXPOSURE_RANK = {"LISTENING": 0, "RUNNING": 1}


def _group_action(group: Dict[str, Any]) -> str:
    fixable, esm, nofix = group["fix"], group["esm"], group["nofix"]
    parts = []
    if fixable:
        target = max((f.fixed_version for f in fixable if f.fixed_version), key=_version_key, default=None)
        to = f" lên bản {target} trở lên" if target else ""
        parts.append(f"{len(fixable)} lỗ đã có bản vá → cập nhật gói{to}")
    if esm:
        parts.append(f"{len(esm)} lỗ chỉ có bản vá trong gói hỗ trợ mở rộng (ESM) → bật ESM hoặc nâng cấp hệ điều hành")
    if nofix:
        ids = ", ".join(sorted({f.cve_id for f in nofix})[:3])
        parts.append(f"{len(nofix)} lỗ chưa có bản vá ({ids}) → hạn chế truy cập tới dịch vụ và theo dõi sát")
    return "; ".join(parts)


async def patch_priority(db, agent_id: Optional[str] = None) -> Dict[str, Any]:
    """Danh sách NGẮN nên xử lý trước. Thứ tự: thuộc CISA KEV > đã xác nhận bị ảnh hưởng > chưa có bản vá.
    Không xếp theo CVSS vì phần lớn kết quả quét chưa có điểm."""
    now = _now()
    base = [VulnFinding.resolved_at.is_(None),
            VulnFinding.classification.in_(("CONFIRMED_AFFECTED", "LIKELY_AFFECTED"))]
    if agent_id:
        base.append(VulnFinding.agent_id == agent_id)
    total = await db.scalar(select(func.count()).select_from(VulnFinding).where(*base)) or 0
    hosts = await db.scalar(select(func.count(func.distinct(VulnFinding.agent_id))).where(*base)) or 0
    if not total:
        where = f" của máy {agent_id}" if agent_id else ""
        return _ev(I.ENV_PATCH_PRIORITY,
                   [f"Chưa có kết quả quét lỗ hổng nào{where} trong hệ thống, nên chưa thể nói cần vá gì trước.",
                    "Hãy mở trang “Lỗ hổng & CVE”, chọn máy và bấm quét (hoặc kiểm tra máy trạm còn kết nối không)."],
                   missing=["kết quả quét lỗ hổng"], suggestions=I.suggestions(await default_host(db)))
    kev_ids = select(KevCache.cve_id)
    kev_catalog = await db.scalar(select(func.count()).select_from(KevCache)) or 0
    in_kev = or_(VulnFinding.kev.is_(True), VulnFinding.cve_id.in_(kev_ids))
    picked = list((await db.scalars(select(VulnFinding).where(*base, in_kev).limit(400))).all())
    basis = "kev"
    if not picked:
        # Không có mục KEV nào: lấy các lỗ ĐÃ XÁC NHẬN mà phần mềm đang chạy / đang mở cổng trên máy.
        basis = "confirmed"
        picked = list((await db.scalars(
            select(VulnFinding).where(*base, VulnFinding.classification == "CONFIRMED_AFFECTED",
                                      VulnFinding.exposure.in_(("LISTENING", "RUNNING")))
            .order_by(VulnFinding.priority.desc()).limit(400))).all())
    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for f in picked:
        g = groups.setdefault((f.agent_id, f.package), {"agent": f.agent_id, "package": f.package,
                                                         "version": f.installed_version, "items": [], "fix": [],
                                                         "esm": [], "nofix": []})
        g["items"].append(f)
        bucket = {"FIX_AVAILABLE": "fix", "FIX_ESM_ONLY": "esm"}.get(f.patch_status or "", "nofix")
        g[bucket].append(f)
    ordered = sorted(groups.values(), key=lambda g: (
        0 if any(f.classification == "CONFIRMED_AFFECTED" for f in g["items"]) else 1,   # đã xác nhận trước
        0 if g["nofix"] else 1,                                                          # rồi tới chưa có bản vá
        min(_EXPOSURE_RANK.get(f.exposure or "", 2) for f in g["items"]),
        -len(g["items"]), g["package"]))
    lines: List[str] = []
    citations: List[str] = []
    if basis == "kev":
        lines.append("Nên xử lý trước các lỗ hổng thuộc danh mục ĐANG BỊ KHAI THÁC ngoài thực tế (CISA KEV), theo thứ tự:")
    elif ordered:
        lines.append("Không có lỗ hổng nào của các máy nằm trong danh mục đang bị khai thác (CISA KEV). Nên xử lý "
                     "trước các lỗ đã xác nhận máy bị ảnh hưởng mà phần mềm đang chạy:")
    else:
        lines.append("Chưa tìm ra mục nào nổi bật để ưu tiên: không có lỗ hổng nào thuộc danh mục đang bị khai thác "
                     "(CISA KEV) và không có lỗ đã xác nhận nào trên phần mềm đang chạy.")
    for idx, g in enumerate(ordered[:TOP_GROUPS], 1):
        confirmed = any(f.classification == "CONFIRMED_AFFECTED" for f in g["items"])
        exposure = min((f.exposure or "" for f in g["items"]), key=lambda e: _EXPOSURE_RANK.get(e, 2))
        cves = sorted({f.cve_id for f in g["items"]})
        citations += [NVD.format(c) for c in cves[:3]]
        facts = [f"{len(cves)} lỗ hổng" + (" đang bị khai thác ngoài thực tế" if basis == "kev" else ""),
                 "đã xác nhận máy bị ảnh hưởng" if confirmed else "mới khớp theo phiên bản, cần kiểm tra lại"]
        if exposure in _EXPOSURE_VI:
            facts.append(_EXPOSURE_VI[exposure])
        lines.append(f"{idx}. Máy {g['agent']} — {_package_label(g['package'])}, bản {g['version']}: "
                     + ", ".join(facts) + ".")
        lines.append(f"   Việc cần làm: {_group_action(g)}.")
        lines.append(f"   Ví dụ: {', '.join(cves[:3])}" + (f" và {len(cves) - 3} mã khác." if len(cves) > 3 else "."))
    if len(ordered) > TOP_GROUPS:
        lines.append(f"(Còn {len(ordered) - TOP_GROUPS} gói khác cùng nhóm ưu tiên; xem đầy đủ ở trang “Lỗ hổng & CVE”.)")
    weak = list((await db.scalars(
        select(HostWeakness).where(HostWeakness.resolved_at.is_(None), HostWeakness.severity.in_(("CRITICAL", "HIGH")),
                                   *([HostWeakness.agent_id == agent_id] if agent_id else []))
        .order_by(HostWeakness.severity).limit(2))).all())
    if weak:
        lines += ["", "Điểm yếu cấu hình đáng chú ý trên máy:"] + [f"• {w.title} (máy {w.agent_id})" for w in weak]
    kev_total = len({f.cve_id for f in picked}) if basis == "kev" else 0
    lines += ["", "Cách xếp: thuộc danh mục CISA KEV → đã xác nhận máy bị ảnh hưởng → chưa có bản vá. Không xếp theo "
                  "điểm CVSS vì phần lớn kết quả quét chưa có điểm.",
              f"Tổng cộng {_n(total)} kết quả quét trên {hosts} máy" + (f", trong đó {kev_total} lỗ hổng thuộc KEV" if kev_total else "")
              + (f" (đối chiếu với {_n(kev_catalog)} mục KEV đã tải)." if kev_catalog else
                 ". Danh mục CISA KEV chưa tải được nên chưa đối chiếu được với KEV."),
              "Đây là đối chiếu phiên bản gói phần mềm, chưa phải bằng chứng máy đã bị khai thác."]
    missing = [] if kev_catalog else ["danh mục CISA KEV"]
    host = ordered[0]["agent"] if ordered else await default_host(db)
    return _ev(I.ENV_PATCH_PRIORITY, lines, citations=list(dict.fromkeys(citations)), rows=len(picked) or 1,
               missing=missing, suggestions=[f"Máy {host} có lỗ hổng gì?" if host else "Máy nào đang nguy cơ cao nhất?",
                                             "Máy nào đang nguy cơ cao nhất?", "Có sự cố nghiêm trọng nào không?"])


# --- (b) có sự cố nghiêm trọng nào không ----------------------------------------------------------------------
async def _open_counts(db) -> Dict[str, int]:
    rows = (await db.execute(select(Incident.severity, func.count()).where(_open_incidents())
                             .group_by(Incident.severity))).all()
    out = {str(getattr(sev, "value", sev)).lower(): int(n) for sev, n in rows}
    out["total"] = sum(out.values())
    return out


async def _top_kinds(db, limit: int = 3) -> List[Tuple[Incident, int]]:
    """Các LOẠI sự cố đang mở nặng nhất (gộp sự cố trùng loại trên cùng máy), kèm số sự cố cùng loại."""
    incidents = (await db.scalars(select(Incident).where(_open_incidents())
                                  .order_by(Incident.risk_score.desc(), Incident.created_at.desc()).limit(300))).all()
    seen: Dict[Tuple[str, Optional[str]], List[Any]] = {}
    for inc in incidents:
        key = (plain_title(inc.title), inc.agent_id)
        seen.setdefault(key, [inc, 0])[1] += 1
    return [(v[0], v[1]) for v in list(seen.values())[:limit]]


async def incidents_overview(db) -> Dict[str, Any]:
    counts = await _open_counts(db)
    if not counts["total"]:
        return _ev(I.ENV_INCIDENTS, ["Hiện không có sự cố nào đang mở.",
                                     "Hệ thống vẫn tiếp tục giám sát; khi có sự cố mới sẽ có cảnh báo."],
                   suggestions=["Lỗ hổng nào cần vá gấp?", "Máy nào đang nguy cơ cao nhất?"])
    serious = counts.get("critical", 0) + counts.get("high", 0)
    head = "Có." if serious else "Không có sự cố mức cao hay nghiêm trọng."
    lines = [f"{head} Hiện có {_n(counts['total'])} sự cố đang mở: {counts.get('critical', 0)} nghiêm trọng, "
             f"{counts.get('high', 0)} cao, {counts.get('medium', 0)} trung bình.", "", "Nặng nhất hiện nay:"]
    for idx, (inc, same) in enumerate(await _top_kinds(db), 1):
        more = f"; còn {same - 1} sự cố cùng loại" if same > 1 else ""
        lines.append(f"{idx}. {_incident_line(inc)}{more}.")
    lines += ["", "Nên làm: mở trang Sự cố, chọn sự cố ở trên → thẻ “Phân tích AI” để hỏi chi tiết, thẻ “Trợ lý ứng "
                  "phó” để chặn hoặc cô lập (mọi hành động đều cần bạn duyệt)."]
    return _ev(I.ENV_INCIDENTS, lines, rows=counts["total"],
               suggestions=["Máy nào đang nguy cơ cao nhất?", "Lỗ hổng nào cần vá gấp?"])


# --- (b) hệ thống có an toàn không / có gì lạ không -----------------------------------------------------------
async def safety_overview(db, question: str = "") -> Dict[str, Any]:
    now = _now()
    counts = await _open_counts(db)
    agents = await _agents(db)
    online = [a for a in agents if _is_online(a, now)]
    kev = await _kev_cves_on_hosts(db)
    serious = counts.get("critical", 0) + counts.get("high", 0)
    if serious:
        head = "Chưa thể coi là an toàn: đang có sự cố mức cao chưa xử lý."
    elif counts["total"]:
        head = "Chưa có dấu hiệu tấn công nghiêm trọng, nhưng vẫn còn sự cố đang mở cần xem."
    else:
        head = "Hiện không có sự cố nào đang mở. Điều này chưa bảo đảm an toàn tuyệt đối — xem thêm phần lỗ hổng bên dưới."
    lines = [head, "", "Tình hình theo dữ liệu của hệ thống:"]
    if counts["total"]:
        lines.append(f"• Sự cố: {_n(counts['total'])} đang mở ({counts.get('critical', 0)} nghiêm trọng, "
                     f"{counts.get('high', 0)} cao).")
        worst = await _top_incident(db)
        if worst is not None:
            lines.append(f"• Nặng nhất: {_incident_line(worst)}.")
    else:
        lines.append("• Sự cố: không có sự cố đang mở.")
    if agents:
        offline = [a.id for a in agents if a not in online]
        lines.append(f"• Máy trạm: {len(online)}/{len(agents)} máy đang gửi dữ liệu về"
                     + (f"; mất kết nối: {', '.join(offline[:4])}." if offline else "."))
    if kev:
        host, cves = max(kev.items(), key=lambda kv: len(kv[1]))
        lines.append(f"• Lỗ hổng: máy {host} có {len(cves)} lỗ hổng thuộc danh mục đang bị khai thác ngoài thực tế "
                     f"(CISA KEV).")
    if re.search(r"virus|ma doc", I.fold(question)):
        lines.append("• Về virus: trợ lý này không quét virus. Dấu hiệu máy bị cài mã độc (tiến trình lạ, tệp lạ, kết "
                     "nối lạ) được hệ thống ghi thành sự cố ở trên.")
    lines += ["", "Bạn muốn xem tiếp phần nào?"]
    tips = ["Có sự cố nghiêm trọng nào không?", "Máy nào đang nguy cơ cao nhất?", "Lỗ hổng nào cần vá gấp?"]
    lines += [f"• {t}" for t in tips]
    return _ev(I.ENV_SAFETY, lines, rows=max(1, counts["total"]), suggestions=tips)


# --- (b) "máy này có lỗ hổng gì" nhưng không nêu máy nào ------------------------------------------------------
async def hosts_overview(db) -> Dict[str, Any]:
    agents = await _agents(db)
    counts = dict((await db.execute(
        select(VulnFinding.agent_id, func.count()).where(VulnFinding.resolved_at.is_(None))
        .group_by(VulnFinding.agent_id))).all())
    if not agents:
        return _ev(I.ENV_HOST_UNSPECIFIED, ["Chưa có máy trạm nào được giám sát."], missing=["máy trạm"])
    ranked = sorted(agents, key=lambda a: (-int(counts.get(a.id, 0)), a.id))
    lines = ["Bạn muốn hỏi về máy nào? Các máy đang được giám sát:"]
    for a in ranked[:8]:
        n = int(counts.get(a.id, 0))
        lines.append(f"• {a.id}: " + (f"{_n(n)} kết quả quét lỗ hổng" if n else "chưa có kết quả quét lỗ hổng"))
    first = ranked[0].id
    tips = [f"Máy {first} có lỗ hổng gì?", "Lỗ hổng nào cần vá gấp?", "Máy nào đang nguy cơ cao nhất?"]
    lines += ["", "Hãy hỏi kèm tên máy, ví dụ:"] + [f"• {t}" for t in tips[:1]]
    return _ev(I.ENV_HOST_UNSPECIFIED, lines, rows=len(agents), suggestions=tips)


# --- hỏi về MỘT sự cố / nhờ hành động: chỉ đường, không bỏ lửng ----------------------------------------------
async def incident_redirect(db, *, action_request: bool = False) -> Dict[str, Any]:
    if action_request:
        lines = ["Tôi là trợ lý tra cứu lỗ hổng, chỉ đọc dữ liệu — tôi không chặn, cô lập hay thay đổi gì trên hệ thống."]
    else:
        lines = ["Câu này hỏi về một sự cố cụ thể. Tôi là trợ lý tra cứu lỗ hổng (CVE) nên không đọc chi tiết từng sự cố."]
    worst = await _top_incident(db)
    counts = await _open_counts(db)
    if worst is not None:
        lines += ["", f"Sự cố nặng nhất đang mở ({_n(counts['total'])} sự cố tất cả): {_incident_line(worst)}."]
        if action_request:
            lines += ["Để chặn: mở trang Sự cố → chọn sự cố đó → thẻ “Trợ lý ứng phó” → bấm chặn IP rồi xác nhận. "
                      "Trên Telegram: bấm nút “Chặn IP” dưới thẻ cảnh báo rồi bấm “Xác nhận”."]
        else:
            lines += ["Để hỏi về sự cố: mở trang Sự cố → chọn sự cố đó → thẻ “Phân tích AI” (ở đó có ô hỏi đáp và phần "
                      "“nên làm gì”)."]
    else:
        lines += ["", "Hiện không có sự cố nào đang mở."]
    tips = ["Có sự cố nghiêm trọng nào không?", "Máy nào đang nguy cơ cao nhất?", "Lỗ hổng nào cần vá gấp?"]
    lines += ["", "Ở đây tôi có thể giúp:"] + [f"• {t}" for t in tips]
    return _ev(I.INCIDENT_SCOPE, lines, suggestions=tips)


async def answer(db, intent: I.Intent, question: str) -> Optional[Dict[str, Any]]:
    """Trả lời một ý thuộc nhóm (b) / chỉ đường. None nếu ý không thuộc module này."""
    if intent.kind == I.ENV_RISK_RANKING:
        return await risk_ranking(db)
    if intent.kind == I.ENV_PATCH_PRIORITY:
        return await patch_priority(db)
    if intent.kind == I.ENV_INCIDENTS:
        return await incidents_overview(db)
    if intent.kind == I.ENV_SAFETY:
        return await safety_overview(db, question)
    if intent.kind == I.ENV_HOST_UNSPECIFIED:
        return await hosts_overview(db)
    if intent.kind == I.INCIDENT_SCOPE:
        return await incident_redirect(db, action_request=intent.action_request)
    return None
