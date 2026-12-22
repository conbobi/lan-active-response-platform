"""PHẦN 9: optional CVE enrichment for an incident the analyst is investigating.

Pure local reads from cve_cache / kev_cache / committed CVE-agent rules — no cloud call at all, so no internal
data (IP, process, account) ever leaves the box. Every link is attached by code from the stored source_url; the
model is not involved and invents nothing. Flag-gated and standalone: the old triage flow is untouched.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from fastapi import HTTPException
from sqlalchemy import or_, select

from app.models.cve_agent import CveAgentRule, CveCache, KevCache
from app.models.incident import Incident

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_STOP = {"agent", "score", "activity", "detection", "incident", "network", "service",
         "automated", "suspicious", "high", "risk", "threat", "spike", "from", "with", "that"}


def _keywords(incident: Incident) -> Dict[str, List[str]]:
    blob = " ".join(str(x) for x in (incident.title, incident.description,
                                     json.dumps(incident.detection_evidence or {}, ensure_ascii=False)))
    cve_ids = sorted({m.upper() for m in _CVE_RE.findall(blob)})
    tokens = sorted({w.lower() for w in re.findall(r"[A-Za-z][A-Za-z0-9.+-]{3,}", incident.title or "")
                     if w.lower() not in _STOP}, key=len, reverse=True)[:4]
    return {"cve_ids": cve_ids, "tokens": tokens}


async def related_cves_for_incident(db, incident_id: str) -> Dict[str, Any]:
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "Không tìm thấy sự cố")

    kw = _keywords(incident)
    cve_rows: List[CveCache] = []
    grounding = "none"
    if kw["cve_ids"]:                                   # strongest: an explicit CVE id in the evidence
        cve_rows = list(await db.scalars(select(CveCache).where(CveCache.cve_id.in_(kw["cve_ids"]))))
        grounding = "cve_id"
    if not cve_rows and kw["tokens"]:                   # fallback: keyword match on the cached descriptions
        clauses = [CveCache.description.ilike(f"%{t}%") for t in kw["tokens"]]
        cve_rows = list(await db.scalars(
            select(CveCache).where(or_(*clauses)).order_by(CveCache.modified_at.desc()).limit(8)))
        grounding = "keyword" if cve_rows else "none"

    matched_ids = {c.cve_id for c in cve_rows} | set(kw["cve_ids"])
    kev_rows: List[KevCache] = []
    if matched_ids:
        kev_rows = list(await db.scalars(select(KevCache).where(KevCache.cve_id.in_(matched_ids))))

    # Committed CVE-agent rules whose source links reference one of the matched CVEs (evidence rule link).
    related_rules: List[Dict[str, Any]] = []
    if matched_ids:
        for r in await db.scalars(select(CveAgentRule)):
            if any(any(cid in (link or "") for cid in matched_ids) for link in (r.source_links or [])):
                related_rules.append({"commit_id": r.id, "rule_name": r.rule_name, "mode": r.mode,
                                      "source_links": r.source_links})

    return {
        "incident_id": incident_id,
        "keywords": kw,
        "grounding": grounding,                         # cve_id | keyword | none — how the match was made
        "related_cves": [{"cve_id": c.cve_id, "severity": c.cvss_severity, "cvss": c.cvss_score,
                          "summary": (c.description or "")[:280], "source_url": c.source_url}
                         for c in cve_rows],
        "kev": [{"cve_id": k.cve_id, "vendor": k.vendor, "product": k.product,
                 "source_url": k.source_url} for k in kev_rows],
        "related_rules": related_rules,
        "note": ("Dữ liệu CVE công khai, đối chiếu từ cache nội bộ (không gọi API đám mây). "
                 "Link do hệ thống đính kèm. Phần này là tham chiếu bổ sung, không thay đổi điểm hay kết luận triage."),
    }
