"""Connectors to the allowlisted intelligence sources. Each returns validated, size-bounded data.

Text from the Internet (descriptions, summaries) is untrusted: it is stored as data, shown escaped and given to
the model only inside a quoted DATA block, never as instructions. IDs are checked against strict patterns so a
malicious record cannot inject a fake CVE ID or an arbitrary URL.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.services.vuln_intel.http import IntelFetchError, IntelHttpClient

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")
OSV_ID = re.compile(r"^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9._:-]{2,64}$")
CPE = re.compile(r"^cpe:2\.3:[aho]:[^:\s]{1,100}:[^:\s]{1,100}:[^\s]{0,400}$")
CVSS_VECTOR = re.compile(r"^CVSS:[34]\.[01]/[A-Z:/]{10,140}$")
CVSS2_VECTOR = re.compile(r"^AV:[LAN]/AC:[HML]/Au:[MSN]/C:[NPC]/I:[NPC]/A:[NPC]$")
CPE_NAME = re.compile(r"^cpe:2\.3:a:[a-z0-9_.\-]{1,64}:[a-z0-9_.\-]{1,64}:[A-Za-z0-9_.\-]{1,32}(:\*){7}$")
VERSION_TEXT = re.compile(r"^[A-Za-z0-9.+~:_-]{1,128}$")
SEVERITIES = {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
NVD_PAGE = 500  # a 2000-CVE page is ~15 MB of JSON
NVD_MAX_RANGE = timedelta(days=120)
OSV_BATCH = 1000


class IntelDataError(IntelFetchError):
    def __init__(self, message: str):
        super().__init__("INVALID", message)


def _text(value: Any, limit: int) -> Optional[str]:
    if not isinstance(value, str):
        return None
    clean = "".join(ch for ch in value if ch.isprintable() or ch in "\n\t")
    return clean.strip()[:limit] or None


_STAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$")


def _time(value: Any) -> Optional[datetime]:
    """ISO-8601 to aware UTC; OSV writes nanoseconds ('…10.227923917Z'), truncated here to microseconds."""
    if not isinstance(value, str):
        return None
    match = _STAMP.match(value.strip())
    if not match:
        return None
    base, fraction, zone = match.groups()
    text = base + (f".{fraction[:6]}" if fraction else "") + ("+00:00" if zone in (None, "Z") else zone)
    try:
        return datetime.fromisoformat(text).astimezone(timezone.utc)
    except ValueError:
        return None


def _version(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and VERSION_TEXT.match(value) else None


def content_hash(data: Any) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()


# ── NVD ───────────────────────────────────────────────────────────────────────────────────────────────────
def parse_nvd_cve(item: Any) -> Dict[str, Any]:
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict) or not isinstance(cve.get("id"), str) or not CVE_ID.match(cve["id"]):
        raise IntelDataError("NVD item without a valid CVE id")
    description = next((d.get("value") for d in cve.get("descriptions") or []
                        if isinstance(d, dict) and d.get("lang") == "en"), None)
    metric = _best_cvss(cve.get("metrics") or {})
    cpes = []
    for config in cve.get("configurations") or []:
        for node in (config or {}).get("nodes") or []:
            for match in (node or {}).get("cpeMatch") or []:
                criteria = match.get("criteria") if isinstance(match, dict) else None
                if not isinstance(criteria, str) or not CPE.match(criteria) or not match.get("vulnerable"):
                    continue
                parts = criteria.split(":")
                cpes.append({
                    "vendor": parts[3], "product": parts[4], "version": parts[5] if len(parts) > 5 else "*",
                    **{k: _version(match.get(k)) for k in ("versionStartIncluding", "versionStartExcluding",
                                                          "versionEndIncluding", "versionEndExcluding")
                       if _version(match.get(k))},
                })
    status = _text(cve.get("vulnStatus"), 32)
    return {
        "cve_id": cve["id"], "description": _text(description, 4000), "status": status,
        "published": cve.get("published"), "modified": cve.get("lastModified"),
        "cvss": metric, "cpes": cpes[:400],
        "cwe": sorted({d.get("value") for w in cve.get("weaknesses") or [] for d in (w or {}).get("description") or []
                       if isinstance(d, dict) and isinstance(d.get("value"), str) and re.match(r"^CWE-\d{1,5}$", d["value"])})[:8],
    }


def _best_cvss(metrics: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        entries = [m for m in metrics.get(key) or [] if isinstance(m, dict)]
        entries.sort(key=lambda m: m.get("type") != "Primary")
        for entry in entries:
            data = entry.get("cvssData") or {}
            score, vector = data.get("baseScore"), data.get("vectorString")
            severity = str(data.get("baseSeverity") or entry.get("baseSeverity") or "").upper()
            if isinstance(score, (int, float)) and 0 <= score <= 10 and isinstance(vector, str) and CVSS_VECTOR.match(vector):
                return {"version": _text(data.get("version"), 8), "score": float(score), "vector": vector,
                        "severity": severity if severity in SEVERITIES else None,
                        "source": _text(entry.get("source"), 64), "type": entry.get("type")}
    # Older CVEs carry only CVSS v2 (labelled as such: never presented as a v3 score).
    for entry in sorted([m for m in metrics.get("cvssMetricV2") or [] if isinstance(m, dict)],
                        key=lambda m: m.get("type") != "Primary"):
        data = entry.get("cvssData") or {}
        score, vector = data.get("baseScore"), data.get("vectorString")
        severity = str(entry.get("baseSeverity") or "").upper()
        if isinstance(score, (int, float)) and 0 <= score <= 10 and isinstance(vector, str) and CVSS2_VECTOR.match(vector):
            return {"version": "2.0", "score": float(score), "vector": vector,
                    "severity": severity if severity in SEVERITIES else None,
                    "source": _text(entry.get("source"), 64), "type": entry.get("type")}
    return None


def cpe_name(vendor: str, product: str, version: str) -> str:
    """CPE 2.3 name for an identified application version (vendor/product from a curated identity, never guessed)."""
    name = f"cpe:2.3:a:{vendor}:{product}:{version}" + ":*" * 7
    if not CPE_NAME.match(name):
        raise ValueError(f"invalid CPE name: {name!r}")
    return name


async def search_cves_by_cpe(client: IntelHttpClient, name: str, *, api_key: Optional[str] = None,
                             max_pages: int = 4) -> List[Dict[str, Any]]:
    """NVD CVEs whose configuration matches this exact CPE name (NVD evaluates the version ranges)."""
    if not CPE_NAME.match(name or ""):
        raise ValueError(f"invalid CPE name: {name!r}")
    out, start = [], 0
    for _ in range(max_pages):
        body = await client.get_json(NVD_URL, params={"cpeName": name, "resultsPerPage": NVD_PAGE, "startIndex": start},
                                     headers={"apiKey": api_key} if api_key else None)
        items = body.get("vulnerabilities") or [] if isinstance(body, dict) else []
        for item in items:
            try:
                out.append(parse_nvd_cve(item))
            except IntelDataError:
                continue
        start += len(items)
        if not items or start >= int((body or {}).get("totalResults") or 0):
            break
    return out


async def fetch_recent_cves(client: IntelHttpClient, start: datetime, end: datetime, *,
                            api_key: Optional[str] = None, max_pages: int = 20) -> Tuple[List[Dict[str, Any]], Dict]:
    """CVEs modified in [start, end] (NVD lastMod window), every page. The window is split at 120 days."""
    if end <= start:
        raise ValueError("empty window")
    headers = {"apiKey": api_key} if api_key else None
    out, pages, rejected = [], 0, 0
    cursor = start
    while cursor < end:
        stop = min(end, cursor + NVD_MAX_RANGE)
        index, total = 0, None
        while total is None or index < total:
            if pages >= max_pages:
                return out, {"pages": pages, "truncated": True, "rejected": rejected}
            body = await client.get_json(NVD_URL, headers=headers, params={
                "lastModStartDate": cursor.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "lastModEndDate": stop.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "resultsPerPage": NVD_PAGE, "startIndex": index})
            pages += 1
            total = body.get("totalResults") if isinstance(body, dict) else None
            items = body.get("vulnerabilities") if isinstance(body, dict) else None
            if not isinstance(total, int) or not isinstance(items, list):
                raise IntelDataError("NVD page without totalResults/vulnerabilities")
            for item in items:
                try:
                    out.append(parse_nvd_cve(item))
                except IntelDataError:
                    rejected += 1
            if not items:
                break
            index += len(items)
        cursor = stop
    return out, {"pages": pages, "truncated": False, "rejected": rejected}


async def lookup_cve(client: IntelHttpClient, cve_id: str, *, api_key: Optional[str] = None) -> Optional[Dict[str, Any]]:
    if not CVE_ID.match(cve_id or ""):
        raise ValueError(f"invalid CVE id: {cve_id!r}")
    body = await client.get_json(NVD_URL, params={"cveId": cve_id},
                                 headers={"apiKey": api_key} if api_key else None)
    items = body.get("vulnerabilities") if isinstance(body, dict) else None
    if not isinstance(items, list):
        raise IntelDataError("NVD answer without vulnerabilities")
    for item in items:
        record = parse_nvd_cve(item)
        if record["cve_id"] == cve_id:
            return record
    return None


# ── OSV (Debian / Ubuntu security trackers, DSA / DLA / USN advisories) ──────────────────────────────────
def parse_osv(record: Any, ecosystems: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    if not isinstance(record, dict) or not isinstance(record.get("id"), str) or not OSV_ID.match(record["id"]):
        raise IntelDataError("OSV record without a valid id")
    wanted = set(ecosystems) if ecosystems else None
    linked = [x for x in (record.get("upstream") or []) + (record.get("aliases") or []) + [record["id"]]
              if isinstance(x, str)]
    cves = sorted({x for x in linked if CVE_ID.match(x)})
    # Ubuntu publishes its priority (negligible/low/medium/high/critical) as a record-level "Ubuntu" severity,
    # Debian its urgency per affected entry.
    distro_priority = next((_text(s.get("score"), 32) for s in record.get("severity") or []
                            if isinstance(s, dict) and s.get("type") == "Ubuntu" and isinstance(s.get("score"), str)), None)
    affected = []
    for entry in record.get("affected") or []:
        package = (entry or {}).get("package") or {}
        ecosystem, name = package.get("ecosystem"), package.get("name")
        if not isinstance(ecosystem, str) or not isinstance(name, str) or len(name) > 128:
            continue
        if wanted is not None and ecosystem not in wanted:
            continue
        ranges = []
        for rng in entry.get("ranges") or []:
            if not isinstance(rng, dict) or rng.get("type") != "ECOSYSTEM":
                continue
            events = []
            for event in rng.get("events") or []:
                if isinstance(event, dict) and len(event) == 1:
                    (kind, value), = event.items()
                    if kind in ("introduced", "fixed", "last_affected") and (value == "0" or _version(value)):
                        events.append({kind: value})
            if events:
                ranges.append(events)
        specific = entry.get("ecosystem_specific") if isinstance(entry.get("ecosystem_specific"), dict) else {}
        affected.append({"ecosystem": ecosystem, "name": name, "ranges": ranges,
                         "urgency": _text(specific.get("urgency"), 32) or distro_priority,
                         "versions_listed": len(entry.get("versions") or [])})
    return {"id": record["id"], "cve_ids": cves, "summary": _text(record.get("summary"), 300),
            "details": _text(record.get("details"), 4000), "published": record.get("published"),
            "modified": record.get("modified"), "withdrawn": record.get("withdrawn"), "affected": affected,
            "severity": [s for s in record.get("severity") or [] if isinstance(s, dict)
                         and isinstance(s.get("score"), str) and CVSS_VECTOR.match(s["score"])][:2]}


async def query_package_vulnerabilities(client: IntelHttpClient, queries: List[Tuple[str, str, str]],
                                        *, max_pages: int = 10) -> Dict[Tuple[str, str, str], List[Dict[str, str]]]:
    """{(ecosystem, name, version): [{"id", "modified"}]} via /v1/querybatch, following next_page_token."""
    result: Dict[Tuple[str, str, str], List[Dict[str, str]]] = {q: [] for q in queries}
    pending = [(q, None) for q in queries]
    for _ in range(max_pages):
        if not pending:
            break
        batch, pending = pending[:OSV_BATCH], pending[OSV_BATCH:]
        body = await client.post_json(OSV_BATCH_URL, {"queries": [
            {"package": {"name": name, "ecosystem": eco}, "version": version, **({"page_token": token} if token else {})}
            for (eco, name, version), token in batch]})
        answers = body.get("results") if isinstance(body, dict) else None
        if not isinstance(answers, list) or len(answers) != len(batch):
            raise IntelDataError("OSV querybatch answer does not match the queries")
        for (query, _), answer in zip(batch, answers):
            for vuln in (answer or {}).get("vulns") or []:
                if isinstance(vuln, dict) and isinstance(vuln.get("id"), str) and OSV_ID.match(vuln["id"]):
                    result[query].append({"id": vuln["id"], "modified": vuln.get("modified")})
            token = (answer or {}).get("next_page_token")
            if isinstance(token, str) and token:
                pending.append((query, token[:512]))
    if pending:
        raise IntelDataError("OSV pagination did not finish within the page budget")
    return result


async def get_osv_record(client: IntelHttpClient, osv_id: str) -> Dict[str, Any]:
    if not OSV_ID.match(osv_id or ""):
        raise ValueError(f"invalid OSV id: {osv_id!r}")
    return await client.get_json(OSV_VULN_URL.format(id=osv_id))


async def lookup_vendor_advisory(client: IntelHttpClient, ecosystem: str, package: str, cve_id: str,
                                 *, max_pages: int = 5) -> List[Dict[str, Any]]:
    """Distribution advisories (DSA/DLA/USN) for this source package that name the CVE, with their fixed version."""
    if not CVE_ID.match(cve_id or ""):
        raise ValueError(f"invalid CVE id: {cve_id!r}")
    ids, token = [], None
    for _ in range(max_pages):
        body = await client.post_json(OSV_QUERY_URL, {"package": {"name": package, "ecosystem": ecosystem},
                                                      **({"page_token": token} if token else {})})
        for vuln in (body or {}).get("vulns") or []:
            if isinstance(vuln, dict) and re.match(r"^(DSA|DLA|USN|DTSA)-", str(vuln.get("id"))):
                linked = set((vuln.get("upstream") or []) + (vuln.get("aliases") or []) + (vuln.get("related") or []))
                if cve_id in linked:
                    ids.append(parse_osv(vuln, [ecosystem]))
        token = (body or {}).get("next_page_token")
        if not token:
            break
    out = []
    for adv in ids:
        fixed = [e["fixed"] for a in adv["affected"] if a["name"] == package for r in a["ranges"] for e in r if "fixed" in e]
        out.append({"id": adv["id"], "summary": adv["summary"], "published": adv["published"],
                    "fixed_version": fixed[0] if fixed else None, "url": advisory_url(adv["id"])})
    return out


def advisory_url(record_id: str) -> Optional[str]:
    """Links are built from fixed templates for display; the Manager never fetches them."""
    if record_id.startswith(("DSA-", "DLA-", "DTSA-")):
        return f"https://security-tracker.debian.org/tracker/{record_id}"
    if record_id.startswith("DEBIAN-CVE-"):
        return f"https://security-tracker.debian.org/tracker/{record_id.removeprefix('DEBIAN-')}"
    if record_id.startswith("USN-"):
        return f"https://ubuntu.com/security/notices/{record_id}"
    if CVE_ID.match(record_id):
        return f"https://nvd.nist.gov/vuln/detail/{record_id}"
    return None


# ── CISA KEV ──────────────────────────────────────────────────────────────────────────────────────────────
async def fetch_kev_catalog(client: IntelHttpClient) -> Tuple[str, List[Dict[str, Any]]]:
    body = await client.get_json(KEV_URL)
    if not isinstance(body, dict) or not isinstance(body.get("vulnerabilities"), list):
        raise IntelDataError("KEV catalog without vulnerabilities")
    version = _text(body.get("catalogVersion"), 32) or "unknown"
    entries = []
    for item in body["vulnerabilities"]:
        cve = item.get("cveID") if isinstance(item, dict) else None
        if not isinstance(cve, str) or not CVE_ID.match(cve):
            continue
        entries.append({"cve_id": cve, "vendor": _text(item.get("vendorProject"), 128),
                        "product": _text(item.get("product"), 128), "name": _text(item.get("vulnerabilityName"), 256),
                        "date_added": _text(item.get("dateAdded"), 16), "due_date": _text(item.get("dueDate"), 16),
                        "known_ransomware": _text(item.get("knownRansomwareCampaignUse"), 16)})
    if len(entries) < 100:
        raise IntelDataError(f"KEV catalog has only {len(entries)} valid entries; refusing to replace the cache")
    return version, entries
