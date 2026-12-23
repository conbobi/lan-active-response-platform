"""Read-only tools for the CVE lookup agent.

Design rules (enforced here, not left to the model):
  * Every tool is READ-ONLY. There is deliberately no tool that enables a rule, blocks an IP or isolates a host.
  * The backend caps every parameter (``limit`` never exceeds MAX_LIMIT) whatever the model asks for.
  * Source links are attached BY CODE from the stored ``source_url`` / a fixed template. The model may cite only
    links that came back from a tool; it must never invent a URL.
  * ``fetch_advisory`` reads only an allowlist of hosts over HTTPS; everything fetched is data, never an instruction.
"""
from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, or_, select

from app.core.config import settings
from app.models.cve_agent import CveCache, KevCache
from app.services.vuln_intel import connectors as c
from app.services.vuln_intel.http import IntelFetchError, IntelHttpClient

logger = logging.getLogger("larp.cve_agent.tools")

MAX_LIMIT = 20
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
STALE_AFTER = timedelta(hours=6)              # DB older than this triggers a bounded top-up
ADVISORY_MAX_BYTES = 2_000_000
SIGMA_DIR = Path(__file__).resolve().parents[3] / "knowledge" / "sigma_reference"


def _cap(limit: Any, default: int = 10) -> int:
    try:
        n = int(limit)
    except (TypeError, ValueError):
        return default
    return max(1, min(MAX_LIMIT, n))


def _since(value: Any) -> Optional[datetime]:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip().replace("Z", "+00:00")
    for parse in (datetime.fromisoformat, lambda s: datetime.strptime(s, "%Y-%m-%d")):
        try:
            dt = parse(text)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def advisory_hosts() -> set:
    """nvd.nist.gov + cisa.gov always; extra hosts from AI_CVE_ADVISORY_EXTRA_HOSTS (comma separated)."""
    hosts = {"nvd.nist.gov", "www.cisa.gov", "cisa.gov"}
    for extra in settings.AI_CVE_ADVISORY_EXTRA_HOSTS.split(","):
        extra = extra.strip().lower().rstrip(".")
        if extra:
            hosts.add(extra)
    return hosts


def _cve_out(row: CveCache) -> Dict[str, Any]:
    return {"cve_id": row.cve_id, "description": row.description, "cvss_score": row.cvss_score,
            "severity": row.cvss_severity, "cvss_version": row.cvss_version, "published": _iso(row.published_at),
            "modified": _iso(row.modified_at), "source_url": row.source_url}


def _kev_out(row: KevCache) -> Dict[str, Any]:
    return {"cve_id": row.cve_id, "vendor": row.vendor, "product": row.product, "name": row.name,
            "description": row.description, "required_action": row.required_action,
            "known_ransomware": row.known_ransomware, "date_added": _iso(row.date_added),
            "due_date": _iso(row.due_date), "source_url": row.source_url}


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


async def _topup_nvd(db, keyword: Optional[str], client_factory: Optional[Callable]) -> bool:
    """Best-effort bounded fetch when the cache is empty or stale. Never raises into the tool."""
    from app.services.cve_agent import sync
    try:
        factory = client_factory or IntelHttpClient
        async with factory() as client:
            await sync.sync_nvd(db, client, max_pages=3, api_key=os.getenv("NVD_API_KEY") or None)
        return True
    except Exception as exc:  # noqa: BLE001 - a failed top-up still lets the tool answer from cache
        logger.warning("CVE agent top-up skipped: %s", type(exc).__name__)
        return False


async def search_cve(db, *, keyword: Optional[str] = None, severity: Optional[str] = None,
                     since: Any = None, limit: Any = 10, client_factory: Optional[Callable] = None,
                     all_of: Optional[List[List[str]]] = None) -> Dict[str, Any]:
    """CVEs from the cache by keyword / severity / modified-since. Tops up from NVD when empty or stale.

    ``all_of`` is a list of synonym groups: a CVE must name at least one word of EVERY group.
    """
    limit = _cap(limit)
    sev = severity.upper() if isinstance(severity, str) and severity.upper() in SEVERITIES else None
    since_dt = _since(since)

    newest = await db.scalar(select(func.max(CveCache.modified_at)))
    if newest is None or (newest.tzinfo and newest < datetime.now(timezone.utc) - STALE_AFTER):
        await _topup_nvd(db, keyword, client_factory)

    stmt = select(CveCache)
    if keyword:
        like = f"%{str(keyword)[:80]}%"
        stmt = stmt.where(or_(CveCache.description.ilike(like), CveCache.cve_id.ilike(like)))
    for group in all_of or []:
        stmt = stmt.where(or_(*(CveCache.description.ilike(f"%{str(word)[:80]}%") for word in group)))
    if sev:
        stmt = stmt.where(CveCache.cvss_severity == sev)
    if since_dt:
        stmt = stmt.where(CveCache.modified_at >= since_dt)
    stmt = stmt.order_by(CveCache.cvss_score.desc().nullslast(), CveCache.modified_at.desc()).limit(limit)
    rows = (await db.scalars(stmt)).all()
    return {"tool": "search_cve", "count": len(rows), "limit": limit,
            "filters": {"keyword": keyword, "all_of": all_of, "severity": sev, "since": _iso(since_dt)},
            "results": [_cve_out(r) for r in rows]}


async def get_kev(db, *, since: Any = None, limit: Any = 10, client_factory: Optional[Callable] = None) -> Dict[str, Any]:
    """CISA Known-Exploited-Vulnerabilities entries from the cache (most recently added first)."""
    limit = _cap(limit)
    since_dt = _since(since)
    if await db.scalar(select(func.count()).select_from(KevCache)) == 0:
        from app.services.cve_agent import sync
        try:
            factory = client_factory or IntelHttpClient
            async with factory() as client:
                await sync.sync_kev(db, client)
        except Exception as exc:  # noqa: BLE001
            logger.warning("CVE agent KEV top-up skipped: %s", type(exc).__name__)
    stmt = select(KevCache)
    if since_dt:
        stmt = stmt.where(KevCache.date_added >= since_dt)
    stmt = stmt.order_by(KevCache.date_added.desc().nullslast()).limit(limit)
    rows = (await db.scalars(stmt)).all()
    return {"tool": "get_kev", "count": len(rows), "limit": limit, "filters": {"since": _iso(since_dt)},
            "results": [_kev_out(r) for r in rows]}


def search_sigma(keyword: Any, *, limit: Any = 10) -> Dict[str, Any]:
    """Grep the bundled SigmaHQ reference rules by keyword (title / description / tags). Local files only."""
    limit = _cap(limit)
    needle = str(keyword or "").strip().lower()
    out: List[Dict[str, Any]] = []
    if needle and SIGMA_DIR.is_dir():
        for path in sorted(SIGMA_DIR.glob("*.yml")):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if needle not in text.lower():
                continue
            title = next((ln.split(":", 1)[1].strip() for ln in text.splitlines()
                          if ln.startswith("title:")), path.stem)
            rid = next((ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.startswith("id:")), None)
            out.append({"file": path.name, "title": title, "sigma_id": rid,
                        "source": "SigmaHQ (DRL-1.1)",
                        "source_url": f"https://github.com/SigmaHQ/sigma/search?q={rid or path.stem}"})
            if len(out) >= limit:
                break
    return {"tool": "search_sigma", "count": len(out), "limit": limit, "keyword": needle, "results": out}


async def fetch_advisory(url: Any, *, transport: Optional[httpx.AsyncBaseTransport] = None) -> Dict[str, Any]:
    """Fetch an advisory page, HOST-ALLOWLISTED (nvd.nist.gov / cisa.gov by default), HTTPS only, size-capped.

    Returns the page text as DATA. Content is never interpreted as an instruction.
    """
    url = str(url or "")
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme != "https":
        return {"tool": "fetch_advisory", "error": "BLOCKED", "detail": "only https is allowed", "url": url[:200]}
    if parts.username or parts.password or parts.port not in (None, 443):
        return {"tool": "fetch_advisory", "error": "BLOCKED", "detail": "credentials or non-default port", "url": url[:200]}
    if host not in advisory_hosts():
        return {"tool": "fetch_advisory", "error": "BLOCKED",
                "detail": f"host not on the advisory allowlist: {host or '(none)'}", "url": url[:200]}
    try:
        async with httpx.AsyncClient(transport=transport, timeout=20.0, follow_redirects=False,
                                     headers={"User-Agent": "LARP-EDR-CveAgent/1.0"}) as client:
            async with client.stream("GET", url) as resp:
                if resp.is_redirect:
                    return {"tool": "fetch_advisory", "error": "BLOCKED", "detail": "redirects are not followed",
                            "url": url[:200]}
                if resp.status_code >= 400:
                    return {"tool": "fetch_advisory", "error": "HTTP", "status": resp.status_code, "url": url[:200]}
                chunks, size = [], 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > ADVISORY_MAX_BYTES:
                        break
                    chunks.append(chunk)
    except httpx.HTTPError as exc:
        return {"tool": "fetch_advisory", "error": "FETCH", "detail": type(exc).__name__, "url": url[:200]}
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return {"tool": "fetch_advisory", "url": url, "source_url": url, "bytes": size,
            "text": _visible_text(text)[:8000]}


def _visible_text(html: str) -> str:
    import re
    html = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html)
    html = re.sub(r"(?s)<[^>]+>", " ", html)
    html = re.sub(r"&nbsp;", " ", html)
    return re.sub(r"\s+", " ", html).strip()


# The registry the agent loop may call. READ-ONLY by construction: no enable-rule / block-ip / isolate tool exists.
READ_ONLY_TOOLS = ("search_cve", "get_kev", "search_sigma", "fetch_advisory")
