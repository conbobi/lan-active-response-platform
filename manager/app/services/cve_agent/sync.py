"""Load NVD CVEs (incrementally, by lastModified) and the CISA KEV catalog into cve_cache / kev_cache.

All requests go through ``vuln_intel.http.IntelHttpClient`` (HTTPS, host allowlist, per-host rate limit: NVD
5 requests / 30 s without an API key and 50 with one, bounded retries). ``source_url`` is built here from a fixed
template, never taken from the fetched content.
"""
from __future__ import annotations

import asyncio
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import func, select

from app.core.config import settings
from app.models.cve_agent import CveCache, KevCache
from app.services.vuln_intel import connectors as c
from app.services.vuln_intel.http import IntelFetchError, IntelHttpClient

logger = logging.getLogger("larp.cve_agent.sync")

NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve_id}"
KEV_ENTRY_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve_id}"
SLICE = timedelta(days=1)       # a slice is stored only when every page of it was read
OVERLAP = timedelta(minutes=5)  # re-read a little before the newest stored record (same-second updates)
_lock: Optional[asyncio.Lock] = None
last_result: Dict[str, Any] = {}


def sync_lock() -> asyncio.Lock:
    global _lock
    if _lock is None:
        _lock = asyncio.Lock()
    return _lock


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    return value if value is None or value.tzinfo else value.replace(tzinfo=timezone.utc)


def _day(value: Any) -> Optional[datetime]:
    try:
        return datetime.strptime(str(value), "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def cve_row(record: Dict[str, Any]) -> Dict[str, Any]:
    """cve_cache columns from a record parsed by ``connectors.parse_nvd_cve``."""
    cvss = record.get("cvss") or {}
    data = {
        "cve_id": record["cve_id"], "description": record.get("description"),
        "cvss_score": cvss.get("score"), "cvss_severity": cvss.get("severity"),
        "cvss_version": cvss.get("version"), "cvss_vector": cvss.get("vector"),
        "published_at": c._time(record.get("published")), "modified_at": c._time(record.get("modified")),
        "source_url": NVD_DETAIL_URL.format(cve_id=record["cve_id"]),
    }
    data["content_hash"] = c.content_hash(data)
    return data


def kev_row(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    cve = item.get("cveID") if isinstance(item, dict) else None
    if not isinstance(cve, str) or not c.CVE_ID.match(cve):
        return None
    data = {
        "cve_id": cve, "vendor": c._text(item.get("vendorProject"), 128), "product": c._text(item.get("product"), 128),
        "name": c._text(item.get("vulnerabilityName"), 256), "description": c._text(item.get("shortDescription"), 4000),
        "required_action": c._text(item.get("requiredAction"), 2000),
        "known_ransomware": c._text(item.get("knownRansomwareCampaignUse"), 16),
        "date_added": _day(item.get("dateAdded")), "due_date": _day(item.get("dueDate")),
        "source_url": KEV_ENTRY_URL.format(cve_id=cve),
    }
    data["content_hash"] = c.content_hash(data)
    return data


async def upsert(db, model, rows: List[Dict[str, Any]]) -> Dict[str, int]:
    """Insert new rows, update changed ones (by content hash). Portable (no dialect-specific upsert)."""
    stats = {"inserted": 0, "updated": 0, "unchanged": 0}
    now = utcnow()
    latest = {row["cve_id"]: row for row in rows}   # the same CVE can be on two pages
    ids = list(latest)
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        existing = {r.cve_id: r for r in (await db.scalars(select(model).where(model.cve_id.in_(chunk)))).all()}
        for cve_id in chunk:
            row, current = latest[cve_id], existing.get(cve_id)
            if current is None:
                db.add(model(**row, fetched_at=now))
                stats["inserted"] += 1
            elif current.content_hash != row["content_hash"]:
                for key, value in row.items():
                    setattr(current, key, value)
                current.fetched_at = now
                stats["updated"] += 1
            else:
                stats["unchanged"] += 1
        await db.flush()
    return stats


async def sync_nvd(db, client: IntelHttpClient, *, now: Optional[datetime] = None, max_pages: int = 30,
                   api_key: Optional[str] = None) -> Dict[str, Any]:
    """CVEs modified since the newest stored one (first run: the last AI_CVE_INITIAL_DAYS days), oldest slice first."""
    now = now or utcnow()
    api_key = api_key if api_key is not None else os.getenv("NVD_API_KEY") or None
    if not api_key:
        logger.info("NVD_API_KEY is not set: keyless mode (5 requests / 30 s), the load is slower.")
    newest = _aware(await db.scalar(select(func.max(CveCache.modified_at))))
    cursor = newest - OVERLAP if newest else now - timedelta(days=settings.AI_CVE_INITIAL_DAYS)
    result = {"from": cursor.isoformat(), "to": now.isoformat(), "keyless": not api_key, "pages": 0, "fetched": 0,
              "inserted": 0, "updated": 0, "unchanged": 0, "truncated": False}
    while cursor < now:
        stop = min(now, cursor + SLICE)
        records, meta = await c.fetch_recent_cves(client, cursor, stop, api_key=api_key,
                                                  max_pages=max_pages - result["pages"])
        result["pages"] += meta["pages"]
        if meta["truncated"]:
            # A half-read slice is not stored: the next run starts again from the same cursor.
            result["truncated"] = True
            logger.warning("NVD load stopped at the page budget (%s pages); the rest is loaded by the next run.", max_pages)
            break
        stats = await upsert(db, CveCache, [cve_row(r) for r in records])
        await db.commit()
        result["fetched"] += len(records)
        for key in ("inserted", "updated", "unchanged"):
            result[key] += stats[key]
        cursor = stop
        if result["pages"] >= max_pages:
            result["truncated"] = cursor < now
            break
    return result


async def sync_kev(db, client: IntelHttpClient) -> Dict[str, Any]:
    body = await client.get_json(c.KEV_URL)
    items = body.get("vulnerabilities") if isinstance(body, dict) else None
    if not isinstance(items, list):
        raise c.IntelDataError("KEV catalog without vulnerabilities")
    rows = [row for row in (kev_row(item) for item in items) if row]
    if len(rows) < 100:
        raise c.IntelDataError(f"KEV catalog has only {len(rows)} valid entries; refusing to store it")
    stats = await upsert(db, KevCache, rows)
    await db.commit()
    return {"catalog_version": c._text(body.get("catalogVersion"), 32), "fetched": len(rows), **stats}


async def run_sync(session_factory: Callable, *, trigger: str = "schedule",
                   client_factory: Callable[[], IntelHttpClient] = IntelHttpClient,
                   sources: tuple = ("kev", "nvd")) -> Dict[str, Any]:
    """One load of every source. A failing source is reported and does not stop the other."""
    if sync_lock().locked():
        return {"status": "ALREADY_RUNNING"}
    async with sync_lock():
        started = utcnow()
        result: Dict[str, Any] = {"trigger": trigger, "started_at": started.isoformat(), "sources": {}}
        async with client_factory() as client:
            for name, job in (("kev", sync_kev), ("nvd", sync_nvd)):
                if name not in sources:
                    continue
                try:
                    async with session_factory() as db:
                        result["sources"][name] = {"status": "OK", **(await job(db, client))}
                except IntelFetchError as exc:
                    result["sources"][name] = {"status": "FAILED", "error": f"{exc.kind}: {exc}"[:200]}
                    logger.warning("CVE agent sync: %s failed (%s)", name, exc.kind)
                except Exception as exc:  # noqa: BLE001 - a job error must not kill the scheduler
                    result["sources"][name] = {"status": "FAILED", "error": type(exc).__name__}
                    logger.exception("CVE agent sync: %s failed", name)
        states = {s["status"] for s in result["sources"].values()}
        result["status"] = "OK" if states == {"OK"} else "FAILED" if states == {"FAILED"} else "PARTIAL"
        result["finished_at"] = utcnow().isoformat()
        last_result.clear()
        last_result.update(result)
        logger.info("CVE agent sync (%s): %s", trigger, {k: v.get("status") for k, v in result["sources"].items()})
        return result
