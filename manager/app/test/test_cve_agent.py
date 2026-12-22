"""CVE lookup agent: loader (PHẦN 1), read-only tools (PHẦN 2), bounded loop (PHẦN 3). All offline.

No live network: the NVD/KEV client is faked, fetch_advisory uses httpx.MockTransport, and the agent loop takes
an injected completer. Nothing here enables a rule, blocks an IP or isolates a host.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.base import Base
from app.models.cve_agent import CveCache, KevCache
from app.services.cve_agent import agent as A
from app.services.cve_agent import sync as S
from app.services.cve_agent import tools as T
from app.core.config import settings

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def nvd_item(cve_id, desc, score, severity, modified):
    return {"cve": {"id": cve_id, "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": desc}],
                    "published": "2026-01-01T00:00:00.000", "lastModified": modified,
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov",
                        "cvssData": {"version": "3.1", "baseScore": score, "baseSeverity": severity,
                                     "vectorString": VECTOR}}]}}}


class FakeClient:
    """Stands in for IntelHttpClient: get_json dispatches NVD vs KEV by URL."""
    def __init__(self, nvd_body=None, kev_body=None):
        self.nvd_body = nvd_body or {"totalResults": 0, "vulnerabilities": []}
        self.kev_body = kev_body or {"vulnerabilities": []}
        self.calls = 0
    async def __aenter__(self): return self
    async def __aexit__(self, *a): return False
    async def get_json(self, url, *, params=None, headers=None):
        self.calls += 1
        return self.kev_body if "known_exploited" in url else self.nvd_body


@pytest.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        yield session
    await engine.dispose()


# ── PHẦN 1: loader ───────────────────────────────────────────────────────────────────────────────
def test_cve_row_maps_fields_and_builds_source_link():
    from app.services.vuln_intel import connectors as c
    rec = c.parse_nvd_cve(nvd_item("CVE-2026-1111", "OpenSSL buffer overflow", 9.8, "CRITICAL",
                                   "2026-02-02T10:00:00.000"))
    row = S.cve_row(rec)
    assert row["cve_id"] == "CVE-2026-1111"
    assert row["cvss_severity"] == "CRITICAL" and row["cvss_score"] == 9.8
    assert row["source_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2026-1111"  # link built by code
    assert row["content_hash"] and row["modified_at"].year == 2026


def test_kev_row_rejects_bad_id_and_builds_link():
    assert S.kev_row({"cveID": "not-a-cve"}) is None
    row = S.kev_row({"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
                     "vulnerabilityName": "Log4Shell", "dateAdded": "2021-12-10",
                     "requiredAction": "Patch", "knownRansomwareCampaignUse": "Known"})
    assert row["cve_id"] == "CVE-2021-44228" and row["vendor"] == "Apache"
    assert row["source_url"].startswith("https://www.cisa.gov/")
    assert row["date_added"].year == 2021


async def test_upsert_insert_then_update_then_unchanged(db):
    rec = S.cve_row({"cve_id": "CVE-2026-2222", "description": "v1", "cvss": {"score": 5.0, "severity": "MEDIUM"},
                     "published": None, "modified": "2026-03-01T00:00:00.000"})
    s1 = await S.upsert(db, CveCache, [rec]); await db.commit()
    assert s1 == {"inserted": 1, "updated": 0, "unchanged": 0}
    s2 = await S.upsert(db, CveCache, [rec]); await db.commit()
    assert s2["unchanged"] == 1
    rec2 = S.cve_row({"cve_id": "CVE-2026-2222", "description": "v2 changed", "cvss": {"score": 5.0},
                      "published": None, "modified": "2026-03-02T00:00:00.000"})
    s3 = await S.upsert(db, CveCache, [rec2]); await db.commit()
    assert s3["updated"] == 1
    row = await db.scalar(select(CveCache).where(CveCache.cve_id == "CVE-2026-2222"))
    assert row.description == "v2 changed"


async def test_sync_nvd_and_kev_store_rows(db):
    now = datetime(2026, 4, 10, tzinfo=timezone.utc)
    nvd = {"totalResults": 1, "vulnerabilities": [nvd_item("CVE-2026-3333", "Nginx flaw", 7.5, "HIGH",
                                                            "2026-04-09T00:00:00.000")]}
    kev = {"catalogVersion": "2026.04.10", "vulnerabilities": [
        {"cveID": f"CVE-2026-{4000+i}", "vendorProject": "V", "product": "P", "vulnerabilityName": "n",
         "dateAdded": "2026-04-01", "requiredAction": "patch"} for i in range(120)]}
    client = FakeClient(nvd_body=nvd, kev_body=kev)
    r_nvd = await S.sync_nvd(db, client, now=now, api_key=None)
    r_kev = await S.sync_kev(db, client)
    assert r_nvd["inserted"] == 1
    assert r_kev["fetched"] == 120 and r_kev["inserted"] == 120
    assert await db.scalar(select(func.count()).select_from(CveCache)) == 1
    assert await db.scalar(select(func.count()).select_from(KevCache)) == 120


async def test_sync_kev_refuses_tiny_catalog(db):
    from app.services.vuln_intel.connectors import IntelDataError
    with pytest.raises(IntelDataError):
        await S.sync_kev(db, FakeClient(kev_body={"vulnerabilities": [{"cveID": "CVE-2026-1"}]}))


# ── PHẦN 2: read-only tools ──────────────────────────────────────────────────────────────────────
async def _seed_cves(db, n):
    now = datetime.now(timezone.utc)
    for i in range(n):
        db.add(CveCache(cve_id=f"CVE-2026-{5000+i}", description=f"openssl issue {i}",
                        cvss_score=9.0 - (i % 5), cvss_severity=["CRITICAL", "HIGH", "MEDIUM"][i % 3],
                        source_url=f"https://nvd.nist.gov/vuln/detail/CVE-2026-{5000+i}",
                        content_hash=f"h{i}", modified_at=now - timedelta(minutes=i), fetched_at=now))
    await db.commit()


async def test_search_cve_filters_and_caps_limit(db):
    await _seed_cves(db, 25)
    res = await T.search_cve(db, keyword="openssl", limit=100)       # ask 100 …
    assert res["limit"] == 20 and len(res["results"]) == 20          # … capped at 20
    assert all(r["source_url"].startswith("https://nvd.nist.gov/") for r in res["results"])
    hi = await T.search_cve(db, severity="CRITICAL", limit=5)
    assert hi["results"] and all(r["severity"] == "CRITICAL" for r in hi["results"])


async def test_get_kev_since_and_cap(db):
    now = datetime.now(timezone.utc)
    for i in range(5):
        db.add(KevCache(cve_id=f"CVE-2025-{i}", vendor="V", product="P", required_action="patch",
                        source_url=f"https://www.cisa.gov/kev/CVE-2025-{i}", content_hash=f"k{i}",
                        date_added=now - timedelta(days=i)))
    await db.commit()
    res = await T.get_kev(db, limit=50)
    assert res["limit"] == 20 and res["count"] == 5
    recent = await T.get_kev(db, since=(now - timedelta(days=2)).date().isoformat())
    assert recent["count"] <= 3


def test_search_sigma_hits_bundled_rule():
    res = T.search_sigma("netcat")
    assert res["count"] >= 1
    assert res["results"][0]["source"].startswith("SigmaHQ")
    assert res["results"][0]["sigma_id"]


async def test_fetch_advisory_allowlist_and_https():
    http = await T.fetch_advisory("http://nvd.nist.gov/vuln/detail/CVE-2026-1")
    assert http["error"] == "BLOCKED"
    evil = await T.fetch_advisory("https://evil.example.com/x")
    assert evil["error"] == "BLOCKED"
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="<html><body>hello CVE details</body></html>"))
    ok = await T.fetch_advisory("https://nvd.nist.gov/vuln/detail/CVE-2026-1", transport=transport)
    assert ok.get("error") is None and "hello CVE details" in ok["text"]
    assert ok["source_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2026-1"


async def test_fetch_advisory_does_not_follow_redirects():
    transport = httpx.MockTransport(lambda req: httpx.Response(302, headers={"location": "https://evil.com/"}))
    res = await T.fetch_advisory("https://www.cisa.gov/x", transport=transport)
    assert res["error"] == "BLOCKED" and "redirect" in res["detail"].lower()


def test_no_mutating_tool_exists():
    assert set(T.READ_ONLY_TOOLS) == {"search_cve", "get_kev", "search_sigma", "fetch_advisory"}
    joined = " ".join(T.READ_ONLY_TOOLS)
    for banned in ("block", "isolate", "enable", "kill", "quarantine", "execute"):
        assert banned not in joined


# ── PHẦN 3: bounded agent loop ─────────────────────────────────────────────────────────────────────
async def _seed_one_fresh(db):
    now = datetime.now(timezone.utc)
    db.add(CveCache(cve_id="CVE-2026-9999", description="openssl heap overflow", cvss_score=9.8,
                    cvss_severity="CRITICAL", source_url="https://nvd.nist.gov/vuln/detail/CVE-2026-9999",
                    content_hash="hh", modified_at=now, fetched_at=now))
    await db.commit()


async def test_loop_answers_and_strips_invented_citation(db):
    await _seed_one_fresh(db)

    async def completer(messages):
        # Model tries to cite a URL that no tool returned — it must be stripped.
        return '{"answer": "CVE-2026-9999 là lỗi tràn bộ nhớ nghiêm trọng.", ' \
               '"citations": ["https://nvd.nist.gov/vuln/detail/CVE-2026-9999", "https://evil.com/made-up"]}'

    out = await A.answer_question(db, "openssl có lỗ hổng gì", now=time.monotonic(), completer=completer)
    assert out["status"] == "OK"
    assert "https://evil.com/made-up" not in out["citations"]
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-9999" in out["citations"]
    assert out["tool_calls"] <= settings.AI_CVE_AGENT_MAX_TOOL_CALLS


async def test_loop_reports_missing_without_fabricating(db):
    await _seed_one_fresh(db)  # fresh row so no network top-up; keyword won't match it

    async def completer(messages):
        return '{"tool": "search_cve", "args": {"keyword": "CVE-2099-0000", "limit": 5}}'

    out = await A.answer_question(db, "CVE-2099-0000 là gì", now=time.monotonic(), completer=completer)
    assert out["status"] in ("PARTIAL", "INCOMPLETE")
    assert out.get("missing")
    assert "CVE-2099-0000" not in out["answer"]             # does not invent a verdict
    assert out["tool_calls"] <= settings.AI_CVE_AGENT_MAX_TOOL_CALLS


async def test_loop_respects_hard_tool_cap(db):
    await _seed_one_fresh(db)
    calls = {"n": 0}

    async def completer(messages):
        calls["n"] += 1
        return '{"tool": "search_sigma", "args": {"keyword": "zzz-nomatch", "limit": 3}}'

    out = await A.answer_question(db, "điều gì đó mơ hồ không có dữ liệu", now=time.monotonic(), completer=completer)
    assert out["tool_calls"] <= settings.AI_CVE_AGENT_MAX_TOOL_CALLS
    assert out["status"] in ("PARTIAL", "INCOMPLETE")


async def test_model_unavailable_falls_back_to_grounded_summary(db):
    await _seed_one_fresh(db)

    async def completer(messages):
        from app.services.cve_agent.model import ModelUnavailable
        raise ModelUnavailable("no key")

    out = await A.answer_question(db, "openssl có lỗ hổng gì", now=time.monotonic(), completer=completer)
    # Seed tool call already gathered enough; a model failure at phrasing still yields a grounded answer.
    assert "CVE-2026-9999" in out["answer"]
    assert out["tool_calls"] >= 1


def test_router_gated_by_flag(monkeypatch):
    from fastapi import HTTPException
    from app.routers.v1.cve_agent_router import _enabled  # function import dodges the package-name shadow
    monkeypatch.setattr(settings, "AI_CVE_AGENT_ENABLED", False)  # same singleton the router reads
    with pytest.raises(HTTPException) as ei:
        _enabled()
    assert ei.value.status_code == 404
    monkeypatch.setattr(settings, "AI_CVE_AGENT_ENABLED", True)
    assert _enabled() is None
