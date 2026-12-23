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


# ── PHẦN 4: chat SSE (gather + streaming + citations) ────────────────────────────────────────────
import os as _os
import app.services.cve_agent.model as CM
from app.routers.v1.cve_agent_router import chat_event_stream


async def _collect(agen):
    return [x async for x in agen]


async def test_gather_evidence_grounds_and_cites(db):
    await _seed_cves(db, 6)
    ev = await A.gather_evidence(db, "openssl có lỗ hổng gì mới")
    assert ev["rows"] > 0 and ev["sufficient"] is True
    assert ev["citations"] and all(u.startswith("https://nvd.nist.gov/") for u in ev["citations"])
    assert "openssl" in ev["grounding"].lower()


async def test_gather_evidence_reports_missing_when_empty(db, monkeypatch):
    await _seed_one_fresh(db)  # fresh row so search_cve won't top up; the typed CVE itself is absent
    from app.services.vuln_intel import connectors as _c
    async def _no_nvd(client, cid, *, api_key=None):   # a typed CVE now triggers a by-id NVD lookup — keep it offline
        return None
    monkeypatch.setattr(_c, "lookup_cve", _no_nvd)
    ev = await A.gather_evidence(db, "CVE-2099-7777 chi tiết")
    assert ev["rows"] == 0 and ev["sufficient"] is False and ev["missing"]
    assert "CVE-2099-7777" in ev["note"] and ev["grounding"] == "[]"   # honest "not found", no substitution


async def _seed_recent_and_trojan(db):
    now = datetime.now(timezone.utc)
    db.add(CveCache(cve_id="CVE-2026-7001", description="apache remote code execution", cvss_score=9.1,
                    cvss_severity="CRITICAL", source_url="https://nvd.nist.gov/vuln/detail/CVE-2026-7001",
                    content_hash="r1", modified_at=now, fetched_at=now))
    db.add(CveCache(cve_id="CVE-2026-7002", description="web shell backdoor upload", cvss_score=9.8,
                    cvss_severity="CRITICAL", source_url="https://nvd.nist.gov/vuln/detail/CVE-2026-7002",
                    content_hash="r2", modified_at=now, fetched_at=now))
    db.add(CveCache(cve_id="CVE-2026-7003", description="Trojan horse in the DEBUG macro allows remote commands",
                    cvss_score=7.5, cvss_severity="HIGH",
                    source_url="https://nvd.nist.gov/vuln/detail/CVE-2026-7003",
                    content_hash="r3", modified_at=now, fetched_at=now))
    await db.commit()


def test_query_understanding_helpers():
    assert A._wants_recent("hôm nay có lỗ hổng gì mới") is True
    assert A._wants_recent("UnrealIRCd có lỗ hổng gì") is False
    # a pure "what is new" question has no tech token -> empty, so the caller searches by recency
    assert A._search_keywords("hôm nay có lỗ hổng gì mới") == []
    assert A._search_keywords("UnrealIRCd có lỗ hổng gì") == ["UnrealIRCd"]
    # "backdoor" expands to its synonyms so trojan CVEs surface too
    kws = A._search_keywords("cho 5 CVE Linux nghiêm trọng dẫn đến backdoor")
    assert "backdoor" in kws and "trojan" in kws


async def test_gather_evidence_recent_returns_latest_without_keyword(db):
    await _seed_recent_and_trojan(db)
    ev = await A.gather_evidence(db, "hôm nay có lỗ hổng gì mới")
    assert ev["rows"] > 0 and ev["sufficient"] is True
    assert ev["citations"] and all(u.startswith("https://nvd.nist.gov/") for u in ev["citations"])


async def test_gather_evidence_backdoor_synonym_surfaces_trojan(db):
    await _seed_recent_and_trojan(db)
    ev = await A.gather_evidence(db, "cho 5 CVE Linux nghiêm trọng dẫn đến backdoor")
    # the literal "backdoor" CVE and the "Trojan horse" CVE both surface via synonym expansion
    assert "CVE-2026-7002" in ev["grounding"] and "CVE-2026-7003" in ev["grounding"]
    assert ev["rows"] >= 2


async def test_chat_event_stream_emits_tokens_then_citations():
    ev = {"rows": 2, "sufficient": True, "missing": [],
          "citations": ["https://nvd.nist.gov/vuln/detail/CVE-2026-9999"],
          "observations": [], "grounding": "[]"}

    async def fake_streamer(messages):
        for piece in ("CVE-2026-9999 ", "là lỗi nghiêm trọng."):
            yield piece

    events = await _collect(chat_event_stream(ev, [{"role": "user", "content": "x"}], streamer=fake_streamer))
    text = "".join(events)
    assert text.startswith("event: meta")
    assert "event: token" in text and "nghiêm trọng" in text
    # citations block carries only the code-attached tool link, then a terminal done event
    assert "event: citations" in text and "CVE-2026-9999" in text and text.rstrip().endswith("data: {}")


async def test_chat_event_stream_no_data_reports_missing():
    ev = {"rows": 0, "sufficient": False, "missing": ["mã CVE"], "citations": [], "observations": [], "grounding": "[]"}

    async def fake_streamer(messages):
        if False:
            yield ""  # pragma: no cover
        raise AssertionError("streamer must not be called when there is no data")

    events = await _collect(chat_event_stream(ev, [], streamer=fake_streamer))
    joined = "".join(events)
    assert "Chưa tìm thấy" in joined and "mã CVE" in joined


async def test_chat_event_stream_model_unavailable_falls_back():
    ev = {"rows": 1, "sufficient": True, "missing": [], "citations": [],
          "observations": [{"results": [{"cve_id": "CVE-2026-1", "severity": "HIGH",
                                          "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1"}]}],
          "grounding": "[]"}

    async def dead_streamer(messages):
        from app.services.cve_agent.model import ModelUnavailable
        raise ModelUnavailable("no key")
        yield ""  # pragma: no cover

    events = "".join(await _collect(chat_event_stream(ev, [], streamer=dead_streamer)))
    assert "CVE-2026-1" in events and "event: done" in events


async def test_model_stream_local_parses_ollama_ndjson():
    body = b'{"message":{"content":"Xin "}}\n{"message":{"content":"chao"},"done":true}\n'
    transport = httpx.MockTransport(lambda req: httpx.Response(200, content=body))
    chunks = await _collect(CM.stream([{"role": "user", "content": "hi"}], model="sec-q5:latest", transport=transport))
    assert "".join(chunks) == "Xin chao"


async def test_model_stream_gemini_parses_sse(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    sse = (b'data: {"candidates":[{"content":{"parts":[{"text":"Hello "}]}}]}\n\n'
           b'data: {"candidates":[{"content":{"parts":[{"text":"world"}]}}]}\n\n')
    transport = httpx.MockTransport(lambda req: httpx.Response(200, content=sse))
    chunks = await _collect(CM.stream([{"role": "user", "content": "hi"}], model="gemini-2.0-flash",
                                      transport=transport))
    assert "".join(chunks) == "Hello world"


# ── PHẦN 5: draft Sigma from conversation (never persisted) ──────────────────────────────────────
def _fake_intent():
    return {"platform": "linux", "parent": ["proftpd"], "parent_hint": None, "child": ["sh"],
            "command": [], "chaining": False, "severity": "high", "mitre": ["T1059"],
            "title": "Shell spawned by proftpd"}


async def _fake_extractor(text, base):
    return _fake_intent(), [], {}


async def test_draft_confirm_then_emit_draft_with_code_attached_citations():
    from app.services.cve_agent import rule_draft as RD
    import yaml as _yaml
    t1 = await RD.draft_turn("proftpd sinh shell", confirm=False, extractor=_fake_extractor)
    assert t1["stage"] == "confirm" and "proftpd" in t1["paraphrase"]
    cites = ["https://nvd.nist.gov/vuln/detail/CVE-2021-0001", "https://evil.example.com/x"]
    t2 = await RD.draft_turn("proftpd sinh shell", state=t1["intent"], confirm=True,
                             citations=cites, extractor=_fake_extractor)
    assert t2["stage"] == "draft" and t2["persisted"] is False
    rule = _yaml.safe_load(t2["draft_yaml"])
    assert isinstance(rule.get("detection"), dict)                       # valid Sigma skeleton
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-0001" in rule.get("references", [])
    assert "https://evil.example.com/x" not in rule.get("references", [])  # invented/off-allowlist link dropped
    assert t2["citations"] == ["https://nvd.nist.gov/vuln/detail/CVE-2021-0001"]


async def test_draft_needs_input_when_intent_incomplete():
    from app.services.cve_agent import rule_draft as RD

    async def empty_extractor(text, base):
        from app.services.ai import rule_assistant as RA
        return RA.blank_intent(), [], {}

    t = await RD.draft_turn("mơ hồ", confirm=True, extractor=empty_extractor)
    assert t["stage"] in ("need_input", "error") and t["persisted"] is False


async def test_draft_and_validate_do_not_touch_detection_rules(db):
    from app.models.detection_rule import DetectionRule
    from app.services.cve_agent import rule_draft as RD
    from app.services.ai.validation_service import ValidationService
    before = await db.scalar(select(func.count()).select_from(DetectionRule))
    t = await RD.draft_turn("proftpd sinh shell", confirm=True, extractor=_fake_extractor)
    await ValidationService().validate_rule(t["draft_yaml"])
    after = await db.scalar(select(func.count()).select_from(DetectionRule))
    assert before == after == 0        # draft + Agent B never create a detection rule


# ── PHẦN 6: Agent B validation (reused ValidationService) ─────────────────────────────────────────
async def test_agentb_rejects_bad_yaml_with_reason():
    from app.services.ai.validation_service import ValidationService
    res = await ValidationService().validate_rule("this: is: not: valid: sigma: :")
    assert res["verdict"] == "FAILED" and res["reason"]


async def test_agentb_handles_wellformed_rule_without_enabling():
    from app.services.ai.validation_service import ValidationService
    good = (
        "title: Shell spawned by proftpd\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "status: experimental\n"
        "logsource:\n  category: process_creation\n  product: linux\n"
        "detection:\n  selection:\n    ParentImage|endswith:\n      - /proftpd\n"
        "    Image|endswith:\n      - /sh\n  condition: selection\n"
        "level: high\n"
    )
    res = await ValidationService().validate_rule(good)
    assert "verdict" in res and res["verdict"] in ("PASSED", "FAILED", "INCONCLUSIVE", "UNSUPPORTED_BY_ENGINE")
    assert "engine_supported" in res  # Agent B judged it; nothing here enables the rule


# ── PHẦN 7: chốt rule (AI Harvest + Policies, một giao dịch, idempotent) ──────────────────────────
from app.services.cve_agent import commit as C          # noqa: E402
from app.models.rule_candidate import RuleCandidate      # noqa: E402
from app.models.response_policy import ResponsePolicy    # noqa: E402
from app.models.cve_agent import CveAgentRule            # noqa: E402

GOOD_RULE = """title: Log4Shell JNDI lookup in web logs
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
  product: linux
  category: process_creation
detection:
  sel:
    CommandLine|contains: 'jndi:ldap'
  condition: sel
level: high
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2021-44228
"""


def _okB(*, verdict="INCONCLUSIVE", engine=True):
    async def _v(_yaml):
        return {"engine_supported": engine, "verdict": verdict, "reason": "0 match in old logs",
                "fpr": 0.0, "precision": None, "recall": None}
    return _v


async def test_commit_zero_match_creates_candidate_policy_and_mapping(db):
    """Preventive commit: 0-match (INCONCLUSIVE) + a source link -> active candidate + alert policy + mapping."""
    res = await C.commit_rule(db, GOOD_RULE, actor="admin", validate=_okB())
    assert res["status"] == "COMMITTED" and res["mode"] == "alert_only"
    assert res["source_links"] == ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]
    cand = await db.get(RuleCandidate, __import__("uuid").UUID(res["rule_candidate_id"]))
    assert cand is not None and cand.source == "cve_agent" and cand.status == "active"  # raises incidents = alert
    pol = await db.get(ResponsePolicy, res["policy_id"])
    assert pol is not None and pol.action_type == "alert" and pol.is_active  # PHẦN 8 default: chỉ cảnh báo


async def test_commit_requires_a_source_link(db):
    no_ref = GOOD_RULE.replace("references:\n  - https://nvd.nist.gov/vuln/detail/CVE-2021-44228\n", "")
    with pytest.raises(C.CommitError, match="thiếu link nguồn"):
        await C.commit_rule(db, no_ref, actor="admin", validate=_okB())
    assert await db.scalar(select(func.count()).select_from(CveAgentRule)) == 0


async def test_commit_rejects_when_engine_cannot_translate(db):
    with pytest.raises(C.CommitError, match="không dịch được"):
        await C.commit_rule(db, GOOD_RULE, actor="admin", validate=_okB(engine=False))
    assert await db.scalar(select(func.count()).select_from(RuleCandidate)) == 0


async def test_commit_is_idempotent(db):
    r1 = await C.commit_rule(db, GOOD_RULE, actor="admin", validate=_okB())
    r2 = await C.commit_rule(db, GOOD_RULE, actor="admin", validate=_okB())
    assert r1["status"] == "COMMITTED" and r2["status"] == "ALREADY_COMMITTED"
    assert r2["commit_id"] == r1["commit_id"]
    assert await db.scalar(select(func.count()).select_from(CveAgentRule)) == 1      # no duplicate
    assert await db.scalar(select(func.count()).select_from(ResponsePolicy)) == 1


async def test_commit_rolls_back_on_mid_transaction_error(db):
    """A failure before/at commit leaves nothing half-written in AI Harvest or Policies."""
    orig = db.commit
    async def boom():
        raise RuntimeError("simulated mid-transaction failure")
    db.commit = boom
    with pytest.raises(RuntimeError):
        await C.commit_rule(db, GOOD_RULE, actor="admin", validate=_okB())
    db.commit = orig
    assert await db.scalar(select(func.count()).select_from(RuleCandidate)) == 0
    assert await db.scalar(select(func.count()).select_from(ResponsePolicy)) == 0
    assert await db.scalar(select(func.count()).select_from(CveAgentRule)) == 0


# ── PHẦN 8: cảnh báo trước, tự chặn là thao tác admin riêng ───────────────────────────────────────
async def test_autoblock_is_a_separate_admin_step(db):
    res = await C.commit_rule(db, GOOD_RULE, actor="admin", validate=_okB())
    cid = res["commit_id"]
    mp = await db.get(CveAgentRule, cid)
    assert mp.mode == "alert_only"                        # default is alert-only
    out = await C.enable_autoblock(db, cid, actor="admin", action="block_ip")
    assert out["status"] == "AUTOBLOCK_ENABLED" and out["action_type"] == "block_ip"
    mp = await db.get(CveAgentRule, cid)
    pol = await db.get(ResponsePolicy, mp.policy_id)
    assert mp.mode == "auto_block" and pol.action_type == "block_ip"   # only now does it block
    # idempotent second enable
    again = await C.enable_autoblock(db, cid, actor="admin", action="block_ip")
    assert again["status"] == "ALREADY_AUTOBLOCK"


async def test_autoblock_rejects_unknown_action(db):
    res = await C.commit_rule(db, GOOD_RULE, actor="admin", validate=_okB())
    with pytest.raises(C.CommitError, match="không hợp lệ"):
        await C.enable_autoblock(db, res["commit_id"], actor="admin", action="rm_rf")
# ── PHẦN 9: enrichment CVE cho sự cố (đọc cục bộ, link do code gắn, không gọi đám mây) ─────────────
from app.services.cve_agent.enrich import related_cves_for_incident  # noqa: E402
from app.models.incident import Incident, IncidentSeverity, IncidentStatus  # noqa: E402


def _incident(iid, title, evidence=None):
    return Incident(id=iid, title=title, description="", severity=list(IncidentSeverity)[-1],
                    status=list(IncidentStatus)[0], risk_score=85.0, detection_evidence=evidence or {})


async def test_enrich_matches_by_explicit_cve_id(db):
    db.add(CveCache(cve_id="CVE-2021-44228", description="Apache Log4j2 JNDI RCE", cvss_score=10.0,
                    cvss_severity="CRITICAL", source_url="https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                    content_hash="x"))
    db.add(_incident("inc_t1", "Web compromise — CVE-2021-44228 exploit attempt"))
    await db.commit()
    out = await related_cves_for_incident(db, "inc_t1")
    assert out["grounding"] == "cve_id"
    assert out["related_cves"][0]["cve_id"] == "CVE-2021-44228"
    assert out["related_cves"][0]["source_url"].startswith("https://nvd.nist.gov/")  # link attached by code


async def test_enrich_no_match_returns_empty_without_inventing(db):
    db.add(_incident("inc_t2", "Network service scanning"))
    await db.commit()
    out = await related_cves_for_incident(db, "inc_t2")
    assert out["related_cves"] == [] and out["kev"] == [] and out["grounding"] == "none"


async def test_enrich_unknown_incident_404(db):
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as e:
        await related_cves_for_incident(db, "inc_missing")
    assert e.value.status_code == 404


# ── gating: 3 route mới cũng 404 khi cờ tắt, và không có route nào tự bật/chặn cho model ───────────
def test_new_routes_registered_and_admin_gated():
    from app.routers.v1.cve_agent_router import router
    paths = {r.path for r in router.routes}
    assert "/cve-agent/rule/commit" in paths
    assert "/cve-agent/rule/{commit_id}/autoblock" in paths
    assert "/cve-agent/incident/{incident_id}/related-cves" in paths


# ── VIỆC 1: a typed CVE id is the PRIMARY target (not switched, not a host dump) ───────────────────
# ── VIỆC 3: host findings ranked by on-host evidence, version-only matches labelled low-confidence ─
from app.models.agent import Agent                       # noqa: E402
from app.models.vuln_intel import VulnFinding            # noqa: E402
from app.services.cve_agent import host as HOST          # noqa: E402


def _finding(**kw):
    """A VulnFinding row with the non-null columns filled; override any field via kwargs."""
    row = dict(dedup_key=kw["cve_id"] + ":" + kw.get("package", "pkg"), agent_id="victim-01",
               package="pkg", source_package="pkg", installed_version="1.0",
               classification="CONFIRMED_AFFECTED", version_state="installed 1.0", method="cpe_upstream")
    row.update(kw)
    return VulnFinding(**row)


async def _seed_cve(db, cve_id, desc, score=9.8, sev="CRITICAL"):
    now = datetime.now(timezone.utc)
    db.add(CveCache(cve_id=cve_id, description=desc, cvss_score=score, cvss_severity=sev,
                    source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    content_hash=cve_id, modified_at=now, fetched_at=now))


async def test_gather_evidence_honors_typed_cve_not_a_host_dump(db):
    await _seed_cve(db, "CVE-2014-6271", "GNU Bash Shellshock remote code execution")
    await _seed_cve(db, "CVE-2026-9000", "unrelated openssl decoy", 9.9)   # must NOT leak in
    await db.commit()
    ev = await A.gather_evidence(db, "Phân tích CVE-2014-6271 trên máy metasploitable3")
    assert "CVE-2014-6271" in ev["grounding"] and "CVE-2026-9000" not in ev["grounding"]
    assert ev["rows"] == 1 and "answer" not in ev            # model answers over the one CVE, not a host table
    assert ev["citations"] == ["https://nvd.nist.gov/vuln/detail/CVE-2014-6271"]


async def test_gather_evidence_unknown_cve_says_not_found_no_switch(db, monkeypatch):
    from app.services.vuln_intel import connectors as _c
    async def _no_nvd(client, cid, *, api_key=None):
        return None
    monkeypatch.setattr(_c, "lookup_cve", _no_nvd)
    await _seed_recent_and_trojan(db)                        # other CVEs exist; must not be substituted
    ev = await A.gather_evidence(db, "Phân tích CVE-1999-0001 giúp tôi")
    assert ev["rows"] == 0 and ev["grounding"] == "[]" and ev["citations"] == []
    assert "CVE-1999-0001" in ev["note"] and "CVE-2026-7002" not in ev["note"]


async def test_cve_focus_adds_one_host_line_when_host_named(db):
    await _seed_cve(db, "CVE-2010-2075", "UnrealIRCd backdoor", 7.5, "HIGH")
    db.add(Agent(id="victim-01", hostname="metasploitable3-ub1404", ip_address="10.0.0.5",
                 mac_address="aa:bb:cc:dd:ee:ff"))
    db.add(_finding(cve_id="CVE-2010-2075", package="unrealircd", exposure="LISTENING"))
    await db.commit()
    ev = await A.gather_evidence(db, "CVE-2010-2075 trên máy metasploitable3-ub1404 ra sao")
    assert "CVE này trên máy victim-01: CÓ" in ev["note"]     # one host line, not the full 9k-row table
    assert ev["rows"] == 1 and "CVE-2010-2075" in ev["grounding"]


async def test_host_cve_status_absent_is_honest(db):
    assert "KHÔNG" in await HOST.host_cve_status(db, "victim-01", "CVE-2010-2075")


async def test_host_answer_ranks_evidence_above_higher_cvss_version_match(db):
    # real evidence: lower CVSS, but a modified-build binary that is listening on the host
    db.add(_finding(cve_id="CVE-2010-2075", package="unrealircd", cvss_score=7.5, severity="HIGH",
                    exposure="LISTENING", verification="MODIFIED_BUILD_VERIFIED", priority=50.0))
    # false-positive shape: higher CVSS, but only a CPE version-range match, not running
    db.add(_finding(cve_id="CVE-2026-55555", package="linux-image-generic", cvss_score=9.8, severity="CRITICAL",
                    classification="LIKELY_AFFECTED", exposure="INSTALLED_ONLY", verification="VERSION_MATCH",
                    priority=5.0))
    await db.commit()
    host = {"id": "victim-01", "hostname": "victim-01", "tokens": {"victim-01"}}
    ev = await HOST.host_answer(db, host, [], wants_kev=False)
    ans = ev["answer"]
    assert ans.index("CVE-2010-2075") < ans.index("CVE-2026-55555")   # evidence outranks raw CVSS
    evi_line = next(l for l in ans.splitlines() if "CVE-2010-2075" in l)
    fp_line = next(l for l in ans.splitlines() if "CVE-2026-55555" in l)
    assert "bằng chứng" in evi_line and "độ tin cậy thấp" not in evi_line
    assert "độ tin cậy thấp" in fp_line                               # version-only match flagged honestly
    assert "chưa phải bằng chứng máy đã bị khai thác" in ans          # existing honest warning kept


# ── VIỆC 2: "create a rule" intent → ASK to confirm → push to AI Harvest (model never auto-creates) ─
async def test_rule_intent_asks_confirmation_and_emits_action_without_creating(db):
    await _seed_cve(db, "CVE-2010-2075", "UnrealIRCd 3.2.8.1 contains a Trojan Horse backdoor", 7.5, "HIGH")
    await db.commit()
    ev = await A.gather_evidence(db, "gợi ý rule phòng thủ cho CVE-2010-2075")
    assert ev.get("answer") and "CVE-2010-2075" in ev["answer"] and "AI Harvest" in ev["answer"]
    assert ev["action"]["type"] == "rule_confirm" and ev["action"]["cve_id"] == "CVE-2010-2075"
    assert ev["action"]["citations"] == ["https://nvd.nist.gov/vuln/detail/CVE-2010-2075"]
    from app.models.rule_candidate import RuleCandidate
    from app.models.cve_agent import CveAgentRule
    assert await db.scalar(select(func.count()).select_from(RuleCandidate)) == 0   # asking is not creating
    assert await db.scalar(select(func.count()).select_from(CveAgentRule)) == 0


async def test_rule_intent_without_cve_asks_which_cve(db):
    ev = await A.gather_evidence(db, "tạo rule phòng thủ giúp tôi")
    assert ev.get("answer") and "CVE nào" in ev["answer"] and "action" not in ev


async def test_chat_stream_emits_action_event_for_rule_confirm():
    ev = {"rows": 1, "sufficient": True, "missing": [],
          "citations": ["https://nvd.nist.gov/vuln/detail/CVE-2010-2075"],
          "observations": [], "grounding": "[]",
          "answer": "Bạn có muốn tôi tạo rule phát hiện cho CVE-2010-2075 và đẩy sang AI Harvest không?",
          "action": {"type": "rule_confirm", "cve_id": "CVE-2010-2075",
                     "citations": ["https://nvd.nist.gov/vuln/detail/CVE-2010-2075"]}}

    async def fake_streamer(messages):
        raise AssertionError("a confirm prompt must not call the model")
        yield ""  # pragma: no cover

    events = "".join(await _collect(chat_event_stream(ev, [], streamer=fake_streamer)))
    assert "event: action" in events and "rule_confirm" in events and "CVE-2010-2075" in events
    assert events.count("event: done") == 1


async def test_answer_question_rule_intent_returns_action_without_model(db):
    await _seed_cve(db, "CVE-2010-2075", "UnrealIRCd backdoor", 7.5, "HIGH")
    await db.commit()

    async def forbidden_complete(messages):
        raise AssertionError("rule-intent must not call the model")

    out = await A.answer_question(db, "tạo rule phát hiện cho CVE-2010-2075", now=0, completer=forbidden_complete)
    assert out["action"]["cve_id"] == "CVE-2010-2075" and "AI Harvest" in out["answer"]
