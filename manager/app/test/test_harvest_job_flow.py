"""Phase D: End-to-end tests for unified Harvest Job flow (Threat Intel -> Job -> SSE -> Draft Edit -> Agent B -> Approve -> Policies).

All offline, deterministic, real SQLite DB queries, zero fake step fabrication.
"""
from __future__ import annotations

import importlib
from datetime import datetime, timezone

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import settings
from app.models.agent import Agent
from app.models.base import Base
from app.models.cve_agent import CveAgentRule, CveCache, KevCache
from app.models.incident import Incident
from app.models.response_policy import ResponsePolicy
from app.models.rule_candidate import RuleCandidate
from app.schemas.enums import AgentStatus, IncidentSeverity, IncidentStatus
from app.services.cve_agent import commit as commit_mod
from app.services.cve_agent import job_worker as jw

router_mod = importlib.import_module("app.routers.v1.cve_agent_router")


@pytest.fixture
async def session_factory():
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


async def _fake_extractor(text, base):
    intent = dict(base)
    intent["platform"] = "linux"
    intent["parent"] = ["java", "apache2"]
    intent["child"] = ["sh", "bash"]
    intent["severity"] = "critical"
    return intent, [], []


async def _fake_validator(draft_yaml):
    return {
        "verdict": "PASSED",
        "passed": True,
        "engine_supported": True,
        "precision": 1.0,
        "fpr": 0.0,
        "recall": 1.0,
        "reason": "Syntax & engine supported",
    }


@pytest.mark.asyncio
async def test_harvest_job_idempotent_real_steps_edit_and_approve(session_factory):
    now = datetime.now(timezone.utc)
    # Seed real CVE, KEV, Agent, and Incident records in DB
    async with session_factory() as db:
        db.add(CveCache(
            cve_id="CVE-2021-44228",
            description="Apache Log4j2 JNDI RCE allowing remote command execution.",
            cvss_score=10.0,
            cvss_severity="CRITICAL",
            source_url="https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
            content_hash="abc123",
            fetched_at=now,
        ))
        db.add(KevCache(
            cve_id="CVE-2021-44228",
            vendor="Apache",
            product="Log4j2",
            name="Apache Log4j2 Remote Code Execution",
            source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            content_hash="kev123",
            fetched_at=now,
        ))
        db.add(Agent(
            id="metasploitable3-ub1404",
            hostname="metasploitable3-ub1404",
            ip_address="172.16.212.4",
            mac_address="00:0c:29:13:2f:ca",
            status=AgentStatus.ACTIVE,
            last_seen=now,
        ))
        db.add(Incident(
            id="inc_log4j_test",
            title="Suspicious java process spawning sh (CVE-2021-44228)",
            description="Detected java spawning /bin/sh on metasploitable3-ub1404",
            severity=IncidentSeverity.CRITICAL,
            status=IncidentStatus.OPEN,
            agent_id="metasploitable3-ub1404",
            risk_score=95.0,
            created_at=now,
            updated_at=now,
        ))
        await db.commit()

        # 1. Create job from CVE (idempotent by fingerprint)
        job1, dedup1 = await jw.create_or_get_job(
            db,
            cve_id="CVE-2021-44228",
            input_text="Phát hiện khai thác CVE-2021-44228",
            actor="soc-admin",
        )
        assert dedup1 is False
        assert job1.status == "queued"
        assert job1.source_cve_id == "CVE-2021-44228"

        job2, dedup2 = await jw.create_or_get_job(
            db,
            cve_id="CVE-2021-44228",
            input_text="Phát hiện khai thác CVE-2021-44228",
            actor="soc-admin",
        )
        assert dedup2 is True
        assert job2.id == job1.id

    # 2. Run real worker pipeline (zero fake steps)
    await jw.run_job(session_factory, job1.id, extractor=_fake_extractor, validator=_fake_validator)

    async with session_factory() as db:
        reloaded = await db.get(CveAgentRule, job1.id)
        assert reloaded is not None
        assert reloaded.status == "needs_review"
        assert reloaded.draft_yaml and "CVE-2021-44228" in reloaded.draft_yaml
        assert reloaded.validation_result["verdict"] == "PASSED"
        assert reloaded.rule_candidate_id is None  # Draft-only safety!
        assert reloaded.policy_id is None          # Draft-only safety!

        # Verify zero writes to rule_candidates / response_policies before approval
        assert await db.scalar(select(func.count()).select_from(RuleCandidate)) == 0
        assert await db.scalar(select(func.count()).select_from(ResponsePolicy)) == 0

        # Verify all 5 real steps executed and recorded real DB numbers
        step_keys = [s["step"] for s in reloaded.steps]
        assert step_keys == [
            "load_context",
            "extract_intent",
            "check_telemetry",
            "compile_draft",
            "validate_agent_b",
        ]
        ctx_step = reloaded.steps[0]
        assert "10.0" in ctx_step["detail"] and "CISA KEV" in ctx_step["detail"]
        tel_step = reloaded.steps[2]
        assert "1 Agent" in tel_step["detail"] and "1 sự cố" in tel_step["detail"]

        # 3. SSE replay stream contains real steps, draft, validation, done (leaving & returning)
        chunks = [c async for c in jw.stream_job_events(session_factory, job1.id)]
        joined = "".join(chunks)
        assert "event: snapshot" in joined
        assert "event: step" in joined
        assert "event: draft" in joined
        assert "event: validation" in joined
        assert "event: done" in joined

        # 4. Analyst edits draft YAML manually -> Agent B re-validates (still draft-only)
        edited_yaml = reloaded.draft_yaml.replace("level: critical", "level: high")
        edited = await jw.update_draft_and_revalidate(db, job1.id, edited_yaml, validator=_fake_validator)
        assert edited.status == "needs_review"
        assert "level: high" in edited.draft_yaml
        assert len(edited.steps) == 6
        assert edited.steps[-1]["step"].startswith("manual_revalidate_")
        assert await db.scalar(select(func.count()).select_from(ResponsePolicy)) == 0

        # 5. Admin approves -> single transaction into RuleCandidate + ResponsePolicy (alert-only)
        res = await commit_mod.commit_rule(
            db,
            edited.draft_yaml,
            actor="soc-admin",
            citations=edited.source_links,
            validate=_fake_validator,
            job=edited,
        )
        assert res["status"] == "COMMITTED"
        assert res["mode"] == "alert_only"

        # Verify persistence after reload
        final_job = await db.get(CveAgentRule, job1.id)
        assert final_job.status == "active"
        assert final_job.rule_candidate_id == res["rule_candidate_id"]
        assert final_job.policy_id == res["policy_id"]
        pol = await db.get(ResponsePolicy, final_job.policy_id)
        assert pol is not None
        assert pol.action_type == "alert"
        assert pol.is_active is True


@pytest.mark.asyncio
async def test_job_endpoints_respect_feature_flag(monkeypatch):
    monkeypatch.setattr(settings, "AI_CVE_AGENT_ENABLED", False)
    with pytest.raises(HTTPException) as exc:
        router_mod._enabled()
    assert exc.value.status_code == 404
