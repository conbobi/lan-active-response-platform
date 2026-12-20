"""Tests for triage content-reuse (find_reusable_analysis + analyze_incident short-circuit) and the
auto-triage cooldown guard. Together they stop the same incident from calling Ollama repeatedly."""
from __future__ import annotations

import asyncio

import pytest

from app.models.ai_analysis import AIAnalysis
from app.models.decision_trace import AIAnalysisRun
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.services.ai import ai_triage_service, auto_triage_guard
from app.services.ai.ai_client import ai_client
from app.services.ai.alert_context_projector import evidence_version
from app.services.ai.decision_trace import trace_broker
from test_http_response_assist import lab  # noqa: F401

MODEL = "sec-q5:test"


async def _seed(factory, *, inc_id, with_run=True, run_status="COMPLETED",
                run_version=None, run_model=None):
    """Seed one incident + its stored AIAnalysis and (optionally) a prior run pointing at it.
    Returns (incident_id, version, analysis_id)."""
    async with factory.begin() as db:
        db.add(Incident(
            id=inc_id, agent_id="agent-x", title="Test incident", description="seed",
            severity=IncidentSeverity.MEDIUM, status=IncidentStatus.OPEN,
            risk_score=55.0, detection_evidence={"rule_id": "r1", "k": "v"},
        ))
    async with factory() as db:
        inc = await db.get(Incident, inc_id)
        version = evidence_version(inc)
    analysis_id = f"ai_{inc_id}"
    async with factory.begin() as db:
        db.add(AIAnalysis(
            id=analysis_id, incident_id=inc_id, analysis_type="triage",
            summary="stored summary", model_name=MODEL, confidence=0.8,
        ))
        if with_run:
            db.add(AIAnalysisRun(
                id=f"run_{inc_id}", incident_id=inc_id, task_type="incident_analysis",
                status=run_status, evidence_version=run_version or version,
                model_name=run_model or MODEL, analysis_id=analysis_id,
            ))
    return inc_id, version, analysis_id


class _RecordingQueue:
    """Stand-in for triage_queue: records submit() calls (= a model path) and resolves instantly."""

    def __init__(self):
        self.calls = []

    def submit(self, key, run):
        self.calls.append(key)

        async def _coro():
            return "MODEL_RAN"

        return asyncio.ensure_future(_coro())


# ---------------------------------------------------------------------------
# 1. find_reusable_analysis
# ---------------------------------------------------------------------------

async def test_find_reusable_matches_version_and_model(lab, monkeypatch):
    _, factory = lab
    monkeypatch.setattr(ai_client, "model", MODEL)
    inc_id, version, analysis_id = await _seed(factory, inc_id="inc_reuse1")
    async with factory() as db:
        hit = await trace_broker.find_reusable_analysis(db, inc_id, version, MODEL)
    assert hit is not None
    analysis, run_id = hit
    assert analysis.id == analysis_id
    assert run_id == "run_inc_reuse1"


async def test_find_reusable_rejects_wrong_version_model_or_status(lab, monkeypatch):
    _, factory = lab
    monkeypatch.setattr(ai_client, "model", MODEL)
    inc_id, version, _ = await _seed(factory, inc_id="inc_reuse2")
    async with factory() as db:
        assert await trace_broker.find_reusable_analysis(db, inc_id, "other-version", MODEL) is None
        assert await trace_broker.find_reusable_analysis(db, inc_id, version, "other-model") is None
    # A run that is not COMPLETED must not be reused.
    inc2, version2, _ = await _seed(factory, inc_id="inc_reuse3", run_status="RUNNING")
    async with factory() as db:
        assert await trace_broker.find_reusable_analysis(db, inc2, version2, MODEL) is None


# ---------------------------------------------------------------------------
# 2. analyze_incident short-circuit
# ---------------------------------------------------------------------------

async def test_auto_triage_reuses_without_model_call(lab, monkeypatch):
    _, factory = lab
    monkeypatch.setattr(ai_client, "model", MODEL)
    monkeypatch.setattr(ai_triage_service, "AsyncSessionLocal", factory)
    queue = _RecordingQueue()
    monkeypatch.setattr(ai_triage_service, "triage_queue", queue)
    inc_id, _, analysis_id = await _seed(factory, inc_id="inc_auto1")

    # Automatic (manual=False) + same evidence_version → reuse stored analysis, no model call.
    result = await ai_triage_service.AITriageService().analyze_incident(inc_id)
    assert queue.calls == []
    assert getattr(result, "id", None) == analysis_id

    # Manual "Làm mới" (manual=True) → reuse skipped, model path taken.
    result_manual = await ai_triage_service.AITriageService().analyze_incident(inc_id, manual=True)
    assert len(queue.calls) == 1
    assert result_manual == "MODEL_RAN"


async def test_auto_triage_runs_when_evidence_version_differs(lab, monkeypatch):
    _, factory = lab
    monkeypatch.setattr(ai_client, "model", MODEL)
    monkeypatch.setattr(ai_triage_service, "AsyncSessionLocal", factory)
    queue = _RecordingQueue()
    monkeypatch.setattr(ai_triage_service, "triage_queue", queue)
    # Stored run carries a stale evidence_version → no reuse, must call the model path.
    inc_id, _, _ = await _seed(factory, inc_id="inc_auto2", run_version="stale-version")
    result = await ai_triage_service.AITriageService().analyze_incident(inc_id)
    assert len(queue.calls) == 1
    assert result == "MODEL_RAN"


# ---------------------------------------------------------------------------
# 3. cooldown guard
# ---------------------------------------------------------------------------

def test_cooldown_skips_repeat_within_window(monkeypatch):
    monkeypatch.setenv("AI_AUTO_TRIAGE_COOLDOWN_SECONDS", "120")
    auto_triage_guard.reset()
    assert auto_triage_guard.should_skip_auto_triage("incX", "medium", now=1000.0) is False  # first
    assert auto_triage_guard.should_skip_auto_triage("incX", "medium", now=1010.0) is True   # within 120s
    assert auto_triage_guard.should_skip_auto_triage("incX", "medium", now=1200.0) is False  # after 200s


def test_cooldown_escalation_always_runs(monkeypatch):
    monkeypatch.setenv("AI_AUTO_TRIAGE_COOLDOWN_SECONDS", "120")
    auto_triage_guard.reset()
    assert auto_triage_guard.should_skip_auto_triage("incY", "medium", now=0.0) is False
    assert auto_triage_guard.should_skip_auto_triage("incY", "low", now=5.0) is True      # lower → skip
    assert auto_triage_guard.should_skip_auto_triage("incY", "medium", now=6.0) is True   # same → skip
    assert auto_triage_guard.should_skip_auto_triage("incY", "high", now=7.0) is False    # escalate → run
    assert auto_triage_guard.should_skip_auto_triage("incY", "high", now=8.0) is True     # same high → skip
    assert auto_triage_guard.should_skip_auto_triage("incY", "critical", now=9.0) is False  # escalate → run


def test_cooldown_disabled_when_nonpositive(monkeypatch):
    monkeypatch.setenv("AI_AUTO_TRIAGE_COOLDOWN_SECONDS", "0")
    auto_triage_guard.reset()
    assert auto_triage_guard.should_skip_auto_triage("incZ", "medium", now=0.0) is False
    assert auto_triage_guard.should_skip_auto_triage("incZ", "medium", now=1.0) is False  # never skips


def test_cooldown_accepts_enum_severity(monkeypatch):
    monkeypatch.setenv("AI_AUTO_TRIAGE_COOLDOWN_SECONDS", "120")
    auto_triage_guard.reset()
    assert auto_triage_guard.should_skip_auto_triage("incE", IncidentSeverity.HIGH, now=0.0) is False
    assert auto_triage_guard.should_skip_auto_triage("incE", IncidentSeverity.HIGH, now=1.0) is True
