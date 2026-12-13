"""AI waits have no time limit by default (operator choice 2026-12-13: wait for the model rather than fall back).

Triage used to give up after 20 s in the queue and 120/180 s on the model, the Q&A after 420 s; each limit is now
off unless its variable is set to a number of seconds.
"""
from __future__ import annotations

import asyncio

import httpx
import pytest

from app.services.ai import ai_client as ai_client_module
from app.services.ai import ai_triage_service, risk_analyst
from app.services.ai.ai_client import AIClient, time_limit
from app.services.ai.ollama_json import GenerationError, raw_generate

LIMITS = ("AI_TRIAGE_TIMEOUT_SECONDS", "AI_TRIAGE_QUEUE_WAIT_SECONDS", "AI_ANALYST_TIMEOUT_SECONDS")


@pytest.fixture
def no_limits_set(monkeypatch):
    for name in LIMITS:
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("raw, expected", [
    (None, None), ("", None), ("0", None), ("none", None), ("Unlimited", None), ("-5", None),
    ("90", 90.0), ("1.5", 1.5), ("abc", None),
])
def test_time_limit_parsing(monkeypatch, raw, expected):
    if raw is None:
        monkeypatch.delenv("X_LIMIT", raising=False)
    else:
        monkeypatch.setenv("X_LIMIT", raw)
    assert time_limit("X_LIMIT") == expected


def test_unset_variable_keeps_the_callers_default(monkeypatch):
    monkeypatch.delenv("X_LIMIT", raising=False)
    assert time_limit("X_LIMIT", 120.0) == 120.0          # harvest and the other assistants keep their bounds
    monkeypatch.setenv("X_LIMIT", "0")
    assert time_limit("X_LIMIT", 120.0) is None


def test_triage_and_qa_wait_without_limit_by_default(no_limits_set):
    assert ai_triage_service.queue_wait_seconds() is None
    assert ai_triage_service.triage_timeout_seconds() is None
    assert ai_triage_service._at(100.0, None) is None
    assert risk_analyst.analyst_timeout_seconds() is None
    client_timeout = AIClient().timeout
    assert client_timeout.read is None and client_timeout.connect == 10.0


def test_configured_limits_still_apply(monkeypatch):
    monkeypatch.setenv("AI_TRIAGE_TIMEOUT_SECONDS", "300")
    monkeypatch.setenv("AI_TRIAGE_QUEUE_WAIT_SECONDS", "20")
    assert ai_triage_service.triage_timeout_seconds() == 300.0
    assert ai_triage_service._at(100.0, 300.0, 5) == 395.0
    assert ai_triage_service._at(100.0, ai_triage_service.queue_wait_seconds()) == 120.0
    assert AIClient().timeout.read == 300.0


@pytest.mark.asyncio
async def test_unlimited_model_call_waits_for_a_slow_answer(monkeypatch, no_limits_set):
    async def slow(request):
        await asyncio.sleep(1.2)
        return httpx.Response(200, json={"response": '{"ok": true}'})

    transport = httpx.MockTransport(slow)
    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **k: real(*a, **{**k, "transport": transport}))
    text = await raw_generate("http://ollama", "m", "s", "u", {"type": "object"},
                              timeout_env="AI_ANALYST_TIMEOUT_SECONDS", default_timeout=None)
    assert text == '{"ok": true}'
    monkeypatch.setenv("AI_ANALYST_TIMEOUT_SECONDS", "0.3")
    with pytest.raises(GenerationError):
        await raw_generate("http://ollama", "m", "s", "u", {"type": "object"},
                           timeout_env="AI_ANALYST_TIMEOUT_SECONDS", default_timeout=None)
    assert ai_client_module.time_limit("AI_ANALYST_TIMEOUT_SECONDS") == 0.3
