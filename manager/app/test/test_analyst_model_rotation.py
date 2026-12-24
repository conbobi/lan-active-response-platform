"""Analyst model switch + shared Gemini key rotation. No live network: httpx.MockTransport everywhere.

Covers the five acceptance scenarios: Gemini primary, 429->rotate to next key, all-keys-exhausted->local fallback,
sec-q5 removed from the analyst path (triage/Agent B unchanged), and a short keep_alive on the fallback model.
"""
from __future__ import annotations

import json
import logging

import httpx
import pytest

from app.services.ai import gemini_client as G
from app.services.ai import ollama_json as OJ
from app.services.ai import risk_analyst as RA
from app.services.ai.risk_analyst import ANSWER_SCHEMA
from app.services.cve_agent import model as M

VALID = {"conclusion": "Su co co that.", "fact_ids": ["F1"], "recommendations": ["Chan IP nguon."]}


def _gemini_ok(text):
    return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": text}]}}]})


def _quota():
    return httpx.Response(429, json={"error": {"status": "RESOURCE_EXHAUSTED"}})


def _set_keys(monkeypatch, **kv):
    for name in ("GEMINI_API_KEY", "GEMINI_API_KEY_2", "GEMINI_API_KEY_3", "GOOGLE_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    for name, val in kv.items():
        monkeypatch.setenv(name, val)
    monkeypatch.setenv("GEMINI_TRANSIENT_RETRIES", "0")
    G.reset_state()


# 1) 429 on key #1 -> rotate to key #2; cooldown set on #1; logs the index, never the key value.
async def test_rotation_skips_quota_key_logs_index_not_value(monkeypatch, caplog):
    _set_keys(monkeypatch, GEMINI_API_KEY="KEY_ONE_SECRET", GEMINI_API_KEY_2="KEY_TWO_SECRET")
    seen = []

    def handler(request):
        key = request.headers.get("x-goog-api-key")
        seen.append(key)
        return _gemini_ok("ok") if key == "KEY_TWO_SECRET" else _quota()

    caplog.set_level(logging.WARNING, logger="larp.ai.gemini")
    data = await G.generate("gemini-x", {"contents": []}, timeout=5.0, transport=httpx.MockTransport(handler))
    assert data["candidates"][0]["content"]["parts"][0]["text"] == "ok"
    assert seen == ["KEY_ONE_SECRET", "KEY_TWO_SECRET"]
    assert 1 in G._cooldown_until and 2 not in G._cooldown_until
    logs = " ".join(r.getMessage() for r in caplog.records)
    assert "KEY_ONE_SECRET" not in logs and "KEY_TWO_SECRET" not in logs
    assert "#1" in logs


# 2) every key over quota -> AllKeysExhausted (the caller then falls back to the local model).
async def test_all_keys_exhausted_raises(monkeypatch):
    _set_keys(monkeypatch, GEMINI_API_KEY="K1", GEMINI_API_KEY_2="K2")
    with pytest.raises(G.AllKeysExhausted):
        await G.generate("gemini-x", {"contents": []}, timeout=5.0, transport=httpx.MockTransport(lambda r: _quota()))


# 3) 401/403 marks a key invalid and skips it on later calls (not just a cooldown).
async def test_bad_key_marked_invalid_and_skipped(monkeypatch):
    _set_keys(monkeypatch, GEMINI_API_KEY="BAD", GEMINI_API_KEY_2="GOOD")
    seen = []

    def handler(request):
        key = request.headers.get("x-goog-api-key")
        seen.append(key)
        return _gemini_ok("ok") if key == "GOOD" else httpx.Response(403, json={})

    transport = httpx.MockTransport(handler)
    await G.generate("m", {"contents": []}, timeout=5.0, transport=transport)
    assert 1 in G._invalid
    seen.clear()
    await G.generate("m", {"contents": []}, timeout=5.0, transport=transport)
    assert seen == ["GOOD"]  # invalid key #1 never tried again


# 4) a transient 5xx retries the SAME key, then moves on WITHOUT cooling it down (not a quota event).
async def test_transient_5xx_retries_same_key_no_cooldown(monkeypatch):
    _set_keys(monkeypatch, GEMINI_API_KEY="K1", GEMINI_API_KEY_2="K2")
    monkeypatch.setenv("GEMINI_TRANSIENT_RETRIES", "1")
    calls = {"K1": 0, "K2": 0}

    def handler(request):
        key = request.headers.get("x-goog-api-key")
        calls[key] += 1
        return _gemini_ok("ok") if key == "K2" else httpx.Response(503, json={})

    data = await G.generate("m", {"contents": []}, timeout=5.0, transport=httpx.MockTransport(handler))
    assert data["candidates"][0]["content"]["parts"][0]["text"] == "ok"
    assert calls["K1"] == 2  # original attempt + one retry on the same key
    assert 1 not in G._cooldown_until  # transient, not quota -> no cooldown


# 5) generate_json sets JSON mime + an uppercased responseSchema (no additionalProperties) and parses the object.
async def test_generate_json_response_schema_and_parse(monkeypatch):
    _set_keys(monkeypatch, GEMINI_API_KEY="K1")
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        return _gemini_ok(json.dumps(VALID))

    out = await G.generate_json("SYS", "USER", ANSWER_SCHEMA, model="gemini-x", num_predict=200,
                                transport=httpx.MockTransport(handler))
    assert out == VALID
    gc = captured["body"]["generationConfig"]
    assert gc["responseMimeType"] == "application/json"
    assert gc["responseSchema"]["type"] == "OBJECT"
    assert gc["responseSchema"]["properties"]["conclusion"]["type"] == "STRING"
    assert "additionalProperties" not in gc["responseSchema"]
    assert captured["body"]["systemInstruction"]["parts"][0]["text"] == "SYS"


# 6) qwen fallback uses /api/chat, passes a short keep_alive and the schema, returns a parsed object.
async def test_chat_generate_json_keep_alive_and_chat_api():
    captured = {}

    def handler(request):
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"message": {"content": json.dumps(VALID)}, "done": True, "eval_count": 7})

    out = await OJ.chat_generate_json("http://ollama:11434", "qwen2.5:7b-instruct-q4_K_M", "SYS", "USER",
                                      ANSWER_SCHEMA, keep_alive="30s", transport=httpx.MockTransport(handler))
    assert out == VALID
    assert captured["path"].endswith("/api/chat")
    assert captured["body"]["keep_alive"] == "30s"
    assert captured["body"]["format"]["required"] == ANSWER_SCHEMA["required"]
    assert captured["body"]["messages"][0]["role"] == "system"


# 7) the analyst defaults to the cloud model; triage / Agent B stay on Foundation-Sec (sec-q5).
def test_analyst_default_cloud_triage_and_agentb_unchanged(monkeypatch):
    monkeypatch.delenv("AI_ANALYST_MODEL", raising=False)
    primary = RA.analyst_primary_model()
    assert not RA._is_local_name(primary)           # analyst primary is a cloud/Gemini model
    assert "sec-q5" not in primary                   # analyst no longer points at Foundation-Sec
    assert "qwen" in RA.analyst_local_model().lower()
    from app.services.ai.ai_client import DEFAULT_MODEL
    from app.services.ai.validation_service import VALIDATION_EXPLANATION_MODEL
    assert DEFAULT_MODEL == "sec-q5:latest"          # triage / assistants unchanged
    assert VALIDATION_EXPLANATION_MODEL == DEFAULT_MODEL  # Agent B unchanged
    monkeypatch.setenv("AI_ANALYST_MODEL", "qwen2.5:7b-instruct-q4_K_M")
    assert RA._is_local_name(RA.analyst_primary_model())  # an explicit local override is honoured


# 8) CVE-chat / Telegram streaming still works end-to-end through the shared client (behaviour unchanged).
async def test_cve_chat_stream_through_shared_client(monkeypatch):
    _set_keys(monkeypatch, GEMINI_API_KEY="K1")
    sse = (b'data: {"candidates":[{"content":{"parts":[{"text":"Xin "}]}}]}\n\n'
           b'data: {"candidates":[{"content":{"parts":[{"text":"chao"}]}}]}\n\n')
    transport = httpx.MockTransport(lambda r: httpx.Response(200, content=sse))
    chunks = []
    async for piece in M.stream([{"role": "user", "content": "hi"}], model="gemini-x", transport=transport):
        chunks.append(piece)
    assert "".join(chunks) == "Xin chao"



# 9) escalation budget: a Gemini-primary call gets ONE local (Qwen) revision turn so a gate-rejected Gemini
#    answer can be retried on-host before the tier-1 summary; a local-only model keeps the default budget.
def test_gemini_primary_grants_one_local_escalation_turn(monkeypatch):
    _set_keys(monkeypatch, GEMINI_API_KEY="K1")                     # a key is configured
    monkeypatch.setenv("AI_ANALYST_FORCE_LOCAL", "0")               # override the autouse force-local fixture
    monkeypatch.delenv("AI_ANALYST_MAX_REVISIONS", raising=False)   # default 0 revisions
    assert RA._use_gemini_first("gemini-flash-lite-latest") is True
    assert RA.analyst_revisions_for("gemini-flash-lite-latest") == 1   # guaranteed local escalation turn
    assert RA._use_gemini_first("qwen2.5:7b-instruct-q4_K_M") is False
    assert RA.analyst_revisions_for("qwen2.5:7b-instruct-q4_K_M") == 0  # local-only unchanged (single call)


# 10) forced-local, a local model name, or no configured key all disable the Gemini-primary path (no cloud call).
def test_force_local_or_no_key_disables_gemini_primary(monkeypatch):
    _set_keys(monkeypatch, GEMINI_API_KEY="K1")
    monkeypatch.setenv("AI_ANALYST_FORCE_LOCAL", "1")               # operator forces on-host
    assert RA._use_gemini_first("gemini-flash-lite-latest") is False
    assert RA.analyst_revisions_for("gemini-flash-lite-latest") == 0
    monkeypatch.setenv("AI_ANALYST_FORCE_LOCAL", "0")
    _set_keys(monkeypatch)                                          # no keys configured at all
    assert RA._use_gemini_first("gemini-flash-lite-latest") is False
    assert RA.analyst_revisions_for("gemini-flash-lite-latest") == 0
