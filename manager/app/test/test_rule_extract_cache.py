"""Part C: the rule-generation model call is reused for identical input (and only then).

A cache hit must skip the ~20s model call while leaving the output identical; a different
request, a different model, or a disabled cache must still call the model. Agent B statistical
validation is unaffected and is not exercised here (it runs after this step on every create).
"""
import asyncio

import pytest

from app.services.ai import rule_assistant, rule_extract_cache


def test_key_varies_by_model_system_schema_and_prompt():
    base = dict(model="m", system="S", schema={"type": "object"}, prompt="P")
    k = rule_extract_cache.make_key(**base)
    assert k == rule_extract_cache.make_key(**base)  # stable
    assert k != rule_extract_cache.make_key(**{**base, "model": "m2"})
    assert k != rule_extract_cache.make_key(**{**base, "system": "S2"})
    assert k != rule_extract_cache.make_key(**{**base, "schema": {"type": "string"}})
    assert k != rule_extract_cache.make_key(**{**base, "prompt": "P2"})


def test_put_get_roundtrip_and_isolation():
    rule_extract_cache.clear()
    key = rule_extract_cache.make_key("m", "S", {}, "P")
    assert rule_extract_cache.get(key) is None  # miss
    rule_extract_cache.put(key, {"parent": ["nginx"]})
    got = rule_extract_cache.get(key)
    assert got == {"parent": ["nginx"]}
    got["parent"].append("mutated")  # a caller mutating its copy must not corrupt the cache
    assert rule_extract_cache.get(key) == {"parent": ["nginx"]}


def test_disabled_by_env(monkeypatch):
    rule_extract_cache.clear()
    monkeypatch.setenv("AI_RULE_CACHE", "false")
    key = rule_extract_cache.make_key("m", "S", {}, "P")
    rule_extract_cache.put(key, {"x": 1})
    assert rule_extract_cache.get(key) is None  # neither stores nor serves when disabled


def test_extract_reuses_identical_request_but_not_a_different_one(monkeypatch):
    rule_extract_cache.clear()
    calls = {"n": 0}

    async def fake_generate_json(url, model, system, user, schema, **kwargs):
        calls["n"] += 1
        return {"platform": "linux", "parent": ["nginx"], "child": ["sh"],
                "command": ["whoami"], "severity": "medium"}

    monkeypatch.setattr(rule_assistant, "generate_json", fake_generate_json)

    async def run():
        intent = rule_assistant.blank_intent()
        a, _, _ = await rule_assistant.extract_grounded("báo khi nginx sinh shell chạy whoami", intent)
        b, _, _ = await rule_assistant.extract_grounded("báo khi nginx sinh shell chạy whoami", intent)
        c, _, _ = await rule_assistant.extract_grounded("mô tả hoàn toàn khác về apache", intent)
        return a, b, c

    a, b, c = asyncio.run(run())
    assert calls["n"] == 2, "identical request should hit cache (1 call), the different one adds the 2nd"
    assert a["parent"] == b["parent"] == ["nginx"]  # cached output identical


if __name__ == "__main__":  # allow running directly
    raise SystemExit(pytest.main([__file__, "-q"]))
