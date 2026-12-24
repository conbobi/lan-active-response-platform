"""Shared Gemini REST client with API-key rotation.

Used by (1) the CVE chat / Telegram loop (text + streaming) and (2) the incident analyst (JSON). It rotates across
GEMINI_API_KEY, GEMINI_API_KEY_2, GEMINI_API_KEY_3 (GOOGLE_API_KEY is an alias for slot #1). On a quota answer
(HTTP 429 / RESOURCE_EXHAUSTED) the key is cooled down for a few minutes and the next key is tried; on 401/403 the
key is marked invalid and skipped for the rest of the process; a transient 5xx / timeout / network error retries
briefly on the SAME key and does not count as quota. When no key can be used, AllKeysExhausted is raised so the
caller can fall back to a local model. A key VALUE is never logged - only its 1-based index (#1, #2, ...).

This changes only the SOURCE of the key and adds rotation; it does not change the request body, model or prompt of
any existing caller.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple

import httpx

logger = logging.getLogger("larp.ai.gemini")

_GEN_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
_STREAM_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:streamGenerateContent"

# Key env names in rotation order; slot #1 also accepts GOOGLE_API_KEY. Read at call time so a restart picks up .env.
_KEY_ENVS: Tuple[Tuple[str, ...], ...] = (
    ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    ("GEMINI_API_KEY_2",),
    ("GEMINI_API_KEY_3",),
)

# Process-local rotation state, keyed by 1-based slot index.
_cooldown_until: Dict[int, float] = {}
_invalid: set[int] = set()


class AllKeysExhausted(RuntimeError):
    """No configured Gemini key is usable right now (none set, all invalid, or all in quota cooldown)."""


class ModelError(RuntimeError):
    """Gemini returned a non-retriable error (bad request, or an unexpected/invalid response shape)."""


def _cooldown_seconds() -> int:
    try:
        return max(5, int(os.getenv("GEMINI_KEY_COOLDOWN_SECONDS", "120")))
    except ValueError:
        return 120


def _transient_retries() -> int:
    try:
        return max(0, int(os.getenv("GEMINI_TRANSIENT_RETRIES", "2")))
    except ValueError:
        return 2


def _pool() -> List[Tuple[int, str]]:
    """(1-based index, key) for every configured non-empty key env, in rotation order."""
    out: List[Tuple[int, str]] = []
    for idx, names in enumerate(_KEY_ENVS, start=1):
        value = ""
        for name in names:
            value = (os.getenv(name) or "").strip()
            if value:
                break
        if value:
            out.append((idx, value))
    return out


def has_key() -> bool:
    """True when at least one Gemini key env is set (used to decide cloud-vs-local before a call)."""
    return bool(_pool())


def reset_state() -> None:
    """Clear cooldown / invalid marks. For tests and for an operator-triggered reset."""
    _cooldown_until.clear()
    _invalid.clear()


def _mark_from_status(idx: int, code: int) -> str:
    """Record a key's fate from an HTTP status. Returns 'rotate' (try next key) or 'raise' (fatal)."""
    if code in (401, 403):
        _invalid.add(idx)
        logger.warning("Gemini: key #%d bi tu choi (HTTP %d) - danh dau khong dung trong phien nay.", idx, code)
        return "rotate"
    if code == 429:
        _cooldown_until[idx] = time.monotonic() + _cooldown_seconds()
        logger.warning("Gemini: key #%d het han ngach (HTTP 429) - nghi %ds, chuyen sang key ke tiep.",
                       idx, _cooldown_seconds())
        return "rotate"
    return "raise"


def _skip(idx: int, now: float) -> bool:
    return idx in _invalid or _cooldown_until.get(idx, 0.0) > now


async def generate(model: str, body: Dict[str, Any], *, timeout: float = 45.0,
                   transport: Optional[httpx.AsyncBaseTransport] = None) -> Dict[str, Any]:
    """One generateContent call with key rotation. Returns the parsed Gemini response JSON."""
    pool = _pool()
    if not pool:
        raise AllKeysExhausted("Chua cau hinh GEMINI_API_KEY nao.")
    url = _GEN_URL.format(model=model)
    last: Optional[Exception] = None
    retries = _transient_retries()
    for idx, key in pool:
        if _skip(idx, time.monotonic()):
            continue
        for attempt in range(retries + 1):
            try:
                async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
                    resp = await client.post(url, json=body, headers={"x-goog-api-key": key})
                    resp.raise_for_status()
                    return resp.json()
            except httpx.HTTPStatusError as exc:
                last = exc
                code = exc.response.status_code
                if _mark_from_status(idx, code) == "rotate":
                    break  # next key
                if 500 <= code < 600:
                    if attempt < retries:
                        await asyncio.sleep(0.5 * (attempt + 1))
                        continue
                    break  # transient budget spent on this key -> next key, no cooldown
                raise ModelError(f"Gemini tra loi HTTP {code}") from exc
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last = exc
                if attempt < retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break  # next key
    raise AllKeysExhausted("Moi key Gemini deu het han ngach hoac khong dung duoc.") from last


async def stream_events(model: str, body: Dict[str, Any], *, timeout: float = 120.0,
                        transport: Optional[httpx.AsyncBaseTransport] = None) -> AsyncIterator[Dict[str, Any]]:
    """Yield parsed SSE event dicts from streamGenerateContent, rotating keys on the initial response only."""
    pool = _pool()
    if not pool:
        raise AllKeysExhausted("Chua cau hinh GEMINI_API_KEY nao.")
    url = _STREAM_URL.format(model=model)
    last: Optional[Exception] = None
    for idx, key in pool:
        if _skip(idx, time.monotonic()):
            continue
        try:
            async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
                async with client.stream("POST", url, json=body, params={"alt": "sse"},
                                         headers={"x-goog-api-key": key}) as resp:
                    try:
                        resp.raise_for_status()
                    except httpx.HTTPStatusError as exc:
                        last = exc
                        if _mark_from_status(idx, resp.status_code) == "rotate":
                            continue  # next key
                        raise ModelError(f"Gemini stream loi HTTP {resp.status_code}") from exc
                    async for line in resp.aiter_lines():
                        if not line.startswith("data:"):
                            continue
                        chunk = line[5:].strip()
                        if not chunk or chunk == "[DONE]":
                            continue
                        try:
                            yield json.loads(chunk)
                        except json.JSONDecodeError:
                            continue
                    return
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last = exc
            continue
    raise AllKeysExhausted("Moi key Gemini deu het han ngach hoac khong dung duoc.") from last


_SCHEMA_KEYS = {"type", "properties", "required", "items", "enum", "nullable", "description"}


def _gemini_schema(schema: Dict[str, Any]) -> Dict[str, Any]:
    """Reduce a JSON schema to the subset Gemini responseSchema accepts (type uppercased; no pattern/maxLength/etc).

    The dropped constraints (fact-id pattern, item/length caps, additionalProperties) are enforced downstream by
    verify_answer and the result builder, so losing them here only relaxes the model's own shaping.
    """
    if not isinstance(schema, dict):
        return {}
    out: Dict[str, Any] = {}
    for key, value in schema.items():
        if key not in _SCHEMA_KEYS:
            continue
        if key == "type" and isinstance(value, str):
            out[key] = value.upper()
        elif key == "properties" and isinstance(value, dict):
            out[key] = {k: _gemini_schema(v) for k, v in value.items()}
        elif key == "items":
            out[key] = _gemini_schema(value)
        else:
            out[key] = value
    return out


async def generate_json(system: str, user: str, schema: Dict[str, Any], *, model: str,
                        num_predict: int = 400, temperature: float = 0.1, timeout: float = 45.0,
                        transport: Optional[httpx.AsyncBaseTransport] = None) -> Dict[str, Any]:
    """Structured-JSON generation for the analyst: responseMimeType application/json + a reduced responseSchema.

    Returns the parsed object. Raises AllKeysExhausted (fall back to local) or ModelError (unusable output).
    """
    body: Dict[str, Any] = {
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "generationConfig": {
            "temperature": temperature,
            "maxOutputTokens": num_predict,
            "responseMimeType": "application/json",
            "responseSchema": _gemini_schema(schema),
        },
    }
    if system:
        body["systemInstruction"] = {"parts": [{"text": system}]}
    data = await generate(model, body, timeout=timeout, transport=transport)
    try:
        text = "".join(p.get("text", "") for p in data["candidates"][0]["content"]["parts"])
    except (KeyError, IndexError, TypeError) as exc:
        raise ModelError("Gemini tra ve cau truc khong mong doi") from exc
    try:
        parsed = json.loads(text)
    except ValueError as exc:
        raise ModelError("Gemini khong tra ve JSON hop le") from exc
    if not isinstance(parsed, dict):
        raise ModelError("Gemini tra ve JSON khong phai object")
    return parsed
