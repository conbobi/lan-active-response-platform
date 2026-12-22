"""Chat-completion for the CVE agent loop (agent A). Model comes from settings.AI_CHAT_MODEL, never hardcoded.

Cloud by default (Gemini via REST, key from env GEMINI_API_KEY / GOOGLE_API_KEY). A model name that looks local
(``sec…``, ``ollama…``, ``local:…``) is served by the existing Ollama client instead — so Foundation-Sec on
AI_MODEL (agent C, incident triage) is untouched.

Only the messages built by the loop are sent out: a static system prompt, the user's public question, and public
CVE/KEV tool results. No incident, IP, process or account data is ever placed in a message here.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any, AsyncIterator, Dict, List, Optional

import httpx

from app.core.config import settings

logger = logging.getLogger("larp.cve_agent.model")
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
GEMINI_STREAM_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:streamGenerateContent"
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://ollama:11434")


class ModelUnavailable(RuntimeError):
    """The configured chat model cannot be reached (missing key, network, or bad response)."""


def _is_local(model: str) -> bool:
    m = model.lower()
    return m.startswith(("sec", "ollama", "local:", "foundation"))


async def complete(messages: List[Dict[str, str]], *, model: Optional[str] = None,
                   timeout: float = 45.0) -> str:
    """Return the model's text reply for a list of {role, content} messages (roles: system/user/assistant)."""
    model = model or settings.AI_CHAT_MODEL
    if _is_local(model):
        return await _complete_local(messages, model)
    return await _complete_gemini(messages, model, timeout)


async def _complete_local(messages: List[Dict[str, str]], model: str) -> str:
    from app.services.ai.ai_client import AIClient

    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system") or None
    prompt = "\n\n".join(f"[{m['role']}] {m['content']}" for m in messages if m["role"] != "system")
    name = model.split(":", 1)[1] if model.lower().startswith("local:") else model
    try:
        result = await AIClient(model=name).generate(prompt, system=system, strict=True, format_schema="")
    except Exception as exc:  # noqa: BLE001
        raise ModelUnavailable(f"local model '{name}' failed: {type(exc).__name__}") from exc
    return str(result.get("answer", ""))


async def _complete_gemini(messages: List[Dict[str, str]], model: str, timeout: float) -> str:
    key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if not key:
        raise ModelUnavailable("no cloud API key: set GEMINI_API_KEY (or GOOGLE_API_KEY), "
                               "or point AI_CHAT_MODEL at a local model (e.g. sec-q5:latest)")
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    contents: List[Dict[str, Any]] = []
    for m in messages:
        if m["role"] == "system":
            continue
        contents.append({"role": "model" if m["role"] == "assistant" else "user",
                         "parts": [{"text": m["content"]}]})
    body: Dict[str, Any] = {"contents": contents,
                            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1024}}
    if system:
        body["systemInstruction"] = {"parts": [{"text": system}]}
    url = GEMINI_URL.format(model=model)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, json=body, headers={"x-goog-api-key": key})  # key in header, not URL/logs
            resp.raise_for_status()
            data = resp.json()
    except httpx.HTTPStatusError as exc:
        raise ModelUnavailable(f"cloud model answered {exc.response.status_code}") from exc
    except httpx.HTTPError as exc:
        raise ModelUnavailable(f"cloud model unreachable: {type(exc).__name__}") from exc
    try:
        return "".join(p.get("text", "") for p in data["candidates"][0]["content"]["parts"])
    except (KeyError, IndexError, TypeError) as exc:
        raise ModelUnavailable("cloud model returned an unexpected shape") from exc


async def stream(messages: List[Dict[str, str]], *, model: Optional[str] = None, timeout: float = 120.0,
                 transport: Optional[httpx.AsyncBaseTransport] = None) -> AsyncIterator[str]:
    """Yield the model reply as text chunks. Same interface for cloud (Gemini SSE) and local (Ollama stream).

    If no cloud key is set and the model is a cloud name, falls back to the local model so streaming still works.
    """
    model = model or settings.AI_CHAT_MODEL
    if _is_local(model):
        async for chunk in _stream_local(messages, model, timeout, transport):
            yield chunk
        return
    if not (os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")):
        # 4a: no cloud key -> run the internal model (e.g. sec-q5), still streamed.
        from app.services.ai.ai_client import DEFAULT_MODEL
        logger.info("No cloud key: streaming via local model '%s' instead of '%s'.", DEFAULT_MODEL, model)
        async for chunk in _stream_local(messages, DEFAULT_MODEL, timeout, transport):
            yield chunk
        return
    async for chunk in _stream_gemini(messages, model, timeout, transport):
        yield chunk


async def _stream_local(messages: List[Dict[str, str]], model: str, timeout: float,
                        transport: Optional[httpx.AsyncBaseTransport] = None) -> AsyncIterator[str]:
    name = model.split(":", 1)[1] if model.lower().startswith("local:") else model
    payload = {"model": name, "messages": messages, "stream": True,
               "keep_alive": os.getenv("AI_KEEP_ALIVE") or "30m",
               "options": {"temperature": 0.2, "top_p": 0.9}}
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=10.0), transport=transport) as client:
            async with client.stream("POST", f"{OLLAMA_URL}/api/chat", json=payload) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line.strip():
                        continue
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(data, dict) and "error" in data:
                        raise ModelUnavailable(f"local model error: {str(data['error'])[:80]}")
                    piece = (data.get("message") or {}).get("content") if isinstance(data, dict) else None
                    if piece:
                        yield piece
    except httpx.HTTPError as exc:
        raise ModelUnavailable(f"local model unreachable: {type(exc).__name__}") from exc


async def _stream_gemini(messages: List[Dict[str, str]], model: str, timeout: float,
                         transport: Optional[httpx.AsyncBaseTransport] = None) -> AsyncIterator[str]:
    key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    contents = [{"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
                for m in messages if m["role"] != "system"]
    body: Dict[str, Any] = {"contents": contents, "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1024}}
    if system:
        body["systemInstruction"] = {"parts": [{"text": system}]}
    url = GEMINI_STREAM_URL.format(model=model)
    try:
        async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
            async with client.stream("POST", url, json=body, params={"alt": "sse"},
                                     headers={"x-goog-api-key": key}) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line.startswith("data:"):
                        continue
                    chunk = line[5:].strip()
                    if not chunk or chunk == "[DONE]":
                        continue
                    try:
                        data = json.loads(chunk)
                        for part in data["candidates"][0]["content"]["parts"]:
                            if part.get("text"):
                                yield part["text"]
                    except (json.JSONDecodeError, KeyError, IndexError, TypeError):
                        continue
    except httpx.HTTPStatusError as exc:
        raise ModelUnavailable(f"cloud model answered {exc.response.status_code}") from exc
    except httpx.HTTPError as exc:
        raise ModelUnavailable(f"cloud model unreachable: {type(exc).__name__}") from exc
