"""Bounded, schema-constrained JSON generation with the local Ollama model.

The configured model (Foundation-Sec-8B-Reasoning) always reasons before answering and its chat
template has no switch to disable that, so /api/chat spends the token budget on hidden reasoning
and returns empty content. The prompt is sent raw in the model's chat format with an empty
reasoning block, so the budget goes to the JSON answer; ``format`` constrains its shape.

Every call sends the configured context size, output budget and keep-alive (``ai_client``). With
``on_token`` the answer is streamed and the callback receives the number of tokens generated so far,
so a long CPU generation can report real progress; closing the stream (cancel, timeout) makes Ollama
stop generating for that request.
"""
import asyncio
import json
import logging
import os
from typing import Awaitable, Callable, Optional

import httpx

from app.services.ai.ai_client import (DEFAULT_MODEL, DEFAULT_NUM_PREDICT, MODEL_KEEP_ALIVE, MODEL_NUM_CTX, OLLAMA_URL,
                                       time_limit)

logger = logging.getLogger("larp.ai.ollama_json")

METRIC_KEYS = ("prompt_eval_count", "eval_count", "total_duration", "load_duration", "prompt_eval_duration",
               "eval_duration")


class GenerationError(ValueError):
    """The model produced no usable answer (timeout, transport error, truncated or invalid output)."""


def chat_prompt(system: str, user: str) -> str:
    return f"<|system|>\n{system}\n<|user|>\n{user}\n<|assistant|>\n<think>\n\n</think>\n"


async def raw_generate(url: str, model: str, system: str, user: str, schema: dict, *,
                       temperature: float = 0.1, num_predict: Optional[int] = None,
                       timeout_env: str = "HARVEST_TIMEOUT_SECONDS", default_timeout: float = 120.0,
                       num_ctx: int = MODEL_NUM_CTX, metrics: dict | None = None, keep_alive: Optional[str] = None,
                       on_token: Optional[Callable[[int], Awaitable[None]]] = None) -> str:
    """One model call; returns the raw text, never retries. ``metrics`` receives Ollama's token counts and timings.

    The timeout bounds the whole call (also a streamed one), not only the wait between two chunks.
    """
    payload = {
        "model": model,
        "prompt": chat_prompt(system, user),
        "raw": True,
        "format": schema,
        "stream": on_token is not None,
        "keep_alive": keep_alive or MODEL_KEEP_ALIVE,
        "options": {"temperature": temperature, "num_predict": num_predict or DEFAULT_NUM_PREDICT, "top_p": 0.9,
                    "num_ctx": num_ctx},
    }
    seconds = time_limit(timeout_env, default_timeout)   # None: wait for the model however long it takes
    timeout = httpx.Timeout(seconds, connect=5.0)
    try:
        async with asyncio.timeout(seconds):
            async with httpx.AsyncClient(timeout=timeout) as client:
                if on_token is None:
                    resp = await client.post(f"{url}/api/generate", json=payload)
                    resp.raise_for_status()
                    body = resp.json()
                else:
                    body = await _stream(client, url, payload, on_token)
    except (TimeoutError, httpx.TimeoutException) as exc:
        raise GenerationError("Ollama generation timed out") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise GenerationError(f"Ollama generation failed: {exc}") from exc
    if isinstance(body, dict) and metrics is not None:
        metrics.update({k: body[k] for k in METRIC_KEYS if isinstance(body.get(k), int)})
    if not isinstance(body, dict) or not isinstance(body.get("response"), str):
        raise GenerationError("Ollama returned no generated text")
    if body.get("done_reason") == "length":
        raise GenerationError("Model output was truncated at the token limit")
    return body["response"]


async def _stream(client: httpx.AsyncClient, url: str, payload: dict,
                  on_token: Callable[[int], Awaitable[None]]) -> dict:
    """Read Ollama's line-delimited stream; the last chunk carries done_reason and the metrics."""
    parts = []
    async with client.stream("POST", f"{url}/api/generate", json=payload) as resp:
        resp.raise_for_status()
        async for line in resp.aiter_lines():
            if not line.strip():
                continue
            chunk = json.loads(line)
            if not isinstance(chunk, dict) or chunk.get("error"):
                raise ValueError(f"stream error: {chunk.get('error') if isinstance(chunk, dict) else chunk}")
            piece = chunk.get("response") or ""
            if piece:
                parts.append(piece)
                await on_token(len(parts))
            if chunk.get("done"):
                return {**chunk, "response": "".join(parts)}
    raise ValueError("stream ended without a final chunk")


# Known instruct families served through /api/chat (their own chat template). Everything else - Foundation-Sec
# (sec*/soc*/harvest*) and bare test names - keeps the raw template in chat_prompt().
_CHAT_TEMPLATE_PREFIXES = ("qwen", "llama", "mistral", "gemma", "phi", "deepseek", "yi", "command", "instruct")


def _uses_chat_template(model: str) -> bool:
    return str(model or "").strip().lower().startswith(_CHAT_TEMPLATE_PREFIXES)


async def generate_json(url: str, model: str, system: str, user: str, schema: dict, **kwargs) -> dict:
    if _uses_chat_template(model):
        return await chat_generate_json(url, model, system, user, schema, **kwargs)
    text = await raw_generate(url, model, system, user, schema, **kwargs)
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise GenerationError("Model output is not JSON") from exc
    if not isinstance(data, dict):
        raise GenerationError("Model output is not a JSON object")
    return data


async def _chat_stream(client: httpx.AsyncClient, url: str, payload: dict,
                       on_token: Callable[[int], Awaitable[None]]) -> tuple:
    """Read Ollama's /api/chat line stream; return (final_chunk_with_metrics, full_text)."""
    parts: list = []
    final: dict = {}
    async with client.stream("POST", f"{url}/api/chat", json=payload) as resp:
        resp.raise_for_status()
        async for line in resp.aiter_lines():
            if not line.strip():
                continue
            chunk = json.loads(line)
            if not isinstance(chunk, dict) or chunk.get("error"):
                raise ValueError(f"stream error: {chunk.get('error') if isinstance(chunk, dict) else chunk}")
            piece = (chunk.get("message") or {}).get("content") or ""
            if piece:
                parts.append(piece)
                await on_token(len(parts))
            if chunk.get("done"):
                final = dict(chunk)
                break
    return final, "".join(parts)


async def chat_generate_json(url: str, model: str, system: str, user: str, schema: dict, *,
                             temperature: float = 0.1, num_predict: Optional[int] = None,
                             timeout_env: str = "HARVEST_TIMEOUT_SECONDS", default_timeout: float = 120.0,
                             num_ctx: int = MODEL_NUM_CTX, metrics: dict | None = None,
                             keep_alive: Optional[str] = None,
                             on_token: Optional[Callable[[int], Awaitable[None]]] = None,
                             transport: Optional[httpx.AsyncBaseTransport] = None) -> dict:
    """Schema-constrained JSON via /api/chat using the model's OWN chat template (for instruct models like qwen).

    Unlike raw_generate (which sends the Foundation-Sec raw template), this sends system+user as chat messages and
    constrains the answer with ``format=schema``. ``keep_alive`` is passed through so the analyst can ask Ollama
    to release the fallback model quickly on a RAM-tight host. Streams when ``on_token`` is given.
    """
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "format": schema,
        "stream": on_token is not None,
        "keep_alive": keep_alive or MODEL_KEEP_ALIVE,
        "options": {"temperature": temperature, "num_predict": num_predict or DEFAULT_NUM_PREDICT, "top_p": 0.9,
                    "num_ctx": num_ctx},
    }
    seconds = time_limit(timeout_env, default_timeout)
    timeout = httpx.Timeout(seconds, connect=5.0)
    try:
        async with asyncio.timeout(seconds):
            async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
                if on_token is None:
                    resp = await client.post(f"{url}/api/chat", json=payload)
                    resp.raise_for_status()
                    body = resp.json()
                    text = (body.get("message") or {}).get("content") if isinstance(body, dict) else None
                else:
                    body, text = await _chat_stream(client, url, payload, on_token)
    except (TimeoutError, httpx.TimeoutException) as exc:
        raise GenerationError("Ollama chat generation timed out") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise GenerationError(f"Ollama chat generation failed: {exc}") from exc
    if isinstance(body, dict) and metrics is not None:
        metrics.update({k: body[k] for k in METRIC_KEYS if isinstance(body.get(k), int)})
    if isinstance(body, dict) and body.get("done_reason") == "length":
        raise GenerationError("Model output was truncated at the token limit")
    if not isinstance(text, str) or not text.strip():
        raise GenerationError("Ollama chat returned no generated text")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise GenerationError("Model output is not JSON") from exc
    if not isinstance(data, dict):
        raise GenerationError("Model output is not a JSON object")
    return data


def warmup_enabled() -> bool:
    return os.getenv("AI_WARMUP_ON_START", "true").strip().lower() not in {"0", "false", "no", "off"}


async def warm_up(url: str = OLLAMA_URL, model: str = DEFAULT_MODEL, timeout: float = 180.0) -> bool:
    """Load the model into RAM with a one-token request, so the first analyst question does not pay the load time.

    Never raises: the Manager must start even when Ollama is down or the model is missing.
    """
    payload = {"model": model, "prompt": "ok", "raw": True, "stream": False, "keep_alive": MODEL_KEEP_ALIVE,
               "options": {"num_predict": 1, "num_ctx": MODEL_NUM_CTX}}
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=5.0)) as client:
            resp = await client.post(f"{url}/api/generate", json=payload)
            resp.raise_for_status()
        logger.info("AI model %s warmed up (keep_alive=%s)", model, MODEL_KEEP_ALIVE)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("AI model warm-up skipped: %s", exc)
        return False


def start_warmup() -> Optional["asyncio.Task"]:
    """Start the warm-up in the background at Manager start-up (AI_WARMUP_ON_START, default on). Never raises and
    never delays start-up: the request runs on its own and only logs its outcome."""
    try:
        if not warmup_enabled() or not OLLAMA_URL:
            return None
        return asyncio.get_running_loop().create_task(warm_up())
    except Exception as exc:  # noqa: BLE001
        logger.warning("AI model warm-up not started: %s", exc)
        return None
