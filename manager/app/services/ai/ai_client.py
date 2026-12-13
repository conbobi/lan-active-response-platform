# manager/app/services/ai/ai_client.py
import json
import os
import re
from dataclasses import dataclass

import httpx

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://ollama:11434")
DEFAULT_MODEL = os.getenv("AI_MODEL") or "sec-q5:latest"
# One context size for every call to the local model (Triage, Q&A, rule and vulnerability assistants), so Ollama
# does not reload the model with a different context between them. AI_TRIAGE_NUM_CTX is the older name.
MODEL_NUM_CTX = int(os.getenv("AI_NUM_CTX") or os.getenv("AI_TRIAGE_NUM_CTX") or "4096")
# How long Ollama keeps the model in RAM after a call (AI_KEEP_ALIVE, default 30m). On a CPU host a reload costs
# ~10 s, so every caller sends the same value instead of Ollama's 5-minute default.
MODEL_KEEP_ALIVE = os.getenv("AI_KEEP_ALIVE") or "30m"
# Output-token ceiling for callers that do not set their own (AI_NUM_PREDICT, default 1024). On CPU every token
# costs ~0.4 s, so each task passes the smallest budget that fits its JSON schema.
DEFAULT_NUM_PREDICT = int(os.getenv("AI_NUM_PREDICT") or "1024")


def time_limit(env: str, default: float | None = None) -> float | None:
    """Seconds an AI wait may take, read from ``env``; None means no limit.

    Unset → ``default``; empty, 0, "none" or "unlimited" → no limit. The CPU model can take minutes per answer, so
    Triage and Q&A wait for it by default (the operator would rather wait than get a rule-based fallback).
    """
    raw = os.getenv(env)
    if raw is None:
        return default
    raw = raw.strip().lower()
    if raw in {"", "0", "none", "unlimited", "off", "false"}:
        return None
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else None


def ollama_options(**overrides) -> dict:
    """Generation options every call sends: context size and output budget from configuration, plus overrides."""
    return {"num_ctx": MODEL_NUM_CTX, "num_predict": DEFAULT_NUM_PREDICT, **overrides}


@dataclass(frozen=True)
class TriageInferenceSettings:
    num_ctx: int = MODEL_NUM_CTX
    num_predict: int = int(os.getenv("AI_TRIAGE_NUM_PREDICT", "640"))
    temperature: float = float(os.getenv("AI_TRIAGE_TEMPERATURE", "0.1"))
    keep_alive: str = os.getenv("AI_TRIAGE_KEEP_ALIVE") or MODEL_KEEP_ALIVE
    stream: bool = os.getenv("AI_TRIAGE_STREAM", "false").lower() == "true"
    think: bool | None = {"true": True, "false": False}.get(
        os.getenv("AI_TRIAGE_THINK", "").lower()
    )

    def request_options(self) -> dict:
        return {
            "options": {
                "num_ctx": self.num_ctx, "num_predict": self.num_predict,
                "temperature": self.temperature,
            },
            "keep_alive": self.keep_alive, "stream": self.stream, "think": self.think,
        }


TRIAGE_SETTINGS = TriageInferenceSettings()


class AIClient:
    def __init__(self, base_url: str = OLLAMA_URL, model: str = DEFAULT_MODEL):
        self.base_url = base_url
        self.model = model
        # Read/write wait for one model call: AI_TRIAGE_TIMEOUT_SECONDS (default: no limit); connecting stays bounded.
        self.timeout = httpx.Timeout(time_limit("AI_TRIAGE_TIMEOUT_SECONDS"), connect=10.0)

    async def generate(
        self, prompt: str, system: str | None = None, *,
        options: dict | None = None, format_schema: str | dict = "json",
        keep_alive: str | int | None = None, stream: bool = False,
        think: bool | None = None, timeout: httpx.Timeout | None = None,
        strict: bool = False,
    ) -> dict:
        """Call Ollama with caller-specific settings and return output and metrics."""
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "stream": stream,
            "format": format_schema,
            "keep_alive": keep_alive if keep_alive is not None else MODEL_KEEP_ALIVE,
            "options": {"temperature": 0.2, "top_p": 0.9, **ollama_options(**(options or {}))},
        }
        if think is not None:
            payload["think"] = think

        async with httpx.AsyncClient(timeout=timeout or self.timeout) as client:
            if stream:
                content, thinking = [], []
                async with client.stream("POST", f"{self.base_url}/api/chat", json=payload) as resp:
                    resp.raise_for_status()
                    data = {}
                    async for line in resp.aiter_lines():
                        if not line:
                            continue
                        data = json.loads(line)
                        if not isinstance(data, dict) or "error" in data:
                            raise ValueError("Ollama stream failed")
                        message = data.get("message", {})
                        if not isinstance(message, dict):
                            raise ValueError("Invalid Ollama stream envelope")
                        content.append(message.get("content", ""))
                        if not strict:
                            thinking.append(message.get("thinking", ""))
                message = {"content": "".join(content), "thinking": "".join(thinking)}
            else:
                resp = await client.post(f"{self.base_url}/api/chat", json=payload)
                resp.raise_for_status()
                data = resp.json()
                if not isinstance(data, dict):
                    raise ValueError("Invalid Ollama response envelope")
                message = data.get("message", {})
        if not isinstance(message, dict) or "error" in data:
            raise ValueError("Invalid Ollama response envelope")

        raw_content = message.get("content", "")
        result = {"answer": raw_content} if strict else self._parse_response(
            raw_content, message.get("thinking", ""),
        )
        result["metrics"] = {key: data[key] for key in (
            "done", "done_reason", "prompt_eval_count", "prompt_eval_duration",
            "eval_count", "eval_duration", "total_duration", "load_duration",
        ) if key in data}
        return result

    def _parse_response(self, text: str, thinking_from_api: str = "") -> dict:
        """
        Parse reasoning + answer từ response.
        Ưu tiên lấy thinking từ trường riêng của API, nếu không có thì parse từ <think> tags.
        """
        reasoning = thinking_from_api or ""
        answer = text

        # Nếu API không trả thinking riêng, thử parse từ <think> tags
        if not reasoning:
            match = re.search(r"<think>(.*?)</think>", text, re.DOTALL)
            if match:
                reasoning = match.group(1).strip()
                answer = text.replace(match.group(0), "").strip()
            else:
                # Fallback: reasoning trước, answer sau nhiều dòng trống
                parts = re.split(r"\n\n\n+", text, maxsplit=1)
                if len(parts) == 2 and len(parts[0]) > 100:
                    reasoning = parts[0].strip()
                    answer = parts[1].strip()

        # Strip markdown header và prefix nếu có
        if answer:
            lines = answer.split("\n", 1)
            if lines[0].startswith("#"):
                answer = lines[1].lstrip("\n") if len(lines) > 1 else ""
            answer = re.sub(r"^(ANSWER|Final Answer|Answer)\s*:\s*", "", answer, flags=re.IGNORECASE)
            answer = answer.strip()

        return {
            "reasoning": reasoning,
            "answer": answer,
            "raw": text,
        }



# Singleton
ai_client = AIClient()
