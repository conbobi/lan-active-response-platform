"""The only way vulnerability intelligence reaches the Internet.

Every request goes through ``IntelHttpClient``:
* HTTPS only, host must be on ``ALLOWED_HOSTS`` (exact match), no credentials/ports in the URL;
* redirects are followed by hand and only to another allowlisted HTTPS URL (an open redirect on a source
  cannot send the Manager to an internal address);
* the response body is read up to a size cap and must be JSON;
* per-host token-bucket rate limit, bounded retry with exponential backoff on 429/5xx/timeouts.
Nothing fetched is executed; the model never chooses a URL (connectors build them from fixed templates).
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional
from urllib.parse import urljoin, urlsplit

import httpx

logger = logging.getLogger("larp.vuln_intel.http")

ALLOWED_HOSTS = {
    "services.nvd.nist.gov",   # NVD CVE API 2.0
    "api.osv.dev",             # OSV (includes Debian / Ubuntu security tracker data and DSA/DLA/USN)
    "www.cisa.gov",            # CISA Known Exploited Vulnerabilities catalog
}
# Requests per window per host. NVD: 5 / 30 s without an API key, 50 / 30 s with one.
RATE_LIMITS = {
    "services.nvd.nist.gov": (50 if os.getenv("NVD_API_KEY") else 5, 30.0),
    "api.osv.dev": (20, 1.0),
    "www.cisa.gov": (2, 60.0),
}
MAX_BYTES = {"www.cisa.gov": 8_000_000, "services.nvd.nist.gov": 32_000_000}
DEFAULT_MAX_BYTES = 4_000_000
USER_AGENT = "LARP-EDR-VulnIntel/1.0"


class IntelFetchError(RuntimeError):
    """A source could not be read; ``kind`` is one of BLOCKED, TIMEOUT, HTTP, TOO_LARGE, INVALID, RATE_LIMIT."""

    def __init__(self, kind: str, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.kind = kind
        self.status = status


def check_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise IntelFetchError("BLOCKED", f"only https is allowed: {url[:120]}")
    if parts.username or parts.password or parts.port not in (None, 443):
        raise IntelFetchError("BLOCKED", "credentials or non-default ports are not allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if host not in ALLOWED_HOSTS:
        raise IntelFetchError("BLOCKED", f"host not on the intelligence allowlist: {host or '(none)'}")
    return url


@dataclass
class _Bucket:
    capacity: int
    window: float
    stamps: list = field(default_factory=list)

    async def take(self, clock=time.monotonic, sleep=asyncio.sleep):
        while True:
            now = clock()
            self.stamps = [t for t in self.stamps if now - t < self.window]
            if len(self.stamps) < self.capacity:
                self.stamps.append(now)
                return
            await sleep(self.window - (now - self.stamps[0]) + 0.01)


class IntelHttpClient:
    def __init__(self, *, transport: Optional[httpx.AsyncBaseTransport] = None, timeout: float = 20.0,
                 retries: int = 3, backoff: float = 1.0, sleep=asyncio.sleep, clock=time.monotonic,
                 rate_limits: Optional[Dict[str, tuple]] = None):
        self._client = httpx.AsyncClient(transport=transport, timeout=timeout, follow_redirects=False,
                                         headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        self._retries, self._backoff, self._sleep, self._clock = retries, backoff, sleep, clock
        limits = rate_limits or RATE_LIMITS
        self._buckets = {h: _Bucket(*limits.get(h, (5, 1.0))) for h in ALLOWED_HOSTS}
        self.requests = 0

    async def aclose(self):
        await self._client.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.aclose()

    async def get_json(self, url: str, *, params: Optional[dict] = None, headers: Optional[dict] = None) -> Any:
        return await self._request("GET", url, params=params, headers=headers)

    async def post_json(self, url: str, payload: dict) -> Any:
        return await self._request("POST", url, json_body=payload)

    async def _request(self, method, url, *, params=None, headers=None, json_body=None, redirects=3):
        check_url(url)
        host = urlsplit(url).hostname.lower()
        attempt = 0
        while True:
            attempt += 1
            await self._buckets[host].take(self._clock, self._sleep)
            self.requests += 1
            try:
                async with self._client.stream(method, url, params=params, headers=headers, json=json_body) as resp:
                    if resp.is_redirect:
                        target = urljoin(str(resp.url), resp.headers.get("location", ""))
                        if redirects <= 0:
                            raise IntelFetchError("BLOCKED", "too many redirects")
                        check_url(target)  # raises BLOCKED for a redirect off the allowlist
                        return await self._request(method, target, headers=headers, json_body=json_body,
                                                   redirects=redirects - 1)
                    if resp.status_code == 429 or resp.status_code >= 500:
                        if attempt > self._retries:
                            raise IntelFetchError("RATE_LIMIT" if resp.status_code == 429 else "HTTP",
                                                  f"{host} answered {resp.status_code}", resp.status_code)
                        await self._sleep(self._delay(attempt, resp.headers.get("retry-after"),
                                                      floor=6.0 if resp.status_code == 429 else 0.0))
                        continue
                    if resp.status_code >= 400:
                        raise IntelFetchError("HTTP", f"{host} answered {resp.status_code}", resp.status_code)
                    body = await self._read_capped(resp, MAX_BYTES.get(host, DEFAULT_MAX_BYTES))
            except httpx.TimeoutException as exc:
                if attempt > self._retries:
                    raise IntelFetchError("TIMEOUT", f"{host} timed out") from exc
                await self._sleep(self._delay(attempt))
                continue
            except httpx.HTTPError as exc:
                if attempt > self._retries:
                    raise IntelFetchError("HTTP", f"{host}: {type(exc).__name__}") from exc
                await self._sleep(self._delay(attempt))
                continue
            try:
                return json.loads(body)
            except (ValueError, UnicodeDecodeError) as exc:
                raise IntelFetchError("INVALID", f"{host} did not return JSON") from exc

    def _delay(self, attempt: int, retry_after: Optional[str] = None, floor: float = 0.0) -> float:
        """Retry-After when given; otherwise exponential backoff. A 429 without Retry-After waits at least
        `floor` (NVD counts a rolling 30 s window, so a 1-2 s retry is refused again)."""
        if retry_after and retry_after.isdigit():
            return min(float(retry_after), 60.0)
        return min(max(self._backoff * 2 ** (attempt - 1), floor * attempt), 30.0) + random.uniform(0, 0.25)

    @staticmethod
    async def _read_capped(resp: httpx.Response, cap: int) -> bytes:
        declared = resp.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > cap:
            raise IntelFetchError("TOO_LARGE", f"response of {declared} bytes exceeds {cap}")
        chunks, size = [], 0
        async for chunk in resp.aiter_bytes():
            size += len(chunk)
            if size > cap:
                raise IntelFetchError("TOO_LARGE", f"response exceeds {cap} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
