"""Thin async Telegram Bot API client over httpx (already a dependency; no new package).

Hard rule: the bot token sits in the request URL, so this module must never log a URL or ``str(exception)``
(httpx exceptions embed the URL, which embeds the token). Every error is reduced to the exception class name
plus, for HTTP errors, the status code — both token-free. Callers get a plain dict/None, never the raw response.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import httpx

logger = logging.getLogger("larp.telegram")


def _safe_err(exc: BaseException) -> str:
    """A log-safe description of an httpx error that can never contain the token-bearing URL."""
    name = type(exc).__name__
    status = getattr(getattr(exc, "response", None), "status_code", None)
    return f"{name} (HTTP {status})" if status is not None else name


class TelegramBot:
    """Minimal client: sendMessage (with inline keyboard), getUpdates (long-poll), answerCallbackQuery.

    `transport` is injectable so tests drive it with httpx.MockTransport and no network / no real token.
    """

    def __init__(self, token: str, *, transport: Optional[httpx.AsyncBaseTransport] = None):
        if not token:
            raise ValueError("Telegram bot token is required")
        self._base = f"https://api.telegram.org/bot{token}"
        self._transport = transport

    async def _call(self, method: str, payload: Dict[str, Any], *, timeout: float) -> Optional[Dict[str, Any]]:
        """POST one Bot API method. Returns the ``result`` field on ok, else None. Never raises, never logs the URL."""
        try:
            async with httpx.AsyncClient(transport=self._transport, timeout=timeout) as client:
                resp = await client.post(f"{self._base}/{method}", json=payload)
            if resp.status_code != 200:
                logger.warning("Telegram %s returned HTTP %s", method, resp.status_code)
                return None
            body = resp.json()
            if not body.get("ok"):
                # Telegram's description can echo back our text but never the token; still keep it short.
                logger.warning("Telegram %s not ok (error_code=%s)", method, body.get("error_code"))
                return None
            return body.get("result")
        except Exception as exc:  # noqa: BLE001 - a bad call must not crash the loop, and must not leak the token
            logger.warning("Telegram %s failed: %s", method, _safe_err(exc))
            return None

    async def send_message(self, chat_id: str, text: str, *,
                           reply_markup: Optional[Dict[str, Any]] = None,
                           parse_mode: str = "HTML") -> Optional[int]:
        """Send a message. Returns the Telegram message_id on success, else None."""
        payload: Dict[str, Any] = {"chat_id": chat_id, "text": text, "parse_mode": parse_mode,
                                   "disable_web_page_preview": True}
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        result = await self._call("sendMessage", payload, timeout=20.0)
        return result.get("message_id") if isinstance(result, dict) else None

    async def get_updates(self, offset: int, *, timeout: int = 5) -> List[Dict[str, Any]]:
        """Long-poll for updates. Only callback_query + message are requested. Returns [] on any error."""
        payload = {"offset": offset, "timeout": timeout, "allowed_updates": ["callback_query", "message"]}
        # HTTP timeout must outlast the server-side long-poll window, plus slack.
        result = await self._call("getUpdates", payload, timeout=timeout + 15.0)
        return result if isinstance(result, list) else []

    async def answer_callback(self, callback_query_id: str, text: str = "", *, show_alert: bool = False) -> None:
        """Stop the button's spinner and optionally pop a toast. Best-effort."""
        await self._call("answerCallbackQuery",
                         {"callback_query_id": callback_query_id, "text": text[:200], "show_alert": show_alert},
                         timeout=15.0)
