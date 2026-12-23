"""Thin async Telegram Bot API client over httpx (already a dependency; no new package).

Hard rule: the bot token sits in the request URL, so this module must never log a URL or ``str(exception)``
(httpx exceptions embed the URL, which embeds the token). Every error is reduced to the exception class name
plus, for HTTP errors, the status code — both token-free. Callers get a plain dict/None, never the raw response.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import httpx

from app.services.telegram.formatting import split_telegram_html, strip_html_tags

logger = logging.getLogger("larp.telegram")


class _RedactTelegramURL(logging.Filter):
    """Drop httpx's own request log lines for api.telegram.org — their URL embeds the bot token.

    httpx logs every request at INFO as 'HTTP Request: POST https://api.telegram.org/bot<token>/...'. Our
    own code never logs a URL (see _safe_err), but httpx's does, so the token would reach the log without this.
    The filter removes only Telegram lines; all other httpx logging is untouched.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            return "api.telegram.org" not in record.getMessage()
        except Exception:  # noqa: BLE001 - never let logging raise
            return True


def _install_token_log_guard() -> None:
    httpx_logger = logging.getLogger("httpx")
    if not any(isinstance(f, _RedactTelegramURL) for f in httpx_logger.filters):
        httpx_logger.addFilter(_RedactTelegramURL())


_install_token_log_guard()  # active as soon as this module is imported (i.e. only when the bot is enabled)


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
        """Send a message (auto-chunked for Telegram's 4096-char limit, with plain-text fallback on HTML errors).
        Returns the last Telegram message_id on success, else None."""
        chunks = split_telegram_html(text) if parse_mode == "HTML" else [text]
        last_id: Optional[int] = None
        for idx, chunk in enumerate(chunks):
            is_last = idx == len(chunks) - 1
            payload: Dict[str, Any] = {
                "chat_id": chat_id,
                "text": chunk,
                "parse_mode": parse_mode,
                "disable_web_page_preview": True,
            }
            if is_last and reply_markup is not None:
                payload["reply_markup"] = reply_markup
            result = await self._call("sendMessage", payload, timeout=20.0)
            if result is None and parse_mode == "HTML":
                # Graceful fallback: strip HTML tags and retry without parse_mode so the admin never misses a reply.
                fallback_payload: Dict[str, Any] = {
                    "chat_id": chat_id,
                    "text": strip_html_tags(chunk)[:4000],
                    "disable_web_page_preview": True,
                }
                if is_last and reply_markup is not None:
                    fallback_payload["reply_markup"] = reply_markup
                result = await self._call("sendMessage", fallback_payload, timeout=20.0)
            if isinstance(result, dict) and result.get("message_id") is not None:
                last_id = result["message_id"]
        return last_id

    async def send_chat_action(self, chat_id: str, action: str = "typing") -> None:
        """Show 'typing...' indicator while AI or Agent queries run. Best-effort."""
        await self._call("sendChatAction", {"chat_id": chat_id, "action": action}, timeout=8.0)

    async def set_my_commands(self, commands: List[Dict[str, str]]) -> None:
        """Register native Telegram / command menu next to the chat input. Best-effort."""
        await self._call("setMyCommands", {"commands": commands}, timeout=15.0)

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
