"""Telegram incident-alert bot (dormant unless TELEGRAM_ALERT_ENABLED).

Sends new-incident alerts with two inline buttons (Phân tích / Chặn IP) and handles the button presses by
calling the Manager's EXISTING capabilities in-process — it adds no new block path and removes no approval step.
Secrets (bot token, admin chat id) come from .env only and are never logged.
"""
