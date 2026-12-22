#!/usr/bin/env bash
# Lấy chat ID để điền vào TELEGRAM_ADMIN_CHAT_ID trong .env.
# An toàn: đọc token từ .env nhưng KHÔNG BAO GIỜ in token ra màn hình.
#
# Cách dùng:
#   1) Mở Telegram, tìm bot của bạn, gửi /start (hoặc một tin bất kỳ).
#   2) Chạy:  bash scripts/telegram_get_chat_id.sh
#   3) Chép số chat_id in ra vào TELEGRAM_ADMIN_CHAT_ID, rồi đặt TELEGRAM_ALERT_ENABLED=true.
set -euo pipefail

ENV_FILE="${1:-$(cd "$(dirname "$0")/.." && pwd)/.env}"
if [[ ! -f "$ENV_FILE" ]]; then
  echo "Không thấy file .env: $ENV_FILE" >&2; exit 1
fi

raw="$(grep -E '^TELEGRAM_BOT_TOKEN=' "$ENV_FILE" | head -1 | cut -d= -f2- || true)"
TOKEN="$(printf '%s' "$raw" | tr -d "[:space:]\"'")"
if [[ -z "${TOKEN}" ]]; then
  echo "Chưa có TELEGRAM_BOT_TOKEN trong $ENV_FILE. Thêm token (từ @BotFather) rồi chạy lại." >&2; exit 1
fi

echo "Đang hỏi Telegram (getUpdates)... (token không được in ra)"
resp="$(curl -s --max-time 20 "https://api.telegram.org/bot${TOKEN}/getUpdates" || true)"
unset TOKEN raw

python3 - "$resp" <<'PY' 2>/dev/null || { echo "Không phân tích được phản hồi. Hãy chắc bạn đã gửi /start cho bot."; exit 0; }
import json, sys
try:
    d = json.loads(sys.argv[1])
except Exception:
    print("Không đọc được phản hồi (token sai, hoặc chưa nhắn gì cho bot)."); sys.exit(0)
if not d.get("ok"):
    print("Telegram trả lỗi (error_code=%s). Kiểm tra lại token." % d.get("error_code")); sys.exit(0)
seen = {}
for u in d.get("result", []):
    msg = u.get("message") or (u.get("callback_query") or {}).get("message") or {}
    chat = msg.get("chat") or {}
    cid = chat.get("id")
    if cid is not None:
        who = chat.get("username") or (str(chat.get("first_name", "")) + " " + str(chat.get("last_name", ""))).strip() \
              or chat.get("type", "")
        seen[cid] = who
if not seen:
    print("Chưa thấy chat nào. Gửi /start cho bot trên Telegram rồi chạy lại script này.")
else:
    print("Các chat ID tìm thấy (điền số này vào TELEGRAM_ADMIN_CHAT_ID):")
    for cid, who in seen.items():
        print(f"  chat_id = {cid}   ({who})")
PY

echo
echo "Sau khi điền TELEGRAM_ADMIN_CHAT_ID và đặt TELEGRAM_ALERT_ENABLED=true trong .env, khởi động lại manager."
