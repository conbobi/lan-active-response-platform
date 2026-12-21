#!/usr/bin/env bash
# VIỆC 3 — đo 3 tác nhân AI trên sự cố SYN flood MỚI NHẤT.
# Dùng SAU khi bạn tự bắn hping3 (trong mạng lab) và hệ thống đã mở sự cố "Ddos syn flood".
# Chỉ ĐO (triage + đề xuất phản ứng tất định + QA), KHÔNG phê duyệt/thực thi, KHÔNG tấn công.
#
#   bash demo/do_synflood.sh
#
set -euo pipefail
cd "$(dirname "$0")/.."

# 1) Tìm incident_id SYN flood mới nhất trong DB
INC=$(docker compose exec -T db psql -U larp larpdb -tAc \
  "SELECT id FROM incidents WHERE title ~* 'syn flood|ddos|t1499' ORDER BY created_at DESC LIMIT 1;" \
  | tr -d '[:space:]')

if [ -z "$INC" ]; then
  echo "!! Chưa thấy sự cố SYN flood nào. Bắn hping3 trước rồi chạy lại."
  exit 1
fi
echo ">> Sự cố SYN flood mới nhất: $INC"

# 2) Đo (câu hỏi đúng kịch bản SYN flood)
docker compose exec -T \
  -e INCIDENT="$INC" \
  -e SCENARIO="SYN flood (DDoS)" \
  -e QUESTIONS="đây là kiểu tấn công gì|vì sao incident này có điểm này|đã phản ứng gì chưa" \
  -e RULE_DESC="" \
  -w /app manager python - < demo/measure_agents.py 2>&1 \
  | grep -vE "Deprecat|Warning|warn|INFO|sqlalchemy|PydanticDep|httpx"
