#!/usr/bin/env bash
# truoc_demo.sh — chạy TRƯỚC khi demo: kiểm dịch vụ đã lên, nạp sẵn model, warm-up.
# In ĐẠT / CHƯA ĐẠT kèm thời gian cho từng mục. Không tấn công, không ghi DB,
# không xoá gì. Chỉ đọc trạng thái + một lần gọi model nhỏ để nạp trọng số.
#
#   bash demo/truoc_demo.sh                 # model mặc định sec-q5:latest
#   MODEL=sec-q5:latest bash demo/truoc_demo.sh
#
# Thoát 0 nếu tất cả ĐẠT, khác 0 nếu có mục CHƯA ĐẠT.
set -u

MODEL="${MODEL:-${AI_MODEL:-sec-q5:latest}}"
OLLAMA="http://127.0.0.1:11434"
MANAGER="http://localhost:8005"
KEEP_ALIVE="${AI_KEEP_ALIVE:-30m}"
cd "$(dirname "$0")/.." 2>/dev/null || true

fails=0
pass() { printf '  ĐẠT      %-34s %s\n' "$1" "${2:-}"; }
fail() { printf '  CHƯA ĐẠT %-34s %s\n' "$1" "${2:-}"; fails=$((fails+1)); }
now()  { date +%s.%N; }
el()   { awk "BEGIN{printf \"%.1fs\", $2-$1}"; }

printf '\n=== Kiểm tra trước demo (model=%s) ===\n' "$MODEL"

# 1) Dịch vụ container đã lên
for svc in db manager ollama; do
  st="$(docker compose ps "$svc" --format '{{.Status}}' 2>/dev/null)"
  if printf '%s' "$st" | grep -qiE 'up|healthy'; then pass "container $svc" "$st"
  else fail "container $svc" "${st:-không thấy}"; fi
done

# 2) Manager /health
t0=$(now)
hc="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$MANAGER/health" 2>/dev/null)"
[ "$hc" = "200" ] && pass "manager /health" "HTTP $hc $(el "$t0" "$(now)")" || fail "manager /health" "HTTP ${hc:-timeout}"

# 3) Model có trong Ollama
tags="$(curl -s --max-time 10 "$OLLAMA/api/tags" 2>/dev/null)"
if printf '%s' "$tags" | grep -q "\"${MODEL%%:*}"; then pass "model có sẵn" "$MODEL"
else fail "model có sẵn" "$MODEL không thấy trong /api/tags"; fi

# 4) Nạp nguội + warm-up (một lần gọi model nhỏ, keep_alive dài)
t0=$(now)
resp="$(curl -s --max-time 180 "$OLLAMA/api/generate" \
  -d "{\"model\":\"$MODEL\",\"prompt\":\"ok\",\"stream\":false,\"keep_alive\":\"$KEEP_ALIVE\",\"options\":{\"num_predict\":1}}" 2>/dev/null)"
t1=$(now)
if printf '%s' "$resp" | grep -q '"done":true\|"response"'; then pass "nạp model + warm-up" "$(el "$t0" "$t1") (nạp nguội)"
else fail "nạp model + warm-up" "không phản hồi (${resp:0:80})"; fi

# 5) Model còn nằm trong RAM với keep_alive
ps="$(curl -s --max-time 10 "$OLLAMA/api/ps" 2>/dev/null)"
if printf '%s' "$ps" | grep -q "\"${MODEL%%:*}"; then pass "model thường trú (keep_alive)" "$KEEP_ALIVE"
else fail "model thường trú (keep_alive)" "chưa thấy trong /api/ps"; fi

# 6) Kho tri thức triage đã nạp (phiên bản khớp manifest)
kb="$(docker compose exec -T -w /app manager python -c "
from app.services.ai.knowledge.kb_store import knowledge_base
print((knowledge_base.version or 'none')[:16])" 2>/dev/null | tr -d '\r' | tail -1)"
[ -n "$kb" ] && [ "$kb" != "none" ] && pass "KB triage đã nạp" "version $kb" || fail "KB triage đã nạp" "${kb:-không đọc được}"

printf '\n'
if [ "$fails" -eq 0 ]; then printf '>>> TẤT CẢ ĐẠT — sẵn sàng demo.\n\n'; exit 0
else printf '>>> %d mục CHƯA ĐẠT — xử lý trước khi demo.\n\n' "$fails"; exit 1; fi
