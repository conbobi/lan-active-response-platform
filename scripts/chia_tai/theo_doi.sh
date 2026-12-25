#!/usr/bin/env bash
# Theo dõi CHỈ ĐỌC, mỗi giây một dòng: /health qua Nginx (kèm X-Manager), trang công khai, Agent đang ở Manager nào.
#   scripts/chia_tai/theo_doi.sh TỆP_LOG [GIÂY=600] [AGENT=metasploitable3-ub1404]
# Nginx đang được tạo lại thì curl thoát mã 7: không được để lỗi đó dừng vòng theo dõi (đã xảy ra lúc bật 25/12).
# Dùng để đo số giây gián đoạn khi bật/tắt chia tải hoặc khởi động lại một Manager. Dừng sớm: tạo tệp TỆP_LOG.stop
. "$(dirname "$0")/../standby/lib.sh"
LOG="${1:?thiếu tệp log}"; SECS="${2:-600}"; AGENT="${3:-metasploitable3-ub1404}"
: > "$LOG"
end=$(( $(date +%s) + SECS ))
while [ "$(date +%s)" -lt "$end" ] && [ ! -e "$LOG.stop" ]; do
  t0="$(now_ms)"
  local_h="$({ curl -s -o /dev/null -D - -w '%{http_code}' --max-time 3 http://127.0.0.1/health 2>/dev/null || true; } | tr -d '\r' | awk 'tolower($1)=="x-manager:"{m=$2} END{print $0 "/" (m==""?"-":m)}')"
  pub="$(public_health 4)"
  agent="$(psql_local "select coalesce((select p.manager_id from agent_presence p where p.agent_id = a.id), '-') || ' hb=' || round(extract(epoch from now() - a.last_seen)) || 's' from agents a where a.id = '$AGENT'" 2>/dev/null \
           || psql_local "select '(một Manager) hb=' || round(extract(epoch from now() - last_seen)) || 's' from agents where id = '$AGENT'" 2>/dev/null || echo '?')"
  printf '%s local=%s public=%s agent=%s\n' "$(date +%T.%1N)" "$local_h" "$pub" "$agent" >> "$LOG"
  rest=$(( 1000 - ($(now_ms) - t0) )); [ "$rest" -gt 0 ] && sleep "0.$(printf '%03d' "$rest")"
done
rm -f "$LOG.stop"
