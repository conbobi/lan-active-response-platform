#!/usr/bin/env bash
# Theo dõi CHỈ ĐỌC, mỗi giây một dòng: /health qua cổng nội bộ (có kiểm tra chứng chỉ), /health qua cổng 80, trang công
# khai, và Agent đang đi đường nào / ở Manager nào / heartbeat cách đây mấy giây.
#   scripts/lan_tls/theo_doi.sh TỆP_LOG [GIÂY=600] [AGENT=metasploitable3-ub1404]
# Dùng để đo số giây Agent đổi đường khi tắt/bật cổng nội bộ hoặc khi một Manager chết. Dừng sớm: tạo tệp TỆP_LOG.stop
. "$(dirname "$0")/../standby/lib.sh"
LOG="${1:?thiếu tệp log}"; SECS="${2:-600}"; AGENT="${3:-metasploitable3-ub1404}"
CA_CRT="$LARP_ROOT/.larp_lan_tls/ca/ca.crt"
: > "$LOG"
end=$(( $(date +%s) + SECS ))
while [ "$(date +%s)" -lt "$end" ] && [ ! -e "$LOG.stop" ]; do
  t0="$(now_ms)"
  addr="$(env_get LAN_TLS_ADDR)"; port="$(env_get LAN_TLS_PORT 443)"
  lan="-"; [ -n "$addr" ] && [ -s "$CA_CRT" ] && lan="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 --cacert "$CA_CRT" "https://$addr:$port/health" 2>/dev/null || true)"
  local_h="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1/health 2>/dev/null || true)"
  pub="$(public_health 4)"
  agent="$(psql_local "select coalesce((select coalesce(to_jsonb(p)->>'conn_path', '?') || '@' || p.manager_id from agent_presence p where p.agent_id = a.id), '-') || ' hb=' || round(extract(epoch from now() - a.last_seen)::numeric, 1) || 's' from agents a where a.id = '$AGENT'" 2>/dev/null || echo '?')"
  printf '%s lan=%s local=%s public=%s agent=%s\n' "$(date +%T.%1N)" "${lan:-000}" "${local_h:-000}" "$pub" "$agent" >> "$LOG"
  rest=$(( 1000 - ($(now_ms) - t0) )); [ "$rest" -gt 0 ] && sleep "0.$(printf '%03d' "$rest")"
done
[ -e "$LOG.stop" ] && mv -f "$LOG.stop" "$LOG.stopped"
exit 0
