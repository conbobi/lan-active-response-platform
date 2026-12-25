#!/usr/bin/env bash
# Đo số giây tới khi Agent gửi dữ liệu về Manager của MÁY NÀY (dùng sau khi chuyển máy / trả về).
# Chạy ngay sau lệnh chuyển: đợi tới khi có Agent với last_seen mới hơn thời điểm bắt đầu đo.
#   scripts/standby/do_agent_noi_lai.sh [--tu EPOCH_GIÂY] [--cho GIÂY] [--agent TÊN]
. "$(dirname "$0")/lib.sh"
FROM="$(date +%s)"; WAIT=300; NAME=""
while [ $# -gt 0 ]; do case "$1" in
  --tu) FROM="$2"; shift 2 ;; --cho) WAIT="$2"; shift 2 ;; --agent) NAME="$2"; shift 2 ;;
  *) die "Không hiểu tham số: $1" ;;
esac; done
[[ "$FROM" =~ ^[0-9]+$ && "$WAIT" =~ ^[0-9]+$ ]] || die "--tu và --cho phải là số."
[[ "$NAME" =~ ^[A-Za-z0-9._-]*$ ]] || die "Tên Agent không hợp lệ."
filter=""; [ -n "$NAME" ] && filter="and hostname = '$NAME'"
say "Đợi Agent ${NAME:-bất kỳ} gửi dữ liệu sau $(date -d "@$FROM" '+%H:%M:%S') (tối đa $WAIT giây)..."
while [ $(( $(date +%s) - FROM )) -le "$WAIT" ]; do
  row="$(psql_local "select hostname || '|' || ceil(extract(epoch from last_seen) - $FROM)::int from agents
                     where last_seen > to_timestamp($FROM) $filter order by last_seen asc limit 1" 2>/dev/null || true)"
  if [ -n "$row" ]; then
    say "Agent ${row%%|*} nối lại sau ${row##*|} giây (tính từ mốc bắt đầu). Các Agent đã nối lại:"
    psql_local "select '  ' || hostname || ' — ' || status || ' — ' || to_char(last_seen at time zone 'Asia/Ho_Chi_Minh','HH24:MI:SS')
                from agents where last_seen > to_timestamp($FROM) order by last_seen"
    exit 0
  fi
  sleep 1
done
say "HỎNG: sau $WAIT giây chưa có Agent nào gửi dữ liệu về máy này."
exit 2
