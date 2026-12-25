#!/bin/sh
# Chỉ mở tunnel khi Manager của máy này đang chạy; đóng tunnel khi Manager ngừng trả lời quá lâu.
# Lý do: hai máy (chính và dự phòng) dùng CÙNG một tunnel. Nếu tunnel mở ở máy mà Manager đang bị cổng gác vai
# trò giữ lại, Cloudflare sẽ chia một phần yêu cầu về máy đó và Agent nhận lỗi 502.
URL="${TUNNEL_HEALTH_URL:-http://manager:8000/health}"
GRACE="${TUNNEL_DOWN_GRACE_SECONDS:-60}"
healthy() { wget -q -T 5 -O /dev/null "$URL" 2>/dev/null; }
child=""
trap 'echo "[tunnel-gate] nhận lệnh dừng"; [ -n "$child" ] && kill -TERM "$child" 2>/dev/null; exit 0' TERM INT

while :; do
  waited=0
  until healthy; do
    [ $((waited % 60)) -eq 0 ] && echo "[tunnel-gate] Manager của máy này chưa chạy — CHƯA mở tunnel"
    sleep 5; waited=$((waited + 5))
  done
  echo "[tunnel-gate] Manager đạt /health — mở tunnel"
  cloudflared "$@" &
  child=$!
  bad=0
  while kill -0 "$child" 2>/dev/null; do
    sleep 5
    if healthy; then bad=0; else bad=$((bad + 5)); fi
    if [ "$bad" -ge "$GRACE" ]; then
      echo "[tunnel-gate] Manager không trả lời ${bad} giây — đóng tunnel"
      kill -TERM "$child" 2>/dev/null
      break
    fi
  done
  wait "$child" 2>/dev/null
  child=""
  sleep 2
done
