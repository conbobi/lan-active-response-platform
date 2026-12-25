#!/usr/bin/env bash
# Cổng TLS NỘI BỘ trên Nginx của MÁY CHÍNH, để Agent trong LAN nối thẳng tới máy chủ (không vòng ra Cloudflare).
#
#   scripts/lan_tls.sh trang-thai    đang bật hay tắt, chứng chỉ còn hạn tới bao giờ, Agent nào đi đường nào
#   scripts/lan_tls.sh bat           bật (hỏi CO): thêm container frontend-lan; Nginx chính và web KHÔNG bị đụng tới
#   scripts/lan_tls.sh tat           tắt (hỏi CO): gỡ container frontend-lan — Agent tự rơi về đường Cloudflare
#   thêm --co để xác nhận trước; --dia-chi A.B.C.D để chỉ định địa chỉ máy chủ khi bật lần đầu.
#
# Chạy đúng ở cả chế độ một Manager lẫn chia tải. Khai báo ở đúng một chỗ: dòng COMPOSE_FILE trong .env (xem
# scripts/standby/lib.sh); script này chỉ thêm/bớt docker-compose.lan.yml và giữ nguyên khai báo chia tải.
# Mặc định TẮT: không bật thì không có container nào nghe thêm cổng nào. Máy AWS không dùng script này.
. "$(dirname "$0")/standby/lib.sh"
ACTION="${1:-trang-thai}"; shift || true
ADDR_ARG=""
while [ $# -gt 0 ]; do case "$1" in
  --co) ASSUME_YES=1; shift ;;
  --dia-chi) ADDR_ARG="${2:-}"; shift 2 ;;
  *) die "Không hiểu tham số: $1" ;;
esac; done
[ "$NODE" = main ] || die "Cổng TLS nội bộ chỉ có trên máy chính (LARP_NODE=main). Máy AWS không có cổng nội bộ."
TLS_DIR="$LARP_ROOT/.larp_lan_tls"
CA_CRT="$TLS_DIR/ca/ca.crt"; SRV_CRT="$TLS_DIR/nginx/server.crt"; SRV_KEY="$TLS_DIR/nginx/server.key"
PUBLIC_HOST="$(env_get LAN_TLS_PUBLIC_HOST edr.alwayready.id.vn)"     # tên miền công khai của Manager (đường Cloudflare)
T0="$(now_ms)"; since() { echo "$(( ($(now_ms) - T0) / 1000 )) giây"; }

local_ipv4() { ip -4 -o addr show 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4}'; }
mode_conf() { if ha_declared; then echo ha; else echo single; fi; }
port_in_use() {   # port_in_use ĐỊA_CHỈ CỔNG → 0 nếu một tiến trình KHÁC đang nghe đúng cổng đó trên địa chỉ đó hoặc mọi địa chỉ
  ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qxE "(0\.0\.0\.0|\*|\[::\]|$(printf '%s' "$1" | sed 's/\./\\./g')):$2"
}
lan_health() {    # hỏi /health qua cổng nội bộ, CÓ kiểm tra chứng chỉ bằng chứng chỉ gốc → mã HTTP (000 nếu không nối được)
  curl -s -o /dev/null -w '%{http_code}' --max-time 4 --cacert "$CA_CRT" "https://$1:$2/health" 2>/dev/null || true
}
nginx_check() {   # nginx -t với đúng tệp container frontend-lan sẽ chạy, trong container tạm không có mạng
  docker run --rm --network none \
    -v "$LARP_ROOT/frontend/lan_tls/$(mode_conf).conf:/etc/nginx/conf.d/default.conf:ro" \
    -v "$TLS_DIR/nginx:/etc/nginx/larp_lan_tls:ro" larp-frontend:latest nginx -t 2>&1
}
lan_container() { "${COMPOSE[@]}" ps -aq frontend-lan 2>/dev/null | head -1; }
add_protected_cidr() {   # thêm ĐỊA_CHỈ/32 vào LARP_PROTECTED_CIDRS nếu chưa có (không bỏ giá trị người dùng đã đặt)
  local current want="$1/32"; current="$(env_get LARP_PROTECTED_CIDRS)"
  case ",$current," in *",$want,"*) return 0 ;; esac
  env_set LARP_PROTECTED_CIDRS "${current:+$current,}$want"
}

status() {
  local addr port; addr="$(env_get LAN_TLS_ADDR)"; port="$(env_get LAN_TLS_PORT 443)"
  if lan_tls_mode; then say "Cổng TLS nội bộ: BẬT — khai báo bằng COMPOSE_FILE trong .env (chế độ $(ha_declared && echo 'chia tải' || echo 'một Manager'))"
  else say "Cổng TLS nội bộ: TẮT — không có container frontend-lan, mọi Agent đi qua Cloudflare"; fi
  say "Địa chỉ nội bộ của máy chủ: ${addr:-(chưa khai báo)}   cổng: $port"
  if [ -n "$addr" ]; then
    local_ipv4 | grep -qx "$addr" && say "  địa chỉ này đang được gán cho một giao diện của máy: có" \
      || say "  CẢNH BÁO: địa chỉ này KHÔNG còn trên giao diện nào — container frontend-lan không khởi động được (web và đường công khai không bị ảnh hưởng). Khi giao diện lên lại: docker compose up -d --no-build --no-deps frontend-lan"
    say "  URL cho Agent: LAN_MANAGER_URL=wss://$addr$([ "$port" = 443 ] || echo ":$port")/ws/agent"
  fi
  "$LARP_ROOT/scripts/lan_tls/tao_chung_chi.sh" --xem | sed 's/^/  /'
  if lan_tls_mode && [ -n "$addr" ]; then
    say "Hỏi /health qua cổng nội bộ (có kiểm tra chứng chỉ): HTTP $(lan_health "$addr" "$port")"
    say "Container frontend-lan: $(service_health frontend-lan) · tệp cấu hình $(env_get LAN_TLS_MODE single).conf · cổng công bố: $(docker port "$(lan_container)" 2>/dev/null | tr '\n' ' ')"
  fi
  say "Bảo vệ phía Manager: LARP_PROTECTED_CIDRS=$(env_get LARP_PROTECTED_CIDRS '(trống)')  LARP_PROTECTED_HOSTS=$(env_get LARP_PROTECTED_HOSTS '(trống)')"
  say "Agent đang đi đường nào:"; agent_paths
}

case "$ACTION" in
trang-thai) status ;;

bat)
  step "1. Kiểm tra trước khi bật"
  must_be_writable_primary
  addr="${ADDR_ARG:-$(env_get LAN_TLS_ADDR)}"
  [ -n "$addr" ] || addr="$(local_ipv4 | grep -F '172.16.212.' | head -1 || true)"
  [ -n "$addr" ] || die "Chưa biết địa chỉ nội bộ của máy chủ: máy không có giao diện thuộc 172.16.212.0/24. Chỉ định: scripts/lan_tls.sh bat --dia-chi <địa chỉ>. Đang có: $(local_ipv4 | tr '\n' ' ')"
  local_ipv4 | grep -qx "$addr" || die "Địa chỉ $addr không được gán cho giao diện nào của máy này."
  [ -s "$CA_CRT" ] && [ -s "$SRV_CRT" ] && [ -s "$SRV_KEY" ] || die "Chưa có chứng chỉ. Chạy trước: scripts/lan_tls/tao_chung_chi.sh --dia-chi $addr"
  openssl verify -CAfile "$CA_CRT" "$SRV_CRT" >/dev/null 2>&1 || die "Chứng chỉ máy chủ không do chứng chỉ gốc ký hoặc đã hết hạn. Cấp lại: scripts/lan_tls/tao_chung_chi.sh --cap-lai-may-chu --dia-chi $addr"
  openssl x509 -in "$SRV_CRT" -noout -ext subjectAltName 2>/dev/null | tr -d ' \n' | grep -q "IPAddress:$addr" \
    || die "Chứng chỉ máy chủ không ghi địa chỉ $addr. Cấp lại: scripts/lan_tls/tao_chung_chi.sh --cap-lai-may-chu --dia-chi $addr"
  port="$(env_get LAN_TLS_PORT)"
  if ! lan_tls_mode; then     # chọn cổng khi bật: 443, đang bị dùng thì 8443
    [ -n "$port" ] || port=443
    if port_in_use "$addr" "$port"; then
      [ "$port" = 443 ] && { say "Cổng 443 trên $addr đang bị tiến trình khác dùng — dùng 8443."; port=8443; }
      port_in_use "$addr" "$port" && die "Cổng $port trên $addr cũng đang bị dùng. Đặt LAN_TLS_PORT trong .env rồi chạy lại."
    fi
  fi
  [ -n "$port" ] || port=443
  out="$(nginx_check)" || { say "$out" | tail -3; die "nginx -t báo cấu hình cổng TLS nội bộ lỗi — chưa đổi gì."; }
  say "Địa chỉ $addr, cổng $port; chứng chỉ hợp lệ; nginx -t đạt (chế độ $(mode_conf)). Số sự cố hiện tại: $(incident_count)."
  confirm "Bật cổng TLS nội bộ https://$addr:$port — thêm container frontend-lan, Nginx chính không bị đụng tới; nếu Manager chưa có danh sách địa chỉ bảo vệ thì Manager được tạo lại (web và Agent gián đoạn khoảng nửa phút)." || die "Đã hủy, chưa đổi gì."
  T0="$(now_ms)"
  step "2. Ghi khai báo vào .env và bật"
  env_set LAN_TLS_ADDR "$addr"; env_set LAN_TLS_PORT "$port"
  add_protected_cidr "$addr"                                   # Manager từ chối lệnh chặn địa chỉ nội bộ của máy chủ
  [ "$(env_get LARP_PROTECTED_HOSTS)" = "$PUBLIC_HOST" ] || env_set LARP_PROTECTED_HOSTS "$PUBLIC_HOST"   # … và địa chỉ công khai
  set_compose_mode "$(flag ha_declared)" 1
  "${COMPOSE[@]}" config -q || { set_compose_mode "$(flag ha_declared)" 0; die "Cấu hình Compose không hợp lệ — đã bỏ khai báo, chưa tạo lại gì."; }
  # CHỈ container frontend-lan: mở một cổng TLS không cần khởi động lại Manager hay Nginx chính.
  if ! "${COMPOSE[@]}" up -d --no-build --no-deps frontend-lan; then
    say "LỖI khi tạo container frontend-lan (web và đường công khai không bị ảnh hưởng). Tắt lại: scripts/lan_tls.sh tat --co"; exit 1
  fi
  step "3. Manager nhận danh sách địa chỉ bảo vệ và mã ghi đường đi"
  pending="$(managers_to_recreate)"
  if [ -z "$pending" ]; then
    say "Các Manager đã chạy đúng cấu hình hiện tại — không tạo lại."
  elif guard_would_hold; then
    say "CẢNH BÁO: CHƯA tạo lại Manager ($pending). Không hỏi được máy AWS, nên Manager khởi động lại lúc này sẽ bị cổng gác"
    say "  vai trò giữ và hệ thống ngừng. Cổng nội bộ vẫn dùng được, nhưng cho tới khi Manager được tạo lại thì: Manager chưa"
    say "  từ chối lệnh chặn địa chỉ nội bộ của máy chủ (phía Agent vẫn từ chối), và chưa ghi Agent đi đường nào."
    say "  Khi máy AWS hỏi được, chạy lại: scripts/lan_tls.sh bat --co"
  else
    "${COMPOSE[@]}" up -d --no-build || die "docker compose up lỗi — xem: docker compose logs --tail 60 manager"
    wait_managers 240 || die "Chưa đủ Manager healthy — xem: docker compose logs --tail 60 manager. Tắt lại: scripts/lan_tls.sh tat --co"
    wait_http http://127.0.0.1/health 60 || die "Nginx chưa trả /health ở cổng 80."
  fi
  for i in $(seq 1 30); do [ "$(lan_health "$addr" "$port")" = 200 ] && break; sleep 1; done
  [ "$(lan_health "$addr" "$port")" = 200 ] || die "Cổng nội bộ https://$addr:$port chưa trả /health (có kiểm tra chứng chỉ). Xem: docker compose logs --tail 40 frontend-lan"
  say "Xong sau $(since)."; status
  say "Trên máy Agent: chép $CA_CRT thành /etc/larp-agent/lan_ca.crt rồi thêm vào /etc/larp-agent/network.env:"
  say "    LAN_MANAGER_URL=wss://$addr$([ "$port" = 443 ] || echo ":$port")/ws/agent"
  say "    LARP_LAN_CA_FILE=/etc/larp-agent/lan_ca.crt" ;;

tat)
  lan_tls_mode || { say "Cổng TLS nội bộ đang tắt."; status; exit 0; }
  step "1. Kiểm tra trước khi tắt"
  must_be_writable_primary
  confirm "Tắt cổng TLS nội bộ: gỡ container frontend-lan (Nginx chính và web không bị đụng tới). Agent đang đi đường nội bộ sẽ tự nối lại qua Cloudflare." || die "Đã hủy, chưa đổi gì."
  T0="$(now_ms)"
  step "2. Gỡ container frontend-lan rồi bỏ khai báo khỏi .env (không đụng Manager, Nginx chính; danh sách địa chỉ bảo vệ được giữ nguyên)"
  # Chỉ gỡ CONTAINER của đúng một dịch vụ (nó không có volume dữ liệu nào); phải gỡ trước khi bỏ khai báo để Compose còn biết tên.
  "${COMPOSE[@]}" rm --stop --force frontend-lan || die "Không gỡ được container frontend-lan — xem: docker compose ps -a frontend-lan"
  set_compose_mode "$(flag ha_declared)" 0
  [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 http://127.0.0.1/health 2>/dev/null || true)" = 200 ] \
    || say "LƯU Ý: Nginx chính chưa trả /health ở cổng 80 (không do lệnh này gây ra) — xem: docker compose ps"
  say "Xong sau $(since)."; status ;;

*) die "Dùng: scripts/lan_tls.sh trang-thai | bat | tat  [--co] [--dia-chi A.B.C.D]" ;;
esac
