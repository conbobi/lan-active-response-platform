#!/usr/bin/env bash
# Chia tải trên MÁY CHÍNH: hai Manager (manager, manager2) sau Nginx và một worker chạy việc nền + Telegram.
#
#   scripts/chia_tai.sh trang-thai     đang ở chế độ nào, Manager nào giữ Agent nào, Nginx chia ra sao
#   scripts/chia_tai.sh bat            bật chế độ hai Manager (hỏi CO; web gián đoạn khoảng nửa phút)
#   scripts/chia_tai.sh tat            về lại MỘT Manager như bản đã nghiệm thu (hỏi CO; gián đoạn khoảng nửa phút)
#   thêm --co để xác nhận trước.
#
# Chế độ được khai báo ở đúng một chỗ: dòng COMPOSE_FILE trong .env của máy chính (xem scripts/standby/lib.sh).
# Máy AWS dự phòng không dùng script này và không bao giờ chạy chia tải.
. "$(dirname "$0")/standby/lib.sh"
ACTION="${1:-trang-thai}"; shift || true
while [ $# -gt 0 ]; do case "$1" in --co) ASSUME_YES=1; shift ;; *) die "Không hiểu tham số: $1" ;; esac; done
[ "$NODE" = main ] || die "Chia tải chỉ dùng trên máy chính (LARP_NODE=main). Máy AWS luôn là một Manager cài sẵn và tắt."
HA=(docker compose -f docker-compose.yml -f docker-compose.ha.yml)
SINGLE=(docker compose -f docker-compose.yml)
T0="$(now_ms)"; since() { echo "$(( ($(now_ms) - T0) / 1000 )) giây"; }

who_answers() {   # who_answers SỐ_LẦN — gọi /health qua Nginx, đếm theo header X-Manager
  local i; for i in $(seq 1 "$1"); do
    curl -s -o /dev/null -D - --max-time 4 http://127.0.0.1/health 2>/dev/null | tr -d '\r' | awk 'tolower($1)=="x-manager:"{print $2; f=1} END{if(!f)print "(không có X-Manager)"}'
  done | sort | uniq -c | awk '{printf "%s×%s  ", $2, $1}'
}

status() {
  if ha_mode; then say "Chế độ: CHIA TẢI (hai Manager + worker) — khai báo bằng COMPOSE_FILE trong .env"
  else say "Chế độ: MỘT Manager (bản đã nghiệm thu) — .env không có COMPOSE_FILE chia tải"; fi
  say "PostgreSQL máy này: $(role_vi "$(local_role)")"
  for name in $(app_services); do printf '  %-12s %s\n' "$name" "$(service_health "$name")"; done
  lan_tls_mode && say "Cổng TLS nội bộ cho Agent trong LAN: BẬT, container frontend-lan $(service_health frontend-lan) (xem scripts/lan_tls.sh trang-thai)" || say "Cổng TLS nội bộ cho Agent trong LAN: tắt"
  if ! ha_mode; then
    [ "$(service_health manager2)$(service_health worker)" = nonenone ] || say "  LƯU Ý: còn container manager2/worker của chế độ chia tải — chạy: scripts/chia_tai.sh tat"
    say "Agent đang đi đường nào (theo log lần nối gần nhất của Manager):"; agent_paths
    return 0
  fi
  say "Nginx chia /health (20 lần): $(who_answers 20)"
  say "Manager nào đang giữ Agent nào (bảng agent_presence; 'tươi' = có heartbeat trong 15 giây):"
  psql_local "select '  ' || rpad(p.agent_id, 28) || ' → ' || rpad(p.manager_id, 10) || ' nối lúc ' || to_char(p.connected_at at time zone 'Asia/Ho_Chi_Minh', 'HH24:MI:SS DD/MM')
                     || case when a.last_seen > now() - interval '15 seconds' then '  (tươi)' else '  (CŨ: heartbeat cuối ' || coalesce(to_char(a.last_seen at time zone 'Asia/Ho_Chi_Minh', 'HH24:MI:SS'), '?') || ')' end
              from agent_presence p left join agents a on a.id = p.agent_id order by p.manager_id, p.agent_id" 2>/dev/null \
    || say "  (chưa đọc được bảng agent_presence)"
  say "Agent đang đi đường nào (cột agent_presence.conn_path, Manager ghi từ header của Nginx):"; agent_paths
  say "Việc nền (khóa trong PostgreSQL): $(psql_local "select coalesce((select 'đang do một worker giữ, kết nối từ ' || host(a.client_addr) from pg_locks l join pg_stat_activity a on a.pid = l.pid where l.locktype = 'advisory' and l.classid = 823001 and l.granted limit 1), 'KHÔNG ai giữ — không có worker nào chạy việc nền')" 2>/dev/null)"
}

case "$ACTION" in
trang-thai) status ;;

bat)
  ha_mode && { say "Đã ở chế độ chia tải."; status; exit 0; }
  step "1. Kiểm tra trước khi bật"
  must_be_writable_primary
  must_allow_manager_restart       # bật/tắt chia tải luôn tạo lại Manager: máy AWS không hỏi được thì dừng ở đây
  for key in JWT_SECRET_KEY OPERATOR_SESSION_KEY; do
    [ -n "$(env_get "$key")" ] || die "Thiếu $key trong .env — hai Manager phải dùng chung khóa này. Sinh khóa: scripts/standby/day_sang_aws.sh (bước 2) hoặc tự thêm một chuỗi ngẫu nhiên dài."
  done
  "${HA[@]}" config -q || die "docker-compose.ha.yml không hợp lệ — chưa đổi gì."
  docker run --rm --network none -v "$LARP_ROOT/frontend/nginx.ha.conf:/etc/nginx/conf.d/default.conf:ro" larp-frontend:latest nginx -t >/dev/null 2>&1 \
    || die "nginx -t báo frontend/nginx.ha.conf lỗi — chưa đổi gì."
  say "Hai khóa dùng chung có đủ; docker-compose.ha.yml và nginx.ha.conf hợp lệ. Số sự cố hiện tại: $(incident_count)."
  confirm "Bật chia tải: tạo bảng bằng service migrate, tạo lại manager, thêm manager2 và worker, đổi cấu hình Nginx. Web và Agent gián đoạn khoảng nửa phút." || die "Đã hủy, chưa đổi gì."
  T0="$(now_ms)"
  step "2. Ghi khai báo chế độ vào .env và bật"
  set_compose_mode 1 "$(flag lan_tls_mode)"       # giữ nguyên khai báo cổng TLS nội bộ nếu đang bật
  "$LARP_ROOT/scripts/ghi_phien_ban.sh" || true      # phiên bản mã cho trang "Máy chủ và dự phòng"
  if ! "${COMPOSE[@]}" up -d --no-build; then
    say "LỖI khi bật. Quay về một Manager: scripts/chia_tai.sh tat --co"; exit 1
  fi
  step "3. Đợi cả ba tiến trình"
  wait_managers 240 || die "Chưa đủ Manager healthy — xem: docker compose logs --tail 60 manager manager2 worker. Quay về: scripts/chia_tai.sh tat --co"
  wait_http http://127.0.0.1/health 60 || die "Nginx chưa trả /health."
  say "Xong sau $(since)."; status ;;

tat)
  if ! ha_mode && [ "$(service_health manager2)$(service_health worker)$(service_health migrate)" = nonenonenone ]; then say "Đã ở chế độ một Manager."; status; exit 0; fi
  step "1. Kiểm tra trước khi tắt"
  must_be_writable_primary
  must_allow_manager_restart       # bật/tắt chia tải luôn tạo lại Manager: máy AWS không hỏi được thì dừng ở đây
  confirm "Tắt chia tải: gỡ manager2, worker, migrate; tạo lại manager và Nginx theo docker-compose.yml. Web và Agent gián đoạn khoảng nửa phút." || die "Đã hủy, chưa đổi gì."
  T0="$(now_ms)"
  step "2. Gỡ các container chỉ có ở chế độ chia tải (không đụng volume nào)"
  "${HA[@]}" rm -sf worker manager2 migrate >/dev/null 2>&1 || true
  step "3. Bỏ khai báo chia tải khỏi .env và chạy lại bằng docker-compose.yml"
  set_compose_mode 0 "$(flag lan_tls_mode)"       # giữ nguyên khai báo cổng TLS nội bộ nếu đang bật
  "$LARP_ROOT/scripts/ghi_phien_ban.sh" || true      # phiên bản mã cho trang "Máy chủ và dự phòng"
  "${COMPOSE[@]}" up -d --no-build || die "docker compose up lỗi — xem: docker compose logs --tail 60 manager"
  wait_http http://127.0.0.1:8005/health 240 || die "Manager chưa đạt /health sau 240 giây."
  wait_http http://127.0.0.1/health 60 || die "Nginx chưa trả /health."
  say "Xong sau $(since)."; status ;;

*) die "Dùng: scripts/chia_tai.sh trang-thai | bat | tat  [--co]" ;;
esac
