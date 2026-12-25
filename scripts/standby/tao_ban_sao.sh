#!/usr/bin/env bash
# Biến PostgreSQL của MÁY NÀY thành bản sao chỉ đọc của máy bên kia (máy bên kia phải đang là bản chính).
# Dùng để: (a) dựng bản sao lần đầu trên máy AWS; (b) dựng lại máy chính thành bản sao khi AWS đang là chính.
# Dữ liệu cũ của máy này KHÔNG bị xóa: được chép sang một volume sao lưu trước khi thay.
#   scripts/standby/tao_ban_sao.sh [--co] [--khong-giu-ban-cu]
# --khong-giu-ban-cu: KHÔNG chép dữ liệu cũ sang volume sao lưu. Chỉ tra_ve_may_chinh.sh dùng cờ này cho máy AWS,
#   sau khi đã kiểm tra máy chính nhận đủ toàn bộ dữ liệu của máy AWS (dữ liệu cũ khi đó không còn gì riêng).
. "$(dirname "$0")/lib.sh"
KEEP_OLD=1
for arg in "$@"; do case "$arg" in
  --co) ASSUME_YES=1 ;;
  --khong-giu-ban-cu) KEEP_OLD=0 ;;
  *) die "Không hiểu tham số: $arg" ;;
esac; done
need_peer
[ -n "$(env_get REPL_PASSWORD)" ] || die "Thiếu REPL_PASSWORD trong .env (chép từ máy chính sang)."

step "1. Hỏi máy bên kia ($PEER_HOST)"
peer="$(peer_role)"
[ "$peer" = primary ] || die "Máy bên kia không phải bản chính (trả lời: $(role_vi "$peer")). Không có gì để sao chép."
mine="$(local_role)"
say "Máy bên kia: $(role_vi "$peer"). Máy này: $(role_vi "$mine")."
VOL="$(pg_volume)"
has_data=0
docker volume inspect "$VOL" >/dev/null 2>&1 && docker run --rm -v "$VOL":/d:ro "$PG_IMAGE" test -f /d/PG_VERSION && has_data=1
if [ "$has_data" = 1 ]; then
  confirm "Dữ liệu PostgreSQL hiện có trên máy này sẽ được chép sang volume sao lưu rồi thay bằng bản sao của máy bên kia." || die "Đã hủy, chưa đổi gì."
fi

step "2. Dừng các dịch vụ dùng cơ sở dữ liệu trên máy này"
# shellcheck disable=SC2046  # danh sách dịch vụ theo chế độ của máy này (chia tải: thêm worker, manager2)
"${COMPOSE[@]}" --profile active stop $(app_services) 2>/dev/null || true
rm -f "$PROMOTED_MARK" 2>/dev/null || true   # một máy sắp thành bản sao không còn là "máy được người chuyển sang"
"${COMPOSE[@]}" stop db 2>/dev/null || true

if [ "$has_data" = 1 ] && [ "$KEEP_OLD" = 0 ]; then
  step "3. Bỏ dữ liệu cũ của máy này (đã được máy bên kia nhận đủ — không sao lưu theo cờ --khong-giu-ban-cu)"
  docker run --rm -v "$VOL":/d "$PG_IMAGE" sh -c 'find /d -mindepth 1 -delete'
elif [ "$has_data" = 1 ]; then
  step "3. Chép dữ liệu cũ sang volume sao lưu (không xóa)"
  BK="${VOL}_truoc_ban_sao_$(date +%Y%m%d_%H%M%S)"
  docker volume create "$BK" >/dev/null
  docker run --rm -v "$VOL":/from:ro -v "$BK":/to "$PG_IMAGE" sh -c 'cp -a /from/. /to/ && test -f /to/PG_VERSION' || die "Chép sao lưu thất bại — dữ liệu cũ còn nguyên, chưa đổi gì."
  a="$(docker run --rm -v "$VOL":/d:ro "$PG_IMAGE" sh -c 'find /d -type f | wc -l')"
  b="$(docker run --rm -v "$BK":/d:ro "$PG_IMAGE" sh -c 'find /d -type f | wc -l')"
  [ "$a" = "$b" ] || die "Bản sao lưu thiếu tệp ($b/$a) — dữ liệu cũ còn nguyên, chưa đổi gì."
  say "Đã sao lưu $a tệp vào volume $BK."
  docker run --rm -v "$VOL":/d "$PG_IMAGE" sh -c 'find /d -mindepth 1 -delete'
else
  step "3. Máy này chưa có dữ liệu PostgreSQL — không cần sao lưu"
  docker volume create "$VOL" >/dev/null
  docker run --rm -v "$VOL":/d "$PG_IMAGE" sh -c 'chown postgres:postgres /d && chmod 700 /d'
fi

step "4. Chép toàn bộ dữ liệu từ máy bên kia (pg_basebackup) và tạo replication slot '$SLOT_NAME'"
psql_peer "select pg_drop_replication_slot(slot_name) from pg_replication_slots where slot_name='$SLOT_NAME' and not active" >/dev/null
t0="$(now_ms)"
PGPASSWORD="$(env_get REPL_PASSWORD)" docker run --rm "${NET_ARGS[@]}" -u postgres -e PGPASSWORD -v "$VOL":/var/lib/postgresql/data "$PG_IMAGE" \
  pg_basebackup -d "host=$PEER_HOST port=5432 user=$REPL_USER application_name=larp_$NODE connect_timeout=10" \
    -D /var/lib/postgresql/data -X stream -C -S "$SLOT_NAME" -R --checkpoint=fast \
  || die "pg_basebackup thất bại. Dữ liệu cũ (nếu có) nằm trong volume sao lưu ở bước 3."
say "Chép xong trong $(( ($(now_ms) - t0) / 1000 )) giây."

step "5. Khởi động PostgreSQL ở chế độ bản sao"
"${COMPOSE[@]}" up -d --no-build db >/dev/null 2>&1 || "${COMPOSE[@]}" up -d db
wait_db 90 || die "PostgreSQL không lên sau 90 giây — xem: ${COMPOSE[*]} logs db"
[ "$(local_role)" = standby ] || die "PostgreSQL đã lên nhưng không ở chế độ bản sao."
for _ in $(seq 1 30); do
  [ "$(psql_local "select count(*) from pg_stat_wal_receiver where status='streaming'")" = 1 ] && break; sleep 1
done
say "Trạng thái nhận WAL: $(psql_local "select coalesce((select status from pg_stat_wal_receiver), 'chưa kết nối')")"
say "Xong. Máy này giờ là bản sao chỉ đọc của $PEER_HOST. Xem độ trễ: scripts/standby/do_tre_ban_sao.sh"
