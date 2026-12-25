#!/usr/bin/env bash
# CHẠY TRÊN MÁY CHÍNH, DO NGƯỜI BẤM: trả vai trò chính từ máy AWS về máy chính.
#   scripts/tra_ve_may_chinh.sh               làm bước 1, hỏi xác nhận, rồi bước 2
#   scripts/tra_ve_may_chinh.sh --buoc 1      chỉ bước 1
#   scripts/tra_ve_may_chinh.sh --buoc 2      chỉ bước 2 (khi bước 1 đã xong)
#   thêm --co để bỏ câu hỏi "Gõ CO" (chỉ dùng khi chính bạn đang ngồi gõ lệnh)
# Bước 1 — KHÔNG gián đoạn: dựng lại máy chính thành bản sao của máy AWS, đợi chép kịp. Máy AWS vẫn phục vụ.
#          Dữ liệu cũ của máy chính được chép sang một volume sao lưu, không xóa.
# Bước 2 — GIÁN ĐOẠN NGẮN, có người xác nhận: tắt Manager + tunnel ở AWS → đợi máy chính nhận đủ → tắt
#          PostgreSQL ở AWS → thăng máy chính → bật Manager + tunnel ở máy chính → dựng lại AWS thành bản sao.
. "$(dirname "$0")/standby/lib.sh"
ONLY=""
while [ $# -gt 0 ]; do case "$1" in
  --buoc) ONLY="${2:-}"; shift 2 ;;
  --co) ASSUME_YES=1; shift ;;
  *) die "Không hiểu tham số: $1" ;;
esac; done
[ -z "$ONLY" ] || [ "$ONLY" = 1 ] || [ "$ONLY" = 2 ] || die "--buoc chỉ nhận 1 hoặc 2."
[ "$NODE" = main ] || die "Script này chỉ chạy trên máy chính (LARP_NODE=main)."
need_peer
AWS_COMPOSE="docker compose -f docker-compose.standby.yml"
aws_sql() { ssh_peer "$AWS_COMPOSE exec -T db psql -U '$PGUSER_APP' -d '$PGDB_APP' -AtX -c \"$1\""; }
streaming() { [ "$(psql_local "select count(*) from pg_stat_wal_receiver where status='streaming'" 2>/dev/null)" = 1 ]; }
caught_up() {  # đợi máy này phát lại tới vị trí ghi hiện tại của máy AWS
  local target i
  target="$(psql_peer 'select pg_current_wal_lsn()')" || return 1
  for i in $(seq 1 "${1:-120}"); do lsn_reached "$target" && return 0; sleep 1; done
  return 1
}

step "0. Hai máy đang ở vai trò nào"
peer="$(peer_role_retry 3)"; mine="$(local_role)"
say "Máy AWS: $(role_vi "$peer"). Máy chính: $(role_vi "$mine"). Cổng gác Manager máy chính: $(guard_status)"
[ "$peer" = unreachable ] && die "Không hỏi được máy AWS qua Tailscale — không làm gì."
if [ "$peer" = standby ] && [ "$mine" = primary ]; then say "Máy chính đang là chính, máy AWS là bản sao: không có gì để trả về."; exit 0; fi
[ "$peer" = primary ] || die "Máy AWS không phải bản chính — tình huống lạ, cần người xem (scripts/standby/hoi_vai_tro.sh)."
ssh_peer "true" || die "Không SSH được sang máy AWS (cần cho bước 2). Kiểm tra STANDBY_SSH_USER / STANDBY_SSH_KEY trong .env."

if [ "$ONLY" != 2 ]; then
  step "BƯỚC 1. Dựng lại máy chính thành bản sao của máy AWS (máy AWS vẫn phục vụ bình thường)"
  if [ "$mine" = standby ] && streaming; then
    say "Máy chính đã là bản sao và đang nhận dữ liệu từ máy AWS — bỏ qua phần dựng lại."
  else
    confirm "PostgreSQL máy chính sẽ được thay bằng bản sao của máy AWS (dữ liệu cũ chép sang volume sao lưu, không xóa)." || die "Đã hủy, chưa đổi gì."
    ASSUME_YES=1 "$(dirname "$0")/standby/tao_ban_sao.sh" --co
  fi
  caught_up 300 || die "Sau 300 giây máy chính chưa chép kịp máy AWS — chưa đổi vai. Xem: scripts/standby/do_tre_ban_sao.sh"
  say "Máy chính đã chép kịp máy AWS. Số sự cố trên máy chính (bản sao): $(incident_count)."
fi
[ "$ONLY" = 1 ] && { say "Xong bước 1. Khi sẵn sàng đổi vai: scripts/tra_ve_may_chinh.sh --buoc 2"; exit 0; }

step "BƯỚC 2. Đổi vai (dịch vụ gián đoạn trong lúc này)"
[ "$(local_role)" = standby ] && streaming || die "Máy chính chưa phải bản sao đang nhận dữ liệu từ AWS — chạy bước 1 trước."
aws_before="$(aws_sql 'select count(*) from incidents')"
say "Số sự cố trên máy AWS trước khi đổi vai: $aws_before."
confirm "Tắt Manager và tunnel ở máy AWS, rồi đưa vai trò chính về máy này?" || die "Đã hủy, chưa đổi gì."
T0="$(now_ms)"; since() { echo "$(( ($(now_ms) - T0) / 1000 )) giây"; }

say "2.1 Tắt tunnel, Nginx, Manager ở máy AWS"
ssh_peer "$AWS_COMPOSE --profile active stop cloudflared frontend manager >/dev/null 2>&1; echo '  đã tắt'"
say "2.2 Đợi máy chính nhận đủ dữ liệu cuối cùng của máy AWS"
if ! caught_up 120; then
  ssh_peer "$AWS_COMPOSE --profile active up -d --no-build >/dev/null 2>&1; echo '  đã bật lại dịch vụ ở máy AWS'" || true
  die "Máy chính chưa nhận đủ dữ liệu sau 120 giây — KHÔNG đổi vai, máy AWS tiếp tục là máy chính."
fi
aws_final="$(aws_sql 'select count(*) from incidents')"
say "2.3 Gỡ dấu 'người đã chuyển máy' và tắt PostgreSQL ở máy AWS (để không còn hai bản chính)"
ssh_peer "rm -f .larp_role/promoted; $AWS_COMPOSE stop db >/dev/null 2>&1; echo '  đã tắt'"
say "2.4 Thăng PostgreSQL máy chính thành bản chính"
[ "$(psql_local 'select pg_promote(true, 60)')" = t ] && [ "$(local_role)" = primary ] || die "pg_promote ở máy chính không thành công. Máy AWS: bật lại bằng $AWS_COMPOSE up -d db."
main_after="$(incident_count)"
say "    Số sự cố: máy AWS lúc tắt $aws_final, máy chính sau khi thăng $main_after."
[ "$aws_final" = "$main_after" ] || say "    CẢNH BÁO: hai con số khác nhau — kiểm tra trước khi xóa bất kỳ dữ liệu nào ở máy AWS."
say "2.5 Bật Manager, Nginx, tunnel ở máy chính"
mkdir -p "$ROLE_DIR"   # người vừa xác nhận đổi vai: cho Manager chạy trong lúc máy AWS đang được dựng lại
printf '%s %s nguoi-xac-nhan=%s ly-do=tra-ve-may-chinh\n' "$(cat /proc/sys/kernel/random/boot_id)" "$(date -Is)" "$(id -un)" > "$ALONE_MARK"
"${COMPOSE[@]}" up -d --no-build >/dev/null 2>&1 || true
wait_http http://127.0.0.1:8005/health 240 || die "Manager máy chính không đạt /health sau 240 giây. Xem: docker compose logs --tail 80 manager"
say "    Manager máy chính đạt /health sau $(since)."
"${COMPOSE[@]}" up -d --no-build >/dev/null
if ha_mode; then   # chia tải: máy chính chỉ coi là đã về khi CẢ manager, manager2 và worker cùng chạy
  wait_managers 180 && say "    Chế độ chia tải: $(manager_services)đều healthy." \
    || say "    CẢNH BÁO: chế độ chia tải nhưng chưa đủ Manager chạy — xem: scripts/chia_tai.sh trang-thai"
fi
ok=0; for _ in $(seq 1 150); do [ "$(public_health 5)" = ok ] && { ok=1; break; }; sleep 1; done
web_s=""; if [ "$ok" = 1 ]; then web_s="$(( ($(now_ms) - T0) / 1000 ))"; fi   # cho nhật ký chuyển máy
[ "$ok" = 1 ] && say "    Trang công khai có Manager trả lời sau $(since) — hết gián đoạn." || say "    CẢNH BÁO: sau $(since) trang công khai chưa có Manager trả lời (xem: docker compose logs --tail 40 cloudflared)."

step "BƯỚC 3. Dựng lại máy AWS thành bản sao của máy chính (dịch vụ đã chạy lại, không gián đoạn)"
if [ "$aws_final" = "$main_after" ]; then keep="--khong-giu-ban-cu"; else keep=""; fi
ssh_peer "scripts/standby/tao_ban_sao.sh --co $keep" || die "Dựng lại bản sao ở máy AWS thất bại — máy chính vẫn chạy bình thường nhưng CHƯA có dự phòng. Chạy lại trên AWS: scripts/standby/tao_ban_sao.sh"
[ "$(peer_role_retry 6)" = standby ] && { rm -f "$ALONE_MARK"; say "Máy AWS đã là bản sao của máy chính."; } || say "CẢNH BÁO: máy AWS chưa trả lời là bản sao."
# Bước cuối, việc chính đã xong: ghi nhật ký chuyển máy (ghi lỗi chỉ cảnh báo, không đổi kết quả của script).
log_failover to_main "$T0" "$web_s" "$aws_final" "$main_after" "do scripts/tra_ve_may_chinh.sh ghi; số giây tính từ lúc bắt đầu tắt Manager ở máy AWS tới khi trang công khai trả lời"
say ""
say "Xong. Máy chính là máy CHÍNH. Số sự cố: AWS lúc tắt $aws_final → máy chính $main_after. Gián đoạn (đo tới lúc trang công khai trả lời): xem dòng 'hết gián đoạn' ở trên."
