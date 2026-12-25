#!/usr/bin/env bash
# CHẠY TRÊN MÁY AWS, DO NGƯỜI BẤM: biến máy dự phòng thành máy chính.
#   scripts/chuyen_sang_aws.sh                              máy chính đã chết / tắt hẳn
#   scripts/chuyen_sang_aws.sh --may-chinh-da-tat-manager   chuyển có chủ đích khi máy chính còn bật,
#                                                           SAU KHI đã tắt Manager và cloudflared ở máy chính
#   thêm --co để bỏ câu hỏi "Gõ CO" (chỉ dùng khi chính bạn đang ngồi gõ lệnh; vẫn kiểm tra đủ mọi điều kiện)
# Không có gì gọi script này tự động. Mất mạng vài phút KHÔNG làm máy này tự nhận là chính.
# Thứ tự: hỏi máy chính → thăng bản sao → Manager (kèm việc nền) → Nginx → cloudflared sau cùng.
. "$(dirname "$0")/standby/lib.sh"
PLANNED=0
for arg in "$@"; do case "$arg" in
  --may-chinh-da-tat-manager) PLANNED=1 ;;
  --co) ASSUME_YES=1 ;;
  *) die "Không hiểu tham số: $arg" ;;
esac; done
[ "$NODE" = aws ] || die "Script này chỉ chạy trên máy AWS (LARP_NODE=aws). Máy này: LARP_NODE=$NODE."
need_peer
T0="$(now_ms)"; since() { echo "$(( ($(now_ms) - T0) / 1000 )) giây"; }

step "1. Hỏi máy chính ($PEER_IP qua Tailscale)"
mine="$(local_role)"
resume=0
case "$mine" in
  standby) : ;;
  primary) [ -f "$PROMOTED_MARK" ] && resume=1 || die "PostgreSQL máy này đang là bản chính nhưng không có dấu 'người đã chuyển máy' — dừng, cần người kiểm tra (scripts/standby/hoi_vai_tro.sh)." ;;
  *) die "PostgreSQL của máy này không chạy. Chạy: ${COMPOSE[*]} up -d db" ;;
esac
if [ "$resume" = 1 ]; then
  say "Máy này đã được thăng thành bản chính lúc $(cut -d' ' -f1 "$PROMOTED_MARK"). Tiếp tục bật các dịch vụ còn thiếu."
else
  peer="$(peer_role_retry 3)"
  web="$(public_health)"
  say "PostgreSQL máy chính: $(role_vi "$peer"). Trang công khai $PUBLIC_URL: $([ "$web" = ok ] && echo 'Manager đang trả lời' || echo 'không có Manager trả lời')."
  case "$peer" in
    standby)
      die "Máy chính đang là BẢN SAO, không phải bản chính — tình huống lạ, không chuyển. Xem scripts/standby/hoi_vai_tro.sh." ;;
    primary)
      conns="$(peer_app_connections)"
      say "Máy chính CÒN CHẠY: PostgreSQL trả lời, đang có $conns kết nối tới cơ sở dữ liệu ứng dụng."
      [ "$PLANNED" = 1 ] || { say "KHÔNG CHUYỂN. Nếu muốn chuyển có chủ đích: trên máy chính chạy"; say "    docker compose stop cloudflared frontend manager     (đang chia tải: thêm manager2 worker)"; say "rồi chạy lại script này với --may-chinh-da-tat-manager."; exit 2; }
      [ "$web" = ok ] && die "Trang công khai vẫn có Manager trả lời — cloudflared/Manager ở máy chính chưa tắt. Không chuyển."
      [ "$conns" = 0 ] || die "Máy chính còn $conns kết nối tới cơ sở dữ liệu — Manager chưa tắt hẳn. Không chuyển."
      target="$(psql_peer 'select pg_current_wal_lsn()')"
      say "Manager và tunnel ở máy chính đã tắt. Đợi bản sao phát lại hết dữ liệu tới $target ..."
      caught=0; for _ in $(seq 1 60); do lsn_reached "$target" && { caught=1; break; }; sleep 1; done
      [ "$caught" = 1 ] || die "Sau 60 giây bản sao vẫn chưa bắt kịp máy chính — không chuyển (xem scripts/standby/do_tre_ban_sao.sh)."
      say "Bản sao đã bắt kịp: không mất dữ liệu."
      confirm "Chuyển vai trò chính sang máy AWS (máy chính đang bật nhưng đã tắt Manager và tunnel)?" || die "Đã hủy, chưa đổi gì."
      ;;
    *)
      [ "$web" = ok ] && die "Không hỏi được máy chính qua Tailscale, NHƯNG trang công khai vẫn có Manager trả lời: máy chính còn sống, chỉ đường Tailscale hỏng. Không chuyển."
      say "Không hỏi được máy chính (3 lần, cách nhau 5 giây) và trang công khai cũng không có Manager trả lời."
      say "Dữ liệu mới nhất bản sao đã nhận: $(psql_local "select coalesce(to_char(pg_last_xact_replay_timestamp() at time zone 'Asia/Ho_Chi_Minh','YYYY-MM-DD HH24:MI:SS'),'(chưa có)')") giờ VN."
      say "Lưu ý: mất mạng vài phút cũng cho kết quả giống hệt. Nếu máy chính còn bật mà bạn chuyển, hai máy sẽ cùng ghi và dữ liệu bị tách đôi."
      confirm "Bạn xác nhận máy chính đã TẮT HẲN (không phải chỉ mất mạng)?" || die "Đã hủy, chưa đổi gì."
      ;;
  esac
fi
T0="$(now_ms)"   # tính giờ gián đoạn từ lúc người đã xác nhận xong

step "2. Thăng bản sao thành PostgreSQL chính"
before="$(incident_count)"
if [ "$resume" = 0 ]; then
  [ "$(psql_local 'select pg_promote(true, 60)')" = t ] || die "pg_promote không thành công — máy này vẫn là bản sao, chưa bật dịch vụ nào."
  [ "$(local_role)" = primary ] || die "Sau pg_promote máy này vẫn chưa là bản chính."
  mkdir -p "$ROLE_DIR"
  printf '%s nguoi-chay=%s ly-do=%s\n' "$(date -Is)" "$(id -un)" "$([ "$PLANNED" = 1 ] && echo chuyen-co-chu-dich || echo may-chinh-khong-tra-loi)" > "$PROMOTED_MARK"
  say "Đã thăng sau $(since). Số sự cố trong cơ sở dữ liệu: $before."
else
  say "Bỏ qua (đã thăng từ trước). Số sự cố: $before."
fi

step "3. Bật Manager (kèm các việc nền chạy trong Manager) rồi Nginx"
"${COMPOSE[@]}" --profile active up -d --no-build manager >/dev/null
wait_http http://127.0.0.1:8005/health 240 || die "Manager không đạt /health sau 240 giây — CHƯA bật tunnel. Xem: ${COMPOSE[*]} logs --tail 80 manager"
say "Manager đạt /health sau $(since)."
"${COMPOSE[@]}" --profile active up -d --no-build frontend >/dev/null
wait_http http://127.0.0.1:80/health 90 || die "Nginx không chuyển được /health tới Manager sau 90 giây — CHƯA bật tunnel."
say "Nginx đạt /health sau $(since)."

step "4. Bật cloudflared sau cùng (cùng tunnel với máy chính)"
"${COMPOSE[@]}" --profile active up -d --no-build cloudflared >/dev/null
ok=0; for _ in $(seq 1 120); do [ "$(public_health 5)" = ok ] && { ok=1; break; }; sleep 1; done
web_s=""; if [ "$ok" = 1 ]; then web_s="$(( ($(now_ms) - T0) / 1000 ))"; fi   # cho nhật ký chuyển máy
[ "$ok" = 1 ] && say "Trang công khai $PUBLIC_URL có Manager trả lời sau $(since)." \
              || say "CẢNH BÁO: sau $(since) trang công khai chưa có Manager trả lời — xem: ${COMPOSE[*]} logs --tail 40 cloudflared"
say ""
say "Máy AWS đang là máy CHÍNH. Số sự cố: trước khi chuyển $before, hiện tại $(incident_count)."
say "Khi máy chính bật lại, nó sẽ KHÔNG tự chạy Manager/tunnel. Trả về: scripts/tra_ve_may_chinh.sh (chạy trên máy chính)."
# Bước cuối, việc chính đã xong: ghi nhật ký chuyển máy (ghi lỗi chỉ cảnh báo, không đổi kết quả của script).
log_failover to_aws "$T0" "$web_s" "$before" "$(incident_count)" "do scripts/chuyen_sang_aws.sh ghi; số giây tính từ lúc người xác nhận tới khi trang công khai trả lời"
[ "$ok" = 1 ]
