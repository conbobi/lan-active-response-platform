#!/usr/bin/env bash
# Bài thử MẤT INTERNET THẬT — chạy trên máy chính SAU KHI người vận hành đã tự ngắt Internet của máy chủ.
# Script KHÔNG ngắt mạng thay bạn và không đổi cấu hình nào; nó chỉ đo và ghi lại.
#
#   LARP_USER=<tài khoản quản trị> LARP_PASS=<mật khẩu> scripts/lan_tls/thu_mat_internet.sh [--dau 141] [--agent TÊN]
#
# Việc script làm, theo thứ tự:
#   1. Xác nhận Internet đã mất thật (không tới được trang công khai và 1.1.1.1). Còn Internet thì dừng, không đo.
#   2. Kiểm tra Agent còn nối qua ĐƯỜNG NỘI BỘ và heartbeat còn tươi.
#   3. Chặn rồi gỡ 5 địa chỉ 203.0.113.x qua API ở cổng 80 của chính máy này (không cần Internet), mỗi lần một dòng.
#   4. Ghi lại dịch vụ nào ngừng khi mất Internet: trang công khai/tunnel, Telegram, tra cứu CVE, sao chép sang AWS.
# Kết quả in ra màn hình và ghi thêm vào docs/van-hanh/nhat-ky-mat-internet-<giờ>.log để chép vào tài liệu nghiệm thu.
# Tên đăng nhập và mật khẩu chỉ lấy từ biến môi trường, không ghi ra đâu.
. "$(dirname "$0")/../standby/lib.sh"
START=141; AGENT="metasploitable3-ub1404"
while [ $# -gt 0 ]; do case "$1" in
  --dau) START="${2:?}"; shift 2 ;;
  --agent) AGENT="${2:?}"; shift 2 ;;
  *) die "Không hiểu tham số: $1" ;;
esac; done
[ "$NODE" = main ] || die "Chỉ chạy trên máy chính."
[ -n "${LARP_USER:-}" ] && [ -n "${LARP_PASS:-}" ] || die "Đặt LARP_USER và LARP_PASS trong môi trường (không ghi vào tệp)."
OUT="$LARP_ROOT/docs/van-hanh/nhat-ky-mat-internet-$(date +%Y%m%d-%H%M%S).log"
note() { printf '%s  %s\n' "$(date +%T)" "$*" | tee -a "$OUT"; }
reach() { curl -s -o /dev/null --max-time "${2:-5}" "$1" 2>/dev/null && echo "tới được" || echo "KHÔNG tới được"; }

note "== Bài thử mất Internet — $(date '+%d/%m/%Y') =="
step "1. Internet đã mất thật chưa"
pub="$(public_health 6)"; cf="$(reach https://1.1.1.1 4)"
note "Trang công khai: $pub · 1.1.1.1: $cf"
if [ "$pub" = ok ] || [ "$cf" = "tới được" ]; then
  note "Internet VẪN CÒN — dừng, không đo. Ngắt Internet của máy chủ rồi chạy lại script này."
  exit 2
fi

step "2. Agent còn nối qua đường nội bộ không"
lan_tls_mode && note "Cổng TLS nội bộ: bật ($(env_get LAN_TLS_ADDR):$(env_get LAN_TLS_PORT 443))" || note "Cổng TLS nội bộ: TẮT — bài thử này cần cổng nội bộ bật (scripts/lan_tls.sh bat)."
note "PostgreSQL máy này: $(role_vi "$(local_role)") · /health cổng 80: HTTP $(curl -s -o /dev/null -w '%{http_code}' --max-time 4 http://127.0.0.1/health 2>/dev/null || true)"
ok_path=0
for i in 1 2 3 4 5 6; do      # sáu lần, cách nhau 5 giây: heartbeat phải tươi liên tục
  line="$(agent_paths 2>/dev/null | grep -F " $AGENT " || true)"; [ -n "$line" ] || line="  $AGENT  (không thấy trong danh sách đang nối)"
  age="$(psql_local "select round(extract(epoch from now() - last_seen)::numeric, 1) from agents where id = '$AGENT'" 2>/dev/null || echo '?')"
  note "lần $i:$line · heartbeat cách đây ${age}s"
  case "$line" in *"NỘI BỘ"*"tươi"*) ok_path=$((ok_path + 1)) ;; esac
  [ "$i" = 6 ] || sleep 5
done
[ "$ok_path" = 6 ] && note "KẾT QUẢ 2: ĐẠT — 6/6 lần Agent ở đường nội bộ, heartbeat tươi." || note "KẾT QUẢ 2: KHÔNG ĐẠT — chỉ $ok_path/6 lần Agent ở đường nội bộ với heartbeat tươi."

step "3. Chặn rồi gỡ 5 địa chỉ 203.0.113.$START – 203.0.113.$((START + 4)) qua cổng 80 của máy này"
if "$LARP_ROOT/scripts/chia_tai/thu_chan_go.py" --url http://127.0.0.1 --agent "$AGENT" --dau "$START" --so 5 2>&1 | tee -a "$OUT"; then
  note "KẾT QUẢ 3: ĐẠT — chặn rồi gỡ đủ 5 địa chỉ khi không có Internet."
else
  note "KẾT QUẢ 3: KHÔNG ĐẠT — xem các dòng trên."
fi

step "4. Dịch vụ nào ngừng khi mất Internet"
note "Trang công khai / Cloudflare Tunnel : $([ "$(public_health 6)" = ok ] && echo 'còn' || echo 'NGỪNG (Agent ngoài LAN và người dùng từ xa không vào được)')"
note "Telegram (api.telegram.org)         : $(reach https://api.telegram.org 5) — cảnh báo và nút bấm trên điện thoại ngừng khi không tới được"
note "Tra cứu CVE (services.nvd.nist.gov) : $(reach https://services.nvd.nist.gov 5) — trợ lý CVE chỉ còn dữ liệu đã tải"
note "Mô hình đám mây của trợ lý CVE      : $(reach https://generativelanguage.googleapis.com 5)"
repl="$(psql_local "select coalesce((select state || ', thiếu ' || coalesce(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::bigint::text, '?') || ' byte' from pg_stat_replication limit 1), 'KHÔNG có bản sao nào đang nối')" 2>/dev/null || echo '?')"
note "Sao chép sang AWS (qua Tailscale)   : $repl"
note "WAL giữ lại cho bản sao             : $(psql_local "select coalesce((select pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)) from pg_replication_slots limit 1), 'không có slot')" 2>/dev/null || echo '?') (giới hạn max_slot_wal_keep_size=$(psql_local 'show max_slot_wal_keep_size' 2>/dev/null || echo '?'))"
note "Các container                       : $("${COMPOSE[@]}" ps --format '{{.Service}}={{.State}}' 2>/dev/null | tr '\n' ' ')"
note "Số sự cố hiện tại                   : $(incident_count)"
note "== Hết. Nối lại Internet rồi kiểm tra: scripts/standby/do_tre_ban_sao.sh và scripts/lan_tls.sh trang-thai =="
say "Đã ghi: $OUT"
