#!/usr/bin/env bash
# CHẠY TRÊN MÁY CHÍNH, DO NGƯỜI BẤM: cho Manager của máy chính chạy khi KHÔNG hỏi được máy AWS.
# Dùng khi máy AWS đã tắt có chủ đích (hoặc hỏng) và bạn chắc chắn nó KHÔNG đang là máy chính.
# Lời xác nhận chỉ có giá trị tới lần bật máy kế tiếp; máy chính bật lại là phải hỏi lại.
#   scripts/standby/cho_may_chinh_chay.sh         xác nhận
#   scripts/standby/cho_may_chinh_chay.sh --go    rút lại lời xác nhận
. "$(dirname "$0")/lib.sh"
[ "$NODE" = main ] || die "Script này chỉ chạy trên máy chính."
if [ "${1:-}" = "--go" ]; then rm -f "$ALONE_MARK"; say "Đã rút lại lời xác nhận."; exit 0; fi
need_peer
step "Tình trạng hiện tại"
say "Cổng gác Manager máy này: $(guard_status)"
peer="$(peer_role_retry 3)"
say "PostgreSQL máy AWS: $(role_vi "$peer"). PostgreSQL máy này: $(role_vi "$(local_role)")."
case "$peer" in
  primary) die "Máy AWS ĐANG LÀ MÁY CHÍNH. Không cho máy này chạy song song. Trả về bằng: scripts/tra_ve_may_chinh.sh" ;;
  standby) say "Máy AWS là bản sao — Manager máy này tự được chạy, không cần xác nhận."; exit 0 ;;
esac
[ "$(public_health)" = ok ] && die "Trang công khai đang có một Manager trả lời (không phải máy này nếu cổng gác đang giữ) — có thể máy AWS đang là chính. Không xác nhận."
say "Không hỏi được máy AWS và trang công khai không có Manager nào trả lời."
confirm "Bạn xác nhận máy AWS KHÔNG đang là máy chính (đã tắt, hoặc chưa từng được chuyển sang)?" || die "Đã hủy."
mkdir -p "$ROLE_DIR"
printf '%s %s nguoi-xac-nhan=%s\n' "$(cat /proc/sys/kernel/random/boot_id)" "$(date -Is)" "$(id -un)" > "$ALONE_MARK"
say "Đã ghi xác nhận. Manager sẽ tự chạy trong vòng ~30 giây (theo dõi: docker compose logs -f manager)."
