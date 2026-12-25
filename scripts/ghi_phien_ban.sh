#!/usr/bin/env bash
# Ghi mã commit ngắn đang nằm trên đĩa vào manager/.larp_version để trang "Máy chủ và dự phòng" hiện phiên bản mã.
# Tệp chỉ chứa "<mã commit> <giờ ghi>"; không có bí mật. Không có git thì không ghi gì và không báo lỗi:
# trang sẽ hiện "không rõ" thay vì một phiên bản đoán.
#   scripts/ghi_phien_ban.sh     (scripts/chia_tai.sh tự gọi trước khi tạo lại Manager)
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
commit="$(git -C "$ROOT" rev-parse --short=7 HEAD 2>/dev/null || true)"
case "$commit" in
  ''|*[!0-9a-f]*) exit 0 ;;
esac
printf '%s %s\n' "$commit" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$ROOT/manager/.larp_version" 2>/dev/null || true
exit 0
