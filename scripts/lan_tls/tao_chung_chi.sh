#!/usr/bin/env bash
# Tạo chứng chỉ cho cổng TLS nội bộ của Nginx (đường Agent trong LAN → máy chủ): một chứng chỉ GỐC nội bộ và một
# chứng chỉ MÁY CHỦ do nó ký, ghi đúng địa chỉ của máy chủ trên mạng nội bộ.
#
#   scripts/lan_tls/tao_chung_chi.sh                      tạo những gì còn thiếu (không ghi đè)
#   scripts/lan_tls/tao_chung_chi.sh --dia-chi 192.168.0.1    chỉ định địa chỉ máy chủ thay vì tự tìm
#   scripts/lan_tls/tao_chung_chi.sh --cap-lai-may-chu    cấp lại chứng chỉ máy chủ bằng chứng chỉ gốc đang có
#                                                         (hết hạn, đổi địa chỉ) — Agent KHÔNG phải chép lại gì
#   scripts/lan_tls/tao_chung_chi.sh --lam-lai-tat-ca     tạo lại cả chứng chỉ gốc — mọi Agent phải chép lại ca.crt
#   scripts/lan_tls/tao_chung_chi.sh --xem                chỉ in ngày hết hạn và dấu vân tay
#
# Tự tìm địa chỉ: giao diện mạng có địa chỉ thuộc 172.16.212.0/24 (mạng lab). Không có thì lấy LAN_TLS_ADDR trong .env;
# không có nữa thì dừng và yêu cầu --dia-chi. Địa chỉ phải đang được gán cho một giao diện của máy này.
#
# Tệp nằm ở .larp_lan_tls/ (ngoài git — xem .gitignore; không vào image nào), thư mục 700, khóa riêng 600:
#   .larp_lan_tls/ca/ca.key        khóa của chứng chỉ gốc — chỉ ở máy chủ, không chép đi đâu
#   .larp_lan_tls/ca/ca.crt        chứng chỉ gốc — CHÉP TỆP NÀY sang Agent (LARP_LAN_CA_FILE)
#   .larp_lan_tls/nginx/server.{crt,key}   thứ duy nhất được gắn vào container Nginx (chỉ đọc)
# Script chỉ in ngày hết hạn và dấu vân tay; không bao giờ in khóa.
. "$(dirname "$0")/../standby/lib.sh"
umask 077
LAB_NET_PREFIX="172.16.212."
CA_DAYS=3650
SERVER_DAYS=730
TLS_DIR="$LARP_ROOT/.larp_lan_tls"
CA_KEY="$TLS_DIR/ca/ca.key"; CA_CRT="$TLS_DIR/ca/ca.crt"
SRV_KEY="$TLS_DIR/nginx/server.key"; SRV_CRT="$TLS_DIR/nginx/server.crt"

ADDR=""; REISSUE=0; REDO_ALL=0; SHOW=0
while [ $# -gt 0 ]; do case "$1" in
  --dia-chi) ADDR="${2:-}"; shift 2 ;;
  --cap-lai-may-chu) REISSUE=1; shift ;;
  --lam-lai-tat-ca) REDO_ALL=1; shift ;;
  --xem) SHOW=1; shift ;;
  *) die "Không hiểu tham số: $1" ;;
esac; done
command -v openssl >/dev/null || die "Cần openssl trên máy này."

local_ipv4() { ip -4 -o addr show 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4}'; }
show() {
  [ -s "$CA_CRT" ] || { say "Chưa có chứng chỉ gốc ($CA_CRT)."; return 0; }
  say "Chứng chỉ gốc nội bộ   : hết hạn $(openssl x509 -in "$CA_CRT" -noout -enddate | cut -d= -f2)"
  say "  dấu vân tay SHA-256  : $(openssl x509 -in "$CA_CRT" -noout -fingerprint -sha256 | cut -d= -f2)"
  [ -s "$SRV_CRT" ] || { say "Chưa có chứng chỉ máy chủ ($SRV_CRT)."; return 0; }
  say "Chứng chỉ máy chủ      : hết hạn $(openssl x509 -in "$SRV_CRT" -noout -enddate | cut -d= -f2)"
  say "  ghi cho địa chỉ      : $(openssl x509 -in "$SRV_CRT" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' ' | tr '\n' ' ')"
  if openssl verify -CAfile "$CA_CRT" "$SRV_CRT" >/dev/null 2>&1; then say "  do chứng chỉ gốc trên ký: đúng"
  else say "  CẢNH BÁO: chứng chỉ máy chủ KHÔNG do chứng chỉ gốc này ký (hoặc đã hết hạn) — Agent sẽ từ chối đường nội bộ."; fi
}
[ "$SHOW" = 1 ] && { show; exit 0; }

# ── địa chỉ máy chủ trên mạng nội bộ ──
if [ -z "$ADDR" ]; then ADDR="$(local_ipv4 | grep -F "$LAB_NET_PREFIX" | head -1 || true)"; fi
if [ -z "$ADDR" ]; then ADDR="$(env_get LAN_TLS_ADDR)"; fi
[ -n "$ADDR" ] || die "Máy này không có giao diện nào thuộc ${LAB_NET_PREFIX}0/24 và .env chưa có LAN_TLS_ADDR. Chỉ định: scripts/lan_tls/tao_chung_chi.sh --dia-chi <địa chỉ máy chủ mà Agent nối tới>. Các địa chỉ đang có: $(local_ipv4 | tr '\n' ' ')"
[[ "$ADDR" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "Địa chỉ không hợp lệ: $ADDR (cần IPv4)."
local_ipv4 | grep -qx "$ADDR" || die "Địa chỉ $ADDR không được gán cho giao diện nào của máy này. Các địa chỉ đang có: $(local_ipv4 | tr '\n' ' ')"
case "$ADDR" in 127.*) die "Không dùng địa chỉ loopback cho cổng nội bộ." ;; esac

mkdir -p "$TLS_DIR/ca" "$TLS_DIR/nginx"; chmod 700 "$TLS_DIR" "$TLS_DIR/ca" "$TLS_DIR/nginx"
grep -qxF '.larp_lan_tls/' "$LARP_ROOT/.gitignore" 2>/dev/null || die ".gitignore chưa loại .larp_lan_tls/ — không tạo khóa trong thư mục git theo dõi."

# ── chứng chỉ gốc ──
if [ "$REDO_ALL" = 1 ] || [ ! -s "$CA_KEY" ] || [ ! -s "$CA_CRT" ]; then
  [ "$REDO_ALL" = 1 ] && [ -s "$CA_CRT" ] && say "Tạo lại chứng chỉ gốc: MỌI Agent phải chép lại ca.crt mới."
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days "$CA_DAYS" -keyout "$CA_KEY" -out "$CA_CRT" \
    -subj "/O=LARP EDR/CN=LARP LAN root $(date +%Y%m%d)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" >/dev/null 2>&1 || die "openssl không tạo được chứng chỉ gốc."
  chmod 600 "$CA_KEY"; chmod 644 "$CA_CRT"
  REISSUE=1
  say "Đã tạo chứng chỉ gốc nội bộ."
fi

# ── chứng chỉ máy chủ ──
current_san="$( [ -s "$SRV_CRT" ] && openssl x509 -in "$SRV_CRT" -noout -ext subjectAltName 2>/dev/null | tr -d ' \n' || true)"
if [ "$REISSUE" = 1 ] || [ ! -s "$SRV_KEY" ] || [ ! -s "$SRV_CRT" ] || [[ "$current_san" != *"IPAddress:$ADDR"* ]]; then
  [ -s "$SRV_CRT" ] && [[ "$current_san" != *"IPAddress:$ADDR"* ]] && say "Chứng chỉ máy chủ đang ghi địa chỉ khác — cấp lại cho $ADDR."
  work="$(mktemp -d "$TLS_DIR/.tmp.XXXXXX")"; trap 'rm -rf "$work"' EXIT
  openssl req -newkey rsa:2048 -nodes -sha256 -keyout "$work/server.key" -out "$work/server.csr" \
    -subj "/O=LARP EDR/CN=LARP Manager LAN $ADDR" >/dev/null 2>&1 || die "openssl không tạo được khóa máy chủ."
  printf 'subjectAltName=IP:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$ADDR" > "$work/server.ext"
  openssl x509 -req -sha256 -days "$SERVER_DAYS" -in "$work/server.csr" -CA "$CA_CRT" -CAkey "$CA_KEY" \
    -CAserial "$TLS_DIR/ca/ca.srl" -CAcreateserial -out "$work/server.crt" -extfile "$work/server.ext" >/dev/null 2>&1 \
    || die "openssl không ký được chứng chỉ máy chủ."
  openssl verify -CAfile "$CA_CRT" "$work/server.crt" >/dev/null 2>&1 || die "Chứng chỉ máy chủ vừa tạo không qua kiểm tra với chứng chỉ gốc."
  mv "$work/server.key" "$SRV_KEY"; mv "$work/server.crt" "$SRV_CRT"
  chmod 600 "$SRV_KEY"; chmod 644 "$SRV_CRT"
  say "Đã cấp chứng chỉ máy chủ cho địa chỉ $ADDR (hạn $SERVER_DAYS ngày)."
  say "Nếu cổng nội bộ đang bật, nạp lại Nginx để dùng chứng chỉ mới: docker compose exec frontend nginx -s reload"
else
  say "Chứng chỉ gốc và chứng chỉ máy chủ cho $ADDR đã có — không ghi đè (cấp lại: --cap-lai-may-chu)."
fi
show
say "Chép sang Agent đúng MỘT tệp: $CA_CRT → /etc/larp-agent/lan_ca.crt (đây là chứng chỉ công khai, không phải khóa)."
