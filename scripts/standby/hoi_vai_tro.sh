#!/usr/bin/env bash
# Ai đang là bản chính? Hỏi PostgreSQL của máy này và của máy bên kia (qua Tailscale). Chỉ đọc.
# Mã thoát: 0 = đúng một máy là chính; 3 = CẢ HAI cùng là chính (dữ liệu đang tách đôi); 4 = không máy nào là chính
#           hoặc không hỏi được máy bên kia.
. "$(dirname "$0")/lib.sh"
need_peer
mine="$(local_role)"; peer="$(peer_role)"
say "Máy này   ($NODE, $SELF_IP): $(role_vi "$mine")"
say "Máy bên kia ($PEER_HOST): $(role_vi "$peer")"
if [ "$mine" = primary ] && [ "$peer" = primary ]; then say "NGUY HIỂM: cả hai máy cùng là bản chính."; exit 3; fi
if [ "$mine" = primary ] || [ "$peer" = primary ]; then exit 0; fi
exit 4
