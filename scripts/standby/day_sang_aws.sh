#!/usr/bin/env bash
# Chạy trên MÁY CHÍNH: đưa đúng phiên bản đang chạy sang máy AWS qua Tailscale — image Docker (build sẵn ở máy
# chính, máy AWS không build), mã nguồn ở commit hiện tại, và .env (quyền 600). Không bật gì trên máy AWS.
#   scripts/standby/day_sang_aws.sh
# Tuỳ chọn trong .env: STANDBY_SSH_USER (mặc định admin), STANDBY_SSH_KEY (mặc định ~/.ssh/key-debian-aws.pem).
. "$(dirname "$0")/lib.sh"
[ "$NODE" = main ] || die "Script này chạy trên máy chính (LARP_NODE=main)."
need_peer
SSH_USER="$(env_get STANDBY_SSH_USER admin)"
SSH_KEY="$(env_get STANDBY_SSH_KEY "$HOME/.ssh/key-debian-aws.pem")"
REMOTE_DIR="$(env_get STANDBY_REMOTE_DIR larp)"
SSH=(ssh -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=12 -o ServerAliveInterval=15 "$SSH_USER@$PEER_IP")
IMAGES=(postgres:16-alpine larp-manager:latest larp-frontend:latest larp-cloudflared:latest)
SHARED_KEYS=(NETWORK_AGENT_TOKENS JWT_SECRET_KEY OPERATOR_SESSION_KEY)

step "1. Kiểm tra máy AWS ($SSH_USER@$PEER_IP qua Tailscale)"
"${SSH[@]}" 'set -e; [ ! -d /opt/larp-agent ] || { echo "Đây là máy CŨ (có /opt/larp-agent)."; exit 9; }
  docker info >/dev/null 2>&1 || { echo "Docker chưa chạy hoặc người dùng chưa thuộc nhóm docker."; exit 9; }
  free_gb=$(df -BG --output=avail / | tail -1 | tr -dc 0-9); echo "Đĩa còn trống: ${free_gb} GB; RAM: $(free -m | awk "/Mem:/{print \$2}") MB; swap: $(free -m | awk "/Swap:/{print \$2}") MB"
  [ "$free_gb" -ge 6 ] || { echo "Cần ít nhất 6 GB trống."; exit 9; }' || die "Máy AWS chưa sẵn sàng."

step "2. Khóa dùng chung (phiên đăng nhập và token Agent phải giống nhau trên hai máy)"
restart_needed=0
for key in JWT_SECRET_KEY OPERATOR_SESSION_KEY; do
  if [ -z "$(env_get "$key")" ]; then
    env_set "$key" "$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
    say "Máy chính chưa có $key (đang dùng khóa tạm sinh mỗi lần khởi động) — đã sinh và ghi vào .env, không in ra."
    restart_needed=1
  fi
done
[ "$restart_needed" = 0 ] || say "LƯU Ý: chạy 'docker compose up -d' trên máy chính để Manager dùng khóa mới (mọi người đăng nhập lại một lần)."

step "3. Mã nguồn ở commit đang dùng"
COMMIT="$(git rev-parse HEAD)"
dirty="$(git status --porcelain -- manager agent frontend scripts docker-compose.yml docker-compose.ha.yml docker-compose.standby.yml deploy | grep -v '^??' || true)"
[ -z "$dirty" ] || { say "CẢNH BÁO: có thay đổi chưa commit; máy AWS chỉ nhận bản đã commit ($COMMIT):"; printf '%s\n' "$dirty" | head -8; }
git archive --format=tar HEAD | "${SSH[@]}" "mkdir -p '$REMOTE_DIR/.larp_role' && tar -x -C '$REMOTE_DIR' && echo '$COMMIT' > '$REMOTE_DIR/.larp_version'"
# Trang "Máy chủ và dự phòng" đọc phiên bản mã ở manager/.larp_version (tệp không nằm trong git nên phải ghi riêng).
"${SSH[@]}" "printf '%s %s\n' '${COMMIT:0:7}' \"\$(date -u +%Y-%m-%dT%H:%M:%SZ)\" > '$REMOTE_DIR/manager/.larp_version'" \
  || say "CẢNH BÁO: chưa ghi được manager/.larp_version trên máy AWS (trang sẽ ghi phiên bản 'không rõ')."
mkdir -p models
rsync -a --exclude '*.gguf' -e "ssh -i $SSH_KEY -o BatchMode=yes" models/ "$SSH_USER@$PEER_IP:$REMOTE_DIR/models/"
say "Đã chép mã ở commit ${COMMIT:0:12} (không chép tệp mô hình .gguf — máy AWS không chạy Ollama)."

step "4. Image Docker (chỉ chép image máy AWS chưa có đúng bản)"
for image in "${IMAGES[@]}"; do
  local_id="$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null || true)"
  [ -n "$local_id" ] || die "Máy chính chưa có image $image (chạy: docker compose build)."
  remote_id="$("${SSH[@]}" "docker image inspect --format '{{.Id}}' '$image' 2>/dev/null || true")"
  if [ "$local_id" = "$remote_id" ]; then say "  $image: máy AWS đã có đúng bản."; continue; fi
  t0="$(now_ms)"
  docker save "$image" | gzip -1 | "${SSH[@]}" 'gunzip | docker load >/dev/null' || die "Chép image $image thất bại."
  say "  $image: đã chép ($(docker image inspect --format '{{.Size}}' "$image" | awk '{printf "%.0f MB", $1/1048576}'), $(( ($(now_ms) - t0) / 1000 )) giây)."
done

step "5. Tệp .env cho máy AWS (đi qua SSH trên Tailscale, quyền 600, không in ra màn hình)"
python3 - "$ENV_FILE" "$SELF_IP" "$PEER_IP" <<'PY' | "${SSH[@]}" "umask 077 && cat > '$REMOTE_DIR/.env' && chmod 600 '$REMOTE_DIR/.env'"
import sys
path, main_ip, aws_ip = sys.argv[1:4]
machine_specific = {"LARP_NODE", "SELF_TAILSCALE_IP", "PEER_TAILSCALE_IP", "ROLE_GUARD_MODE", "ROLE_GUARD_ENABLED",
                    "STANDBY_SSH_USER", "STANDBY_SSH_KEY", "STANDBY_REMOTE_DIR",
                    # chia tải chỉ có ở máy chính: máy AWS luôn là MỘT Manager cài sẵn và tắt
                    "COMPOSE_FILE", "LARP_CLUSTER_EVENTS", "HA_DB_POOL_SIZE", "HA_DB_MAX_OVERFLOW",
                    "LARP_BACKGROUND", "LARP_SHARED_PRESENCE", "LARP_SCHEMA_INIT", "LARP_MANAGER_ID",
                    # cổng TLS nội bộ cho Agent trong LAN chỉ có ở máy chính: máy AWS không có cổng nội bộ
                    "LAN_TLS_ADDR", "LAN_TLS_PORT", "LAN_TLS_MODE",
                    # "tự chạy một mình khi không hỏi được máy bên kia" là quyết định CHỈ của máy chính: không bao giờ
                    # chép sang máy AWS (máy AWS chỉ chạy Manager sau khi người chạy scripts/chuyen_sang_aws.sh)
                    "ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", "ROLE_GUARD_ALONE_CONFIRM_SECONDS"}
for line in open(path, encoding="utf-8").read().splitlines():
    if line.split("=", 1)[0].strip() not in machine_specific:
        print(line)
print("LARP_NODE=aws")
print(f"SELF_TAILSCALE_IP={aws_ip}")
print(f"PEER_TAILSCALE_IP={main_ip}")
print("ROLE_GUARD_ENABLED=true")
print("ROLE_GUARD_MODE=promoted-marker")
PY
fingerprint='import hashlib,sys
vals={}
for l in open(sys.argv[1],encoding="utf-8").read().splitlines():
    k,_,v=l.partition("=")
    vals[k.strip()]=v
print(" ".join(hashlib.sha256(vals.get(k,"").encode()).hexdigest() for k in sys.argv[2:]))'
local_fp="$(python3 -c "$fingerprint" "$ENV_FILE" "${SHARED_KEYS[@]}")"
remote_fp="$("${SSH[@]}" "python3 -c '$fingerprint' '$REMOTE_DIR/.env' ${SHARED_KEYS[*]}")"
[ "$local_fp" = "$remote_fp" ] && say "  ${SHARED_KEYS[*]}: hai máy GIỐNG nhau." || die "Các khóa dùng chung trên hai máy KHÁC nhau."
say "  Quyền tệp trên máy AWS: $("${SSH[@]}" "stat -c '%a %U' '$REMOTE_DIR/.env'")"

step "6. Kiểm tra cấu hình trên máy AWS"
"${SSH[@]}" "cd '$REMOTE_DIR' && docker compose -f docker-compose.standby.yml --profile active config -q && echo '  docker-compose.standby.yml hợp lệ.' && cat .larp_version | cut -c1-12 | sed 's/^/  Phiên bản mã: /'"
say ""
say "Xong. Chưa bật gì trên máy AWS. Bước tiếp (trên máy AWS): cd $REMOTE_DIR && scripts/standby/tao_ban_sao.sh"
