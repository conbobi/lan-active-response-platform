#!/usr/bin/env bash
# Chuẩn bị một máy Debian MỚI (x86_64) làm Manager dự phòng: Docker + Compose, Tailscale, 2 GB swap.
# Chạy MỘT LẦN trên máy AWS mới, bằng người dùng có sudo:   bash aws_bootstrap.sh
# Script không đăng nhập Tailscale thay bạn và không mở cổng nào: Security Group chỉ cần cổng 22 cho IP của bạn.
set -euo pipefail

say() { printf '\n== %s\n' "$*"; }
[ "$(uname -m)" = "x86_64" ] || { echo "Máy này không phải x86_64 ($(uname -m)). Dừng."; exit 1; }
. /etc/os-release
[ "${ID:-}" = "debian" ] || { echo "Script này viết cho Debian (máy đang là ${PRETTY_NAME:-?}). Dừng."; exit 1; }
SUDO=sudo; [ "$(id -u)" = 0 ] && SUDO=

say "Kiểm tra máy có sạch không"
if [ -d /opt/larp-agent ] || pgrep -f vulnerable_web >/dev/null 2>&1; then
  echo "Máy này đang có Agent cũ hoặc trang web có lỗ hổng (/opt/larp-agent). Đây là máy CŨ — không dùng làm máy dự phòng."
  exit 1
fi

say "Cập nhật hệ thống và gói nền"
$SUDO apt-get update -qq
$SUDO DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -qq
$SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ca-certificates curl gnupg rsync jq unattended-upgrades

say "Swap 2 GB (t3.small chỉ có 2 GB RAM)"
if ! $SUDO swapon --show | grep -q /swapfile; then
  $SUDO fallocate -l 2G /swapfile && $SUDO chmod 600 /swapfile && $SUDO mkswap /swapfile >/dev/null && $SUDO swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' | $SUDO tee -a /etc/fstab >/dev/null
  echo 'vm.swappiness=10' | $SUDO tee /etc/sysctl.d/90-larp-swap.conf >/dev/null && $SUDO sysctl -q --system
fi

say "Docker Engine + Compose (kho chính thức của Docker)"
if ! command -v docker >/dev/null; then
  $SUDO install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/debian/gpg | $SUDO gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  $SUDO chmod a+r /etc/apt/keyrings/docker.gpg
  echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian ${VERSION_CODENAME} stable" \
    | $SUDO tee /etc/apt/sources.list.d/docker.list >/dev/null
  $SUDO apt-get update -qq
  $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin
fi
$SUDO usermod -aG docker "${SUDO_USER:-$USER}"
# Log container không được làm đầy đĩa 20 GB.
if [ ! -f /etc/docker/daemon.json ]; then
  echo '{"log-driver":"json-file","log-opts":{"max-size":"20m","max-file":"3"}}' | $SUDO tee /etc/docker/daemon.json >/dev/null
  $SUDO systemctl restart docker
fi

say "Tailscale (kho chính thức)"
if ! command -v tailscale >/dev/null; then
  curl -fsSL "https://pkgs.tailscale.com/stable/debian/${VERSION_CODENAME}.noarmor.gpg" | $SUDO tee /usr/share/keyrings/tailscale-archive-keyring.gpg >/dev/null
  curl -fsSL "https://pkgs.tailscale.com/stable/debian/${VERSION_CODENAME}.tailscale-keyring.list" | $SUDO tee /etc/apt/sources.list.d/tailscale.list >/dev/null
  $SUDO apt-get update -qq
  $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tailscale
fi
$SUDO systemctl enable --now tailscaled >/dev/null

say "Docker chỉ được bind cổng PostgreSQL vào địa chỉ Tailscale, kể cả khi Tailscale lên sau Docker lúc khởi động"
echo 'net.ipv4.ip_nonlocal_bind=1' | $SUDO tee /etc/sysctl.d/90-larp-nonlocal-bind.conf >/dev/null && $SUDO sysctl -q --system

say "Xong. Kết quả"
docker --version; docker compose version; tailscale version | head -1
free -m | sed -n 2,3p; df -h / | tail -1
cat <<'NOTE'

VIỆC CÒN LẠI DO BẠN LÀM (cần trình duyệt):
  sudo tailscale up            # mở đường dẫn hiện ra, đăng nhập cùng tài khoản Tailscale với máy chính
  tailscale ip -4              # ghi lại địa chỉ 100.x.y.z của máy này và báo cho máy chính
Đăng xuất rồi đăng nhập lại SSH để nhóm "docker" có hiệu lực.
NOTE
