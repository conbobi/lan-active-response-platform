#!/usr/bin/env bash
# ==============================================================================
# LARP EDR – bring a Linux host up from this checkout.
#
#   cd ~/larp && git pull --ff-only && sudo bash vps_up.sh
#
# Works on old and new distributions: Debian/Ubuntu (14.04 and later), RHEL/CentOS/
# Fedora/Rocky/Alma, openSUSE, Arch, Alpine (install bash first: apk add bash).
#
# What it does (idempotent, safe to run again):
#   1. Installs the few tools it needs with the host's package manager (best effort).
#   2. Copies agent/ (Agent + vulnerable_web) into /opt/larp-agent.
#   3. Finds Python >= 3.9. If the host has none (for example Ubuntu 14.04 ships 3.4),
#      it installs a portable CPython 3.12 into /opt/larp-agent/python, checked by SHA-256.
#      It then creates the venv and installs requirements only when they changed.
#   4. Installs the services for the host's init system: systemd, Upstart, OpenRC or SysV.
#      The non-systemd services are generated from the systemd units in agent/.
#   5. Starts tailscaled, vulnerable-web and larp-agent, restarting the two LARP services
#      so that they run the code just pulled.
#   6. Sets the clock: the Manager rejects a heartbeat whose timestamp is more than 120 s
#      off, and an Agent with a drifting clock (common on lab VMs) then reconnects every
#      30 s without ever being accepted. Tries NTP, then the HTTP Date header of the
#      Manager; installs a cron job that repeats this every 5 minutes.
#   7. LAB DEMO: opens the host firewall completely (UFW enabled with allow incoming,
#      outgoing and routed; iptables INPUT/OUTPUT rules from iptables-persistent removed
#      and saved as open). The previous rules are backed up once in /etc/larp-agent/.
#      Skip with LARP_KEEP_FIREWALL=1. Never use this on a host exposed to the Internet.
#   8. Checks each service and prints what is wrong, if anything.
#
# What it never does: touch the Agent's own nftables blocklist table, change the LARP
# firewall units' enablement, run `tailscale up` over an already-connected node, print
# secrets from network.env.
#
# Options (environment variables):
#   TS_AUTHKEY=tskey-...        log this node into Tailscale if it is logged out
#   LARP_INSTALL_TAILSCALE=1    install Tailscale from tailscale.com if missing
#   LARP_SKIP_WEB=1             do not start the vulnerable web app
#   LARP_KEEP_FIREWALL=1        leave UFW / iptables as they are (no lab "open all")
#   LARP_SKIP_TIMESYNC=1        do not set the clock or install the clock cron job
#   LARP_NTP_SERVERS="a b"      NTP servers to try (default: pool.ntp.org time.google.com)
#   LARP_SKIP_DECOY=1           do not start the decoy listener (see below)
#   LARP_DECOY_PORT=8181        port for the decoy listener (default 8181)
#   LARP_PYTHON=/path/python3   use this interpreter (must be >= 3.9)
#   LARP_PORTABLE_PYTHON=1      always use the portable CPython, even if the host has one
#   LARP_PYTHON_TARBALL=/path   portable CPython archive copied by hand (hosts without Internet
#                               or with a CA store too old for GitHub); see PBS_* below
#   LARP_INIT=systemd|upstart|openrc|sysv   override init system detection
#
# Decoy listener (larp-decoy): the Detection Engine's scan-detection rule only fires
# once a single source has touched >= 8 distinct *reachable* local TCP ports in 60s.
# A lab victim host behind a restrictive firewall allow-list often has fewer than 8
# ports actually open, so an nmap demo never crosses that threshold. larp-decoy binds
# one more real TCP port (default 8181, accept-and-close only — not a vulnerable
# service) so scan demos have a chance to reach it. With the default "open all" firewall
# step the port is reachable; with LARP_KEEP_FIREWALL=1 open it yourself.
# ==============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    command -v sudo >/dev/null 2>&1 || { echo "Cần chạy bằng root (không có sudo): su -c 'bash $0'" >&2; exit 1; }
    exec sudo -E bash "$0" "$@"
fi

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"
export LC_ALL=C

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$REPO/agent"
TARGET=/opt/larp-agent
VENV="$TARGET/venv"
ENV_FILE=/etc/larp-agent/network.env
STATE_DIR=/var/lib/larp-agent
FIREWALL_UNITS=(larp-firewall-apply.service larp-firewall-recover.service
                larp-firewall-rollback.service larp-firewall-rollback.timer)
MIN_PY_MINOR=9   # agent code uses str.removesuffix and := (Python 3.9+)

# Portable CPython (github.com/astral-sh/python-build-standalone). Needs glibc >= 2.17.
PBS_RELEASE=20261124
PBS_VERSION=3.12.16
declare -A PBS_SHA256=(
    [x86_64]=6774c7f49ee21c1723f7ac91961a5bf9f3ee3ae6e4d82ff58bd358958b546461
    [aarch64]=2e6b3576f96d5b8861e4c265ea6db3d19eb24027bbd6c22f044544989444b20b
)

step() { printf '\n\033[1;36m[%s] %s\033[0m\n' "$1" "$2"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; WARNINGS=$((WARNINGS + 1)); }
fail() { printf '  \033[31m✗\033[0m %s\n' "$*"; FAILURES=$((FAILURES + 1)); }
have() { command -v "$1" >/dev/null 2>&1; }
die()  { printf '  \033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }
WARNINGS=0
FAILURES=0

[[ -f "$SRC/agent.py" && -f "$SRC/larp-agent.service" ]] || {
    echo "Không thấy $SRC/agent.py: chạy script từ trong repo larp." >&2; exit 1; }

sha256_of() {
    if have sha256sum; then sha256sum "$1" | cut -d' ' -f1
    elif have shasum; then shasum -a 256 "$1" | cut -d' ' -f1
    elif have openssl; then openssl dgst -sha256 "$1" | sed 's/.*= *//'
    else echo "no-sha256-tool"; fi
}
same_file() {  # same_file A B: both exist and have identical content
    [[ -f "$1" && -f "$2" ]] || return 1
    if have cmp; then cmp -s "$1" "$2"; else [[ "$(sha256_of "$1")" == "$(sha256_of "$2")" ]]; fi
}
# Quote a string for /bin/sh.
shq() { local s=${1//\'/\'\\\'\'}; printf "'%s'" "$s"; }

# ------------------------------------------------------------------------------
# Distribution, package manager, init system
# ------------------------------------------------------------------------------
DISTRO="$( (. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-$ID $VERSION_ID}") \
           || cat /etc/redhat-release 2>/dev/null || cat /etc/issue.net 2>/dev/null || uname -s)"
PM=none
for candidate in apt-get dnf yum zypper pacman apk; do
    if have "$candidate"; then PM=$candidate; break; fi
done

detect_init() {
    if [[ -n "${LARP_INIT:-}" ]]; then echo "$LARP_INIT"; return; fi
    if [[ -d /run/systemd/system ]] && have systemctl; then echo systemd
    elif have initctl && initctl version 2>/dev/null | grep -qi upstart; then echo upstart
    elif have openrc-run || [[ -x /sbin/openrc-run ]]; then echo openrc
    else echo sysv; fi
}
INIT="$(detect_init)"
case "$INIT" in systemd|upstart|openrc|sysv) ;; *) die "LARP_INIT không hợp lệ: $INIT" ;; esac

PM_UPDATED=0
pm_install() {  # best effort: never aborts the script
    (($#)) || return 0
    case "$PM" in
        apt-get)
            if ((PM_UPDATED == 0)); then
                # Old releases often have expired repository keys or moved mirrors: keep going.
                DEBIAN_FRONTEND=noninteractive apt-get update -qq >/tmp/larp-apt.log 2>&1 \
                    || warn "apt-get update báo lỗi (key hết hạn / repo cũ?), vẫn tiếp tục với danh sách gói hiện có"
                PM_UPDATED=1
            fi
            local pkg
            for pkg in "$@"; do
                DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$pkg" \
                    >>/tmp/larp-apt.log 2>&1 || echo "  (không cài được $pkg qua apt)"
            done ;;
        dnf|yum) "$PM" install -y -q "$@" >/tmp/larp-pm.log 2>&1 || echo "  ($PM không cài được: $*)" ;;
        zypper)  zypper --non-interactive install --no-recommends "$@" >/tmp/larp-pm.log 2>&1 || echo "  (zypper không cài được: $*)" ;;
        pacman)  pacman -S --noconfirm --needed "$@" >/tmp/larp-pm.log 2>&1 || echo "  (pacman không cài được: $*)" ;;
        apk)     apk add --no-cache "$@" >/tmp/larp-pm.log 2>&1 || echo "  (apk không cài được: $*)" ;;
        *)       echo "  (không có trình quản lý gói, bỏ qua: $*)" ;;
    esac
}

# ------------------------------------------------------------------------------
step 1/9 "Hệ thống: $DISTRO · kernel $(uname -r) · $(uname -m) · init=$INIT · pkg=$PM"
need=()
have curl || have wget || need+=(curl)
have tar  || need+=(tar)
have gzip || need+=(gzip)
have rsync || need+=(rsync)
[[ -d /etc/ssl/certs ]] || need+=(ca-certificates)
if ((${#need[@]})); then
    echo "  Cài: ${need[*]}"
    pm_install "${need[@]}"
fi
have curl || have wget || warn "không có curl/wget: không tải được Python portable hay Tailscale"
ok "công cụ cơ bản đã kiểm tra"

# ------------------------------------------------------------------------------
step 2/9 "Đồng bộ mã nguồn → $TARGET (commit $(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo '?'))"
mkdir -p "$TARGET" "$TARGET/bin" /var/log/vulnerable_web
install -d -m 0700 "$STATE_DIR"
EXCLUDES=(venv/ python/ __pycache__/ '*.pyc' .pytest_cache/ .env .git/ testdata/ 'test_*.py')
if have rsync; then
    rsync_args=()
    for e in "${EXCLUDES[@]}"; do rsync_args+=("--exclude=$e"); done
    rsync -a --checksum --itemize-changes "${rsync_args[@]}" "$SRC/" "$TARGET/" > /tmp/larp-rsync.log
    sed 's/^/  /' /tmp/larp-rsync.log | head -40 || true
else
    tar_args=()
    for e in "${EXCLUDES[@]}"; do tar_args+=("--exclude=${e%/}"); done
    (cd "$SRC" && tar -cf - "${tar_args[@]}" .) | (cd "$TARGET" && tar -xf -)
    echo "  (không có rsync: đã chép bằng tar)"
fi
touch /var/log/vulnerable_web/auth.log /var/log/vulnerable_web/access.log
ok "mã nguồn đã đồng bộ"

# ------------------------------------------------------------------------------
step 3/9 "Python >= 3.$MIN_PY_MINOR và venv"

py_ok() {  # py_ok PYTHON [venv]: version is new enough (and venv + ensurepip work)
    "$1" -c "import sys; sys.exit(0 if sys.version_info >= (3, $MIN_PY_MINOR) else 1)" 2>/dev/null || return 1
    [[ "${2:-}" != venv ]] || "$1" -c "import venv, ensurepip" 2>/dev/null
}
find_system_python() {
    local c p
    for c in python3.14 python3.13 python3.12 python3.11 python3.10 python3.9 python3; do
        for p in "$(command -v "$c" 2>/dev/null)" "/usr/local/bin/$c"; do
            [[ -n "$p" && -x "$p" ]] && py_ok "$p" venv && { echo "$p"; return 0; }
        done
    done
    return 1
}
glibc_ok() {  # portable CPython needs glibc >= 2.17
    local v
    v="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')"
    [[ -n "$v" ]] || v="$(ldd --version 2>&1 | head -1 | grep -o '[0-9]\+\.[0-9]\+$' || true)"
    [[ -n "$v" ]] || return 1
    local major=${v%%.*} minor=${v#*.}; minor=${minor%%.*}
    (( major > 2 || (major == 2 && minor >= 17) ))
}
download() {  # download URL FILE
    if have curl; then curl -fsSL --retry 3 --connect-timeout 20 -o "$2" "$1"
    elif have wget; then wget -q -O "$2" "$1"
    else return 1; fi
}
install_portable_python() {  # sets PY on success
    local arch sum archive url
    case "$(uname -m)" in
        x86_64|amd64) arch=x86_64 ;;
        aarch64|arm64) arch=aarch64 ;;
        *) warn "Python portable không có bản cho kiến trúc $(uname -m)"; return 1 ;;
    esac
    glibc_ok || { warn "Python portable cần glibc >= 2.17 (máy dùng musl hoặc glibc quá cũ)"; return 1; }
    if [[ -x "$TARGET/python/bin/python3" ]] && py_ok "$TARGET/python/bin/python3" venv; then
        PY="$TARGET/python/bin/python3"; return 0
    fi
    sum="${PBS_SHA256[$arch]}"
    archive="$(mktemp /tmp/larp-python.XXXXXX)"
    if [[ -n "${LARP_PYTHON_TARBALL:-}" ]]; then
        cp "$LARP_PYTHON_TARBALL" "$archive"
    else
        url="https://github.com/astral-sh/python-build-standalone/releases/download/${PBS_RELEASE}/cpython-${PBS_VERSION}+${PBS_RELEASE}-${arch}-unknown-linux-gnu-install_only.tar.gz"
        echo "  Tải Python $PBS_VERSION portable: $url"
        if ! download "$url" "$archive"; then
            rm -f "$archive"
            warn "không tải được Python portable (mạng hoặc CA store quá cũ). Tải file trên ở máy khác, chép sang rồi chạy lại với LARP_PYTHON_TARBALL=/đường/dẫn/file.tar.gz"
            return 1
        fi
    fi
    if [[ "$(sha256_of "$archive")" != "$sum" ]]; then
        rm -f "$archive"
        warn "SHA-256 của Python portable không khớp (mong đợi $sum), không cài"
        return 1
    fi
    rm -rf "$TARGET/python.new"
    mkdir -p "$TARGET/python.new"
    tar -xzf "$archive" -C "$TARGET/python.new" --strip-components=1
    rm -f "$archive"
    rm -rf "$TARGET/python"
    mv "$TARGET/python.new" "$TARGET/python"
    py_ok "$TARGET/python/bin/python3" venv || { warn "Python portable không chạy được trên máy này"; return 1; }
    PY="$TARGET/python/bin/python3"
}

PY=""
if [[ -n "${LARP_PYTHON:-}" ]]; then
    py_ok "$LARP_PYTHON" venv || die "LARP_PYTHON=$LARP_PYTHON không phải Python >= 3.$MIN_PY_MINOR có venv"
    PY="$LARP_PYTHON"
elif [[ "${LARP_PORTABLE_PYTHON:-0}" != "1" ]]; then
    PY="$(find_system_python || true)"
    # A portable CPython installed by an earlier run: no need to ask the package manager again.
    if [[ -z "$PY" ]] && py_ok "$TARGET/python/bin/python3" venv; then PY="$TARGET/python/bin/python3"; fi
    if [[ -z "$PY" ]]; then
        # A recent enough interpreter may only be missing its venv module (Debian/Ubuntu split it out).
        case "$PM" in
            apt-get)
                pkgs=(python3 python3-venv)
                for c in python3.13 python3.12 python3.11 python3.10 python3.9; do
                    have "$c" && pkgs+=("$c-venv")
                done
                if have python3 && python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, $MIN_PY_MINOR) else 1)" 2>/dev/null; then
                    pkgs+=("python3.$(python3 -c 'import sys; print(sys.version_info[1])')-venv")
                fi
                pm_install "${pkgs[@]}" ;;
            dnf|yum) pm_install python3 python3-pip ;;
            zypper)  pm_install python3 ;;
            pacman)  pm_install python ;;
            apk)     pm_install python3 py3-pip ;;
        esac
        PY="$(find_system_python || true)"
    fi
fi
if [[ -z "$PY" ]]; then
    have python3 && echo "  Python của hệ thống: $(python3 --version 2>&1) (cần >= 3.$MIN_PY_MINOR có venv)"
    install_portable_python || true
fi
[[ -n "$PY" ]] || die "không có Python >= 3.$MIN_PY_MINOR. Cài Python 3.9+ rồi chạy lại với LARP_PYTHON=/đường/dẫn/python3"
ok "dùng $("$PY" --version 2>&1) tại $PY"

# Recreate the venv when it is missing, broken, too old, or built from another interpreter.
want_base="$("$PY" -c 'import sys; print(sys.base_prefix)')"
have_base="$("$VENV/bin/python" -c 'import sys; print(sys.base_prefix)' 2>/dev/null || true)"
if [[ ! -x "$VENV/bin/python" ]] || ! py_ok "$VENV/bin/python" || [[ "$have_base" != "$want_base" ]]; then
    [[ -e "$VENV" ]] && echo "  venv cũ không dùng được (base: ${have_base:-hỏng}), tạo lại"
    rm -rf "$VENV"
    "$PY" -m venv "$VENV"
fi
VPY="$VENV/bin/python"

stamp="$VENV/.requirements.sha256"
want="$(sha256_of "$TARGET/requirements.txt")-$("$VPY" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
if [[ "$(cat "$stamp" 2>/dev/null)" != "$want" ]]; then
    "$VPY" -m pip install -q --disable-pip-version-check --upgrade pip setuptools wheel
    # YARA is optional for the Agent (scans are skipped without it): install it on its own
    # so that a host without a wheel or a compiler still gets a working Agent.
    grep -iv '^yara-python' "$TARGET/requirements.txt" > "$VENV/.requirements-core.txt"
    "$VPY" -m pip install -q --disable-pip-version-check -r "$VENV/.requirements-core.txt"
    yara_req="$(grep -i '^yara-python' "$TARGET/requirements.txt" || true)"
    yara_ok=1
    if [[ -n "$yara_req" ]] && ! "$VPY" -m pip install -q --disable-pip-version-check "$yara_req"; then
        yara_ok=0
        warn "không cài được $yara_req: Agent vẫn chạy nhưng quét YARA bị tắt"
    fi
    ((yara_ok)) && echo "$want" > "$stamp"
    ok "đã cài requirements"
else
    ok "requirements không đổi, bỏ qua pip"
fi

# ------------------------------------------------------------------------------
step 4/9 "Dịch vụ ($INIT)"
install -d -m 0700 /etc/larp-agent
[[ -e "$ENV_FILE" ]] || install -m 0600 /dev/null "$ENV_FILE"
for key in AGENT_ID LARP_NETWORK_AGENT_TOKEN; do
    grep -q "^${key}=." "$ENV_FILE" || warn "$ENV_FILE thiếu $key (Agent có thể không xác thực được với Manager)"
done
if [[ -n "${LARP_DECOY_PORT:-}" ]]; then
    if grep -q '^DECOY_PORT=' "$ENV_FILE" 2>/dev/null; then
        sed -i "s/^DECOY_PORT=.*/DECOY_PORT=${LARP_DECOY_PORT}/" "$ENV_FILE"
    else
        printf 'DECOY_PORT=%s\n' "$LARP_DECOY_PORT" >> "$ENV_FILE"
    fi
    echo "  DECOY_PORT=$LARP_DECOY_PORT (từ LARP_DECOY_PORT) ghi vào $ENV_FILE"
fi

services=(larp-agent)
[[ "${LARP_SKIP_WEB:-0}" == "1" ]] || services=(vulnerable-web "${services[@]}")
[[ "${LARP_SKIP_DECOY:-0}" == "1" ]] || services=(larp-decoy "${services[@]}")

unit_value() { sed -n "s/^$2=//p" "$SRC/$1.service" | tail -1; }
unit_desc()  { unit_value "$1" Description; }

# For non-systemd hosts: /opt/larp-agent/bin/<svc>-run reproduces the systemd unit
# (working directory, Environment=, EnvironmentFile=, StateDirectory=, ExecStart=).
# "--respawn" restarts the service 5 s after it exits, like Restart=always.
write_launcher() {
    local svc=$1 out="$TARGET/bin/$1-run" tmp exec_start workdir env_file kv
    exec_start="$(unit_value "$svc" ExecStart)"; exec_start="${exec_start#[-@+!:]}"
    workdir="$(unit_value "$svc" WorkingDirectory)"
    env_file="$(unit_value "$svc" EnvironmentFile)"; env_file="${env_file#-}"
    tmp="$(mktemp)"
    {
        echo '#!/bin/sh'
        echo "# Generated by vps_up.sh from agent/$svc.service. Do not edit: rerun vps_up.sh."
        while IFS= read -r kv; do
            kv="${kv#\"}"; kv="${kv%\"}"
            [[ -n "$kv" ]] && echo "export $(shq "$kv")"
        done < <(sed -n 's/^Environment=//p' "$SRC/$svc.service")
        cat <<'EOS'
load_env() {
    [ -r "$1" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        case $line in ''|'#'*|';'*) continue ;; esac
        key=${line%%=*}; val=${line#*=}
        case $key in ''|[0-9]*|*[!A-Za-z0-9_]*) continue ;; esac
        case $val in \"*\") val=${val#\"}; val=${val%\"} ;; \'*\') val=${val#\'}; val=${val%\'} ;; esac
        export "$key=$val"
    done < "$1"
}
EOS
        [[ -n "$env_file" ]] && echo "load_env $(shq "$env_file")"
        echo "mkdir -p $(shq "$STATE_DIR") && chmod 700 $(shq "$STATE_DIR")"
        echo "export STATE_DIRECTORY=$(shq "$STATE_DIR")"
        [[ -n "$workdir" ]] && echo "cd $(shq "$workdir") || exit 1"
        echo "run() { exec $exec_start; }"
        cat <<'EOS'
if [ "${1:-}" = "--respawn" ]; then
    child=
    trap 'trap - TERM INT; [ -n "$child" ] && kill "$child" 2>/dev/null; wait 2>/dev/null; exit 0' TERM INT
    while :; do
        run &
        child=$!
        wait "$child"
        child=
        sleep 5
    done
fi
run
EOS
    } > "$tmp"
    same_file "$tmp" "$out" || { install -m 0755 "$tmp" "$out"; echo "  cập nhật $out"; }
    rm -f "$tmp"
}

write_if_changed() {  # write_if_changed MODE PATH  (content on stdin)
    local tmp; tmp="$(mktemp)"; cat > "$tmp"
    if same_file "$tmp" "$2"; then rm -f "$tmp"; return 1; fi
    install -m "$1" "$tmp" "$2"; rm -f "$tmp"; echo "  cập nhật $2"
}

install_service() {
    local svc=$1 desc; desc="$(unit_desc "$svc")"
    case "$INIT" in
        systemd)
            if ! same_file "$SRC/$svc.service" "/etc/systemd/system/$svc.service"; then
                install -m 0644 "$SRC/$svc.service" "/etc/systemd/system/$svc.service"
                echo "  cập nhật $svc.service"; SYSTEMD_RELOAD=1
            fi ;;
        upstart)
            write_launcher "$svc"
            write_if_changed 0644 "/etc/init/$svc.conf" <<EOF || true
# Generated by vps_up.sh from agent/$svc.service
description "$desc"
start on runlevel [2345]
stop on runlevel [!2345]
respawn
respawn limit 10 60
console log
exec $TARGET/bin/$svc-run
EOF
            ;;
        openrc)
            write_launcher "$svc"
            write_if_changed 0755 "/etc/init.d/$svc" <<EOF || true
#!/sbin/openrc-run
# Generated by vps_up.sh from agent/$svc.service
description="$desc"
command="$TARGET/bin/$svc-run"
command_args="--respawn"
command_background=true
pidfile="/run/$svc.pid"
output_log="/var/log/$svc.log"
error_log="/var/log/$svc.log"
depend() { need net; after firewall; }
EOF
            ;;
        sysv)
            write_launcher "$svc"
            write_if_changed 0755 "/etc/init.d/$svc" <<EOF || true
#!/bin/sh
### BEGIN INIT INFO
# Provides:          $svc
# Required-Start:    \$network \$remote_fs
# Required-Stop:     \$network \$remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: $desc
### END INIT INFO
# chkconfig: 2345 90 10
# description: $desc
# Generated by vps_up.sh from agent/$svc.service
NAME=$svc
RUN=$TARGET/bin/$svc-run
PIDFILE=/var/run/$svc.pid
LOG=/var/log/$svc.log
running() { [ -s "\$PIDFILE" ] && kill -0 "\$(cat "\$PIDFILE")" 2>/dev/null; }
start() {
    running && return 0
    if command -v setsid >/dev/null 2>&1; then
        setsid "\$RUN" --respawn >>"\$LOG" 2>&1 </dev/null &
    else
        nohup "\$RUN" --respawn >>"\$LOG" 2>&1 </dev/null &
    fi
    echo \$! > "\$PIDFILE"
}
stop() {
    running || { rm -f "\$PIDFILE"; return 0; }
    pid=\$(cat "\$PIDFILE")
    kill -TERM -- "-\$pid" 2>/dev/null || kill -TERM "\$pid" 2>/dev/null
    i=0
    while kill -0 "\$pid" 2>/dev/null && [ \$i -lt 15 ]; do sleep 1; i=\$((i + 1)); done
    kill -KILL -- "-\$pid" 2>/dev/null || kill -KILL "\$pid" 2>/dev/null
    rm -f "\$PIDFILE"
}
case "\$1" in
    start) start ;;
    stop) stop ;;
    restart|force-reload) stop; start ;;
    status) if running; then echo "\$NAME đang chạy (pid \$(cat "\$PIDFILE"))"; else echo "\$NAME đã dừng"; exit 3; fi ;;
    *) echo "Usage: \$0 {start|stop|restart|status}"; exit 2 ;;
esac
EOF
            ;;
    esac
}

svc_enable() {
    case "$INIT" in
        systemd) systemctl enable "$1" >/dev/null 2>&1 || warn "không enable được $1" ;;
        upstart) : ;;  # "start on runlevel" already starts it at boot
        openrc)  rc-update add "$1" default >/dev/null 2>&1 || warn "không enable được $1" ;;
        sysv)
            if have update-rc.d; then update-rc.d "$1" defaults >/dev/null 2>&1 || true
            elif have chkconfig; then chkconfig --add "$1" >/dev/null 2>&1 || true
            else warn "không có update-rc.d/chkconfig: $1 sẽ không tự chạy khi khởi động lại"; fi ;;
    esac
}
svc_restart() {
    case "$INIT" in
        systemd) systemctl restart "$1" ;;
        upstart) initctl stop "$1" >/dev/null 2>&1 || true; initctl start "$1" >/dev/null ;;
        openrc)  rc-service "$1" restart >/dev/null ;;
        sysv)    "/etc/init.d/$1" restart ;;
    esac
}
svc_active() {
    case "$INIT" in
        systemd) systemctl is-active --quiet "$1" ;;
        upstart) initctl status "$1" 2>/dev/null | grep -q 'start/running' ;;
        openrc)  rc-service "$1" status >/dev/null 2>&1 ;;
        sysv)    "/etc/init.d/$1" status >/dev/null 2>&1 ;;
    esac
}
svc_logs() {  # svc_logs NAME LINES
    case "$INIT" in
        systemd) journalctl -u "$1" -n "$2" --no-pager -o cat 2>/dev/null ;;
        upstart) tail -n "$2" "/var/log/upstart/$1.log" 2>/dev/null ;;
        *)       tail -n "$2" "/var/log/$1.log" 2>/dev/null ;;
    esac
}

SYSTEMD_RELOAD=0
for svc in "${services[@]}"; do install_service "$svc"; done
if [[ "$INIT" == systemd ]]; then
    for unit in "${FIREWALL_UNITS[@]}"; do
        if ! same_file "$SRC/$unit" "/etc/systemd/system/$unit"; then
            install -m 0644 "$SRC/$unit" "/etc/systemd/system/$unit"
            echo "  cập nhật $unit"; SYSTEMD_RELOAD=1
        fi
    done
    if ((SYSTEMD_RELOAD)); then systemctl daemon-reload; fi
    ok "dịch vụ đã cài (firewall units chỉ được cài, không bật/tắt)"
else
    [[ "$INIT" == upstart ]] && initctl reload-configuration >/dev/null 2>&1 || true
    ok "dịch vụ đã cài cho $INIT (firewall units cần systemd nên bỏ qua; Agent tự giảm chức năng)"
fi

# ------------------------------------------------------------------------------
step 5/9 "Tailscale"
if ! have tailscale; then
    if [[ "${LARP_INSTALL_TAILSCALE:-0}" == "1" ]]; then
        if have curl; then curl -fsSL https://tailscale.com/install.sh | sh || warn "cài Tailscale thất bại"
        else warn "cần curl để cài Tailscale"; fi
    else
        warn "chưa cài Tailscale. Chạy lại với LARP_INSTALL_TAILSCALE=1 để cài (nếu cần)."
    fi
fi
if have tailscale; then
    case "$INIT" in
        systemd) systemctl enable --now tailscaled >/dev/null 2>&1 || true ;;
        upstart) initctl start tailscaled >/dev/null 2>&1 || service tailscaled start >/dev/null 2>&1 || true ;;
        openrc)  rc-update add tailscaled default >/dev/null 2>&1; rc-service tailscaled start >/dev/null 2>&1 || true ;;
        sysv)    service tailscaled start >/dev/null 2>&1 || "/etc/init.d/tailscaled" start >/dev/null 2>&1 || true ;;
    esac
    backend="$(tailscale status --json 2>/dev/null | "$VPY" -c 'import sys,json;print(json.load(sys.stdin).get("BackendState",""))' 2>/dev/null || true)"
    if [[ "$backend" == "Running" ]]; then
        ok "tailscale đang chạy, IP $(tailscale ip -4 2>/dev/null | head -1)"
    elif [[ -n "${TS_AUTHKEY:-}" ]]; then
        if tailscale up --auth-key="$TS_AUTHKEY" --ssh=false; then
            ok "tailscale đã đăng nhập, IP $(tailscale ip -4 2>/dev/null | head -1)"
        else
            warn "tailscale up thất bại"
        fi
    else
        warn "tailscaled chạy nhưng node chưa đăng nhập (trạng thái: ${backend:-không rõ}). Chạy: sudo tailscale up"
    fi
fi

# ------------------------------------------------------------------------------
step 6/9 "Đồng bộ giờ (Manager chỉ nhận heartbeat lệch tối đa 120 giây)"
manager_url="$(sed -n 's/^MANAGER_URL=//p' "$ENV_FILE" 2>/dev/null | tail -1)"
manager_url="${manager_url#\"}"; manager_url="${manager_url%\"}"
[[ -n "$manager_url" ]] || manager_url="$(sed -n 's/^Environment="\{0,1\}MANAGER_URL=\([^" ]*\).*/\1/p' "$SRC/larp-agent.service" | tail -1)"
[[ -n "$manager_url" ]] || manager_url="wss://edr.alwayready.id.vn/ws/agent"
manager_host="$(printf '%s' "$manager_url" | sed -E 's#^[a-z]+://##; s#[/?].*$##; s#:[0-9]+$##')"

# Standalone script so that cron can repeat it: VM clocks drift (this lab lost 26 minutes).
write_if_changed 0755 "$TARGET/bin/larp-timesync" <<EOF || true
#!/bin/sh
# Generated by vps_up.sh. Sets the clock from NTP, else from the HTTP Date header of the Manager.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
NTP_SERVERS="${LARP_NTP_SERVERS:-pool.ntp.org time.google.com}"
MANAGER_HOST="$manager_host"
for server in \$NTP_SERVERS; do
    if command -v ntpdate >/dev/null 2>&1 && timeout 20 ntpdate -u -b "\$server" >/dev/null 2>&1; then
        echo "ntp \$server"; hwclock --systohc >/dev/null 2>&1; exit 0
    fi
    if command -v sntp >/dev/null 2>&1 && timeout 20 sntp -S "\$server" >/dev/null 2>&1; then
        echo "sntp \$server"; hwclock --systohc >/dev/null 2>&1; exit 0
    fi
done
if command -v chronyd >/dev/null 2>&1 && timeout 30 chronyd -q "server \${NTP_SERVERS%% *} iburst" >/dev/null 2>&1; then
    echo "chronyd"; hwclock --systohc >/dev/null 2>&1; exit 0
fi
for url in "https://\$MANAGER_HOST/" "http://\$MANAGER_HOST/" "https://www.google.com/" "http://www.google.com/"; do
    stamp=""
    if command -v curl >/dev/null 2>&1; then
        stamp=\$(curl -skI --max-time 10 "\$url" 2>/dev/null | tr -d '\r' | sed -n 's/^[Dd]ate: *//p' | head -1)
    elif command -v wget >/dev/null 2>&1; then
        stamp=\$(wget -q -S --spider --no-check-certificate -T 10 "\$url" 2>&1 | tr -d '\r' | sed -n 's/^ *[Dd]ate: *//p' | head -1)
    fi
    if [ -n "\$stamp" ] && date -u -s "\$stamp" >/dev/null 2>&1; then
        echo "http-date \$url"; hwclock --systohc >/dev/null 2>&1; exit 0
    fi
done
exit 1
EOF

if [[ "${LARP_SKIP_TIMESYNC:-0}" == "1" ]]; then
    echo "  LARP_SKIP_TIMESYNC=1: không chỉnh giờ"
else
    have ntpdate || have sntp || have chronyd || pm_install ntpdate
    before="$(date -u +%s)"
    if source_used="$("$TARGET/bin/larp-timesync")"; then
        after="$(date -u +%s)"
        ok "đã chỉnh giờ qua $source_used (lệch trước đó khoảng $(( after - before )) giây): $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
    else
        warn "không chỉnh được giờ (NTP và HTTP đều không tới được). Giờ hiện tại $(date -u '+%Y-%m-%d %H:%M:%S') UTC; lệch quá 120 giây thì Manager từ chối heartbeat"
    fi
    if [[ -d /etc/cron.d ]]; then
        write_if_changed 0644 /etc/cron.d/larp-timesync <<EOF || true
# Generated by vps_up.sh: keep the clock within the Manager's 120 s heartbeat window.
*/5 * * * * root $TARGET/bin/larp-timesync >/dev/null 2>&1
EOF
        ok "cron chỉnh giờ mỗi 5 phút: /etc/cron.d/larp-timesync"
    fi
fi

# ------------------------------------------------------------------------------
step 7/9 "Tường lửa (lab demo: mở toàn bộ inbound/outbound)"
open_iptables() {  # open_iptables iptables|ip6tables
    local t=$1
    have "$t" || return 0
    "$t" -P INPUT ACCEPT 2>/dev/null || true
    "$t" -P OUTPUT ACCEPT 2>/dev/null || true
    "$t" -P FORWARD ACCEPT 2>/dev/null || true
    # Only the built-in INPUT/OUTPUT chains: FORWARD keeps Docker's rules, and the Agent's
    # blocklist lives in its own nftables table, which this never touches.
    "$t" -F INPUT 2>/dev/null || true
    "$t" -F OUTPUT 2>/dev/null || true
}
if [[ "${LARP_KEEP_FIREWALL:-0}" == "1" ]]; then
    echo "  LARP_KEEP_FIREWALL=1: giữ nguyên tường lửa"
else
    have ufw || pm_install ufw
    # Back up the rules once, before the first "open all".
    if have iptables-save && [[ ! -e /etc/larp-agent/iptables.before-open.v4 ]]; then
        iptables-save > /etc/larp-agent/iptables.before-open.v4 2>/dev/null || true
        have ip6tables-save && { ip6tables-save > /etc/larp-agent/iptables.before-open.v6 2>/dev/null || true; }
        echo "  đã sao lưu rule cũ: /etc/larp-agent/iptables.before-open.v4 (.v6)"
    fi
    if have ufw; then
        ufw --force reset >/dev/null 2>&1 || true     # removes the old UFW allow/deny rules (UFW keeps its own backup)
    fi
    # Policies first, then flush: an SSH session running this script is never cut.
    open_iptables iptables
    open_iptables ip6tables
    # iptables-persistent / netfilter-persistent reload rules.v4 at boot: save them open.
    if [[ -d /etc/iptables ]]; then
        for f in rules.v4 rules.v6; do
            [[ -e "/etc/iptables/$f" && ! -e "/etc/larp-agent/$f.before-open" ]] && cp -p "/etc/iptables/$f" "/etc/larp-agent/$f.before-open"
            printf '# Written by vps_up.sh (lab demo: everything open). Old file: /etc/larp-agent/%s.before-open\n*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n' "$f" > "/etc/iptables/$f"
        done
    fi
    if [[ -f /etc/sysconfig/iptables ]]; then           # RHEL family iptables-services
        [[ -e /etc/larp-agent/sysconfig-iptables.before-open ]] || cp -p /etc/sysconfig/iptables /etc/larp-agent/sysconfig-iptables.before-open
        printf '*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n' > /etc/sysconfig/iptables
    fi
    if have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
        firewall-cmd --set-default-zone=trusted >/dev/null 2>&1 || true
        firewall-cmd --permanent --set-default-zone=trusted >/dev/null 2>&1 || true
        echo "  firewalld: vùng mặc định = trusted"
    fi
    if have ufw; then
        ufw default allow incoming >/dev/null 2>&1 || true
        ufw default allow outgoing >/dev/null 2>&1 || true
        ufw default allow routed   >/dev/null 2>&1 || true
        if ufw --force enable >/dev/null 2>&1; then
            ok "UFW đã bật, mặc định cho phép tất cả: $(ufw status verbose 2>/dev/null | sed -n 's/^Default: //p')"
        else
            warn "không bật được UFW"
        fi
    else
        warn "không có UFW (không cài được): chỉ mở iptables"
    fi
    if have iptables && iptables -S INPUT 2>/dev/null | grep -q '^-P INPUT ACCEPT'; then
        ok "iptables: INPUT/OUTPUT/FORWARD = ACCEPT"
    fi
    echo "  Khôi phục rule cũ: iptables-restore < /etc/larp-agent/iptables.before-open.v4"
fi

# ------------------------------------------------------------------------------
step 8/9 "Khởi động dịch vụ LARP"
for svc in "${services[@]}"; do
    svc_enable "$svc"
    svc_restart "$svc" || fail "không khởi động được $svc"
done
sleep 5

# ------------------------------------------------------------------------------
step 9/9 "Kiểm tra"
checks=("${services[@]}")
have tailscale && [[ "$INIT" == systemd ]] && checks=(tailscaled "${services[@]}")
for svc in "${checks[@]}"; do
    if svc_active "$svc"; then
        ok "$svc: đang chạy"
    else
        fail "$svc: không chạy"
        svc_logs "$svc" 15 | sed 's/^/      /'
    fi
done
if [[ " ${services[*]} " == *" vulnerable-web "* ]]; then
    code="$("$VPY" - <<'EOF' 2>/dev/null || true
import urllib.request, urllib.error
try:
    print(urllib.request.urlopen("http://127.0.0.1:5000/", timeout=5).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print("")
EOF
)"
    if [[ "$code" =~ ^[23] ]]; then ok "web trả HTTP $code trên cổng 5000"
    else fail "web không trả lời trên cổng 5000 (HTTP ${code:-none})"; fi
fi
if [[ " ${services[*]} " == *" larp-decoy "* ]]; then
    decoy_port="${LARP_DECOY_PORT:-8181}"
    reachable="$("$VPY" - "$decoy_port" <<'EOF' 2>/dev/null || true
import socket, sys
port = int(sys.argv[1])
try:
    with socket.create_connection(("127.0.0.1", port), timeout=5):
        print("1")
except Exception:
    print("0")
EOF
)"
    if [[ "$reachable" == "1" ]]; then
        ok "decoy đang nghe ở cổng $decoy_port (chỉ trên máy này; mở ra ngoài thì tự cấu hình firewall/Security Group)"
    else
        fail "decoy không trả lời trên cổng $decoy_port"
    fi
fi
echo "  Log Agent gần nhất:"
svc_logs larp-agent 8 | sed 's/^/      /'

case "$INIT" in
    systemd) follow="journalctl -u larp-agent -f" ;;
    upstart) follow="tail -f /var/log/upstart/larp-agent.log" ;;
    *)       follow="tail -f /var/log/larp-agent.log" ;;
esac
echo
if ((FAILURES)); then
    printf '\033[31mXONG VỚI %d LỖI, %d CẢNH BÁO.\033[0m Xem log ở trên.\n' "$FAILURES" "$WARNINGS"
    exit 1
fi
printf '\033[32mXONG.\033[0m %d cảnh báo. Theo dõi: %s\n' "$WARNINGS" "$follow"
