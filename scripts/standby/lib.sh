#!/usr/bin/env bash
# Hàm dùng chung cho các script Manager dự phòng. Không script nào in giá trị bí mật ra màn hình.
# Mỗi máy khai báo trong .env của chính nó:
#   LARP_NODE=main|aws          máy này là máy chính (LAN) hay máy AWS
#   SELF_TAILSCALE_IP=100.x     địa chỉ Tailscale của máy này
#   PEER_TAILSCALE_IP=100.y     địa chỉ Tailscale của máy bên kia
#   REPL_USER, REPL_PASSWORD    tài khoản chỉ có quyền REPLICATION (script tự sinh mật khẩu)
# Chỉ máy chính: dòng COMPOSE_FILE là NƠI DUY NHẤT khai báo máy đang chạy những tệp Compose nào. Docker Compose tự đọc
# biến này từ .env, nên mọi lệnh "docker compose …" và mọi script ở đây (kể cả hai script chuyển máy) tự dùng đúng bộ:
#   (không có dòng)                                                      một Manager, không cổng nội bộ
#   COMPOSE_FILE=docker-compose.yml:docker-compose.ha.yml                chia tải              (scripts/chia_tai.sh)
#   COMPOSE_FILE=docker-compose.yml:docker-compose.lan.yml               cổng TLS nội bộ        (scripts/lan_tls.sh)
#   COMPOSE_FILE=docker-compose.yml:docker-compose.ha.yml:docker-compose.lan.yml   cả hai
# Không sửa dòng này bằng tay: dùng hai script trên (chúng gọi set_compose_mode ở dưới và giữ nguyên phần của nhau).
set -euo pipefail

LARP_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$LARP_ROOT"
ENV_FILE="${ENV_FILE:-$LARP_ROOT/.env}"
PG_IMAGE="postgres:16-alpine"
SLOT_NAME="larp_standby"

say()  { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die()  { printf 'LỖI: %s\n' "$*" >&2; exit 1; }
now_ms() { date +%s%3N; }

env_get() {  # env_get KEY [mặc định] — đọc một khóa từ .env, không source cả tệp
  local line
  line="$(grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -1 || true)"
  if [ -z "$line" ]; then printf '%s' "${2:-}"; return 0; fi
  line="${line#*=}"; line="${line%\"}"; line="${line#\"}"; line="${line%\'}"; line="${line#\'}"
  printf '%s' "$line"
}
env_set() {  # env_set KEY VALUE — ghi/đổi một khóa trong .env (quyền 600), không in giá trị
  local key="$1" value="$2" tmp
  touch "$ENV_FILE"; chmod 600 "$ENV_FILE"
  tmp="$(mktemp "$ENV_FILE.XXXXXX")"; chmod 600 "$tmp"
  grep -vE "^$key=" "$ENV_FILE" > "$tmp" || true
  printf '%s=%s\n' "$key" "$value" >> "$tmp"
  mv "$tmp" "$ENV_FILE"
}
is_ts_ip() { [[ "$1" =~ ^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; }

NODE="$(env_get LARP_NODE main)"
SELF_IP="$(env_get SELF_TAILSCALE_IP)"
PEER_IP="$(env_get PEER_TAILSCALE_IP)"
REPL_USER="$(env_get REPL_USER larp_repl)"
PGUSER_APP="$(env_get POSTGRES_USER larp)"
PGDB_APP="$(env_get POSTGRES_DB larpdb)"
if [ "$NODE" = "aws" ]; then COMPOSE=(docker compose -f docker-compose.standby.yml); else COMPOSE=(docker compose); fi

need_peer() {
  is_ts_ip "$SELF_IP" || die "Chưa khai báo SELF_TAILSCALE_IP hợp lệ trong .env (địa chỉ 100.x của máy này: tailscale ip -4)."
  is_ts_ip "$PEER_IP" || die "Chưa khai báo PEER_TAILSCALE_IP hợp lệ trong .env (địa chỉ 100.x của máy bên kia)."
}
db_running() { [ -n "$("${COMPOSE[@]}" ps -q --status running db 2>/dev/null)" ]; }
HA_COMPOSE_FILE="docker-compose.yml:docker-compose.ha.yml"
ha_mode() {        # máy này đang khai báo chế độ chia tải (hai Manager + worker) hay không
  [ "$NODE" = main ] && "${COMPOSE[@]}" config --services 2>/dev/null | grep -qx manager2
}
lan_tls_mode() {   # máy này đang khai báo cổng TLS nội bộ cho Agent trong LAN hay không
  [ "$NODE" = main ] && case ":$(env_get COMPOSE_FILE):" in *:docker-compose.lan.yml:*) return 0 ;; esac; return 1
}
ha_declared() {    # dòng COMPOSE_FILE có tệp chia tải hay không (đọc .env, không hỏi Docker)
  case ":$(env_get COMPOSE_FILE):" in *:docker-compose.ha.yml:*) return 0 ;; esac; return 1
}
set_compose_mode() {   # set_compose_mode HA(0|1) LAN(0|1) — ghi (hoặc bỏ) dòng COMPOSE_FILE cho đúng tổ hợp
  local value="docker-compose.yml" tmp
  [ "$1" = 1 ] && value="$value:docker-compose.ha.yml"
  if [ "$2" = 1 ]; then       # cổng nội bộ: tệp cấu hình của container frontend-lan đi theo chế độ, ghi cùng một chỗ
    value="$value:docker-compose.lan.yml"
    if [ "$1" = 1 ]; then env_set LAN_TLS_MODE ha; else env_set LAN_TLS_MODE single; fi
  fi
  if [ "$value" = "docker-compose.yml" ]; then    # chỉ tệp gốc: không cần dòng nào, đúng như bản đã nghiệm thu
    touch "$ENV_FILE"; chmod 600 "$ENV_FILE"
    tmp="$(mktemp "$ENV_FILE.XXXXXX")"; chmod 600 "$tmp"; grep -vE '^COMPOSE_FILE=' "$ENV_FILE" > "$tmp" || true; mv "$tmp" "$ENV_FILE"
  else
    env_set COMPOSE_FILE "$value"
  fi
}
flag() { if "$@"; then echo 1; else echo 0; fi; }   # flag lan_tls_mode → 1 | 0
agent_paths() {    # mỗi Agent đang đi đường nào tới Manager (do Manager ghi từ header X-LARP-Path của Nginx)
  if ha_mode; then     # chia tải: cột agent_presence.conn_path (to_jsonb để không lỗi khi bảng chưa có cột)
    psql_local "select '  ' || rpad(p.agent_id, 28) || ' ' || rpad(case to_jsonb(p)->>'conn_path' when 'lan' then 'đường NỘI BỘ (LAN)' when 'public' then 'đường CÔNG KHAI (Cloudflare)'
                         when 'other' then 'đường khác' else 'chưa ghi đường' end, 30) || ' qua ' || rpad(p.manager_id, 10)
                       || case when a.last_seen > now() - interval '15 seconds' then '(heartbeat tươi)' else '(heartbeat CŨ — có thể không còn nối)' end
                from agent_presence p left join agents a on a.id = p.agent_id order by p.agent_id" 2>/dev/null || say "  (chưa đọc được bảng agent_presence)"
  else                 # một Manager: đường nằm trong RAM của Manager → đọc dòng log của lần nối gần nhất
    local fresh; fresh="$(psql_local "select string_agg(id, ' ') from agents where last_seen > now() - interval '15 seconds'" 2>/dev/null || true)"
    "${COMPOSE[@]}" logs --no-color --since 24h manager 2>/dev/null | grep -o "Agent '[^']*' nối qua đường [a-z]*" \
      | awk -v fresh=" $fresh " -F"'" '{split($3, w, " "); last[$2] = w[4]}
          END {for (id in last) { name = (last[id] == "lan") ? "đường NỘI BỘ (LAN)" : (last[id] == "public") ? "đường CÔNG KHAI (Cloudflare)" : "đường khác"
                 printf "  %-28s %-30s %s\n", id, name, (index(fresh, " " id " ") ? "(heartbeat tươi)" : "(heartbeat CŨ — có thể không còn nối)") }}' \
      | sort | grep . || say "  (log 24 giờ của Manager chưa có lần nối nào — xem GET /api/v1/system/topology)"
  fi
}
guard_would_hold() {   # Manager khởi động lại LÚC NÀY có bị cổng gác vai trò giữ không? (0 = sẽ bị giữ)
  case "$(env_get ROLE_GUARD_ENABLED | tr 'A-Z' 'a-z')" in 1|true|yes|on) ;; *) return 1 ;; esac
  is_ts_ip "$PEER_IP" || return 1
  local peer; peer="$(peer_role_retry 2)"
  [ "$peer" = standby ] && return 1
  # Cờ "tự chạy một mình khi không hỏi được máy bên kia" (chỉ ask-peer): không hỏi được thì Manager vẫn chạy; thấy
  # máy bên kia là bản chính thì vẫn bị giữ.
  if [ "$peer" != primary ] && [ "$(env_get ROLE_GUARD_MODE ask-peer)" = ask-peer ]; then
    case "$(env_get ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE | tr 'A-Z' 'a-z')" in 1|true|yes|on) return 1 ;; esac
  fi
  [ -r "$ALONE_MARK" ] && [ "$(awk '{print $1; exit}' "$ALONE_MARK")" = "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" ] && return 1
  return 0
}
managers_to_recreate() {   # các tiến trình Manager mà "docker compose up -d" sẽ tạo lại lúc này (rỗng = không cái nào)
  "${COMPOSE[@]}" up -d --no-build --dry-run 2>&1 | sed -nE 's/.*-(manager2?|worker)-1 +(Recreate|Create)$/\1/p; s/.*-(manager2?|worker)-1 +(Recreate|Create) .*/\1/p' | sort -u | tr '\n' ' '
}
must_allow_manager_restart() {   # dừng TRƯỚC khi tạo lại Manager nếu cổng gác sẽ giữ nó (không hỏi được máy AWS)
  guard_would_hold || return 0
  die "Không hỏi được máy AWS (Tailscale $PEER_IP): Manager nào khởi động lại lúc này sẽ bị cổng gác vai trò GIỮ và hệ thống ngừng. Chưa đổi gì. Đợi máy AWS hỏi được (scripts/standby/hoi_vai_tro.sh), hoặc người quản trị xác nhận máy AWS không phải máy chính: scripts/standby/cho_may_chinh_chay.sh"
}
must_be_writable_primary() {   # chỉ đổi cách chạy khi máy này là bản chính và máy AWS không phải máy chính
  [ "$(local_role)" = primary ] || die "PostgreSQL máy này không phải bản chính ($(role_vi "$(local_role)")) — không đổi chế độ lúc này."
  if is_ts_ip "$PEER_IP"; then
    [ "$(peer_role_retry 2)" = primary ] && die "Máy AWS đang là máy CHÍNH — không chạy docker compose up trên máy chính. Trả về trước: scripts/tra_ve_may_chinh.sh"
  fi
  return 0
}
app_services() {   # các dịch vụ dùng cơ sở dữ liệu trên máy này, theo thứ tự TẮT: tunnel → Nginx → việc nền → Manager
  local have name
  have="$("${COMPOSE[@]}" --profile active config --services 2>/dev/null)"
  for name in cloudflared frontend worker manager2 manager; do grep -qx "$name" <<<"$have" && printf '%s ' "$name"; done
  return 0
}
manager_services() {  # các tiến trình Manager của chế độ hiện tại (một Manager: manager; chia tải: manager manager2 worker)
  local name; for name in manager manager2 worker; do case " $(app_services) " in *" $name "*) printf '%s ' "$name" ;; esac; done
}
service_health() {    # service_health TÊN → healthy | starting | unhealthy | running | exited | none
  local id; id="$("${COMPOSE[@]}" ps -aq "$1" 2>/dev/null | head -1)"
  [ -n "$id" ] || { echo none; return 0; }
  docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$id" 2>/dev/null || echo none
}
wait_managers() {     # wait_managers GIÂY — đợi MỌI tiến trình Manager của chế độ hiện tại đạt healthy
  local i name bad
  for i in $(seq 1 "$1"); do
    bad=""; for name in $(manager_services); do [ "$(service_health "$name")" = healthy ] || bad="$bad $name"; done
    [ -z "$bad" ] && return 0; sleep 1
  done
  say "    Chưa healthy sau $1 giây:$bad"; return 1
}
psql_local() {  # psql_local "SQL" — chạy trên PostgreSQL của máy này bằng socket nội bộ
  "${COMPOSE[@]}" exec -T db psql -U "$PGUSER_APP" -d "$PGDB_APP" -v ON_ERROR_STOP=1 -AtX -c "$1"
}
# PEER_HOST / PEER_DOCKER_NET chỉ dùng khi diễn tập hai "máy" trên cùng một máy thật; bình thường để trống.
PEER_HOST="${PEER_HOST:-$PEER_IP}"
NET_ARGS=(); [ -n "${PEER_DOCKER_NET:-}" ] && NET_ARGS=(--network "$PEER_DOCKER_NET")
psql_peer() {   # psql_peer "SQL" — hỏi PostgreSQL máy bên kia qua Tailscale bằng tài khoản sao chép (không ghi được gì)
  PGPASSWORD="$(env_get REPL_PASSWORD)" docker run --rm "${NET_ARGS[@]}" -e PGPASSWORD "$PG_IMAGE" \
    psql "host=$PEER_HOST port=5432 user=$REPL_USER dbname=postgres connect_timeout=${PEER_TIMEOUT:-6}" -v ON_ERROR_STOP=1 -AtX -c "$1"
}
project_name() { "${COMPOSE[@]}" config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])'; }
pg_volume() { printf '%s_pgdata' "$(project_name)"; }
wait_db() {     # wait_db [giây] — đợi PostgreSQL của máy này nhận kết nối
  local i; for i in $(seq 1 "${1:-60}"); do
    "${COMPOSE[@]}" exec -T db pg_isready -q -U "$PGUSER_APP" -d "$PGDB_APP" 2>/dev/null && return 0; sleep 1
  done; return 1
}
local_role() {  # primary | standby | down
  db_running || { echo down; return 0; }
  case "$(psql_local 'select pg_is_in_recovery()' 2>/dev/null || true)" in t) echo standby ;; f) echo primary ;; *) echo down ;; esac
}
peer_role() {   # primary | standby | unreachable
  case "$(psql_peer 'select pg_is_in_recovery()' 2>/dev/null || true)" in t) echo standby ;; f) echo primary ;; *) echo unreachable ;; esac
}
role_vi() { case "$1" in primary) echo "CHÍNH (đang nhận ghi)" ;; standby) echo "bản sao (chỉ đọc)" ;; down) echo "PostgreSQL không chạy" ;; *) echo "không hỏi được" ;; esac; }
# Thư mục ghi "ai đang là chính do người quyết định" — không nằm trong git, Manager đọc qua /role.
ROLE_DIR="$LARP_ROOT/.larp_role"
PROMOTED_MARK="$ROLE_DIR/promoted"        # chỉ có trên máy AWS sau khi NGƯỜI chạy chuyen_sang_aws.sh
PUBLIC_URL="$(env_get STANDBY_PUBLIC_URL https://edr.alwayready.id.vn)"
public_health() {  # ok | down — trang công khai (qua tunnel) có Manager thật trả lời không
  curl -fsS --max-time "${1:-8}" "$PUBLIC_URL/health" 2>/dev/null | grep -Eq '"status" *: *"ok"' && echo ok || echo down
}
peer_role_retry() {  # hỏi lại vài lần, để một lần rớt gói không bị coi là "máy bên kia chết"
  local i role=unreachable
  for i in $(seq 1 "${1:-3}"); do role="$(peer_role)"; [ "$role" != unreachable ] && break; sleep 5; done
  echo "$role"
}
peer_app_connections() { psql_peer "select numbackends from pg_stat_database where datname='$PGDB_APP'" 2>/dev/null || echo "?"; }
incident_count() { psql_local "select count(*) from incidents" 2>/dev/null || echo "?"; }
lsn_reached() {    # lsn_reached LSN — bản sao máy này đã phát lại tới LSN đó chưa
  [ "$(psql_local "select pg_last_wal_replay_lsn() >= '$1'::pg_lsn" 2>/dev/null)" = t ]
}
wait_http() {      # wait_http URL GIÂY — đợi tới khi URL trả 200
  local i; for i in $(seq 1 "$2"); do
    [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 "$1" 2>/dev/null)" = 200 ] && return 0; sleep 1
  done; return 1
}
ALONE_MARK="$ROLE_DIR/allow_alone"        # "cho máy chính chạy một mình", chỉ có giá trị tới lần bật máy kế tiếp
ssh_peer() {       # ssh_peer "lệnh" — chỉ dùng từ máy chính sang máy AWS
  ssh -i "$(env_get STANDBY_SSH_KEY "$HOME/.ssh/key-debian-aws.pem")" -o BatchMode=yes -o ConnectTimeout=12 \
      -o ServerAliveInterval=15 "$(env_get STANDBY_SSH_USER admin)@$PEER_IP" "cd '$(env_get STANDBY_REMOTE_DIR larp)' && $1"
}
guard_status() {   # một dòng: cổng gác vai trò của Manager máy này đang giữ hay cho chạy
  python3 - "$ROLE_DIR/status.json" <<'PY' 2>/dev/null || echo "chưa có trạng thái (cổng gác tắt hoặc Manager chưa khởi động)"
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
print(f"{'ĐANG CHẠY' if s['state'] == 'running' else 'ĐANG GIỮ LẠI'} — {s['message']} (kiểm tra lúc {s['checked_at']})")
PY
}
_sql_num() { case "${1:-}" in ''|*[!0-9.]*) echo null ;; *) echo "$1" ;; esac; }
log_failover() {  # log_failover CHIỀU T0_MS WEB_GIÂY SỰ_CỐ_TRƯỚC SỰ_CỐ_SAU "ghi chú" — một dòng vào bảng failover_events
  # Gọi ở bước cuối của script chuyển máy, sau khi việc chính đã xong. Lỗi ở đây chỉ in cảnh báo, không đổi mã thoát.
  # Số nào không đo được thì để trống (NULL). "Agent nối lại" = heartbeat đầu tiên sau mốc T0, đợi tối đa 60 giây.
  local dir="$1" t0="$2" web="${3:-}" before="${4:-}" after="${5:-}" note="${6:-}" agent="" id i sql
  id="fo_$(date +%Y%m%d_%H%M%S)"
  {
    for i in $(seq 1 30); do
      agent="$(psql_local "select round(extract(epoch from min(timestamp) - to_timestamp($t0 / 1000.0))::numeric, 1) from agent_history where timestamp > to_timestamp($t0 / 1000.0)" 2>/dev/null || true)"
      [ -n "$agent" ] && break
      sleep 2
    done
    sql="insert into failover_events (id, occurred_at, direction, web_outage_seconds, agent_reconnect_seconds, incidents_before, incidents_after, note)"
    sql="$sql values ('$id', to_timestamp($t0 / 1000.0), '$dir', $(_sql_num "$web"), $(_sql_num "$agent"), $(_sql_num "$before"), $(_sql_num "$after"), '${note//\'/}')"
    psql_local "$sql" >/dev/null 2>&1
  } && say "Đã ghi nhật ký chuyển máy ($id) — xem ở trang 'Máy chủ và dự phòng'." \
    || say "CẢNH BÁO: chưa ghi được nhật ký chuyển máy (bảng failover_events). Việc chuyển máy không bị ảnh hưởng."
  return 0
}
confirm() {     # confirm "câu hỏi" — bắt người gõ đúng chữ CO
  local answer
  if [ "${ASSUME_YES:-0}" = 1 ]; then say "$1 → (đã xác nhận trước bằng cờ)"; return 0; fi
  read -r -p "$1 Gõ CO để tiếp tục: " answer
  [ "$answer" = "CO" ]
}
