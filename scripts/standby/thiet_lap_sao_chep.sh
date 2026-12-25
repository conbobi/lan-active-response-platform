#!/usr/bin/env bash
# Chạy trên máy đang là CHÍNH. Chuẩn bị PostgreSQL để máy bên kia sao chép (streaming replication, không đồng bộ):
#   1) sao lưu cơ sở dữ liệu (pg_dump) trước khi đổi cấu hình
#   2) tài khoản riêng chỉ có quyền REPLICATION
#   3) pg_hba.conf: bỏ dòng "all all all"; chỉ mạng compose của máy này; sao chép chỉ cho tài khoản sao chép
#   4) max_slot_wal_keep_size để bản sao tắt lâu không làm đầy đĩa
# Chạy lại nhiều lần được. Không khởi động lại PostgreSQL (chỉ reload).
#   scripts/standby/thiet_lap_sao_chep.sh [--bo-qua-sao-luu]
. "$(dirname "$0")/lib.sh"
SKIP_BACKUP=0
for arg in "$@"; do case "$arg" in --bo-qua-sao-luu) SKIP_BACKUP=1 ;; *) die "Tham số lạ: $arg" ;; esac; done
[ "$(local_role)" = primary ] || die "PostgreSQL của máy này không phải bản chính (đang là: $(role_vi "$(local_role)")). Chỉ chạy script này trên máy chính."
WAL_KEEP="$(env_get REPL_MAX_SLOT_WAL_KEEP 4GB)"
BACKUP_DIR="${LARP_BACKUP_DIR:-$HOME/larp-backups}"

if [ "$SKIP_BACKUP" = 0 ]; then
  step "1. Sao lưu cơ sở dữ liệu trước khi đổi cấu hình"
  mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"
  out="$BACKUP_DIR/larpdb-$(date +%Y%m%d-%H%M%S).dump"
  "${COMPOSE[@]}" exec -T db pg_dump -U "$PGUSER_APP" -d "$PGDB_APP" -Fc > "$out" || { rm -f "$out"; die "pg_dump thất bại — chưa đổi gì."; }
  chmod 600 "$out"
  [ "$(stat -c %s "$out")" -gt 100000 ] || die "Tệp sao lưu nhỏ bất thường ($out) — chưa đổi gì."
  "${COMPOSE[@]}" exec -T db pg_restore -l < "$out" > /dev/null || die "Tệp sao lưu không đọc lại được — chưa đổi gì."
  say "Đã sao lưu: $out ($(du -h "$out" | cut -f1)), đọc lại được."
fi

step "2. Tài khoản sao chép '$REPL_USER' (chỉ LOGIN + REPLICATION)"
if [ -z "$(env_get REPL_PASSWORD)" ]; then
  env_set REPL_PASSWORD "$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
  say "Đã sinh mật khẩu mới và ghi vào .env (không in ra)."
fi
{ printf "DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%s') THEN CREATE ROLE %s; END IF; END \$\$;\n" "$REPL_USER" "$REPL_USER"
  printf "ALTER ROLE %s WITH LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '%s';\n" "$REPL_USER" "$(env_get REPL_PASSWORD)"
} | "${COMPOSE[@]}" exec -T db psql -U "$PGUSER_APP" -d postgres -v ON_ERROR_STOP=1 -qAtX
say "Quyền của tài khoản: $(psql_local "select 'login='||rolcanlogin||' replication='||rolreplication||' superuser='||rolsuper||' createdb='||rolcreatedb||' createrole='||rolcreaterole from pg_roles where rolname='$REPL_USER'")"

step "3. pg_hba.conf"
HBA="$("${COMPOSE[@]}" exec -T db sh -c 'cat "$PGDATA/pg_hba.conf"')"
NEW_HBA="$(printf '%s\n' "$HBA" | REPL_USER="$REPL_USER" python3 -c '
import os, re, sys
begin, end = "# >>> LARP standby (do scripts/standby quản lý — đừng sửa tay)", "# <<< LARP standby"
text = sys.stdin.read()
text = re.sub(re.escape(begin) + r".*?" + re.escape(end) + r"\n?", "", text, flags=re.S)
out = []
for line in text.splitlines():
    # Dòng mặc định của image: ai tới được cổng 5432 cũng được thử mật khẩu. Thay bằng khối bên dưới.
    if re.match(r"^\s*host\s+all\s+all\s+all\s+", line):
        line = "# (LARP đã tắt) " + line
    out.append(line)
u = os.environ["REPL_USER"]
block = [begin,
         "# PostgreSQL chỉ được công bố ở 127.0.0.1; mọi kết nối qua mạng đều tới từ mạng compose của máy này",
         "# (Manager, hoặc cổng công bố / cổng gác db-gate — hiện ra với địa chỉ cổng nối Docker).",
         "# Việc chỉ nhận đúng địa chỉ Tailscale của máy bên kia do db-gate làm (scripts/standby/tcp_gate.py).",
         "host    all             all             samenet                 scram-sha-256",
         f"host    replication     {u:<15} samenet                 scram-sha-256"]
block.append(end)
print("\n".join(out).rstrip("\n") + "\n\n" + "\n".join(block))
')"
printf '%s\n' "$NEW_HBA" | "${COMPOSE[@]}" exec -T -u postgres db sh -c '
  cp -p "$PGDATA/pg_hba.conf" "$PGDATA/pg_hba.conf.truoc-larp-standby" && cat > "$PGDATA/pg_hba.conf.new" && chmod 600 "$PGDATA/pg_hba.conf.new" && mv "$PGDATA/pg_hba.conf.new" "$PGDATA/pg_hba.conf"'
bad="$(psql_local "select count(*) from pg_hba_file_rules where error is not null")"
if [ "$bad" != 0 ]; then
  "${COMPOSE[@]}" exec -T -u postgres db sh -c 'cp -p "$PGDATA/pg_hba.conf.truoc-larp-standby" "$PGDATA/pg_hba.conf"'
  die "pg_hba.conf mới có $bad dòng lỗi — đã trả lại tệp cũ, chưa reload."
fi

step "4. Giới hạn WAL giữ cho bản sao: max_slot_wal_keep_size = $WAL_KEEP"
"${COMPOSE[@]}" exec -T db psql -U "$PGUSER_APP" -d postgres -v ON_ERROR_STOP=1 -qAtX -c "ALTER SYSTEM SET max_slot_wal_keep_size = '$WAL_KEEP'"
psql_local "select pg_reload_conf()" > /dev/null
sleep 1
say "Đang áp dụng: $(psql_local "select string_agg(name||'='||setting||coalesce(unit,''), ', ') from pg_settings where name in ('wal_level','max_wal_senders','max_replication_slots','max_slot_wal_keep_size','synchronous_standby_names')")"
say "Luật pg_hba cho kết nối qua mạng:"
psql_local "select '  '||type||'  '||array_to_string(database,',')||'  '||array_to_string(user_name,',')||'  '||coalesce(address,'')||coalesce('/'||netmask,'')||'  '||auth_method from pg_hba_file_rules where type <> 'local' and address not in ('127.0.0.1','::1') order by line_number"
say ""
say "Xong. Manager vẫn kết nối bình thường: $(psql_local "select count(*) from pg_stat_activity where datname='$PGDB_APP' and client_addr is not null") phiên từ mạng compose."
