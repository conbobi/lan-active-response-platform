#!/usr/bin/env bash
# Báo độ trễ của bản sao. Chạy được trên cả hai máy; chỉ đọc (trừ phép đo chủ động ghi một giao dịch rỗng).
#   scripts/standby/do_tre_ban_sao.sh                 # một lần, in trạng thái
#   scripts/standby/do_tre_ban_sao.sh --lan 5 --cach 10   # đo 5 lần, cách nhau 10 giây
#   scripts/standby/do_tre_ban_sao.sh --canh-bao 60   # mã thoát 2 nếu bản sao mất kết nối hoặc trễ quá 60 giây (dùng cho cron)
# "Trễ đo được" = thời gian từ lúc bản chính ghi xong một giao dịch tới lúc bản sao phát lại xong giao dịch đó.
. "$(dirname "$0")/lib.sh"
TIMES=1; GAP=10; ALERT=""
while [ $# -gt 0 ]; do case "$1" in
  --lan) TIMES="$2"; shift 2 ;; --cach) GAP="$2"; shift 2 ;; --canh-bao) ALERT="$2"; shift 2 ;; *) die "Tham số lạ: $1" ;; esac; done
need_peer
mine="$(local_role)"
[ "$mine" != down ] || die "PostgreSQL của máy này không chạy."
rc=0

probe_from_primary() {   # in "mili-giây" hoặc "hong"
  local lsn t0 i
  lsn="$(psql_local "select txid_current() is not null" >/dev/null; psql_local "select pg_current_wal_lsn()")"
  t0="$(now_ms)"
  for i in $(seq 1 40); do
    [ "$(psql_peer "select pg_last_wal_replay_lsn() >= '$lsn'::pg_lsn" 2>/dev/null || true)" = t ] && { echo $(( $(now_ms) - t0 )); return 0; }
    sleep 0.25
  done
  echo hong
}

for n in $(seq 1 "$TIMES"); do
  stamp="$(date '+%H:%M:%S')"
  if [ "$mine" = primary ]; then
    row="$(psql_local "select state||'|'||pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::bigint||'|'||coalesce(round(extract(epoch from replay_lag)*1000)::text,'0') from pg_stat_replication where application_name like 'larp_%' limit 1")"
    slot="$(psql_local "select coalesce(wal_status,'?')||'|'||pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)) from pg_replication_slots where slot_name='$SLOT_NAME'")"
    if [ -z "$row" ]; then
      say "[$stamp] lần $n: BẢN SAO KHÔNG KẾT NỐI. Slot: ${slot:-không có} (WAL đang giữ cho bản sao)."; rc=2
    else
      IFS='|' read -r state bytes server_ms <<<"$row"
      ms="$(probe_from_primary)"
      say "[$stamp] lần $n: trạng thái=$state · còn thiếu ${bytes} byte · trễ do máy chủ tự đo=${server_ms} ms · trễ đo được=${ms} ms (gồm cả thời gian hỏi máy bên kia) · slot=${slot%%|*}, đang giữ ${slot##*|}"
      [ "$ms" = hong ] && rc=2
      if [ -n "$ALERT" ] && [ "$ms" != hong ] && [ "$ms" -gt $(( ALERT * 1000 )) ]; then rc=2; fi
    fi
  else
    row="$(psql_local "select coalesce((select status from pg_stat_wal_receiver),'mat-ket-noi')||'|'||coalesce(pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn())::bigint::text,'?')||'|'||coalesce(round(extract(epoch from now()-pg_last_xact_replay_timestamp()))::text,'?')")"
    IFS='|' read -r state bytes idle <<<"$row"
    say "[$stamp] lần $n: máy này là bản sao · nhận WAL=$state · đã nhận nhưng chưa phát lại=${bytes} byte · giao dịch cuối đã phát lại cách đây ${idle} giây (số này lớn khi bản chính không có ghi mới — không phải độ trễ)"
    [ "$state" = streaming ] || rc=2
  fi
  [ "$n" -lt "$TIMES" ] && sleep "$GAP"
done
exit "$rc"
