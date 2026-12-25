// Trang "Máy chủ và dự phòng" — CHỈ ĐỂ XEM. Không có nút chuyển máy, bật/tắt chia tải hay khởi động lại:
// các việc đó vẫn làm bằng script trên máy, có người gõ xác nhận.
import React from 'react';
import { FiServer, FiArrowRight, FiArrowDown } from 'react-icons/fi';
import { useTopology, clock, dateTime } from '../hooks/useTopology';
import './SystemTopology.css';

const STATES = {
  running: { text: 'đang chạy', cls: 'ok' },
  off_ready: { text: 'tắt, sẵn sàng bật', cls: 'off' },
  error: { text: 'lỗi', cls: 'err' },
  unknown: { text: 'không hỏi được', cls: 'unk' },
};
const stateOf = (name) => STATES[name] || STATES.unknown;

const DB_ROLE = { primary: 'bản chính, nhận ghi', standby: 'bản sao, chỉ đọc' };
const MACHINE_ROLE = { primary: 'MÁY CHÍNH', standby: 'MÁY DỰ PHÒNG' };
const DIRECTION = { to_aws: 'Máy LAN → Máy AWS', to_main: 'Máy AWS → Máy LAN' };
const NOT_ASKED = 'không hỏi được';

const number = (value, unit) => (value === null || value === undefined ? null : `${Number(value).toLocaleString('vi-VN')} ${unit}`);
const seconds = (value) => (value === null || value === undefined ? 'chưa đo' : `${Number(value).toLocaleString('vi-VN')} giây`);

function Pill({ state, children }) {
  const info = stateOf(state);
  return <span className={`topo-pill topo-${info.cls}`}><i />{children || info.text}</span>;
}

function Box({ state, title, lines = [], tag, stateText }) {
  const info = stateOf(state);
  return (
    <div className={`topo-box topo-${info.cls}`} data-state={state} data-box={tag || title}>
      <div className="topo-box-title">{title}</div>
      <div className="topo-box-state"><i />{stateText || info.text}</div>
      {lines.filter(Boolean).map((line) => <div className="topo-box-line" key={line}>{line}</div>)}
    </div>
  );
}

function Arrow({ label, state, wide }) {
  const info = state ? stateOf(state) : null;
  return (
    <div className={`topo-arrow${wide ? ' topo-arrow-wide' : ''}${info ? ` topo-${info.cls}` : ''}`} data-arrow={wide ? 'replication' : 'flow'}>
      {label ? <span className="topo-arrow-label">{label}</span> : null}
      <FiArrowRight className="topo-arrow-h" size={20} />
      <FiArrowDown className="topo-arrow-v" size={20} />
    </div>
  );
}

function Row({ label, children }) {
  return (
    <div className="topo-row">
      <span className="topo-row-label">{label}</span>
      <span className="topo-row-value">{children}</span>
    </div>
  );
}

// Lượt hỏi hỏng: mọi ô chuyển "không hỏi được", không giữ số của lượt trước.
const unknownTopology = () => ({
  node: { label: 'Máy này', state: 'unknown', db_role: null, mode: null },
  members: [], background: { state: 'unknown', detail: NOT_ASKED }, agents: [],
  replication: { state: 'unknown', detail: NOT_ASKED }, peer: { label: 'Máy bên kia', state: 'unknown', manager_state: 'unknown', configured: true },
  incidents: {}, primary: { state: 'unknown' }, failover_events: null, via: {},
});

export default function SystemTopology() {
  const { data, failed, attemptedAt } = useTopology(5000);
  const loading = !data && !failed;
  const topo = data || unknownTopology();
  const { node, members, background, agents, replication, peer, incidents, via } = topo;
  const ha = node.mode === 'ha';
  const webMembers = members.filter((m) => m.role !== 'background');
  const workers = members.filter((m) => m.role === 'background');
  const connected = agents.filter((a) => a.connected);
  const askedAt = clock(attemptedAt);

  const memberTitle = (m) => (ha ? `Manager · ${m.name}` : 'Manager');
  const memberLines = (m) => [
    m.alive ? `/health trả lời sau ${m.response_ms} ms` : `/health không trả lời (thử lúc ${clock(m.checked_at)})`,
    ha ? `${connected.filter((a) => a.manager === m.name).length} Agent đang nối` : 'kèm việc nền và Telegram',
    m.self ? 'đang trả lời trang này' : null,
  ];

  const replicationLabel = replication.state === 'running'
    ? `sao chép streaming · ${replication.sync_state === 'sync' ? 'đồng bộ' : 'không đồng bộ'}${replication.replay_lag_ms != null ? ` · trễ ${replication.replay_lag_ms} ms` : ''}`
    : replication.state === 'off_ready' ? 'chưa khai báo sao chép'
      : replication.state === 'unknown' ? `sao chép: ${NOT_ASKED}` : `sao chép: ${replication.detail || 'lỗi'}`;

  const localRole = MACHINE_ROLE[node.db_role] || NOT_ASKED;
  const peerRole = !peer.configured ? 'chưa khai báo' : (MACHINE_ROLE[peer.db_role] || NOT_ASKED);

  return (
    <div className="topo-page">
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
        <div>
          <h1 className="page-title" style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <FiServer /> Máy chủ và dự phòng
          </h1>
          <p className="page-subtitle">
            Trang chỉ để xem. Chuyển máy và bật, tắt chia tải vẫn làm bằng script trên máy, có người gõ xác nhận.
          </p>
        </div>
        <div className="topo-updated" data-testid="topo-updated">
          {loading ? <Pill state="unknown">đang hỏi lần đầu…</Pill>
            : failed ? <Pill state="unknown">{NOT_ASKED} — thử lúc {askedAt}</Pill>
              : <Pill state="running">cập nhật lúc {askedAt}</Pill>}
          <span className="topo-muted">tự làm mới 5 giây một lần</span>
        </div>
      </div>

      {/* 1. Sơ đồ sống */}
      <div className="card topo-card" data-testid="topo-diagram">
        <div className="topo-card-head">
          <h2>Sơ đồ đang chạy</h2>
          <div className="topo-legend">
            <Pill state="running">đang chạy</Pill>
            <Pill state="off_ready">tắt có chủ ý, sẵn sàng bật</Pill>
            <Pill state="error">lỗi</Pill>
            <Pill state="unknown">không hỏi được</Pill>
          </div>
        </div>
        <div className="topo-diagram">
          <div className="topo-col">
            <Box tag="agents" title="Agent trên máy trạm"
              state={failed || loading ? 'unknown' : connected.length ? 'running' : agents.length ? 'error' : 'off_ready'}
              stateText={failed || loading ? null : connected.length ? 'đang nối' : agents.length ? 'không Agent nào đang nối' : 'chưa có Agent'}
              lines={[failed || loading ? null : `${connected.length} / ${agents.length} đang nối`]} />
            <Box tag="admin" state={failed || loading ? 'unknown' : 'running'} title="Quản trị viên" lines={['trình duyệt đang mở trang này']} />
          </div>
          <Arrow />
          <div className="topo-col">
            <Box tag="tunnel" state={via.tunnel ? 'running' : 'unknown'} title="Cloudflare Tunnel"
              lines={[via.tunnel ? 'lượt hỏi này đi qua tunnel' : failed || loading ? null : 'lượt hỏi này không đi qua tunnel (đang mở trong LAN)']} />
          </div>
          <Arrow />
          <div className="topo-machine" data-machine="local">
            <div className="topo-machine-title">{node.label} <b>{localRole}</b></div>
            <div className="topo-machine-body">
              <Box tag="nginx" state={via.nginx ? 'running' : 'unknown'} title="Nginx"
                lines={[via.nginx ? (ha ? 'chia xoay vòng cho hai Manager' : 'chuyển tiếp tới Manager') : null]} />
              <Arrow />
              <div className="topo-col">
                {webMembers.length ? webMembers.map((m) => <Box key={m.name} tag={`member:${m.name}`} state={m.state} title={memberTitle(m)} lines={memberLines(m)} />)
                  : <Box tag="member:none" state="unknown" title="Manager" />}
              </div>
              <Arrow />
              <Box tag="db-local" state={node.state} title="PostgreSQL" lines={[DB_ROLE[node.db_role]]} />
            </div>
            {workers.length ? (
              <div className="topo-machine-body topo-machine-side">
                {workers.map((m) => (
                  <Box key={m.name} tag={`member:${m.name}`} state={m.state} title={`Worker · ${m.name}`}
                    lines={[`${m.alive ? `/health trả lời sau ${m.response_ms} ms` : `/health không trả lời (thử lúc ${clock(m.checked_at)})`} · việc nền và Telegram, không nhận web · ${background.holder === m.name ? 'đang giữ khóa việc nền' : 'KHÔNG giữ khóa việc nền'}`]} />
                ))}
              </div>
            ) : null}
          </div>
          <Arrow wide label={replicationLabel} state={replication.state} />
          <div className="topo-machine" data-machine="peer">
            <div className="topo-machine-title">{peer.label} <b>{peerRole}</b></div>
            <div className="topo-machine-body topo-machine-body-col">
              <Box tag="db-peer" state={peer.state} title="PostgreSQL" lines={[DB_ROLE[peer.db_role], peer.state === 'error' ? peer.detail : null]} />
              <Box tag="manager-peer" state={peer.manager_state} title="Manager, Nginx, tunnel"
                lines={[peer.manager_state === 'off_ready' && peer.configured ? 'cài sẵn; chỉ bật khi người chạy lệnh chuyển máy' : null]} />
            </div>
          </div>
        </div>
        <p className="topo-note">
          Hai máy là <b>máy chính</b> và <b>máy dự phòng</b>: chỉ một máy nhận ghi; không có gì tự động chuyển máy.
          {ha ? ' Chia tải chỉ diễn ra giữa hai Manager trên cùng máy chính.' : ''}
          {' '}Trạng thái Manager của máy bên kia được suy từ số kết nối ứng dụng vào PostgreSQL của máy đó; Nginx và tunnel của máy đó không được hỏi riêng.
        </p>
      </div>

      {/* 2. Hai thẻ máy + 3. thẻ sao chép */}
      <div className="topo-grid">
        <div className="card topo-card" data-testid="topo-local">
          <div className="topo-card-head"><h2>{node.label}</h2><Pill state={node.state}>{localRole}</Pill></div>
          <Row label="PostgreSQL">{DB_ROLE[node.db_role] || NOT_ASKED}</Row>
          <Row label="Chế độ">{node.mode === 'ha' ? `Chia tải: ${webMembers.length} Manager + ${workers.length} worker` : node.mode === 'single' ? 'Một Manager' : NOT_ASKED}</Row>
          <Row label="Manager">
            {members.length ? members.map((m) => <Pill key={m.name} state={m.state}>{m.name}{m.alive ? ` · ${m.response_ms} ms` : ''}</Pill>) : NOT_ASKED}
          </Row>
          <Row label="Việc nền">{background.detail}</Row>
          <Row label="Đang trả lời trang">{node.manager_id || NOT_ASKED}</Row>
          <Row label="Phiên bản mã">{node.commit ? `${node.commit}${node.commit_recorded_at ? ` (ghi lúc ${dateTime(node.commit_recorded_at)})` : ''}` : 'không rõ'}</Row>
          <Row label="Kiểm tra lúc">{failed ? `${NOT_ASKED} — thử lúc ${askedAt}` : clock(node.checked_at)}</Row>
        </div>

        <div className="card topo-card" data-testid="topo-peer">
          <div className="topo-card-head"><h2>{peer.label}</h2><Pill state={peer.state}>{peerRole}</Pill></div>
          <Row label="PostgreSQL">{!peer.configured ? 'chưa khai báo máy bên kia' : (DB_ROLE[peer.db_role] || NOT_ASKED)}</Row>
          <Row label="Manager"><Pill state={peer.manager_state} /></Row>
          <Row label="Kết nối ứng dụng vào PostgreSQL">{peer.app_connections ?? NOT_ASKED}</Row>
          <Row label="Thời gian nối tới máy này">{number(peer.connect_ms, 'ms') || NOT_ASKED}</Row>
          <Row label="Ghi chú">{peer.detail || '—'}</Row>
          <Row label="Kiểm tra lúc">{failed ? `${NOT_ASKED} — thử lúc ${askedAt}` : `${peer.state === 'unknown' ? `${NOT_ASKED} — thử lúc ` : ''}${clock(peer.checked_at)}`}</Row>
        </div>

        <div className="card topo-card" data-testid="topo-replication">
          <div className="topo-card-head"><h2>Sao chép dữ liệu</h2><Pill state={replication.state} /></div>
          <Row label="Trạng thái">{replication.detail || NOT_ASKED}</Row>
          <Row label="Kiểu">{replication.sync_state ? (replication.sync_state === 'sync' ? 'đồng bộ' : 'không đồng bộ') : '—'}</Row>
          <Row label="Bản sao còn thiếu"><span data-testid="topo-lag-bytes">{number(replication.lag_bytes, 'byte') || NOT_ASKED}</span></Row>
          <Row label="Độ trễ phát lại"><span data-testid="topo-lag-ms">{number(replication.replay_lag_ms, 'ms') || NOT_ASKED}</span></Row>
          <Row label="Số sự cố ở máy này">{incidents.local ?? NOT_ASKED}</Row>
          <Row label="Số sự cố ở máy bên kia">
            {incidents.peer ?? NOT_ASKED}
            {incidents.peer != null && incidents.peer_basis === 'wal_position' ? <span className="topo-muted"> (suy từ vị trí sao chép: bản sao đã phát lại tới chỗ máy chính vừa ghi)</span> : null}
          </Row>
          <Row label="Kiểm tra lúc">{failed ? `${NOT_ASKED} — thử lúc ${askedAt}` : clock(replication.checked_at)}</Row>
        </div>
      </div>

      {/* 4. Bảng Agent */}
      <div className="card topo-card" style={{ padding: 0, overflow: 'hidden' }} data-testid="topo-agents">
        <div className="topo-card-head topo-card-head-pad"><h2>Agent đang nối vào Manager nào</h2><span className="topo-muted">heartbeat còn trong 15 giây là "tươi"</span></div>
        <table className="data-table">
          <thead><tr><th>Agent</th><th>Manager đang giữ</th><th>Nối lúc</th><th>Heartbeat gần nhất</th><th>Trạng thái</th></tr></thead>
          <tbody>
            {agents.map((a) => (
              <tr key={a.id} data-agent={a.id}>
                <td>{a.hostname || a.id}</td>
                <td>{a.connected ? a.manager : '—'}</td>
                <td>{a.connected ? (a.connected_at ? dateTime(a.connected_at) : (ha ? '—' : 'không ghi ở chế độ một Manager')) : '—'}</td>
                <td>{a.last_seen ? `${clock(a.last_seen)} (${Math.round(a.heartbeat_age_seconds)} giây trước, ${a.heartbeat})` : 'chưa có'}</td>
                <td><Pill state={a.connected ? 'running' : 'off_ready'}>{a.connected ? 'đang nối' : 'không nối'}</Pill></td>
              </tr>
            ))}
            {!agents.length ? <tr><td colSpan={5} className="topo-empty">{failed ? `${NOT_ASKED} — thử lúc ${askedAt}` : loading ? 'đang hỏi…' : 'Chưa có Agent nào.'}</td></tr> : null}
          </tbody>
        </table>
      </div>

      {/* 5. Nhật ký chuyển máy */}
      <div className="card topo-card" style={{ padding: 0, overflow: 'hidden' }} data-testid="topo-failovers">
        <div className="topo-card-head topo-card-head-pad"><h2>Nhật ký chuyển máy</h2><span className="topo-muted">10 lần gần nhất; do script chuyển máy ghi</span></div>
        <table className="data-table">
          <thead><tr><th>Thời điểm</th><th>Chiều</th><th>Web gián đoạn</th><th>Agent nối lại sau</th><th>Số sự cố trước → sau</th><th>Ghi chú</th></tr></thead>
          <tbody>
            {(topo.failover_events || []).map((e) => (
              <tr key={e.id}>
                <td>{dateTime(e.occurred_at)}</td>
                <td>{DIRECTION[e.direction] || e.direction}</td>
                <td>{seconds(e.web_outage_seconds)}</td>
                <td>{seconds(e.agent_reconnect_seconds)}</td>
                <td>{e.incidents_before ?? '—'} → {e.incidents_after ?? '—'}</td>
                <td>{e.note || '—'}</td>
              </tr>
            ))}
            {!(topo.failover_events || []).length ? <tr><td colSpan={6} className="topo-empty">{failed ? `${NOT_ASKED} — thử lúc ${askedAt}` : loading ? 'đang hỏi…' : 'Chưa ghi nhận lần chuyển máy nào.'}</td></tr> : null}
          </tbody>
        </table>
      </div>
    </div>
  );
}
