import { useEffect, useMemo, useState } from 'react';
import { FiShield, FiClock, FiCheck, FiX, FiRefreshCw, FiLock } from 'react-icons/fi';
import { getAgents } from '../api/agents';
import * as ac from '../api/accessControl';
import useAccessControl, { useRole } from '../components/access/useAccessControl';
import BlockList from '../components/access/BlockList';
import { StateBadge } from '../components/access/BlockCard';
import { ConfirmDialog } from '../components/access/AccessDialogs';
import { formatTime } from '../components/access/format';
import Button from '../components/ui/Button';

const FILTERS = [
  ['active', 'Đang hiệu lực / chờ'],
  ['BLOCKED', 'Đã chặn'],
  ['UNKNOWN', 'Không xác minh được'],
  ['UNBLOCKED', 'Đã bỏ chặn'],
  ['', 'Tất cả'],
];

function SourceBadge({ block }) {
  const isPolicy = block.source === 'policy' || block.requested_by === 'policy_engine' || Boolean(block.policy_id);
  return (
    <span
      title={isPolicy && block.policy_name ? `Policy: ${block.policy_name}` : undefined}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        padding: '0.16rem 0.55rem',
        borderRadius: 999,
        fontSize: '0.74rem',
        fontWeight: 600,
        whiteSpace: 'nowrap',
        background: isPolicy ? 'var(--sev-ai-bg)' : 'var(--sev-info-bg)',
        color: isPolicy ? 'var(--sev-ai-fg)' : 'var(--sev-info-fg)',
        border: `1px solid ${isPolicy ? 'var(--sev-ai-border)' : 'var(--sev-info-border)'}`,
      }}
    >
      {isPolicy ? 'Chính sách' : block.channel === 'telegram' ? 'Telegram' : 'Thủ công'}
    </span>
  );
}

// "Chặn đang hiệu lực": tách rõ mục Chờ phê duyệt và Đang chặn & xác minh (cả Thủ công lẫn Policy).
export default function AccessControl({ embedded = false } = {}) {
  const role = useRole();
  const [agentId, setAgentId] = useState('');
  const [state, setState] = useState('active');
  const [agents, setAgents] = useState([]);
  const [selected, setSelected] = useState(null);
  const [confirmState, setConfirmState] = useState(null);

  const params = useMemo(
    () => ({ ...(agentId ? { agent_id: agentId } : {}), ...(state ? { state } : {}) }),
    [agentId, state]
  );
  const { blocks, loading, error, busy, reload, run } = useAccessControl(params);

  useEffect(() => {
    getAgents()
      .then((res) => setAgents(Array.isArray(res) ? res : res?.items || []))
      .catch(() => setAgents([]));
  }, []);

  const pendingItems = useMemo(
    () => blocks.filter((b) => b.status === 'PENDING_APPROVAL' || b.unblock?.status === 'PENDING_APPROVAL'),
    [blocks]
  );

  const activeItems = useMemo(
    () => blocks.filter((b) => b.status !== 'PENDING_APPROVAL'),
    [blocks]
  );

  const current = blocks.find((b) => b.id === selected);

  const askConfirm = (title, message, confirmLabel, action) => {
    setConfirmState({
      title,
      message,
      confirmLabel,
      onConfirm: async () => {
        setConfirmState(null);
        await action();
      },
    });
  };

  const handleApproveBlock = (b) =>
    askConfirm(
      'Phê duyệt chặn IP',
      `Agent ${b.agent_id} sẽ chặn mọi kết nối tới/từ ${b.target_ip}.\nNguồn: ${b.source === 'policy' ? 'Policy' : 'Thủ công'}\nLý do: ${b.reason}`,
      'Phê duyệt & chặn',
      () => run(b.id, () => ac.approveBlock(b.id), 'Đã gửi lệnh chặn tới Agent, đang chờ xác minh…')
    );

  const handleRejectBlock = (b) =>
    askConfirm(
      'Từ chối yêu cầu chặn',
      `Không chặn ${b.target_ip} trên ${b.agent_id}.`,
      'Từ chối',
      () => run(b.id, () => ac.rejectBlock(b.id, null), 'Đã từ chối yêu cầu chặn')
    );

  const handleApproveUnblock = (b) =>
    askConfirm(
      'Phê duyệt bỏ chặn',
      `Agent ${b.agent_id} sẽ gỡ rule chặn ${b.target_ip}.\nLý do: ${b.unblock?.reason || '—'}`,
      'Phê duyệt bỏ chặn',
      () => run(b.id, () => ac.decideUnblock(b.unblock.id, 'approve'), 'Đã gửi lệnh bỏ chặn tới Agent, đang chờ xác minh…')
    );

  const handleRejectUnblock = (b) =>
    askConfirm(
      'Từ chối bỏ chặn',
      `Giữ nguyên chặn ${b.target_ip} trên ${b.agent_id}.`,
      'Từ chối',
      () => run(b.id, () => ac.decideUnblock(b.unblock.id, 'reject'), 'Đã từ chối yêu cầu bỏ chặn')
    );

  const packetsFor = (b) => {
    const raw = b.packets_blocked ?? b.verification?.traffic_blocked_packets;
    return Number.isFinite(Number(raw)) ? Number(raw) : 0;
  };

  return (
    <div style={{ padding: embedded ? '0.25rem 0' : '1.5rem', display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      {/* Header */}
      {!embedded && (
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div>
            <h1 className="page-title" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <FiShield className="text-primary" /> Chặn đang hiệu lực
            </h1>
            <p style={{ fontSize: '0.84rem', color: 'var(--text-secondary)', marginTop: '0.2rem' }}>
              Các IP đang bị chặn (do quản trị viên chặn trên web, trên Telegram, hoặc do chính sách tự động) và các
              yêu cầu của chính sách tự động đang chờ duyệt.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={reload}
            disabled={loading}
            iconLeft={<FiRefreshCw size={13} className={loading ? 'animate-spin' : ''} />}
          >
            Làm mới
          </Button>
        </div>
      )}

      {/* Filters */}
      <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
        <select
          value={agentId}
          onChange={(e) => setAgentId(e.target.value)}
          style={{
            background: 'var(--bg-input)',
            color: 'var(--text-primary)',
            border: '1px solid var(--border-strong)',
            borderRadius: '0.4rem',
            padding: '0.4rem 0.6rem',
          }}
        >
          <option value="">Tất cả Agent</option>
          {agents.map((a) => (
            <option key={a.id} value={a.id}>
              {a.hostname || a.id}
            </option>
          ))}
        </select>
        {FILTERS.map(([value, label]) => (
          <button
            key={value || 'all'}
            className={`filter-tab ${state === value ? 'active' : ''}`}
            onClick={() => setState(value)}
          >
            {label}
          </button>
        ))}
      </div>

      {error && (
        <div
          style={{
            padding: '0.7rem 0.95rem',
            borderRadius: '0.5rem',
            background: 'var(--sev-critical-bg)',
            border: '1px solid var(--sev-critical-border)',
            color: 'var(--sev-critical-fg)',
            fontSize: '0.84rem',
          }}
        >
          {error}
        </div>
      )}

      {/* Section 1: Chờ phê duyệt */}
      <section
        style={{
          border: '1px solid var(--border-primary)',
          borderRadius: '0.65rem',
          background: 'var(--bg-surface)',
          boxShadow: 'var(--shadow-sm)',
          overflow: 'hidden',
        }}
      >
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            padding: '0.75rem 1rem',
            background: 'var(--bg-subtle)',
            borderBottom: '1px solid var(--border-primary)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 700, color: 'var(--text-primary)', fontSize: '0.9rem' }}>
            <FiClock color="var(--warning)" />
            <span>Chờ phê duyệt</span>
            <span
              style={{
                padding: '0.1rem 0.5rem',
                borderRadius: 999,
                fontSize: '0.74rem',
                fontWeight: 700,
                background: pendingItems.length > 0 ? 'var(--sev-medium-bg)' : 'var(--sev-neutral-bg)',
                color: pendingItems.length > 0 ? 'var(--sev-medium-fg)' : 'var(--sev-neutral-fg)',
                border: `1px solid ${pendingItems.length > 0 ? 'var(--sev-medium-border)' : 'var(--sev-neutral-border)'}`,
              }}
            >
              {pendingItems.length}
            </span>
          </div>
          <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
            Chặn tự động theo chính sách chờ quản trị viên duyệt. Chặn do quản trị viên bấm «Xác nhận» (web/Telegram) không vào hàng này.
          </span>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table className="data-table" style={{ width: '100%', fontSize: '0.83rem', borderCollapse: 'collapse' }}>
            <thead>
              <tr style={{ textAlign: 'left', color: 'var(--text-secondary)', borderBottom: '1px solid var(--border-subtle)' }}>
                {['IP', 'Agent', 'Nguồn', 'Loại yêu cầu', 'Lý do', 'Thời gian tạo', 'Thao tác'].map((h) => (
                  <th key={h} style={{ padding: '0.6rem 0.85rem', fontWeight: 600 }}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {loading && (
                <tr>
                  <td colSpan={7} style={{ padding: '0.85rem', color: 'var(--text-muted)' }}>
                    Đang tải…
                  </td>
                </tr>
              )}
              {!loading && pendingItems.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ padding: '0.85rem', color: 'var(--text-muted)' }}>
                    Không có yêu cầu nào đang chờ phê duyệt.
                  </td>
                </tr>
              )}
              {pendingItems.map((b) => {
                const isPendingUnblock = b.status !== 'PENDING_APPROVAL' && b.unblock?.status === 'PENDING_APPROVAL';
                return (
                  <tr
                    key={`pending-${b.id}`}
                    style={{
                      borderTop: '1px solid var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    <td style={{ padding: '0.6rem 0.85rem', fontFamily: 'monospace', fontWeight: 600 }}>{b.target_ip}</td>
                    <td style={{ padding: '0.6rem 0.85rem' }}>
                      {b.agent_id}
                      {b.agent_online ? '' : <span style={{ color: 'var(--sev-medium-fg)' }}> (offline)</span>}
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem' }}>
                      <SourceBadge block={b} />
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem' }}>
                      <span
                        style={{
                          padding: '0.15rem 0.5rem',
                          borderRadius: 999,
                          fontSize: '0.74rem',
                          fontWeight: 600,
                          background: isPendingUnblock ? 'var(--sev-info-bg)' : 'var(--sev-medium-bg)',
                          color: isPendingUnblock ? 'var(--sev-info-fg)' : 'var(--sev-medium-fg)',
                          border: `1px solid ${isPendingUnblock ? 'var(--sev-info-border)' : 'var(--sev-medium-border)'}`,
                        }}
                      >
                        {isPendingUnblock ? 'Bỏ chặn IP' : 'Chặn IP'}
                      </span>
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem', maxWidth: 280, color: 'var(--text-secondary)' }}>
                      {isPendingUnblock ? b.unblock?.reason || b.reason : b.reason}
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                      {formatTime(isPendingUnblock ? b.unblock?.created_at : b.created_at)}
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem', whiteSpace: 'nowrap' }}>
                      {role.isAdmin ? (
                        <div style={{ display: 'inline-flex', gap: '0.4rem' }}>
                          <Button
                            size="sm"
                            disabled={busy === b.id || !b.agent_online}
                            onClick={() => (isPendingUnblock ? handleApproveUnblock(b) : handleApproveBlock(b))}
                            iconLeft={<FiCheck size={13} />}
                          >
                            Phê duyệt
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={busy === b.id}
                            onClick={() => (isPendingUnblock ? handleRejectUnblock(b) : handleRejectBlock(b))}
                            iconLeft={<FiX size={13} />}
                          >
                            Từ chối
                          </Button>
                        </div>
                      ) : (
                        <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Chờ SOC Admin</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Section 2: Đang chặn & xác minh */}
      <section
        style={{
          border: '1px solid var(--border-primary)',
          borderRadius: '0.65rem',
          background: 'var(--bg-surface)',
          boxShadow: 'var(--shadow-sm)',
          overflow: 'hidden',
        }}
      >
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            padding: '0.75rem 1rem',
            background: 'var(--bg-subtle)',
            borderBottom: '1px solid var(--border-primary)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 700, color: 'var(--text-primary)', fontSize: '0.9rem' }}>
            <FiLock color="var(--error)" />
            <span>Đang chặn &amp; xác minh</span>
            <span
              style={{
                padding: '0.1rem 0.5rem',
                borderRadius: 999,
                fontSize: '0.74rem',
                fontWeight: 700,
                background: activeItems.length > 0 ? 'var(--sev-critical-bg)' : 'var(--sev-neutral-bg)',
                color: activeItems.length > 0 ? 'var(--sev-critical-fg)' : 'var(--sev-neutral-fg)',
                border: `1px solid ${activeItems.length > 0 ? 'var(--sev-critical-border)' : 'var(--sev-neutral-border)'}`,
              }}
            >
              {activeItems.length}
            </span>
          </div>
          <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
            Bấm vào một dòng để xem nhật ký, kiểm tra lại hoặc bỏ chặn
          </span>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table className="data-table" style={{ width: '100%', fontSize: '0.83rem', borderCollapse: 'collapse' }}>
            <thead>
              <tr style={{ textAlign: 'left', color: 'var(--text-secondary)', borderBottom: '1px solid var(--border-subtle)' }}>
                {['IP', 'Agent', 'Nguồn', 'Gói tin bị chặn', 'Trạng thái xác minh', 'Thời gian cập nhật', ''].map((h) => (
                  <th key={h} style={{ padding: '0.6rem 0.85rem', fontWeight: 600 }}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {loading && (
                <tr>
                  <td colSpan={7} style={{ padding: '0.85rem', color: 'var(--text-muted)' }}>
                    Đang tải…
                  </td>
                </tr>
              )}
              {!loading && activeItems.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ padding: '0.85rem', color: 'var(--text-muted)' }}>
                    Không có bản ghi chặn nào khớp bộ lọc.
                  </td>
                </tr>
              )}
              {activeItems.map((b) => {
                const pkts = packetsFor(b);
                return (
                  <tr
                    key={b.id}
                    style={{
                      borderTop: '1px solid var(--border-subtle)',
                      color: 'var(--text-primary)',
                      cursor: 'pointer',
                      background: selected === b.id ? 'var(--menu-active-bg)' : undefined,
                    }}
                    onClick={() => setSelected(selected === b.id ? null : b.id)}
                  >
                    <td style={{ padding: '0.6rem 0.85rem', fontFamily: 'monospace', fontWeight: 600 }}>
                      <div>{b.target_ip}</div>
                      {b.incident_id && (
                        <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', fontWeight: 400 }}>
                          {b.incident_id}
                        </div>
                      )}
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem' }}>
                      {b.agent_id}
                      {b.agent_online ? '' : <span style={{ color: 'var(--sev-medium-fg)' }}> (offline)</span>}
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem' }}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem', alignItems: 'flex-start' }}>
                        <SourceBadge block={b} />
                        {b.source === 'policy' && b.policy_name && (
                          <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {b.policy_name}
                          </span>
                        )}
                      </div>
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem', fontFamily: 'monospace', fontWeight: 600 }}>
                      <span
                        style={{
                          color: pkts > 0 ? 'var(--sev-critical-fg)' : 'var(--text-secondary)',
                        }}
                      >
                        {pkts.toLocaleString('vi-VN')} gói
                      </span>
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem' }}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', alignItems: 'flex-start' }}>
                        <StateBadge block={b} />
                        {b.verification?.observed_at && (
                          <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                            Xác minh: {formatTime(b.verification.observed_at)}
                          </span>
                        )}
                      </div>
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                      {formatTime(b.updated_at || b.verified_at || b.created_at)}
                    </td>
                    <td style={{ padding: '0.6rem 0.85rem', color: 'var(--primary)', fontWeight: 600, whiteSpace: 'nowrap' }}>
                      {selected === b.id ? 'Thu gọn' : 'Chi tiết'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {current && <BlockList blocks={[current]} run={run} busy={busy} role={role} incidentOpen={false} />}

      {confirmState && (
        <ConfirmDialog
          open
          title={confirmState.title}
          message={confirmState.message}
          confirmLabel={confirmState.confirmLabel}
          onClose={() => setConfirmState(null)}
          onConfirm={confirmState.onConfirm}
        />
      )}
    </div>
  );
}
