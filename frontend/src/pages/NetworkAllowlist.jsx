// src/pages/NetworkAllowlist.jsx
import React, { useMemo, useState, useSyncExternalStore } from 'react';
import useNetworkAllowlist from '../hooks/useNetworkAllowlist';
import { useAgents } from '../hooks/useAgents';
import { useGroups } from '../hooks/useGroups';
import { getNetworkAllowlistHits, testNetworkAllowlistMatch } from '../api/networkAllowlist';
import { readUser, subscribeSession } from '../api/operatorSession';
import Button from '../components/ui/Button';
import Modal from '../components/ui/Modal';
import Dropdown from '../components/ui/Dropdown';
import { FiPlus, FiRotateCw, FiTrash2, FiClock, FiSearch, FiShield } from 'react-icons/fi';

const inputStyle = {
  width: '100%', padding: '0.5rem', borderRadius: 'var(--radius-sm)',
  border: '1px solid var(--border)', background: 'var(--bg-secondary)', color: 'var(--text-primary)',
};
const labelStyle = { fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '0.25rem' };

function daysUntil(iso) {
  if (!iso) return null;
  return Math.ceil((new Date(iso).getTime() - Date.now()) / 86400000);
}

function scopeLabel(entry, agents, groups) {
  if (entry.scope_type === 'all') return 'Tất cả máy';
  if (entry.scope_type === 'group') return `Nhóm: ${groups.find((g) => g.id === entry.scope_id)?.name || entry.scope_id}`;
  const agent = agents.find((a) => a.id === entry.scope_id);
  return `Máy: ${agent ? (agent.hostname || agent.name) : entry.scope_id}`;
}

export default function NetworkAllowlist({ embedded = false }) {
  const { entries, rules, loading, refresh, createEntry, updateEntry, removeEntry } = useNetworkAllowlist();
  const { agents } = useAgents();
  const { groups } = useGroups();
  const user = useSyncExternalStore(subscribeSession, readUser);
  const isAdmin = user?.role === 'admin';

  const [formOpen, setFormOpen] = useState(false);
  const [testOpen, setTestOpen] = useState(false);
  const [historyEntry, setHistoryEntry] = useState(null);
  const [historyHits, setHistoryHits] = useState([]);
  const [formError, setFormError] = useState('');
  const [pendingConfirm, setPendingConfirm] = useState(null); // { message, onConfirm }

  const [cidr, setCidr] = useState('');
  const [selectedRules, setSelectedRules] = useState([]);
  const [scopeType, setScopeType] = useState('all');
  const [scopeId, setScopeId] = useState('');
  const [reason, setReason] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [noExpiry, setNoExpiry] = useState(false);

  const [testAgentId, setTestAgentId] = useState('');
  const [testRuleId, setTestRuleId] = useState('');
  const [testSrcIp, setTestSrcIp] = useState('');
  const [testResult, setTestResult] = useState(null);

  const expiringSoon = useMemo(
    () => entries.filter((e) => e.enabled && e.expires_at && daysUntil(e.expires_at) <= 7 && daysUntil(e.expires_at) >= 0),
    [entries]
  );

  const resetForm = () => {
    setCidr(''); setSelectedRules([]); setScopeType('all'); setScopeId('');
    setReason(''); setExpiresAt(''); setNoExpiry(false); setFormError('');
  };

  const toggleRule = (ruleId) => {
    setSelectedRules((prev) => (prev.includes(ruleId) ? prev.filter((r) => r !== ruleId) : [...prev, ruleId]));
  };

  const buildPayload = (confirmFlags = {}) => ({
    cidr: cidr.trim(),
    rule_ids: selectedRules,
    scope_type: scopeType,
    scope_id: scopeType === 'all' ? null : scopeId,
    reason: reason.trim(),
    expires_at: noExpiry ? null : (expiresAt ? new Date(expiresAt).toISOString() : undefined),
    confirm_permanent: noExpiry,
    ...confirmFlags,
  });

  const submitCreate = async (confirmFlags = {}) => {
    setFormError('');
    try {
      await createEntry(buildPayload(confirmFlags));
      setFormOpen(false);
      resetForm();
    } catch (err) {
      const message = err?.message || 'Không tạo được mục allowlist.';
      // Server trả 422 cho dải rộng/vĩnh viễn chưa xác nhận: hỏi lại người dùng một lần.
      if (err?.status === 422 && /rộng hơn/i.test(message) && !confirmFlags.confirm_wide_range) {
        setPendingConfirm({
          message: 'Dải mạng rộng hơn /16. Rất nhiều IP sẽ được bỏ qua luật đã chọn. Tiếp tục?',
          onConfirm: () => submitCreate({ ...confirmFlags, confirm_wide_range: true }),
        });
        return;
      }
      setFormError(message);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    if (selectedRules.length === 0) {
      setFormError('Phải chọn ít nhất một luật để bỏ qua.');
      return;
    }
    if (reason.trim().length < 10) {
      setFormError('Lý do phải có ít nhất 10 ký tự.');
      return;
    }
    submitCreate();
  };

  const handleToggleEnabled = async (entry) => {
    try {
      await updateEntry(entry.id, { enabled: !entry.enabled });
    } catch (err) {
      window.alert(err?.message || 'Không cập nhật được.');
    }
  };

  const handleDelete = async (entry) => {
    if (!window.confirm(`Xóa allowlist cho ${entry.cidr}?`)) return;
    try {
      await removeEntry(entry.id);
    } catch (err) {
      window.alert(err?.message || 'Không xóa được.');
    }
  };

  const openHistory = async (entry) => {
    setHistoryEntry(entry);
    try {
      setHistoryHits(await getNetworkAllowlistHits(entry.id));
    } catch {
      setHistoryHits([]);
    }
  };

  const runTest = async (e) => {
    e.preventDefault();
    try {
      const result = await testNetworkAllowlistMatch({
        agent_id: testAgentId || undefined, rule_id: testRuleId, src_ip: testSrcIp,
      });
      setTestResult(result);
    } catch (err) {
      setTestResult({ matched: false, message: err?.message || 'Lỗi kiểm tra.' });
    }
  };

  const ruleLabel = (ruleId) => rules.find((r) => r.rule_id === ruleId)?.label || ruleId;

  if (loading) {
    return <div className="card skeleton" style={{ height: 300 }} />;
  }

  return (
    <div>
      {!embedded && (
        <div className="page-header">
          <div>
            <h1 className="page-title">IP được phép</h1>
            <p className="page-subtitle">
              Bỏ qua một số luật rủi ro cho các nguồn mạng hợp lệ (máy quét nội bộ, máy test...)
            </p>
          </div>
        </div>
      )}

      {expiringSoon.length > 0 && (
        <div className="card" style={{
          padding: '0.75rem 1rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem',
          background: 'var(--warning-bg, rgba(234,179,8,0.08))', border: '1px solid var(--warning, #eab308)',
        }}>
          <FiClock size={16} />
          <span>⚠ {expiringSoon.length} mục sẽ hết hạn trong 7 ngày tới</span>
        </div>
      )}

      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginBottom: '1rem' }}>
        <Button variant="outline" size="sm" iconLeft={<FiRotateCw size={14} />} onClick={refresh}>Làm mới</Button>
        <Button variant="outline" size="sm" iconLeft={<FiSearch size={14} />} onClick={() => { setTestResult(null); setTestOpen(true); }}>
          Kiểm tra thử
        </Button>
        <Button
          variant="primary" size="sm" iconLeft={<FiPlus size={14} />}
          disabled={!isAdmin}
          title={!isAdmin ? 'Chỉ Admin được sửa' : undefined}
          onClick={() => { resetForm(); setFormOpen(true); }}
        >
          Thêm IP được phép
        </Button>
      </div>

      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.875rem' }}>
            <thead>
              <tr style={{ background: 'var(--bg-secondary)', borderBottom: '1px solid var(--border)', color: 'var(--text-secondary)' }}>
                <th style={{ padding: '0.85rem 1.25rem' }}>IP / dải mạng</th>
                <th style={{ padding: '0.85rem 1.25rem' }}>Bỏ qua luật</th>
                <th style={{ padding: '0.85rem 1.25rem' }}>Phạm vi</th>
                <th style={{ padding: '0.85rem 1.25rem' }}>Lý do</th>
                <th style={{ padding: '0.85rem 1.25rem' }}>Hết hạn</th>
                <th style={{ padding: '0.85rem 1.25rem' }}>Bật</th>
                <th style={{ padding: '0.85rem 1.25rem', textAlign: 'right' }}>Hành động</th>
              </tr>
            </thead>
            <tbody>
              {entries.length === 0 ? (
                <tr><td colSpan={7} style={{ padding: '2.5rem', textAlign: 'center', color: 'var(--text-tertiary)' }}>
                  Chưa có mục allowlist nào
                </td></tr>
              ) : entries.map((entry) => {
                const expired = entry.expires_at && daysUntil(entry.expires_at) < 0;
                return (
                  <tr key={entry.id} style={{ borderBottom: '1px solid var(--border)', opacity: expired ? 0.55 : 1 }}>
                    <td style={{ padding: '0.85rem 1.25rem', fontFamily: 'monospace' }}>{entry.cidr}</td>
                    <td style={{ padding: '0.85rem 1.25rem' }}>{entry.rule_ids.map(ruleLabel).join(', ')}</td>
                    <td style={{ padding: '0.85rem 1.25rem' }}>{scopeLabel(entry, agents, groups)}</td>
                    <td style={{ padding: '0.85rem 1.25rem', color: 'var(--text-secondary)' }}>
                      {entry.reason}
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)', marginTop: '0.2rem' }}>
                        Đã bỏ qua {entry.hit_count} lần
                        {entry.last_hit_at ? ` · gần nhất ${new Date(entry.last_hit_at).toLocaleString('vi-VN')}` : ''}
                      </div>
                    </td>
                    <td style={{ padding: '0.85rem 1.25rem' }}>
                      {expired ? <span style={{ color: 'var(--text-tertiary)' }}>Hết hạn</span>
                        : entry.expires_at ? new Date(entry.expires_at).toLocaleDateString('vi-VN') : 'Vĩnh viễn'}
                    </td>
                    <td style={{ padding: '0.85rem 1.25rem' }}>
                      <input
                        type="checkbox" checked={entry.enabled} disabled={!isAdmin}
                        onChange={() => handleToggleEnabled(entry)}
                        title={!isAdmin ? 'Chỉ Admin được sửa' : undefined}
                      />
                    </td>
                    <td style={{ padding: '0.85rem 1.25rem', textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <Button variant="ghost" size="sm" onClick={() => openHistory(entry)}>Lịch sử</Button>
                      {isAdmin && (
                        <Button variant="ghost" size="sm" iconLeft={<FiTrash2 size={14} />} onClick={() => handleDelete(entry)}>
                          Xóa
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Thêm IP được phép */}
      <Modal isOpen={formOpen} onClose={() => setFormOpen(false)} title="Thêm IP được phép">
        <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div>
            <label style={labelStyle}>IP hoặc dải mạng *</label>
            <input style={inputStyle} value={cidr} onChange={(e) => setCidr(e.target.value)}
                   placeholder="ví dụ 10.10.10.50 hoặc 10.10.20.0/24" required />
          </div>
          <div>
            <label style={labelStyle}>Bỏ qua những luật *</label>
            <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
              {rules.map((r) => (
                <label key={r.rule_id} style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.85rem' }}>
                  <input type="checkbox" checked={selectedRules.includes(r.rule_id)} onChange={() => toggleRule(r.rule_id)} />
                  {r.label}
                </label>
              ))}
            </div>
          </div>
          <div>
            <label style={labelStyle}>Áp cho máy *</label>
            <div style={{ display: 'flex', gap: '1rem', marginBottom: '0.5rem' }}>
              {['all', 'group', 'agent'].map((t) => (
                <label key={t} style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.85rem' }}>
                  <input type="radio" name="scope_type" checked={scopeType === t} onChange={() => { setScopeType(t); setScopeId(''); }} />
                  {t === 'all' ? 'Tất cả máy' : t === 'group' ? 'Một nhóm' : 'Một máy'}
                </label>
              ))}
            </div>
            {scopeType === 'group' && (
              <Dropdown
                options={groups.map((g) => ({ value: g.id, label: g.name }))}
                value={scopeId} onChange={setScopeId}
              />
            )}
            {scopeType === 'agent' && (
              <Dropdown
                options={agents.map((a) => ({ value: a.id, label: a.hostname || a.name || a.id }))}
                value={scopeId} onChange={setScopeId}
              />
            )}
          </div>
          <div>
            <label style={labelStyle}>Lý do *</label>
            <textarea style={inputStyle} rows={2} value={reason} onChange={(e) => setReason(e.target.value)}
                      placeholder="Vì sao nguồn này được bỏ qua? (ít nhất 10 ký tự)" required />
          </div>
          <div style={{ display: 'flex', gap: '1rem', alignItems: 'flex-end' }}>
            <div style={{ flex: 1 }}>
              <label style={labelStyle}>Hết hạn</label>
              <input type="date" style={inputStyle} value={expiresAt} disabled={noExpiry}
                     onChange={(e) => setExpiresAt(e.target.value)} />
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.85rem', paddingBottom: '0.5rem' }}>
              <input type="checkbox" checked={noExpiry} onChange={(e) => setNoExpiry(e.target.checked)} />
              Không hết hạn (chỉ dùng cho máy hạ tầng cố định)
            </label>
          </div>
          <div style={{ fontSize: '0.8rem', color: 'var(--text-tertiary)' }}>
            ℹ IP này vẫn bị báo nếu có hành vi khác ngoài các luật đã chọn, hoặc nếu nằm trong danh sách mối đe dọa.
          </div>
          {formError && <div style={{ color: 'var(--danger, #ef4444)', fontSize: '0.85rem' }}>{formError}</div>}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
            <Button variant="ghost" onClick={() => setFormOpen(false)}>Hủy</Button>
            <Button variant="primary" type="submit" iconLeft={<FiShield size={14} />}>Lưu</Button>
          </div>
        </form>
      </Modal>

      {/* Xác nhận dải rộng/public/vĩnh viễn */}
      <Modal isOpen={!!pendingConfirm} onClose={() => setPendingConfirm(null)} title="Xác nhận" maxWidth={420}>
        <p>{pendingConfirm?.message}</p>
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '1rem' }}>
          <Button variant="ghost" onClick={() => setPendingConfirm(null)}>Hủy</Button>
          <Button variant="primary" onClick={() => { const fn = pendingConfirm?.onConfirm; setPendingConfirm(null); fn?.(); }}>
            Tiếp tục
          </Button>
        </div>
      </Modal>

      {/* Lịch sử bỏ qua */}
      <Modal isOpen={!!historyEntry} onClose={() => setHistoryEntry(null)} title={`Lịch sử bỏ qua – ${historyEntry?.cidr || ''}`}>
        {historyHits.length === 0 ? (
          <p style={{ color: 'var(--text-tertiary)' }}>Chưa có lần nào bị bỏ qua.</p>
        ) : (
          <table style={{ width: '100%', fontSize: '0.85rem' }}>
            <thead><tr><th style={{ textAlign: 'left' }}>Lúc</th><th style={{ textAlign: 'left' }}>Máy</th><th style={{ textAlign: 'left' }}>Luật</th><th style={{ textAlign: 'left' }}>IP</th></tr></thead>
            <tbody>
              {historyHits.map((hit) => (
                <tr key={hit.id}>
                  <td>{new Date(hit.created_at).toLocaleString('vi-VN')}</td>
                  <td>{hit.agent_id || '-'}</td>
                  <td>{ruleLabel(hit.rule_id)}</td>
                  <td>{hit.src_ip}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Modal>

      {/* Kiểm tra thử */}
      <Modal isOpen={testOpen} onClose={() => setTestOpen(false)} title="Kiểm tra thử allowlist">
        <form onSubmit={runTest} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div>
            <label style={labelStyle}>IP nguồn</label>
            <input style={inputStyle} value={testSrcIp} onChange={(e) => setTestSrcIp(e.target.value)} required />
          </div>
          <div>
            <label style={labelStyle}>Luật</label>
            <Dropdown options={rules.map((r) => ({ value: r.rule_id, label: r.label }))} value={testRuleId} onChange={setTestRuleId} />
          </div>
          <div>
            <label style={labelStyle}>Máy (tùy chọn)</label>
            <Dropdown
              options={[{ value: '', label: 'Không chọn' }, ...agents.map((a) => ({ value: a.id, label: a.hostname || a.name || a.id }))]}
              value={testAgentId} onChange={setTestAgentId}
            />
          </div>
          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <Button variant="primary" type="submit">Kiểm tra</Button>
          </div>
          {testResult && (
            <div style={{ color: testResult.matched ? 'var(--success, #22c55e)' : 'var(--text-secondary)' }}>
              {testResult.matched ? '✅ ' : '❌ '}{testResult.message}
            </div>
          )}
        </form>
      </Modal>
    </div>
  );
}
