import { useEffect, useState } from 'react';
import { FiRefreshCw } from 'react-icons/fi';
import { listSyncRuns, saveVulnSettings, startVulnSync } from '../../api/vulnIntel';
import { formatTime } from '../access/format';

const muted = { color: 'var(--text-muted)', fontSize: '0.78rem' };
const STATUS_COLORS = { SUCCESS: 'var(--sev-success-fg)', PARTIAL: 'var(--sev-medium-fg)', FAILED: 'var(--sev-critical-fg)', RUNNING: 'var(--sev-info-fg)' };
const STATUS_LABELS = { SUCCESS: 'Thành công', PARTIAL: 'Một phần (dùng cache)', FAILED: 'Thất bại', RUNNING: 'Đang chạy' };
const TRIGGER_LABELS = { schedule: 'Theo lịch', manual: 'Thủ công', inventory: 'Inventory mới (chỉ cache)' };
const input = { background: 'var(--bg-input)', color: 'var(--text-primary)', border: '1px solid var(--border-strong)', borderRadius: 6, padding: '0.3rem', width: 70 };

export default function SyncPanel({ settings, isAdmin, onChanged }) {
  const [runs, setRuns] = useState([]);
  const [form, setForm] = useState(settings);
  const [message, setMessage] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = () => listSyncRuns(15).then((r) => setRuns(r?.items || [])).catch(() => {});
  useEffect(() => { load(); }, []);
  useEffect(() => {
    if (!runs.some((r) => r.status === 'RUNNING')) return undefined;
    const timer = setInterval(() => { load(); onChanged?.(); }, 5000);
    return () => clearInterval(timer);
  }, [runs]); // eslint-disable-line react-hooks/exhaustive-deps

  const sync = async () => {
    setBusy(true);
    setMessage(null);
    try {
      await startVulnSync();
      setMessage('Đã bắt đầu đồng bộ NVD / OSV / CISA KEV.');
      load();
    } catch (e) {
      setMessage(e?.message || 'Không bắt đầu được đồng bộ');
    } finally {
      setBusy(false);
    }
  };
  const save = async () => {
    setBusy(true);
    setMessage(null);
    try {
      await saveVulnSettings({ ...form, interval_hours: Number(form.interval_hours), retention_days: Number(form.retention_days),
                               nvd_window_days: Number(form.nvd_window_days) });
      setMessage('Đã lưu lịch giám sát.');
      onChanged?.();
    } catch (e) {
      setMessage(e?.message || 'Không lưu được');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div data-testid="sync-panel" className="card" style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
      <strong style={{ color: 'var(--text-primary)' }}>Giám sát định kỳ & lịch sử đồng bộ</strong>
      <div style={{ display: 'flex', gap: '0.9rem', alignItems: 'center', flexWrap: 'wrap', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
        <label><input data-testid="sync-enabled" type="checkbox" disabled={!isAdmin} checked={!!form.enabled}
                      onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /> Bật giám sát định kỳ</label>
        <label>Mỗi <input style={input} type="number" min={1} max={168} disabled={!isAdmin} value={form.interval_hours}
                          onChange={(e) => setForm({ ...form, interval_hours: e.target.value })} /> giờ</label>
        <label>Lưu <input style={input} type="number" min={7} max={730} disabled={!isAdmin} value={form.retention_days}
                          onChange={(e) => setForm({ ...form, retention_days: e.target.value })} /> ngày</label>
        <label>Cửa sổ NVD lần đầu <input style={input} type="number" min={1} max={30} disabled={!isAdmin} value={form.nvd_window_days}
                                         onChange={(e) => setForm({ ...form, nvd_window_days: e.target.value })} /> ngày</label>
        {isAdmin ? (
          <>
            <button className="btn btn-ghost btn-sm" type="button" disabled={busy} onClick={save}>Lưu lịch</button>
            <button data-testid="sync-now" className="btn btn-ghost btn-sm" type="button" disabled={busy || runs.some((r) => r.status === 'RUNNING' && r.trigger !== 'inventory')}
                    onClick={sync}><FiRefreshCw size={12} /> Đồng bộ ngay</button>
          </>
        ) : <span style={muted}>Chỉ SOC Admin đổi lịch hoặc đồng bộ.</span>}
      </div>
      {message && <div style={{ fontSize: '0.78rem', color: 'var(--sev-info-fg)' }}>{message}</div>}
      <table className="data-table" style={{ width: '100%', fontSize: '0.78rem', borderCollapse: 'collapse' }}>
        <thead>
          <tr style={{ textAlign: 'left', color: 'var(--text-muted)' }}>
            {['Bắt đầu', 'Kích hoạt', 'Trạng thái', 'Nguồn', 'Finding mới / cảnh báo', 'Đổi trạng thái', 'Lỗi'].map((h) => <th key={h} style={{ padding: '0.35rem' }}>{h}</th>)}
          </tr>
        </thead>
        <tbody data-testid="sync-history">
          {runs.length === 0 && <tr><td colSpan={7} style={{ padding: '0.4rem', ...muted }}>Chưa có lượt đồng bộ nào.</td></tr>}
          {runs.map((r) => (
            <tr key={r.id} style={{ borderTop: '1px solid var(--border-subtle)', color: 'var(--text-body, var(--text-primary))' }}>
              <td style={{ padding: '0.35rem' }}>{formatTime(r.started_at)}</td>
              <td>{TRIGGER_LABELS[r.trigger] || r.trigger}</td>
              <td style={{ color: STATUS_COLORS[r.status] }}>{STATUS_LABELS[r.status] || r.status}</td>
              <td>{Object.entries(r.source_status || {}).map(([k, v]) => `${k}: ${v?.status}`).join(' · ') || '—'}</td>
              <td>{r.stats?.new ?? '—'} / {r.stats?.new_alerts ?? '—'}{r.stats?.baseline ? ` (baseline ${r.stats.baseline})` : ''}</td>
              <td>{r.stats?.updated ?? '—'}{r.stats?.resolved ? `, đã xử lý ${r.stats.resolved}` : ''}</td>
              <td style={{ color: 'var(--sev-medium-fg)' }}>{(r.errors || []).slice(0, 2).join('; ') || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
