import { useState } from 'react';
import { FiRefreshCw } from 'react-icons/fi';
import { SOURCE_STATE_LABELS, STATE_COLORS, startVulnSync } from '../../api/vulnIntel';
import { formatTime } from '../access/format';

const muted = { color: 'var(--text-muted)', fontSize: '0.76rem' };
const ORDER = ['NVD', 'OSV', 'CISA_KEV', 'VENDOR'];

function progressText(p) {
  if (!p) return null;
  if (p.phase === 'osv_records' && p.total != null) return `OSV: ${p.done}/${p.total} bản ghi (dùng lại cache ${p.reused ?? 0})`;
  return `Bước: ${p.phase}`;
}

/** Intelligence status per source: each connector finishes on its own, so each has its own state and timestamps. */
export default function IntelligenceStatus({ intel, kevCatalog, isAdmin, onChanged }) {
  const [message, setMessage] = useState(null);
  const [busy, setBusy] = useState(false);
  if (!intel) return null;
  const sync = async () => {
    setBusy(true);
    setMessage(null);
    try {
      await startVulnSync();
      setMessage('Đã bắt đầu đồng bộ NVD / OSV / CISA KEV.');
      onChanged?.();
    } catch (e) {
      setMessage(e?.message || 'Không bắt đầu được đồng bộ');
    } finally {
      setBusy(false);
    }
  };
  const syncing = intel.state === 'SYNCING';
  return (
    <div data-testid="intel-freshness" className="card" style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
      <div style={{ display: 'flex', gap: '0.6rem', alignItems: 'center', flexWrap: 'wrap' }}>
        <strong style={{ color: 'var(--text-primary)' }}>CVE intelligence</strong>
        <span data-testid="intel-overall" style={{ color: STATE_COLORS[intel.state], fontWeight: 700, fontSize: '0.82rem' }}>
          {SOURCE_STATE_LABELS[intel.state] || intel.state}</span>
        <span style={muted}>
          Thành công gần nhất: {intel.last_success_at ? formatTime(intel.last_success_at) : 'chưa có'} · Lần thử gần nhất: {intel.last_attempt_at ? formatTime(intel.last_attempt_at) : 'chưa có'}
        </span>
        {isAdmin && (
          <button type="button" data-testid="intel-sync" className="btn btn-ghost btn-sm" disabled={busy || syncing} onClick={sync}
                  title={syncing ? 'Đang có lượt đồng bộ chạy' : ''}><FiRefreshCw size={12} /> Đồng bộ Intelligence</button>
        )}
      </div>
      <div style={{ display: 'flex', gap: '0.8rem', flexWrap: 'wrap' }}>
        {ORDER.filter((k) => intel.sources?.[k]).map((k) => {
          const src = intel.sources[k];
          return (
            <div key={k} data-testid={`intel-source-${k}`} style={{ minWidth: 200, flex: '1 1 200px', fontSize: '0.78rem', color: 'var(--text-body, var(--text-secondary))' }}>
              <div style={muted}>{src.label}</div>
              <div style={{ color: STATE_COLORS[src.state], fontWeight: 700 }}>{SOURCE_STATE_LABELS[src.state] || src.state}</div>
              <div style={muted}>
                {src.last_success_at ? `Thành công ${formatTime(src.last_success_at)}` : 'Chưa có lần thành công'}
                {src.cache_records ? ` · cache ${src.cache_records} bản ghi` : ''}
              </div>
              {src.progress && <div style={{ fontSize: '0.74rem', color: 'var(--sev-info-fg)' }}>{progressText(src.progress)}</div>}
              {src.error && <div style={{ fontSize: '0.72rem', color: 'var(--sev-critical-fg)' }}>{src.error}</div>}
            </div>
          );
        })}
      </div>
      {intel.last_run?.errors?.length > 0 && intel.last_run.status !== 'SUCCESS' && (
        <div style={{ ...muted, color: 'var(--sev-medium-fg)' }}>Lượt gần nhất ({intel.last_run.status}{intel.last_run.error_code ? `, ${intel.last_run.error_code}` : ''}): {intel.last_run.errors.slice(0, 2).join('; ')}</div>
      )}
      {kevCatalog?.version && <div style={muted}>CISA KEV {kevCatalog.version} ({kevCatalog.entries} CVE trong cache)</div>}
      {message && <div style={{ fontSize: '0.78rem', color: 'var(--sev-info-fg)' }}>{message}</div>}
    </div>
  );
}
