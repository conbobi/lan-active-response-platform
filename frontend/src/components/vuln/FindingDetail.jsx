import { useEffect, useState } from 'react';
import { FiExternalLink } from 'react-icons/fi';
import { getVulnFinding, CLASS_LABELS, CLASS_COLORS, PATCH_LABELS, EXPOSURE_LABELS, STEP_LABELS, HISTORY_LABELS } from '../../api/vulnIntel';
import { formatTime } from '../access/format';

const muted = { color: 'var(--text-muted)', fontSize: '0.78rem' };

export function ClassBadge({ value }) {
  const color = CLASS_COLORS[value] || 'var(--sev-neutral-fg)';
  return (
    <span data-testid="class-badge" style={{ color, border: `1px solid ${color}`, background: 'var(--bg-subtle)', borderRadius: 999,
                                             padding: '0.05rem 0.5rem', fontSize: '0.72rem', fontWeight: 600, whiteSpace: 'nowrap' }}>
      {CLASS_LABELS[value] || value}
    </span>
  );
}

export function KevBadge({ kev, date }) {
  if (!kev) return <span style={muted}>Không</span>;
  return (
    <span title="CISA KEV: đã bị khai thác ngoài thực tế ở nơi khác — không có nghĩa là máy này đã bị khai thác"
          style={{ color: 'var(--sev-critical-fg)', fontWeight: 700, fontSize: '0.74rem' }}>KEV{date ? ` · ${date}` : ''}</span>
  );
}

// Links are rendered only for https URLs the backend built from fixed templates (NVD, Debian tracker, CISA, Ubuntu).
const safeUrl = (url) => (typeof url === 'string' && /^https:\/\/(nvd\.nist\.gov|security-tracker\.debian\.org|www\.cisa\.gov|ubuntu\.com)\//.test(url) ? url : null);

export default function FindingDetail({ findingId }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    let alive = true;
    getVulnFinding(findingId).then((d) => alive && setData(d)).catch((e) => alive && setError(e?.message || 'Không tải được finding'));
    return () => { alive = false; };
  }, [findingId]);
  if (error) return <div style={{ color: 'var(--sev-critical-fg)' }}>{error}</div>;
  if (!data || data.id !== findingId) return <div style={muted}>Đang tải…</div>;
  return (
    <div data-testid="finding-detail" style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
      <div style={{ display: 'flex', gap: '0.6rem', alignItems: 'center', flexWrap: 'wrap' }}>
        <strong style={{ fontFamily: 'monospace', color: 'var(--text-primary)' }}>{data.cve_id}</strong>
        <ClassBadge value={data.classification} />
        <KevBadge kev={data.kev} date={data.kev_date_added} />
        <span style={muted}>{data.source_package} {data.installed_version} · {PATCH_LABELS[data.patch_status]}
          {data.fixed_version ? ` (${data.fixed_version})` : ''} · {EXPOSURE_LABELS[data.exposure]}</span>
      </div>
      {data.summary && (
        <div style={{ fontSize: '0.8rem', color: 'var(--text-body, var(--text-secondary))' }}>
          <span style={muted}>Mô tả từ nguồn (dữ liệu bên ngoài, chưa kiểm chứng): </span>{data.summary}
        </div>
      )}
      <div style={{ display: 'flex', gap: '1.5rem', flexWrap: 'wrap', ...muted }}>
        <span>CVSS: {data.cvss_score != null ? `${data.cvss_score} ${data.severity || ''}` : 'chưa có (NVD)'}</span>
        {data.cvss_vector && <span style={{ fontFamily: 'monospace' }}>{data.cvss_vector}</span>}
        <span>Mức khẩn cấp distro: {data.distro_urgency || '—'}</span>
        <span>Công bố: {formatTime(data.cve_published_at)}</span>
        <span>Cập nhật: {formatTime(data.cve_modified_at)}</span>
        <span>Dữ liệu lấy lúc: {formatTime(data.intel_fetched_at)}</span>
      </div>
      <div>
        <div style={{ ...muted, fontWeight: 700, marginBottom: '0.3rem' }}>Bằng chứng đối chiếu (phương pháp: {data.method})</div>
        <ol data-testid="finding-evidence" style={{ margin: 0, paddingLeft: '1.1rem', display: 'flex', flexDirection: 'column', gap: '0.3rem' }}>
          {data.evidence.map((step, i) => (
            <li key={`${step.step}-${i}`} style={{ fontSize: '0.78rem', color: 'var(--text-body, var(--text-secondary))' }}>
              <strong>{STEP_LABELS[step.step] || step.step}</strong>{' '}
              <code style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>{step.result}</code>{' '}
              <span style={muted}>[{step.source}]</span> — {step.detail}
            </li>
          ))}
        </ol>
      </div>
      <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
        {data.sources.map((s) => {
          const url = safeUrl(s.url);
          return (
            <span key={`${s.source}-${s.id}`} style={{ fontSize: '0.76rem' }}>
              {url ? <a href={url} target="_blank" rel="noopener noreferrer" style={{ color: 'var(--primary)' }}>
                {s.source} {s.id} <FiExternalLink size={11} /></a> : `${s.source} ${s.id}`}
            </span>
          );
        })}
      </div>
      <div>
        <div style={{ ...muted, fontWeight: 700, marginBottom: '0.3rem' }}>Lịch sử trạng thái</div>
        {data.history.length === 0 && <div style={muted}>Chưa có thay đổi.</div>}
        {data.history.map((h, i) => (
          <div key={i} style={{ fontSize: '0.76rem', color: 'var(--text-body, var(--text-secondary))' }}>
            {formatTime(h.created_at)} · <strong>{HISTORY_LABELS[h.change] || h.change}</strong>
            {h.old_value || h.new_value ? `: ${h.old_value ?? '—'} → ${h.new_value ?? '—'}` : ''}
            {h.detail ? ` — ${h.detail}` : ''}
          </div>
        ))}
      </div>
    </div>
  );
}
