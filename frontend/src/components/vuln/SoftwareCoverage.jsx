import { useEffect, useMemo, useState } from 'react';
import { FiAlertTriangle, FiBox, FiExternalLink, FiEye } from 'react-icons/fi';
import {
  CLASS_COLORS, CLASS_LABELS, COMPONENT_STATUS_LABELS, INDICATOR_LABELS, VERIFICATION_LABELS,
  getAgentSoftware, getSoftwareComponent,
} from '../../api/vulnIntel';

const muted = { color: 'var(--text-muted)', fontSize: '0.78rem' };
const cell = { padding: '0.4rem', verticalAlign: 'top' };
const SEVERITY_COLORS = { CRITICAL: 'var(--sev-critical-fg)', HIGH: 'var(--sev-high-fg)', MEDIUM: 'var(--sev-medium-fg)', LOW: 'var(--sev-neutral-fg)' };
const FILTERS = [
  ['all', 'Tất cả'], ['vulnerable', 'Bị ảnh hưởng'], ['possible', 'Có thể ảnh hưởng'], ['not_affected', 'Không ảnh hưởng'],
  ['unassessed', 'Chưa đánh giá'], ['unmanaged', 'Phần mềm ngoài dpkg'],
];

function safeUrl(url) {
  return typeof url === 'string' && url.startsWith('https://') ? url : null;
}

function matches(row, filter) {
  const f = row.findings || {};
  if (filter === 'vulnerable') return (f.CONFIRMED_AFFECTED || 0) + (f.LIKELY_AFFECTED || 0) > 0;
  if (filter === 'possible') return (f.POSSIBLY_AFFECTED || 0) > 0;
  if (filter === 'not_affected') return (f.NOT_AFFECTED || 0) > 0;
  if (filter === 'unassessed') return !String(row.status || '').startsWith('ASSESSED');
  if (filter === 'unmanaged') return !row.managed;
  return true;
}

function Findings({ counts }) {
  const entries = Object.entries(counts || {});
  if (!entries.length) return <span style={muted}>0</span>;
  return entries.map(([k, v]) => (
    <span key={k} style={{ color: CLASS_COLORS[k], marginRight: 6 }}>{CLASS_LABELS[k] || k}: {v}</span>
  ));
}

function Evidence({ componentId, onClose }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    getSoftwareComponent(componentId).then(setData).catch((e) => setError(e?.message || 'Không tải được bằng chứng'));
  }, [componentId]);
  if (error) return <div style={{ color: 'var(--sev-critical-fg)' }}>{error}</div>;
  if (!data) return <div style={muted}>Đang tải bằng chứng…</div>;
  const facts = data.facts || {};
  const build = facts.build;
  const si = facts.source_indicators;
  return (
    <div data-testid="component-evidence" className="card" style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', fontSize: '0.8rem', color: 'var(--text-body, var(--text-secondary))' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between' }}>
        <strong>{data.product || 'Chưa nhận diện'} {data.version || ''} — <code>{data.exe_path}</code></strong>
        <button type="button" className="btn btn-ghost btn-sm" onClick={onClose}>Đóng</button>
      </div>
      <div style={muted}>Evidence ID <code>{data.id}</code> · SHA-256 <code>{data.sha256 || '—'}</code> · định danh: {data.identity_source || 'không có'}
        {data.package ? ` · package ${data.package}` : ' · không thuộc dpkg'}{data.user ? ` · user ${data.user}` : ''}</div>
      {(facts.evidence || []).length > 0 && (
        <div><div style={{ ...muted, fontWeight: 700 }}>Bằng chứng phiên bản</div>
          {facts.evidence.map((e, i) => <div key={i}><code>{e.path}:{e.line}</code> {e.text}</div>)}</div>
      )}
      {build && (
        <div><div style={{ ...muted, fontWeight: 700 }}>Build / module</div>
          <div>Build option: {(build.options || []).join(' ') || '—'} · DSO {build.dso ? 'bật' : 'tắt'}</div>
          <div>Module tĩnh (từ binary): {(build.static_modules || []).join(', ') || '—'}</div>
          <div>Chỉ thị module trong cấu hình: {(build.config_directives || []).length}</div></div>
      )}
      {si && (si.macros || []).length > 0 && (
        <div data-testid="source-indicators"><div style={{ ...muted, fontWeight: 700 }}>
          Dấu hiệu mã nguồn/binary — {INDICATOR_LABELS[data.assessment?.indicator] || data.assessment?.indicator}</div>
          {si.macros.map((m, i) => <div key={`m${i}`}><code>{m.path}:{m.line}</code> {m.text}</div>)}
          {(si.uses || []).map((u, i) => <div key={`u${i}`}>Dùng tại <code>{u.path}:{u.line}</code> {u.text} {u.guard ? `(${u.guard})` : ''}</div>)}
          {(si.objects || []).map((o, i) => <div key={`o${i}`}>Object <code>{o.path}</code> import {(o.imports || []).join(', ') || '—'}</div>)}
          <div style={muted}>Chỉ là bằng chứng tĩnh: không kích hoạt thử, không phải bằng chứng đã bị khai thác.</div></div>
      )}
      {data.kind === 'jar' && (facts.maven || []).length > 0 && (
        <div>Maven: {facts.maven.map((m) => `${m.groupId}:${m.artifactId}:${m.version}`).join(', ')} (từ <code>{facts.maven[0].source}</code>)</div>
      )}
      {data.findings.length > 0 && (
        <div><div style={{ ...muted, fontWeight: 700 }}>Findings và advisory</div>
          {data.findings.map((f) => (
            <div key={f.id} data-testid="component-finding" style={{ marginTop: 4 }}>
              <code>{f.cve_id}</code> <span style={{ color: CLASS_COLORS[f.classification] }}>{CLASS_LABELS[f.classification]}</span>
              {' · '}{VERIFICATION_LABELS[f.verification] || f.verification}{f.kev ? ' · CISA KEV' : ''}
              {(f.sources || []).map((s) => safeUrl(s.url) && (
                <a key={s.url} href={safeUrl(s.url)} target="_blank" rel="noreferrer noopener" style={{ marginLeft: 6, color: 'var(--primary)' }}>
                  <FiExternalLink size={11} /> {s.source} {s.id}</a>
              ))}
              {(f.preconditions || []).map((p, i) => <div key={i} style={{ ...muted, marginLeft: 12 }}>{p.name}: {p.state} — {p.detail}</div>)}
            </div>
          ))}</div>
      )}
    </div>
  );
}

/** Software Inventory Coverage of one Agent: services → executables → package / unmanaged identity → CVE status. */
export default function SoftwareCoverage({ agentId, version }) {
  const [data, setData] = useState(null);
  const [filter, setFilter] = useState('all');
  const [showJars, setShowJars] = useState(false);
  const [open, setOpen] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    if (!agentId) return;
    getAgentSoftware(agentId).then(setData).catch((e) => setError(e?.message || 'Không tải được kiểm kê phần mềm'));
  }, [agentId, version]);
  const rows = useMemo(() => (data?.rows || []).filter((r) => (showJars || r.kind !== 'jar') && matches(r, filter)),
    [data, filter, showJars]);
  if (error) return <div className="card" style={{ color: 'var(--sev-critical-fg)' }}>{error}</div>;
  if (!data) return null;
  const cov = data.coverage;
  return (
    <div data-testid="software-coverage" className="card" style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
      <strong style={{ color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 6 }}><FiBox /> Software Inventory Coverage</strong>
      {!data.collected && <div style={{ ...muted, color: 'var(--sev-medium-fg)' }}>Agent chưa gửi kiểm kê dịch vụ/phần mềm ngoài dpkg (cần bản Agent mới): phần mềm cài thủ công chưa được đánh giá.</div>}
      {cov && (
        <div data-testid="coverage-metrics" style={{ fontSize: '0.8rem', color: 'var(--text-body, var(--text-secondary))' }}>
          {cov.dpkg_packages} package dpkg · {cov.services} dịch vụ ({cov.services_managed} thuộc dpkg, {cov.services_unmanaged} ngoài dpkg) ·
          {' '}{cov.unmanaged_identified}/{cov.unmanaged} phần mềm ngoài dpkg nhận diện được · {cov.jars_with_coordinates}/{cov.jars} JAR có Maven coordinates ·
          {' '}<strong>{cov.assessed}/{cov.total}</strong> thành phần đã đánh giá
          {cov.assessed < cov.total && <span style={{ color: 'var(--sev-medium-fg)' }}> — {cov.total - cov.assessed} chưa đánh giá: 0 CVE ở phần này không có nghĩa là an toàn.</span>}
        </div>
      )}
      <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center' }}>
        {FILTERS.map(([value, label]) => (
          <button key={value} type="button" data-testid={`coverage-filter-${value}`} className={`filter-tab ${filter === value ? 'active' : ''}`} onClick={() => setFilter(value)}>{label}</button>
        ))}
        <label style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
          <input type="checkbox" data-testid="coverage-show-jars" checked={showJars} onChange={(e) => setShowJars(e.target.checked)} /> Hiện thư viện Java (JAR)
        </label>
      </div>
      <div style={{ overflowX: 'auto' }}>
        <table className="data-table" style={{ width: '100%', fontSize: '0.78rem', borderCollapse: 'collapse' }}>
          <thead><tr style={{ textAlign: 'left', color: 'var(--text-muted)' }}>
            {['Service', 'Port', 'Executable', 'Package', 'Version', 'CVE Status', 'Findings', 'Evidence'].map((h) => <th key={h} style={cell}>{h}</th>)}
          </tr></thead>
          <tbody data-testid="coverage-rows">
            {rows.length === 0 && <tr><td colSpan={8} style={{ ...cell, ...muted }}>Không có dòng nào khớp bộ lọc.</td></tr>}
            {rows.map((r) => (
              <tr key={r.component_id} data-testid="coverage-row" style={{ borderTop: '1px solid var(--border-subtle)', color: 'var(--text-primary)' }}>
                <td style={cell}>{r.kind === 'jar' ? 'JAR' : (r.product || r.service)}{r.indicator && r.indicator !== 'NONE' && (
                  <span title={INDICATOR_LABELS[r.indicator]} style={{ color: 'var(--sev-critical-fg)', marginLeft: 4 }}><FiAlertTriangle size={11} /></span>)}</td>
                <td style={cell}>{(r.ports || []).map((p) => p.port).filter((p, i, a) => a.indexOf(p) === i).join(', ') || '—'}</td>
                <td style={{ ...cell, fontFamily: 'monospace', fontSize: '0.72rem' }}>{r.executable}</td>
                <td style={cell}>{r.package || <span style={{ color: 'var(--sev-medium-fg)' }}>ngoài dpkg</span>}</td>
                <td style={cell}>{r.version || '—'}</td>
                <td style={cell}>{COMPONENT_STATUS_LABELS[r.status] || r.status || '—'}</td>
                <td style={cell}><Findings counts={r.findings} /></td>
                <td style={cell}>
                  <button type="button" data-testid="coverage-evidence" className="btn btn-ghost btn-sm"
                          onClick={() => setOpen(r.evidence_ids[r.evidence_ids.length - 1])}><FiEye size={11} /> Xem bằng chứng</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {open && <Evidence key={open} componentId={open} onClose={() => setOpen(null)} />}
      {(data.weaknesses || []).length > 0 && (
        <div data-testid="weaknesses">
          <div style={{ ...muted, fontWeight: 700 }}>Điểm yếu cấu hình / dấu hiệu đáng ngờ (không phải CVE, không phải bằng chứng đã bị khai thác)</div>
          {data.weaknesses.map((w) => (
            <div key={w.id} data-testid="weakness" style={{ fontSize: '0.8rem', color: 'var(--text-body, var(--text-secondary))', marginTop: 4 }}>
              <span style={{ color: SEVERITY_COLORS[w.severity] }}>{w.severity}</span> · {w.title}
              {w.status !== 'OBSERVED' && <> · <strong>{INDICATOR_LABELS[w.status] || w.status}</strong></>}
              {(w.references || []).map((ref) => safeUrl(ref.url) && (
                <a key={ref.url} href={safeUrl(ref.url)} target="_blank" rel="noreferrer noopener" style={{ marginLeft: 6, color: 'var(--primary)' }}>
                  <FiExternalLink size={11} /> Tra cứu advisory {ref.id}</a>
              ))}
              {w.remediation && <div style={{ ...muted, marginLeft: 12 }}>Khuyến nghị: {w.remediation}</div>}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
