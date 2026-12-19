import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { FiAlertTriangle, FiDatabase } from 'react-icons/fi';
import {
  getVulnOverview, listVulnAgents, listVulnFindings, ASSESSMENT_STATE_LABELS, CLASS_LABELS, EXPOSURE_LABELS,
  INVENTORY_STATE_LABELS, PATCH_LABELS, STATE_COLORS,
} from '../api/vulnIntel';
import { useRole } from '../components/access/useAccessControl';
import { formatTime } from '../components/access/format';
import FindingDetail, { ClassBadge, KevBadge } from '../components/vuln/FindingDetail';
import VulnAnalysis from '../components/vuln/VulnAnalysis';
import SyncPanel from '../components/vuln/SyncPanel';
import AgentAssessmentPanel from '../components/vuln/AgentAssessmentPanel';
import SoftwareCoverage from '../components/vuln/SoftwareCoverage';
import IntelligenceStatus from '../components/vuln/IntelligenceStatus';

const muted = { color: 'var(--text-muted)', fontSize: '0.78rem' };
const select = { background: 'var(--bg-input)', color: 'var(--text-primary)', border: '1px solid var(--border-strong)', borderRadius: '0.4rem', padding: '0.4rem' };
const FILTERS = [
  ['CONFIRMED_AFFECTED,LIKELY_AFFECTED,POSSIBLY_AFFECTED', 'Đang ảnh hưởng'], ['CONFIRMED_AFFECTED', CLASS_LABELS.CONFIRMED_AFFECTED],
  ['LIKELY_AFFECTED', CLASS_LABELS.LIKELY_AFFECTED], ['POSSIBLY_AFFECTED', CLASS_LABELS.POSSIBLY_AFFECTED],
  ['NOT_AFFECTED', 'Đã loại (backport/ngoài khoảng)'], ['UNKNOWN', CLASS_LABELS.UNKNOWN],
];

function Kpi({ label, value, color, testId }) {
  return (
    <div className="card" data-testid={testId} style={{ padding: '0.7rem 0.9rem', minWidth: 150 }}>
      <div style={muted}>{label}</div>
      <div style={{ fontSize: '1.4rem', fontWeight: 700, color: color || 'var(--text-primary)' }}>{value ?? 0}</div>
    </div>
  );
}

// Threat Intelligence / CVE Monitoring: verified findings correlated from Agent package inventories.
export default function CveMonitoring() {
  const { isAdmin } = useRole();
  const [overview, setOverview] = useState(null);
  const [agentId, setAgentId] = useState('');
  const [classes, setClasses] = useState(FILTERS[0][0]);
  const [kevOnly, setKevOnly] = useState(false);
  const [q, setQ] = useState('');
  const [result, setResult] = useState({ key: null, total: 0, items: [] });
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(null);
  const [searchParams, setSearchParams] = useSearchParams();
  const [agents, setAgents] = useState([]);
  const [panelStatus, setPanelStatus] = useState(null);
  const [version, setVersion] = useState(0);  // bumped when an assessment/sync changed the data

  const loadOverview = useCallback(() => Promise.all([
    getVulnOverview().then(setOverview),
    listVulnAgents().then((r) => setAgents(r?.items || [])),
  ]).catch((e) => setError(e?.message || 'Không tải được tổng quan')), []);
  useEffect(() => { loadOverview(); }, [loadOverview]);
  const refresh = useCallback(() => { setVersion((v) => v + 1); return loadOverview(); }, [loadOverview]);
  const panelAgent = searchParams.get('agent') || agents.find((a) => a.online)?.agent_id || agents[0]?.agent_id || '';
  const choosePanelAgent = (id) => { setPanelStatus(null); setSearchParams(id ? { agent: id } : {}); };
  const params = useMemo(() => ({ classification: classes, ...(agentId ? { agent_id: agentId } : {}), ...(kevOnly ? { kev: true } : {}),
                                  ...(q.trim() ? { q: q.trim() } : {}), limit: 200 }), [classes, agentId, kevOnly, q]);
  const paramsKey = `${JSON.stringify(params)}#${version}`;
  useEffect(() => {
    let alive = true;
    listVulnFindings(params)
      .then((r) => alive && setResult({ key: paramsKey, ...r }))
      .catch((e) => { if (alive) { setError(e?.message || 'Không tải được findings'); setResult({ key: paramsKey, total: 0, items: [] }); } });
    return () => { alive = false; };
  }, [params, paramsKey]);
  const loading = result.key !== paramsKey;
  // A refresh of the same filters keeps the rows (and the selected finding) until the new page arrives.
  const sameFilters = (result.key || '').split('#')[0] === JSON.stringify(params);
  const findings = loading && !sameFilters ? { total: 0, items: [] } : result;

  const counts = overview?.counts || {};
  const current = findings.items.find((f) => f.id === selected);
  const analysisAgent = current?.agent_id || panelAgent;
  const analyzeAction = panelStatus?.agent_id === analysisAgent && !current ? panelStatus.actions?.analyze : undefined;
  return (
    <div style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <h1 className="page-title" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
        <FiDatabase className="text-primary" /> Threat Intelligence / CVE Monitoring
      </h1>
      <IntelligenceStatus intel={overview?.intelligence} kevCatalog={overview?.kev_catalog} isAdmin={isAdmin} onChanged={refresh} />
      <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
        Finding dựa trên inventory package của Agent đối chiếu với security tracker của Debian/Ubuntu (OSV, gồm Ubuntu Pro/ESM), NVD và CISA KEV.
        CVE mới công bố hoặc nằm trong KEV <strong>không</strong> có nghĩa là máy đã bị khai thác.
      </div>
      {error && <div style={{ color: 'var(--sev-critical-fg)' }}>{error}</div>}
      <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
        <Kpi testId="kpi-confirmed" label={CLASS_LABELS.CONFIRMED_AFFECTED} value={counts.CONFIRMED_AFFECTED} color="var(--sev-critical-fg)" />
        <Kpi label={CLASS_LABELS.LIKELY_AFFECTED} value={counts.LIKELY_AFFECTED} color="var(--sev-high-fg)" />
        <Kpi label={CLASS_LABELS.POSSIBLY_AFFECTED} value={counts.POSSIBLY_AFFECTED} color="var(--sev-medium-fg)" />
        <Kpi testId="kpi-kev" label="Trong CISA KEV" value={overview?.kev_affected} color="var(--sev-critical-fg)" />
        <Kpi label="Mới trong 24 giờ" value={overview?.new_last_24h} />
        <Kpi label="Đã loại (backport)" value={counts.NOT_AFFECTED} color="var(--sev-success-fg)" />
      </div>
      {!agents.some((a) => ['ASSESSMENT_COMPLETED_WITH_FINDINGS', 'ASSESSMENT_COMPLETED_NO_MATCH', 'ASSESSMENT_PARTIAL'].includes(a.assessment_status)) && (
        <div data-testid="kpi-not-assessed" style={{ fontSize: '0.8rem', color: 'var(--sev-medium-fg)' }}>
          Chưa Agent nào có lượt đánh giá hoàn tất: các số 0 ở trên không có nghĩa là an toàn.
        </div>
      )}
      <div className="card" data-testid="inventory-status" style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', fontSize: '0.78rem', color: 'var(--text-body, var(--text-secondary))' }}>
        {agents.length === 0 && <span style={muted}>Chưa có Agent nào đăng ký với Manager.</span>}
        {agents.map((a) => (
          <button key={a.agent_id} type="button" data-testid="agent-chip" onClick={() => choosePanelAgent(a.agent_id)}
                  style={{ background: a.agent_id === panelAgent ? 'var(--sev-info-bg)' : 'var(--bg-surface)', border: `1px solid ${a.agent_id === panelAgent ? 'var(--sev-info-border)' : 'var(--border-strong)'}`,
                           borderRadius: 8, padding: '0.35rem 0.65rem', color: a.agent_id === panelAgent ? 'var(--sev-info-fg)' : 'var(--text-primary)', cursor: 'pointer', textAlign: 'left', fontWeight: a.agent_id === panelAgent ? 600 : 500 }}>
            <span style={{ color: a.online ? 'var(--sev-success-fg)' : 'var(--sev-critical-fg)' }}>●</span> <strong>{a.agent_id}</strong>
            {a.ecosystem && <> · {a.ecosystem}</>} · {a.packages} package
            <span style={{ color: STATE_COLORS[a.inventory_state] }}> · {INVENTORY_STATE_LABELS[a.inventory_state]}</span>
            <span style={{ color: STATE_COLORS[a.assessment_status] }}> · {ASSESSMENT_STATE_LABELS[a.assessment_status]}</span>
            {a.findings_affected > 0 && <> · {a.findings_affected} CVE</>}
          </button>
        ))}
      </div>
      <AgentAssessmentPanel key={panelAgent} agentId={panelAgent} isAdmin={isAdmin} onChanged={refresh} onStatus={setPanelStatus} />
      {panelAgent && <SoftwareCoverage key={`sw:${panelAgent}`} agentId={panelAgent} version={version} />}
      <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'center' }}>
        <select style={select} value={agentId} onChange={(e) => setAgentId(e.target.value)}>
          <option value="">Tất cả Agent</option>
          {agents.map((a) => <option key={a.agent_id} value={a.agent_id}>{a.agent_id}</option>)}
        </select>
        {FILTERS.map(([value, label]) => (
          <button key={value} type="button" className={`filter-tab ${classes === value ? 'active' : ''}`} onClick={() => setClasses(value)}>{label}</button>
        ))}
        <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
          <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} /> Chỉ CISA KEV
        </label>
        <input data-testid="finding-search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE hoặc package…" maxLength={64}
               style={{ ...select, minWidth: 200 }} />
      </div>
      <div className="card" style={{ overflowX: 'auto' }}>
        <div style={{ ...muted, marginBottom: '0.4rem' }}>{findings.total} finding · sắp theo độ ưu tiên (KEV, phơi nhiễm, CVSS)</div>
        <table className="data-table" style={{ width: '100%', fontSize: '0.8rem', borderCollapse: 'collapse' }}>
          <thead>
            <tr style={{ textAlign: 'left', color: 'var(--text-muted)' }}>
              {['CVE', 'Agent', 'Package', 'Phiên bản', 'Phân loại', 'CVSS', 'KEV', 'Bản vá', 'Phơi nhiễm', 'Công bố', 'Cập nhật'].map((h) => (
                <th key={h} style={{ padding: '0.45rem' }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody data-testid="findings-table">
            {loading && !sameFilters && <tr><td colSpan={11} style={{ padding: '0.6rem', ...muted }}>Đang tải…</td></tr>}
            {!loading && findings.items.length === 0 && (
              <tr><td colSpan={11} style={{ padding: '0.6rem', ...muted }}>Không có finding nào khớp bộ lọc.</td></tr>
            )}
            {findings.items.map((f) => (
              <tr key={f.id} data-testid="finding-row" onClick={() => setSelected(selected === f.id ? null : f.id)}
                  style={{ borderTop: '1px solid var(--border-subtle)', color: 'var(--text-primary)', cursor: 'pointer', background: selected === f.id ? 'var(--menu-active-bg)' : undefined }}>
                <td style={{ padding: '0.45rem', fontFamily: 'monospace' }}>{f.cve_id}</td>
                <td>{f.agent_id}</td>
                <td title={f.package}>{f.source_package}</td>
                <td style={{ fontFamily: 'monospace', fontSize: '0.74rem' }}>{f.installed_version}</td>
                <td><ClassBadge value={f.classification} /></td>
                <td>{f.cvss_score != null ? `${f.cvss_score} ${f.severity || ''}` : '—'}</td>
                <td><KevBadge kev={f.kev} date={f.kev_date_added} /></td>
                <td>{PATCH_LABELS[f.patch_status]}{f.fixed_version ? ` (${f.fixed_version})` : ''}</td>
                <td>{f.exposure === 'LISTENING' && <FiAlertTriangle size={11} color="#fb923c" />} {EXPOSURE_LABELS[f.exposure]}</td>
                <td>{f.cve_published_at ? formatTime(f.cve_published_at).slice(0, 10) : '—'}</td>
                <td>{f.cve_modified_at ? formatTime(f.cve_modified_at).slice(0, 10) : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {current && <div className="card"><FindingDetail findingId={current.id} /></div>}
      {analysisAgent
        ? <VulnAnalysis key={`${analysisAgent}:${current?.id || ''}`} agentId={analysisAgent} findingId={current?.id}
                        analyzeAction={analyzeAction} onChanged={refresh} />
        : <div style={muted}>Chọn một Agent hoặc một finding để phân tích bằng AI và tạo báo cáo Markdown.</div>}
      {overview && <SyncPanel key={JSON.stringify(overview.settings)} settings={overview.settings} isAdmin={isAdmin} onChanged={loadOverview} />}
    </div>
  );
}
