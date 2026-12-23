import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import toast from 'react-hot-toast';
import {
  FiAlertTriangle,
  FiDatabase,
  FiDownload,
  FiRefreshCw,
  FiServer,
  FiShield,
  FiPackage,
  FiSettings,
  FiX,
} from 'react-icons/fi';
import {
  getVulnOverview,
  getVulnReport,
  listVulnAgents,
  listVulnFindings,
  startVulnSync,
  CLASS_LABELS,
  EXPOSURE_LABELS,
  PATCH_LABELS,
} from '../api/vulnIntel';
import { createRuleJob, triggerCveAgentSync } from '../api/cveAgent';
import { useRole } from '../components/access/useAccessControl';
import { formatTime } from '../components/access/format';
import Button from '../components/ui/Button';
import FindingDetail from '../components/vuln/FindingDetail';
import VulnAnalysis from '../components/vuln/VulnAnalysis';
import AgentAssessmentPanel from '../components/vuln/AgentAssessmentPanel';
import SoftwareCoverage from '../components/vuln/SoftwareCoverage';
import IntelligenceStatus from '../components/vuln/IntelligenceStatus';
import CveAgentChat from '../components/vuln/CveAgentChat';

const FILTERS = [
  ['CONFIRMED_AFFECTED,LIKELY_AFFECTED,POSSIBLY_AFFECTED', 'Đang ảnh hưởng'],
  ['CONFIRMED_AFFECTED', CLASS_LABELS.CONFIRMED_AFFECTED],
  ['LIKELY_AFFECTED', CLASS_LABELS.LIKELY_AFFECTED],
  ['POSSIBLY_AFFECTED', CLASS_LABELS.POSSIBLY_AFFECTED],
  ['NOT_AFFECTED', 'Đã loại (backport)'],
];

function getRiskDot(cvss, severity) {
  const sev = String(severity || '').toUpperCase();
  const s = Number(cvss);
  if (sev === 'CRITICAL' || s >= 9.0) return { color: '#DC2626', label: `Critical${Number.isFinite(s) && s > 0 ? ` ${s.toFixed(1)}` : ''}` };
  if (sev === 'HIGH' || s >= 7.0) return { color: '#EA580C', label: `High${Number.isFinite(s) && s > 0 ? ` ${s.toFixed(1)}` : ''}` };
  if (sev === 'MEDIUM' || s >= 4.0) return { color: '#D97706', label: `Medium${Number.isFinite(s) && s > 0 ? ` ${s.toFixed(1)}` : ''}` };
  return { color: '#2563EB', label: Number.isFinite(s) && s > 0 ? `Low ${s.toFixed(1)}` : '—' };
}

export default function CveMonitoring() {
  const { isAdmin } = useRole();
  const [overview, setOverview] = useState(null);
  const [agents, setAgents] = useState([]);
  const [classes, setClasses] = useState(FILTERS[0][0]);
  const [kevOnly, setKevOnly] = useState(false);
  const [q, setQ] = useState('');
  const [result, setResult] = useState({ key: null, total: 0, items: [] });
  const [error, setError] = useState(null);
  const [selectedFindingId, setSelectedFindingId] = useState(null);
  const [rightTab, setRightTab] = useState('findings'); // findings | software | assessment
  const [panelStatus, setPanelStatus] = useState(null);
  const [syncing, setSyncing] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [version, setVersion] = useState(0);
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const [creatingJobForFinding, setCreatingJobForFinding] = useState(false);

  const handleDraftRuleFromSelectedFinding = async (finding) => {
    if (!finding?.cve_id) return;
    setCreatingJobForFinding(true);
    try {
      const job = await createRuleJob({
        cve_id: finding.cve_id,
        input_text: `Phát hiện khai thác hoặc hành vi bất thường liên quan ${finding.cve_id} trên gói ${finding.source_package} (${finding.installed_version}) tại máy ${finding.agent_id}`,
        citations: [`https://nvd.nist.gov/vuln/detail/${finding.cve_id}`],
      });
      navigate(`/ai-dashboard/harvest?job_id=${encodeURIComponent(job.job_id)}`);
    } catch (err) {
      toast.error(err?.message || 'Không thể tạo job soạn Rule từ CVE này');
    } finally {
      setCreatingJobForFinding(false);
    }
  };

  const loadOverview = useCallback(
    () =>
      Promise.all([
        getVulnOverview().then(setOverview),
        listVulnAgents().then((r) => setAgents(r?.items || [])),
      ]).catch((e) => setError(e?.message || 'Không tải được tổng quan CVE')),
    []
  );

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  const refresh = useCallback(() => {
    setVersion((v) => v + 1);
    return loadOverview();
  }, [loadOverview]);

  const panelAgent =
    searchParams.get('agent') ||
    agents.find((a) => a.findings_affected > 0)?.agent_id ||
    agents.find((a) => a.online)?.agent_id ||
    agents[0]?.agent_id ||
    '';

  const choosePanelAgent = (id) => {
    setPanelStatus(null);
    setSelectedFindingId(null);
    setSearchParams(id ? { agent: id } : {});
  };

  const params = useMemo(
    () => ({
      classification: classes,
      ...(panelAgent ? { agent_id: panelAgent } : {}),
      ...(kevOnly ? { kev: true } : {}),
      ...(q.trim() ? { q: q.trim() } : {}),
      limit: 200,
    }),
    [classes, panelAgent, kevOnly, q]
  );

  const paramsKey = `${JSON.stringify(params)}#${version}`;
  useEffect(() => {
    let alive = true;
    listVulnFindings(params)
      .then((r) => alive && setResult({ key: paramsKey, ...r }))
      .catch((e) => {
        if (alive) {
          setError(e?.message || 'Không tải được danh sách lỗ hổng');
          setResult({ key: paramsKey, total: 0, items: [] });
        }
      });
    return () => {
      alive = false;
    };
  }, [params, paramsKey]);

  const loading = result.key !== paramsKey;
  const findings = result;
  const items = findings.items || [];

  // Real KPI derivations (zero fabricated numbers)
  const counts = overview?.counts || {};
  const kevAffected = overview?.kev_affected ?? items.filter((f) => f.kev).length;
  const criticalCount = useMemo(() => {
    const fromItems = items.filter(
      (f) => String(f.severity || '').toUpperCase() === 'CRITICAL' || Number(f.cvss_score) >= 9.0
    ).length;
    return counts.CONFIRMED_AFFECTED ?? fromItems;
  }, [counts, items]);

  const highCount = useMemo(() => {
    const fromItems = items.filter((f) => {
      const s = Number(f.cvss_score);
      const sev = String(f.severity || '').toUpperCase();
      return sev === 'HIGH' || (s >= 7.0 && s < 9.0);
    }).length;
    return counts.LIKELY_AFFECTED ?? fromItems;
  }, [counts, items]);

  const mediumCount = counts.POSSIBLY_AFFECTED ?? 0;
  const affectedAgents = agents.filter((a) => (a.findings_affected || 0) > 0);
  const topAffectedAgent = useMemo(
    () => [...agents].sort((a, b) => (b.findings_affected || 0) - (a.findings_affected || 0))[0] || null,
    [agents]
  );
  const selectedAgentObj = agents.find((a) => a.agent_id === panelAgent) || null;
  const agentKevCount = items.filter((f) => f.kev).length;

  const totalDist = Math.max(1, kevAffected + criticalCount + highCount + mediumCount);
  const lastSyncIso = overview?.intelligence?.last_synced_at || overview?.intelligence?.updated_at;

  const handleManualSync = async () => {
    setSyncing(true);
    try {
      await startVulnSync();
      triggerCveAgentSync().catch(() => {});
      toast.success('Đã bắt đầu đồng bộ dữ liệu CISA KEV / OSV / NVD');
      setTimeout(refresh, 2000);
    } catch (err) {
      toast.error(err?.message || 'Không thể bắt đầu đồng bộ');
    } finally {
      setSyncing(false);
    }
  };

  const handleExportReport = async () => {
    if (!panelAgent) return;
    setExporting(true);
    try {
      const md = await getVulnReport(panelAgent, false);
      const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `cve_report_${panelAgent}.md`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`Đã xuất báo cáo lỗ hổng cho ${panelAgent}`);
    } catch (err) {
      toast.error(err?.message || 'Không thể xuất báo cáo');
    } finally {
      setExporting(false);
    }
  };

  const currentFinding = items.find((f) => f.id === selectedFindingId) || null;
  const analyzeAction = panelStatus?.agent_id === panelAgent && !currentFinding ? panelStatus.actions?.analyze : undefined;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', paddingBottom: '2rem' }}>
      {/* Page Header Bar */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div>
          <h1 className="page-title" style={{ margin: 0, fontSize: '1.35rem', fontWeight: 800, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <FiDatabase color="var(--primary)" /> Threat Intelligence / CVE Monitoring
          </h1>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginTop: '0.25rem', flexWrap: 'wrap', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
              <span style={{ width: 7, height: 7, borderRadius: '50%', background: '#10B981', display: 'inline-block' }} />
              Nguồn dữ liệu: CISA KEV, OSV, NVD · Cập nhật: {lastSyncIso ? formatTime(lastSyncIso) : 'Chưa đồng bộ'}
            </span>
            {isAdmin && (
              <Button
                variant="primary"
                size="sm"
                disabled={syncing}
                iconLeft={<FiRefreshCw size={12} />}
                onClick={handleManualSync}
              >
                {syncing ? 'Đang đồng bộ...' : 'Đồng bộ thủ công'}
              </Button>
            )}
          </div>
        </div>
      </div>

      {error && (
        <div
          style={{
            padding: '0.65rem 0.9rem',
            borderRadius: '10px',
            background: 'var(--sev-critical-bg)',
            border: '1px solid var(--sev-critical-border)',
            color: 'var(--sev-critical-fg)',
            fontSize: '0.82rem',
          }}
        >
          {error}
        </div>
      )}

      {/* Actionable Threat Intel KPIs (4 Cards matching mockup) */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
        <div style={{ fontSize: '0.86rem', fontWeight: 700, color: 'var(--text-primary)' }}>
          Actionable Threat Intel KPIs
        </div>
        <div className="soc-kpi-grid">
          {/* KPI 1: CISA KEV */}
          <div
            className="card"
            data-testid="kpi-kev"
            style={{
              padding: '0.95rem 1.1rem',
              borderLeft: '4px solid #DC2626',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.35rem',
            }}
          >
            <div style={{ fontSize: '0.76rem', fontWeight: 700, color: 'var(--sev-critical-fg)' }}>
              Lỗ hổng CISA KEV (Khai thác thực tế)
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
              <span style={{ fontSize: '1.7rem', fontWeight: 800, color: 'var(--sev-critical-fg)', fontVariantNumeric: 'tabular-nums' }}>
                {kevAffected}
              </span>
              {kevAffected > 0 && (
                <span
                  style={{
                    fontSize: '0.7rem',
                    fontWeight: 700,
                    padding: '2px 8px',
                    borderRadius: '999px',
                    background: 'var(--sev-critical-bg)',
                    color: 'var(--sev-critical-fg)',
                    border: '1px solid var(--sev-critical-border)',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                  }}
                >
                  <FiAlertTriangle size={11} /> Cần xử lý ngay
                </span>
              )}
            </div>
            <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
              {affectedAgents.length > 0
                ? `Đang ghi nhận trên ${affectedAgents.length} máy`
                : 'Chưa ghi nhận KEV trên các máy'}
            </div>
          </div>

          {/* KPI 2: Critical / Confirmed Affected */}
          <div
            className="card"
            data-testid="kpi-confirmed"
            style={{
              padding: '0.95rem 1.1rem',
              borderLeft: '4px solid #E11D48',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.35rem',
            }}
          >
            <div style={{ fontSize: '0.76rem', fontWeight: 700, color: 'var(--text-primary)' }}>
              Mức độ Nguy kịch / Xác nhận ảnh hưởng
            </div>
            <div style={{ fontSize: '1.7rem', fontWeight: 800, color: 'var(--sev-critical-fg)', fontVariantNumeric: 'tabular-nums' }}>
              {criticalCount}
            </div>
            <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
              {affectedAgents.length} máy bị ảnh hưởng · {overview?.new_last_24h ?? 0} mới trong 24h
            </div>
          </div>

          {/* KPI 3: High Risk / Likely Affected */}
          <div
            className="card"
            style={{
              padding: '0.95rem 1.1rem',
              borderLeft: '4px solid #EA580C',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.35rem',
            }}
          >
            <div style={{ fontSize: '0.76rem', fontWeight: 700, color: 'var(--text-primary)' }}>
              Mức độ Cao / Nhiều khả năng ảnh hưởng
            </div>
            <div style={{ fontSize: '1.7rem', fontWeight: 800, color: 'var(--sev-high-fg)', fontVariantNumeric: 'tabular-nums' }}>
              {highCount}
            </div>
            <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
              Đã loại (backport): {counts.NOT_AFFECTED ?? 0} · Chờ đánh giá: {counts.UNKNOWN ?? 0}
            </div>
          </div>

          {/* KPI 4: Risk Distribution by Host */}
          <div
            className="card"
            style={{
              padding: '0.95rem 1.1rem',
              borderLeft: '4px solid var(--primary)',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.45rem',
            }}
          >
            <div style={{ fontSize: '0.76rem', fontWeight: 700, color: 'var(--text-primary)' }}>
              Phân bố rủi ro theo máy
            </div>
            <div style={{ display: 'flex', height: 9, borderRadius: 999, overflow: 'hidden', background: 'var(--bg-muted)' }}>
              {kevAffected > 0 && <div style={{ width: `${(kevAffected / totalDist) * 100}%`, background: '#991B1B' }} />}
              {criticalCount > 0 && <div style={{ width: `${(criticalCount / totalDist) * 100}%`, background: '#DC2626' }} />}
              {highCount > 0 && <div style={{ width: `${(highCount / totalDist) * 100}%`, background: '#EA580C' }} />}
              {mediumCount > 0 && <div style={{ width: `${(mediumCount / totalDist) * 100}%`, background: '#EAB308' }} />}
            </div>
            <div style={{ display: 'flex', gap: '0.55rem', flexWrap: 'wrap', fontSize: '0.7rem', color: 'var(--text-secondary)', fontVariantNumeric: 'tabular-nums' }}>
              <span>■ {kevAffected} KEV</span>
              <span>■ {criticalCount} Xác nhận</span>
              <span>■ {highCount} Khả năng cao</span>
            </div>
            <div style={{ fontSize: '0.73rem', color: 'var(--text-muted)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
              {topAffectedAgent
                ? `${topAffectedAgent.agent_id} (${topAffectedAgent.findings_affected ?? 0} CVE)`
                : 'Chưa có máy nào được đánh giá'}
            </div>
          </div>
        </div>
      </div>

      {/* Main 2-Column Workspace: Left AI CVE Assistant + Right Agent Assessment */}
      <div className="soc-cve-workspace">
        {/* LEFT: AI CVE Assistant */}
        <CveAgentChat
          agents={agents}
          selectedAgent={panelAgent}
          onSelectAgent={choosePanelAgent}
          findings={items}
          onInspectFinding={(id) => {
            setSelectedFindingId(id);
            setRightTab('findings');
          }}
        />

        {/* RIGHT: Vulnerability & Agent Assessment */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
          <h2 style={{ margin: 0, fontSize: '0.95rem', fontWeight: 700, color: 'var(--text-primary)' }}>
            Thông tin &amp; Đánh giá Agent (Vulnerability &amp; Agent Assessment)
          </h2>

          <div
            className="card"
            style={{
              padding: 0,
              overflow: 'hidden',
              display: 'flex',
              flexDirection: 'column',
              minHeight: 560,
            }}
          >
            {/* Agent Selector Top Strip */}
            <div
              style={{
                padding: '0.75rem 1rem',
                borderBottom: '1px solid var(--border-subtle)',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '0.6rem',
                flexWrap: 'wrap',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                <FiServer size={14} color="var(--primary)" />
                <span style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-secondary)' }}>Máy trạm:</span>
                <select
                  value={panelAgent}
                  onChange={(e) => choosePanelAgent(e.target.value)}
                  style={{
                    background: 'var(--bg-input)',
                    color: 'var(--text-primary)',
                    border: '1px solid var(--border-strong)',
                    borderRadius: '8px',
                    padding: '0.32rem 0.6rem',
                    fontSize: '0.8rem',
                    fontWeight: 600,
                  }}
                >
                  {agents.length === 0 && <option value="">Chưa có Agent</option>}
                  {agents.map((a) => (
                    <option key={a.agent_id} value={a.agent_id}>
                      {a.agent_id}
                      {a.ecosystem ? ` (${a.ecosystem})` : ''}
                    </option>
                  ))}
                </select>
              </div>
              {selectedAgentObj && (
                <span
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '5px',
                    fontSize: '0.73rem',
                    fontWeight: 700,
                    padding: '3px 9px',
                    borderRadius: '999px',
                    background: selectedAgentObj.online ? 'var(--sev-success-bg)' : 'var(--sev-critical-bg)',
                    color: selectedAgentObj.online ? 'var(--sev-success-fg)' : 'var(--sev-critical-fg)',
                    border: `1px solid ${selectedAgentObj.online ? 'var(--sev-success-border)' : 'var(--sev-critical-border)'}`,
                  }}
                >
                  <span>●</span>
                  {selectedAgentObj.online ? 'Online' : 'Offline'}
                </span>
              )}
            </div>

            {/* 3 Colored Section Tabs matching mockup */}
            <div
              style={{
                padding: '0.65rem 1rem',
                borderBottom: '1px solid var(--border-subtle)',
                display: 'flex',
                gap: '0.45rem',
                flexWrap: 'wrap',
              }}
            >
              <button
                type="button"
                onClick={() => setRightTab('findings')}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                  padding: '0.34rem 0.72rem',
                  borderRadius: '999px',
                  fontSize: '0.75rem',
                  fontWeight: 700,
                  cursor: 'pointer',
                  border: rightTab === 'findings' ? '1px solid transparent' : '1px solid var(--sev-critical-border)',
                  background: rightTab === 'findings' ? '#E11D48' : 'var(--sev-critical-bg)',
                  color: rightTab === 'findings' ? '#FFFFFF' : 'var(--sev-critical-fg)',
                }}
              >
                <FiShield size={12} /> Đánh giá Lỗ hổng ({agentKevCount > 0 ? `${agentKevCount} KEV` : `${findings.total}`})
              </button>
              <button
                type="button"
                onClick={() => setRightTab('software')}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                  padding: '0.34rem 0.72rem',
                  borderRadius: '999px',
                  fontSize: '0.75rem',
                  fontWeight: 700,
                  cursor: 'pointer',
                  border: rightTab === 'software' ? '1px solid transparent' : '1px solid var(--sev-info-border)',
                  background: rightTab === 'software' ? 'var(--primary)' : 'var(--sev-info-bg)',
                  color: rightTab === 'software' ? '#FFFFFF' : 'var(--sev-info-fg)',
                }}
              >
                <FiPackage size={12} /> Kho phần mềm ({selectedAgentObj?.packages ?? 0} pkgs)
              </button>
              <button
                type="button"
                onClick={() => setRightTab('assessment')}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                  padding: '0.34rem 0.72rem',
                  borderRadius: '999px',
                  fontSize: '0.75rem',
                  fontWeight: 700,
                  cursor: 'pointer',
                  border: rightTab === 'assessment' ? '1px solid transparent' : '1px solid var(--sev-medium-border)',
                  background: rightTab === 'assessment' ? '#D97706' : 'var(--sev-medium-bg)',
                  color: rightTab === 'assessment' ? '#FFFFFF' : 'var(--sev-medium-fg)',
                }}
              >
                <FiSettings size={12} /> Quét &amp; Nguồn Intel
              </button>
            </div>

            {/* Tab Content Area */}
            <div style={{ flex: 1, padding: '0.85rem 1rem', overflowY: 'auto', maxHeight: 500 }}>
              {rightTab === 'findings' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                  {/* Compact inline filter row */}
                  <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
                    <input
                      data-testid="finding-search"
                      value={q}
                      onChange={(e) => setQ(e.target.value)}
                      placeholder="Lọc CVE hoặc package..."
                      style={{
                        flex: 1,
                        minWidth: 150,
                        background: 'var(--bg-input)',
                        color: 'var(--text-primary)',
                        border: '1px solid var(--border-strong)',
                        borderRadius: '8px',
                        padding: '0.35rem 0.65rem',
                        fontSize: '0.78rem',
                      }}
                    />
                    <select
                      value={classes}
                      onChange={(e) => setClasses(e.target.value)}
                      style={{
                        background: 'var(--bg-input)',
                        color: 'var(--text-primary)',
                        border: '1px solid var(--border-strong)',
                        borderRadius: '8px',
                        padding: '0.35rem 0.5rem',
                        fontSize: '0.76rem',
                      }}
                    >
                      {FILTERS.map(([val, lbl]) => (
                        <option key={val} value={val}>
                          {lbl}
                        </option>
                      ))}
                    </select>
                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                      <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} /> KEV
                    </label>
                  </div>

                  {/* Findings Table */}
                  <div style={{ overflowX: 'auto' }}>
                    <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.78rem', textAlign: 'left' }}>
                      <thead>
                        <tr style={{ color: 'var(--text-muted)', borderBottom: '1px solid var(--border-subtle)', fontSize: '0.73rem' }}>
                          <th style={{ padding: '0.45rem 0.4rem' }}>Lỗ hổng</th>
                          <th style={{ padding: '0.45rem 0.4rem' }}>Mã CVE</th>
                          <th style={{ padding: '0.45rem 0.4rem' }}>Đánh giá rủi ro</th>
                          <th style={{ padding: '0.45rem 0.4rem' }}>Điểm yếu / Nguồn</th>
                          <th style={{ padding: '0.45rem 0.4rem', textAlign: 'right' }}>Thao tác</th>
                        </tr>
                      </thead>
                      <tbody data-testid="findings-table">
                        {loading && (
                          <tr>
                            <td colSpan={5} style={{ padding: '1.2rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                              Đang tải danh sách lỗ hổng...
                            </td>
                          </tr>
                        )}
                        {!loading && items.length === 0 && (
                          <tr>
                            <td colSpan={5} style={{ padding: '1.6rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                              Không có lỗ hổng nào khớp bộ lọc trên máy này.
                            </td>
                          </tr>
                        )}
                        {!loading &&
                          items.slice(0, 50).map((f) => {
                            const risk = getRiskDot(f.cvss_score, f.severity);
                            const isUrgent = Boolean(f.kev) || Number(f.cvss_score) >= 9.0 || f.classification === 'CONFIRMED_AFFECTED';
                            const isSelected = selectedFindingId === f.id;
                            return (
                              <tr
                                key={f.id}
                                data-testid="finding-row"
                                onClick={() => setSelectedFindingId(isSelected ? null : f.id)}
                                style={{
                                  borderBottom: '1px solid var(--border-subtle)',
                                  cursor: 'pointer',
                                  background: isSelected ? 'var(--menu-active-bg)' : undefined,
                                }}
                              >
                                <td style={{ padding: '0.55rem 0.4rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                                  <div>{f.source_package}</div>
                                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                                    {f.installed_version}
                                  </div>
                                </td>
                                <td style={{ padding: '0.55rem 0.4rem', fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--text-primary)' }}>
                                  {f.cve_id}
                                </td>
                                <td style={{ padding: '0.55rem 0.4rem', whiteSpace: 'nowrap' }}>
                                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', fontWeight: 600, color: 'var(--text-primary)' }}>
                                    <span style={{ width: 8, height: 8, borderRadius: 2, background: risk.color, display: 'inline-block' }} />
                                    {risk.label}
                                  </span>
                                </td>
                                <td style={{ padding: '0.55rem 0.4rem', fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                                  {f.kev ? (
                                    <strong style={{ color: 'var(--sev-critical-fg)' }}>CISA KEV</strong>
                                  ) : (
                                    EXPOSURE_LABELS[f.exposure] || PATCH_LABELS[f.patch_status] || CLASS_LABELS[f.classification] || '—'
                                  )}
                                </td>
                                <td style={{ padding: '0.55rem 0.4rem', textAlign: 'right' }}>
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setSelectedFindingId(isSelected ? null : f.id);
                                    }}
                                    style={{
                                      background: isUrgent ? '#E11D48' : '#D97706',
                                      color: '#FFFFFF',
                                      border: 'none',
                                      borderRadius: '6px',
                                      padding: '0.24rem 0.62rem',
                                      fontSize: '0.72rem',
                                      fontWeight: 700,
                                      cursor: 'pointer',
                                      whiteSpace: 'nowrap',
                                    }}
                                  >
                                    {isUrgent ? 'Vá ngay' : 'Xem'}
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {rightTab === 'software' && panelAgent && (
                <SoftwareCoverage key={`sw:${panelAgent}`} agentId={panelAgent} version={version} />
              )}

              {rightTab === 'assessment' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                  <AgentAssessmentPanel
                    key={panelAgent}
                    agentId={panelAgent}
                    isAdmin={isAdmin}
                    onChanged={refresh}
                    onStatus={setPanelStatus}
                  />
                  <IntelligenceStatus
                    intel={overview?.intelligence}
                    kevCatalog={overview?.kev_catalog}
                    isAdmin={isAdmin}
                    onChanged={refresh}
                  />
                  {panelAgent && (
                    <VulnAnalysis
                      agentId={panelAgent}
                      findingId={currentFinding?.id}
                      analyzeAction={analyzeAction}
                    />
                  )}
                </div>
              )}
            </div>

            {/* Footer Strip inside Right Card */}
            <div
              style={{
                padding: '0.7rem 1rem',
                borderTop: '1px solid var(--border-subtle)',
                background: 'var(--bg-subtle)',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '0.5rem',
                flexWrap: 'wrap',
              }}
            >
              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                Hiển thị {Math.min(items.length, 50)} / {findings.total} lỗ hổng · {selectedAgentObj?.packages ?? 0} phần mềm được giám sát
              </span>
              <Button
                variant="primary"
                size="sm"
                disabled={!panelAgent || exporting}
                iconLeft={<FiDownload size={12} />}
                onClick={handleExportReport}
              >
                {exporting ? 'Đang xuất...' : 'Xuất báo cáo (.md)'}
              </Button>
            </div>
          </div>
        </div>
      </div>

      {/* Selected Finding Detail Drawer/Card (shows full proof & AI analysis when a CVE is clicked) */}
      {currentFinding && (
        <div className="card" style={{ padding: '1rem 1.2rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <strong style={{ fontSize: '0.92rem', color: 'var(--text-primary)' }}>
              Chi tiết bằng chứng lỗ hổng: {currentFinding.cve_id} ({currentFinding.source_package})
            </strong>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
              <Button
                variant="primary"
                size="sm"
                disabled={creatingJobForFinding}
                iconLeft={<FiShield size={13} />}
                onClick={() => handleDraftRuleFromSelectedFinding(currentFinding)}
              >
                {creatingJobForFinding ? 'Đang tạo job...' : 'Soạn Rule từ CVE này'}
              </Button>
              <button
                type="button"
                onClick={() => setSelectedFindingId(null)}
                style={{
                  background: 'var(--bg-subtle)',
                  border: '1px solid var(--border-strong)',
                  borderRadius: '6px',
                  padding: '0.25rem 0.5rem',
                  color: 'var(--text-secondary)',
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '4px',
                  fontSize: '0.75rem',
                }}
              >
                <FiX size={13} /> Đóng
              </button>
            </div>
          </div>
          <FindingDetail findingId={currentFinding.id} />
          <VulnAnalysis agentId={currentFinding.agent_id} findingId={currentFinding.id} />
        </div>
      )}
    </div>
  );
}
