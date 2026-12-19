import { useCallback, useEffect, useState } from 'react';
import { FiActivity, FiDownloadCloud, FiFileText, FiList, FiPlayCircle, FiRefreshCw, FiRotateCcw } from 'react-icons/fi';
import {
  ASSESSMENT_STATE_LABELS, INTEL_STATE_LABELS, INVENTORY_STATE_LABELS, STATE_COLORS,
  getAgentVulnStatus, getVulnReport, listAgentAssessments, requestAgentInventory, startAgentAssessment, startVulnSync,
} from '../../api/vulnIntel';
import useRunTrace from '../../hooks/useRunTrace';
import ReasoningTracePanel from '../ai/ReasoningTracePanel';
import { formatTime } from '../access/format';
import { VulnAnswer } from './VulnAnalysis';

const muted = { color: 'var(--text-muted)', fontSize: '0.78rem' };
const btn = { background: 'var(--sev-info-bg)', border: '1px solid var(--sev-info-border)', color: 'var(--sev-info-fg)',
              borderRadius: 6, padding: '0.35rem 0.7rem', cursor: 'pointer', fontSize: '0.8rem', fontWeight: 600,
              display: 'inline-flex', alignItems: 'center', gap: '0.35rem' };
const off = { opacity: 0.45, cursor: 'not-allowed' };

// What the backend is doing right now, from the last trace event (never a timer).
const PROGRESS = {
  AGENT_CAPABILITY_CHECK: 'Đang kết nối Agent', INVENTORY_STATUS_CHECK: 'Đang kiểm kê phần mềm',
  INVENTORY_COLLECTION: 'Đang kiểm kê phần mềm và kiểm tra dịch vụ', INTELLIGENCE_STATUS_CHECK: 'Đang đồng bộ CVE',
  INTELLIGENCE_SYNC: 'Đang đồng bộ CVE', CVE_CORRELATION: 'Đang đối chiếu phiên bản', FINDINGS_PERSISTENCE: 'Đang xác minh findings',
  VULN_FINDINGS_LOADED: 'Đang xác minh findings', INTEL_FRESHNESS: 'Đang xác minh findings', ENDPOINT_BEHAVIOR: 'Đang xác minh findings',
  PREVIOUS_FINDINGS: 'Đang xác minh findings', SERVICE_EXECUTABLE_MAPPING: 'Đang kiểm tra dịch vụ',
  PACKAGE_OWNERSHIP: 'Đang kiểm tra dịch vụ', UNMANAGED_SOFTWARE_IDENTIFICATION: 'Đang nhận diện phần mềm ngoài dpkg',
  PRODUCT_VERSION_VERIFICATION: 'Đang nhận diện phần mềm ngoài dpkg', SOFTWARE_CVE_LOOKUP: 'Đang đồng bộ CVE',
  AFFECTED_CONDITION_CHECK: 'Đang đối chiếu phiên bản', FALSE_POSITIVE_CHECK: 'Đang xác minh findings',
  CONFIGURATION_WEAKNESS_CHECK: 'Đang kiểm tra cấu hình', FINDING_VERIFICATION: 'Đang xác minh findings', MODEL_ANALYSIS: 'Đang phân tích AI', CLAIM_VERIFICATION: 'Đang phân tích AI',
  RESULT_SYNTHESIS: 'Đang phân tích AI', REPORT_GENERATION: 'Đang tạo báo cáo',
};

function State({ label, value, labels, detail, testId }) {
  return (
    <div data-testid={testId} style={{ minWidth: 170, flex: '1 1 170px' }}>
      <div style={muted}>{label}</div>
      <div style={{ fontWeight: 700, color: STATE_COLORS[value] || 'var(--text-primary)', fontSize: '0.86rem' }}>{labels?.[value] || value || '—'}</div>
      {detail && <div style={{ ...muted, fontSize: '0.72rem' }}>{detail}</div>}
    </div>
  );
}

function Action({ action, onClick, busy, testId, icon, children }) {
  const enabled = !!action?.enabled && !busy;
  return (
    <button type="button" data-testid={testId} style={enabled ? btn : { ...btn, ...off }} disabled={!enabled}
            title={action?.enabled ? '' : action?.reason} onClick={onClick}>
      {icon} {children}
    </button>
  );
}

function progressText(p) {
  if (!p) return '';
  if (p.phase === 'osv_records' && p.total != null) return ` — ${p.done}/${p.total} bản ghi OSV`;
  if (p.phase) return ` — ${p.phase}`;
  return '';
}

function Stats({ stats }) {
  if (!stats) return null;
  const items = [
    ['Package', stats.packages_total], ['Bỏ qua (kernel headers…)', stats.packages_skipped],
    ['Source package đã đối chiếu', stats.source_packages != null ? `${stats.source_packages_evaluated}/${stats.source_packages}` : null],
    ['Thiếu intelligence', stats.source_packages_without_intel], ['Dịch vụ', stats.services_evaluated],
    ['Phần mềm ngoài dpkg đã đánh giá', stats.unmanaged_total != null ? `${stats.unmanaged_evaluated}/${stats.unmanaged_total}` : null],
    ['CVE khớp', stats.cves_matched], ['Loại do backport', stats.rejected_backport],
    ['Loại do false positive', stats.rejected_false_positive], ['Finding đã lưu', stats.findings_persisted],
  ].filter(([, v]) => v != null);
  return (
    <div data-testid="assessment-stats" style={{ display: 'flex', gap: '0.9rem', flexWrap: 'wrap', fontSize: '0.76rem', color: 'var(--text-body, var(--text-secondary))' }}>
      {items.map(([k, v]) => <span key={k}><span style={muted}>{k}: </span>{v}</span>)}
    </div>
  );
}

function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/markdown;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function isActive(st) {
  return st && (st.inventory?.state === 'INVENTORY_COLLECTING' || st.assessment?.status === 'ASSESSMENT_RUNNING'
    || st.intelligence?.state === 'INTELLIGENCE_SYNCING' || ['CREATED', 'RUNNING'].includes(st.ai_analysis?.status));
}

/** Vulnerability Assessment of one Agent: real pipeline state, the actions it allows, and "Kiểm tra lỗ hổng ngay". */
export default function AgentAssessmentPanel({ agentId, isAdmin, onChanged, onStatus }) {
  const trace = useRunTrace(agentId ? `vuln-assessment-run:${agentId}` : null);
  const [st, setSt] = useState(null);
  const [runs, setRuns] = useState([]);
  const [message, setMessage] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    if (!agentId) return Promise.resolve();
    return Promise.all([
      getAgentVulnStatus(agentId).then((s) => { setSt(s); onStatus?.(s); }),
      listAgentAssessments(agentId).then((r) => setRuns(r?.runs || [])),
    ]).catch((e) => setMessage(e?.message || 'Không tải được trạng thái Agent'));
  }, [agentId, onStatus]);
  useEffect(() => { load(); }, [load]);
  const active = isActive(st) || trace.streaming;
  useEffect(() => {  // poll the real state only while something is in progress
    if (!active) return undefined;
    const timer = setInterval(() => { load(); onChanged?.(); }, 4000);
    return () => clearInterval(timer);
  }, [active, load, onChanged]);
  useEffect(() => { if (trace.status && !['RUNNING', 'CREATED'].includes(trace.status)) { load(); onChanged?.(); } },
    [trace.status]); // eslint-disable-line react-hooks/exhaustive-deps

  const act = async (fn, ok) => {
    setBusy(true);
    setMessage(null);
    try {
      const res = await fn();
      setMessage(ok(res));
      await load();
    } catch (e) {
      setMessage(e?.message || 'Thao tác không thành công');
    } finally {
      setBusy(false);
    }
  };
  const collect = () => act(() => requestAgentInventory(agentId), (r) => (r.request.status === 'SENT'
    ? 'Đã gửi tác vụ thu thập inventory (chỉ đọc) tới Agent.' : `Không gửi được: ${r.request.error || r.request.status}`));
  const sync = () => act(() => startVulnSync(), () => 'Đã bắt đầu đồng bộ NVD / OSV / CISA KEV.');
  const assess = () => act(async () => { const r = await startAgentAssessment(agentId, true); trace.attach(r.run_id); return r; },
    (r) => (r.reused ? 'Đang có một lượt kiểm tra chạy: hiển thị lượt đó.' : 'Đã bắt đầu kiểm tra lỗ hổng.'));
  const report = () => act(async () => { const text = await getVulnReport(agentId); download(`larp-cve-${agentId}.md`, text); return text; },
    (text) => `Đã tải báo cáo Markdown (${text.length} ký tự).`);

  if (!agentId) return <div className="card" style={muted}>Chọn một Agent để xem đánh giá lỗ hổng.</div>;
  const inv = st?.inventory || {};
  const intel = st?.intelligence || {};
  const asmt = st?.assessment || {};
  const last = trace.events?.at(-1);
  const running = ['RUNNING', 'CREATED'].includes(trace.run?.status);
  const progress = running ? (PROGRESS[last?.stage] || 'Đang chuẩn bị') : trace.run?.status === 'COMPLETED' ? 'Đã hoàn tất' : null;
  const result = trace.run?.result;
  return (
    <div data-testid="agent-assessment" className="card" style={{ display: 'flex', flexDirection: 'column', gap: '0.7rem' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
        <FiActivity color="var(--primary)" />
        <strong style={{ color: 'var(--text-primary)' }}>Đánh giá lỗ hổng — {agentId}</strong>
        {st && (
          <span data-testid="agent-online" style={{ fontSize: '0.74rem', color: st.online ? 'var(--sev-success-fg)' : 'var(--sev-critical-fg)' }}>
            ● {st.online ? 'Online' : 'Offline'}{st.last_seen ? ` · thấy lần cuối ${formatTime(st.last_seen)}` : ''}
          </span>
        )}
      </div>
      {st && (
        <div style={{ display: 'flex', gap: '0.8rem', flexWrap: 'wrap' }}>
          <State testId="state-inventory" label="Inventory" value={inv.state} labels={INVENTORY_STATE_LABELS}
                 detail={`${inv.packages || 0} package${inv.collected_at ? ` · ${formatTime(inv.collected_at)}` : ''}${inv.os ? ` · ${inv.os}` : ''}`} />
          <State testId="state-intel" label="CVE intelligence" value={intel.state} labels={INTEL_STATE_LABELS}
                 detail={intel.last_success_at ? `Cập nhật ${formatTime(intel.last_success_at)}` : 'Chưa có lần đồng bộ thành công'} />
          <State testId="state-assessment" label="Đánh giá" value={asmt.status} labels={ASSESSMENT_STATE_LABELS}
                 detail={asmt.finished_at ? `${formatTime(asmt.finished_at)} · ${asmt.source_packages_evaluated}/${asmt.source_packages} source package` : null} />
          <State testId="state-findings" label="Finding ảnh hưởng" value={String(st.findings?.affected ?? 0)} />
          <State testId="state-ai" label="Phân tích AI" value={st.ai_analysis?.status || 'Chưa chạy'}
                 detail={st.ai_analysis?.error_code || null} />
          <State testId="state-report" label="Báo cáo" value={st.report?.available ? (st.report.kind === 'assessment' ? 'Báo cáo đánh giá' : 'Chỉ báo cáo trạng thái') : 'Chưa có'}
                 detail={st.report?.generated_at ? `Tạo lúc ${formatTime(st.report.generated_at)}` : null} />
        </div>
      )}
      {asmt.status === 'ASSESSMENT_RUNNING' && (
        <div data-testid="assessment-current-stage" style={{ fontSize: '0.8rem', color: 'var(--sev-info-fg)' }}>
          Stage hiện tại: {asmt.current_stage || 'đang chuẩn bị'}{progressText(asmt.progress)}
          {asmt.heartbeat_at ? ` · heartbeat ${formatTime(asmt.heartbeat_at)}` : ''}
        </div>
      )}
      {['ASSESSMENT_FAILED', 'ASSESSMENT_INTERRUPTED'].includes(asmt.status) && (
        <div data-testid="assessment-failure" style={{ fontSize: '0.8rem', color: 'var(--sev-critical-fg)' }}>{asmt.reason}</div>
      )}
      {asmt.stats && asmt.status !== 'ASSESSMENT_NOT_RUN' && <Stats stats={asmt.stats} />}
      {st?.explanation && (
        <div data-testid="assessment-explanation" style={{ fontSize: '0.82rem', color: 'var(--sev-medium-fg)' }}>{st.explanation}</div>
      )}
      {inv.state === 'INVENTORY_FAILED' && <div style={{ ...muted, color: 'var(--sev-critical-fg)' }}>{inv.reason}</div>}
      <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
        <Action testId="btn-collect-inventory" action={st?.actions?.collect_inventory} busy={busy} onClick={collect}
                icon={<FiDownloadCloud size={13} />}>Thu thập inventory</Action>
        <Action testId="btn-sync-intel" action={st?.actions?.sync_intelligence} busy={busy} onClick={sync}
                icon={<FiRefreshCw size={13} />}>Đồng bộ CVE intelligence</Action>
        <Action testId="btn-assess-now" action={st?.actions?.assess_now} busy={busy || running} onClick={assess}
                icon={st?.actions?.assess_now?.retry ? <FiRotateCcw size={13} /> : <FiPlayCircle size={13} />}>
          {st?.actions?.assess_now?.retry ? 'Thử lại' : 'Kiểm tra lỗ hổng ngay'}</Action>
        <Action testId="btn-view-trace" action={{ enabled: !!asmt.run_id, reason: 'Chưa có lượt kiểm tra nào.' }} busy={false}
                onClick={() => trace.attach(asmt.run_id)} icon={<FiList size={13} />}>Xem logs/trace</Action>
        <Action testId="btn-report" action={st?.actions?.report} busy={busy} onClick={report}
                icon={<FiFileText size={13} />}>Tải báo cáo Markdown</Action>
        {!isAdmin && <span style={muted}>Chỉ SOC Admin gửi tác vụ tới Agent hoặc đồng bộ.</span>}
      </div>
      {message && <div data-testid="assessment-message" style={{ fontSize: '0.8rem', color: 'var(--sev-info-fg)' }}>{message}</div>}
      {progress && (
        <div data-testid="assessment-progress" style={{ fontSize: '0.84rem', color: running ? 'var(--sev-info-fg)' : 'var(--sev-success-fg)', fontWeight: 600 }}>
          {progress}{running && last?.summary ? ` — ${last.summary}` : ''}
        </div>
      )}
      {trace.error && <div style={{ color: 'var(--sev-medium-fg)', fontSize: '0.8rem' }}>{trace.error}</div>}
      {(trace.runId || runs.length > 0) && (
        <ReasoningTracePanel runs={runs} activeRun={trace.run} events={trace.events} streaming={trace.streaming}
                             onSelectRun={(id) => trace.attach(id)} onRetry={isAdmin ? assess : undefined}
                             emptyText="Chọn một lượt kiểm tra trước đó hoặc bấm Kiểm tra lỗ hổng ngay." />
      )}
      {result && result.conclusion && <VulnAnswer result={result} />}
      {trace.run?.status === 'FAILED' && trace.run?.error_message && (
        <div data-testid="assessment-error" style={{ color: 'var(--sev-critical-fg)', fontSize: '0.8rem' }}>
          {trace.run.error_code}: {trace.run.error_message}
        </div>
      )}
    </div>
  );
}
