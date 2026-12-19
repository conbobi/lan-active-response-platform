import { useEffect, useState } from 'react';
import { FiCpu, FiDatabase, FiFileText } from 'react-icons/fi';
import { getVulnReport, listVulnAnalyses, startVulnAnalysis } from '../../api/vulnIntel';
import useRunTrace from '../../hooks/useRunTrace';
import ReasoningTracePanel from '../ai/ReasoningTracePanel';
import CertaintyBadge from '../ai/CertaintyBadge';

const muted = { color: 'var(--text-muted)', fontSize: '0.78rem' };
const btn = { background: 'var(--sev-ai-bg)', border: '1px solid var(--sev-ai-border)', color: 'var(--sev-ai-fg)',
              borderRadius: 6, padding: '0.35rem 0.7rem', cursor: 'pointer', fontSize: '0.8rem', fontWeight: 600,
              display: 'inline-flex', alignItems: 'center', gap: '0.35rem' };

export function VulnAnswer({ result }) {
  if (!result) return null;
  const ai = result.conclusion_source === 'AI_INFERENCE';
  const checks = result.validation_results || [];
  return (
    <div data-testid="vuln-answer" style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
      <span data-testid="vuln-answer-source" style={{ fontSize: '0.72rem', fontWeight: 700, color: ai ? 'var(--sev-ai-fg)' : 'var(--text-muted)' }}>
        {ai ? <><FiCpu size={11} /> Phân tích AI ({result.model_name}) đã qua kiểm chứng {checks.filter((c) => c.passed).length}/{checks.length}</>
          : <><FiDatabase size={11} /> Tổng hợp từ dữ liệu — không phải AI</>}
      </span>
      <div data-testid="vuln-answer-conclusion" style={{ fontSize: '0.86rem', color: 'var(--text-primary)', lineHeight: 1.55 }}>{result.conclusion}</div>
      {result.impact && <div style={{ fontSize: '0.8rem', color: 'var(--text-body, var(--text-secondary))' }}><span style={muted}>Ảnh hưởng: </span>{result.impact}</div>}
      {result.recommendations?.length > 0 && (
        <div>
          <div style={{ ...muted, fontWeight: 700 }}>Khuyến nghị (cần phê duyệt, hệ thống không tự thực hiện)</div>
          <ul style={{ margin: '0.2rem 0 0', paddingLeft: '1.1rem' }}>
            {result.recommendations.map((r, i) => <li key={i} style={{ fontSize: '0.8rem', color: 'var(--text-body, var(--text-secondary))' }}>{r.text}</li>)}
          </ul>
        </div>
      )}
      {result.verification_steps?.length > 0 && (
        <div>
          <div style={{ ...muted, fontWeight: 700 }}>Cách kiểm chứng an toàn</div>
          <ul style={{ margin: '0.2rem 0 0', paddingLeft: '1.1rem' }}>
            {result.verification_steps.map((s, i) => <li key={i} style={{ fontSize: '0.8rem', color: 'var(--text-body, var(--text-secondary))' }}>{s}</li>)}
          </ul>
        </div>
      )}
      <details>
        <summary style={{ ...muted, cursor: 'pointer' }}>Dữ kiện đã dùng ({result.observed_facts?.length || 0})</summary>
        {(result.observed_facts || []).map((f) => (
          <div key={f.fact_id} style={{ display: 'flex', gap: '0.4rem', fontSize: '0.76rem', color: 'var(--text-body, var(--text-secondary))', marginTop: '0.25rem' }}>
            <code style={{ fontSize: '0.68rem', color: 'var(--text-muted)' }}>{f.fact_id}</code>
            <CertaintyBadge certainty={f.certainty} /> <span>{f.statement}</span>
          </div>
        ))}
      </details>
      {result.limitations?.length > 0 && (
        <div data-testid="vuln-answer-limitations" style={{ ...muted }}>
          {result.limitations.map((l, i) => <div key={i}>• {l}</div>)}
        </div>
      )}
    </div>
  );
}

function download(name, text) {
  const blob = new Blob([text], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function VulnAnalysis({ agentId, findingId, analyzeAction, onChanged }) {
  const trace = useRunTrace(agentId ? `vuln-analysis-run:${agentId}` : null);
  const [runs, setRuns] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [report, setReport] = useState(null);
  const [notice, setNotice] = useState(null);

  const refresh = () => agentId && listVulnAnalyses(agentId).then((r) => setRuns(r?.items || [])).catch(() => {});
  useEffect(() => { refresh(); }, [agentId]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (trace.status && trace.status !== 'RUNNING') refresh(); }, [trace.status]); // eslint-disable-line react-hooks/exhaustive-deps

  const analyze = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await startVulnAnalysis(agentId, findingId);
      if (res.status === 'blocked') {
        // Nothing to analyse yet: the backend says what is missing; no run was created.
        setNotice(res.message);
      } else {
        if (res.reused) setNotice('Dữ liệu không đổi: hiển thị lần phân tích đã có thay vì chạy lại mô hình.');
        trace.attach(res.run_id);
        refresh();
      }
      onChanged?.();
    } catch (e) {
      setError(e?.message || 'Không bắt đầu được phân tích');
    } finally {
      setBusy(false);
    }
  };
  const makeReport = async () => {
    setError(null);
    try {
      const text = await getVulnReport(agentId);
      setReport(text);
      download(`larp-cve-${agentId}.md`, text);
    } catch (e) {
      setError(e?.message || 'Không tạo được báo cáo');
    }
  };
  const running = trace.status === 'RUNNING' || trace.status === 'CREATED';
  const canAnalyze = analyzeAction ? analyzeAction.enabled : true;
  return (
    <div data-testid="vuln-analysis" className="card" style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
      <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
        <strong style={{ color: 'var(--text-primary)' }}>Agent {agentId}</strong>
        <button data-testid="vuln-analyze" type="button" style={canAnalyze ? btn : { ...btn, opacity: 0.45, cursor: 'not-allowed' }}
                disabled={busy || running || !canAnalyze} title={canAnalyze ? '' : analyzeAction?.reason} onClick={analyze}>
          <FiCpu size={13} /> {findingId ? 'Phân tích CVE này bằng AI' : 'Phân tích bằng AI'}
        </button>
        <button data-testid="vuln-report" type="button" style={btn} onClick={makeReport}>
          <FiFileText size={13} /> Tạo báo cáo Markdown
        </button>
        <span style={muted}>Chỉ đọc: AI không tự vá, không đổi firewall, không tạo CVE.</span>
      </div>
      {!canAnalyze && analyzeAction?.reason && !running && (
        <div data-testid="vuln-analyze-reason" style={{ ...muted, color: 'var(--sev-medium-fg)' }}>{analyzeAction.reason}</div>
      )}
      {notice && <div data-testid="vuln-analyze-notice" style={{ fontSize: '0.8rem', color: 'var(--sev-info-fg)' }}>{notice}</div>}
      {error && <div style={{ color: 'var(--sev-critical-fg)', fontSize: '0.8rem' }}>{error}</div>}
      {trace.error && <div style={{ color: 'var(--sev-medium-fg)', fontSize: '0.8rem' }}>{trace.error}</div>}
      {(trace.runId || runs.length > 0) && (
        <ReasoningTracePanel runs={runs} activeRun={trace.run} events={trace.events} streaming={trace.streaming}
                             onSelectRun={(id) => trace.attach(id)} onRetry={analyze}
                             emptyText="Chọn một lần phân tích trước đó hoặc bấm Phân tích bằng AI." />
      )}
      {trace.run?.result && <VulnAnswer result={trace.run.result} />}
      {report && (
        <details data-testid="vuln-report-preview">
          <summary style={{ ...muted, cursor: 'pointer' }}>Xem trước báo cáo Markdown ({report.length} ký tự, đã tải xuống)</summary>
          <pre style={{ whiteSpace: 'pre-wrap', fontSize: '0.74rem', background: 'var(--code-bg)', color: 'var(--code-fg)', border: '1px solid var(--code-border)', borderRadius: 6, padding: '0.75rem', maxHeight: 420, overflow: 'auto' }}>{report}</pre>
        </details>
      )}
    </div>
  );
}
