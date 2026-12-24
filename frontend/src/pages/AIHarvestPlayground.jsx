import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import toast from 'react-hot-toast';
import {
  FiArrowLeft,
  FiCheckCircle,
  FiClock,
  FiCpu,
  FiEdit3,
  FiExternalLink,
  FiEye,
  FiPlay,
  FiRefreshCw,
  FiSend,
  FiShield,
  FiXCircle,
  FiAlertCircle,
  FiLoader,
} from 'react-icons/fi';
import {
  approveRuleJob,
  createRuleJob,
  getCveAgentStatus,
  listRuleJobs,
  rejectRuleJob,
  streamRuleJob,
  updateRuleJobDraft,
} from '../api/cveAgent';
import Button from '../components/ui/Button';
import CodeViewer from '../components/ui/CodeViewer';
import ValidationResultPanel from '../components/ai/ValidationResultPanel';
import { SLOW_STEP_HINTS, formatElapsed, rulePhases, stepElapsedMs } from '../components/ai/ruleProgress';
import './AIHarvestPlayground.css';

const QUICK_SAMPLES = [
  {
    label: 'Web Python sinh shell nối lệnh (Linux)',
    cve: '',
    text: 'Báo động mức cao khi ứng dụng web Python (vulnerable_web/app.py) trên Linux sinh ra tiến trình shell sh, bash hoặc dash có nối lệnh (;, |, &&, $()).',
  },
  {
    label: 'Dán báo cáo CTI — Web Server Spawning Shell',
    cve: '',
    text: 'Adversaries exploit web application vulnerabilities (RCE, command injection) on Linux web servers (python3, nginx, apache2) to spawn interactive shells (/bin/sh, /bin/bash) executing whoami, id, or curl.',
  },
  {
    label: 'CVE-2021-44228 (Log4Shell)',
    cve: 'CVE-2021-44228',
    text: 'Phát hiện tiến trình Java/web sinh shell bất thường liên quan khai thác CVE-2021-44228 trên Linux.',
  },
];

const JOB_STATUS_META = {
  queued: { label: 'Đang chờ tới lượt', tone: 'info' },
  drafting: { label: 'Đang trích ý và soạn bản nháp', tone: 'info' },
  validating: { label: 'Agent B đang kiểm định bản nháp', tone: 'medium' },
  // Soạn và kiểm định đã xong: việc còn lại là quyết định của người duyệt, không phải hệ thống còn đang chạy.
  needs_review: { label: 'Đã soạn xong — chờ bạn duyệt (luật chưa được bật)', tone: 'medium' },
  approved: { label: 'Đang ghi luật và chính sách', tone: 'info' },
  active: { label: 'Đã duyệt và bật — chỉ cảnh báo, không tự chặn', tone: 'success' },
  rejected: { label: 'Đã từ chối', tone: 'neutral' },
  failed: { label: 'Thất bại', tone: 'critical' },
};

function statusBadgeStyle(tone) {
  if (tone === 'success') return { bg: 'var(--sev-success-bg)', border: 'var(--sev-success-border)', fg: 'var(--sev-success-fg)' };
  if (tone === 'critical') return { bg: 'var(--sev-critical-bg)', border: 'var(--sev-critical-border)', fg: 'var(--sev-critical-fg)' };
  if (tone === 'medium') return { bg: 'var(--sev-medium-bg)', border: 'var(--sev-medium-border)', fg: 'var(--sev-medium-fg)' };
  if (tone === 'info') return { bg: 'var(--sev-info-bg)', border: 'var(--sev-info-border)', fg: 'var(--sev-info-fg)' };
  return { bg: 'var(--sev-neutral-bg)', border: 'var(--sev-neutral-border)', fg: 'var(--sev-neutral-fg)' };
}

export default function AIHarvestPlayground() {
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();

  const urlJobId = searchParams.get('job_id') || '';
  const [agentStatus, setAgentStatus] = useState(null);
  const [cveIdInput, setCveIdInput] = useState(searchParams.get('cve') || '');
  const [inputText, setInputText] = useState(
    searchParams.get('prompt') || location.state?.seedPrompt || ''
  );
  const [attachedCitations] = useState(
    Array.isArray(location.state?.cveCitations) ? location.state.cveCitations : []
  );

  const [submitting, setSubmitting] = useState(false);
  const [recentJobs, setRecentJobs] = useState([]);
  const [job, setJob] = useState(null);
  const [steps, setSteps] = useState([]);
  const [streaming, setStreaming] = useState(false);
  const [streamError, setStreamError] = useState('');

  // Editable draft YAML state
  const [editableYaml, setEditableYaml] = useState('');
  const [previewMode, setPreviewMode] = useState(false);
  const [revalidating, setRevalidating] = useState(false);
  const [approving, setApproving] = useState(false);
  const [rejecting, setRejecting] = useState(false);

  const streamAbortRef = useRef(null);

  // Đồng hồ cho bước đang chạy: chỉ chạy khi backend báo có bước 'running', và tính từ started_at của backend.
  const [now, setNow] = useState(() => Date.now());
  const hasRunningStep = steps.some((s) => s.status === 'running');
  useEffect(() => {
    if (!hasRunningStep) return undefined;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [hasRunningStep]);

  const loadRecentJobs = useCallback(() => {
    listRuleJobs(20)
      .then((items) => setRecentJobs(items))
      .catch(() => {});
  }, []);

  useEffect(() => {
    getCveAgentStatus()
      .then(setAgentStatus)
      .catch(() => setAgentStatus({ enabled: false }));
    loadRecentJobs();
  }, [loadRecentJobs]);

  // Subscribe to SSE whenever urlJobId changes (survives reload / leaving & returning!)
  useEffect(() => {
    streamAbortRef.current?.abort();
    setStreamError('');

    if (!urlJobId) {
      setJob(null);
      setSteps([]);
      setEditableYaml('');
      setStreaming(false);
      return undefined;
    }

    const controller = new AbortController();
    streamAbortRef.current = controller;
    setStreaming(true);

    streamRuleJob(
      urlJobId,
      {
        onSnapshot: (snap) => {
          setJob(snap);
          if (Array.isArray(snap.steps)) setSteps(snap.steps);
          if (snap.draft_yaml) setEditableYaml(snap.draft_yaml);
          if (snap.source_cve_id) setCveIdInput(snap.source_cve_id);
          if (snap.input_text) setInputText(snap.input_text);
        },
        onStep: (entry) => {
          setSteps((prev) => {
            const idx = prev.findIndex((s) => s.step === entry.step);
            if (idx >= 0) {
              const next = [...prev];
              next[idx] = entry;
              return next;
            }
            return [...prev, entry];
          });
        },
        onStatus: (st) => {
          setJob((prev) =>
            prev
              ? { ...prev, status: st.status, error_message: st.error_message ?? prev.error_message }
              : { job_id: st.job_id, status: st.status, error_message: st.error_message }
          );
        },
        onDraft: (d) => {
          setJob((prev) =>
            prev
              ? { ...prev, rule_name: d.rule_name, draft_yaml: d.draft_yaml, source_links: d.source_links || prev.source_links }
              : prev
          );
          if (d.draft_yaml) setEditableYaml(d.draft_yaml);
        },
        onValidation: (v) => {
          setJob((prev) => (prev ? { ...prev, validation_result: v } : prev));
        },
        onError: (detail) => {
          setStreamError(detail);
        },
        onDone: (finalSnap) => {
          if (finalSnap?.job_id) {
            setJob(finalSnap);
            if (Array.isArray(finalSnap.steps)) setSteps(finalSnap.steps);
            if (finalSnap.draft_yaml) setEditableYaml(finalSnap.draft_yaml);
          }
          setStreaming(false);
          loadRecentJobs();
        },
      },
      controller.signal
    ).catch((err) => {
      if (err?.name !== 'AbortError') {
        setStreamError(err?.message || 'Không kết nối được luồng tiến trình job');
        setStreaming(false);
      }
    });

    return () => {
      controller.abort();
    };
  }, [urlJobId, loadRecentJobs]);

  const handleStartJob = async (e) => {
    if (e) e.preventDefault();
    const cve = cveIdInput.trim().toUpperCase();
    const txt = inputText.trim();
    if (!cve && !txt) {
      toast.error('Vui lòng nhập mô tả hành vi/CTI hoặc mã CVE');
      return;
    }
    setSubmitting(true);
    setStreamError('');
    try {
      const created = await createRuleJob({
        cve_id: cve || null,
        input_text: txt || null,
        citations: attachedCitations.length > 0 ? attachedCitations : null,
      });
      if (created.deduplicated) {
        toast('Đã tìm thấy job trùng khớp — mở lại trạng thái hiện tại', { icon: 'ℹ️' });
      } else {
        toast.success('Đã tạo job phân tích & soạn Rule nháp');
      }
      setSearchParams({ job_id: created.job_id });
      loadRecentJobs();
    } catch (err) {
      toast.error(err?.message || 'Không thể tạo job (kiểm tra cờ AI_CVE_AGENT_ENABLED)');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSaveAndRevalidate = async () => {
    if (!job?.job_id || !editableYaml.trim()) return;
    setRevalidating(true);
    try {
      const updated = await updateRuleJobDraft(job.job_id, editableYaml);
      setJob(updated);
      setSteps(updated.steps || []);
      toast.success('Đã lưu nháp và chạy lại Agent B thành công');
      loadRecentJobs();
    } catch (err) {
      toast.error(err?.message || 'Không thể kiểm định lại nháp');
    } finally {
      setRevalidating(false);
    }
  };

  const handleApprove = async () => {
    if (!job?.job_id) return;
    setApproving(true);
    try {
      const res = await approveRuleJob(job.job_id, {
        draft_yaml: editableYaml || job.draft_yaml,
        citations: job.source_links || [],
      });
      if (res?.job) {
        setJob(res.job);
        setSteps(res.job.steps || []);
      }
      toast.success(res?.message || 'Đã duyệt rule và đồng bộ sang Policies (chế độ chỉ cảnh báo)!');
      loadRecentJobs();
    } catch (err) {
      toast.error(err?.message || 'Không thể duyệt rule (yêu cầu quyền admin và Agent B hỗ trợ engine)');
    } finally {
      setApproving(false);
    }
  };

  const handleReject = async () => {
    if (!job?.job_id) return;
    setRejecting(true);
    try {
      const updated = await rejectRuleJob(job.job_id);
      setJob(updated);
      toast('Đã từ chối rule nháp (không ghi vào detection_rules / Policies)');
      loadRecentJobs();
    } catch (err) {
      toast.error(err?.message || 'Không thể từ chối job');
    } finally {
      setRejecting(false);
    }
  };

  const statusMeta = JOB_STATUS_META[job?.status] || { label: job?.status || 'Chưa chạy', tone: 'neutral' };
  const badgeStyle = statusBadgeStyle(statusMeta.tone);
  const phases = rulePhases(steps, job?.status, now);

  const yamlChanged = Boolean(job?.draft_yaml && editableYaml !== job.draft_yaml);

  return (
    <div className="harvest-playground-root" style={{ display: 'flex', flexDirection: 'column', gap: '1rem', paddingBottom: '2.5rem' }}>
      {/* Header */}
      <div className="harvest-header" style={{ marginBottom: 0 }}>
        <button onClick={() => navigate('/ai-dashboard')} className="harvest-back-btn">
          <FiArrowLeft size={13} /> Back to AI SOC Studio
        </button>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div>
            <h1 className="harvest-title">
              <FiCpu className="harvest-title-icon" />
              AI Rule Harvest — Hợp nhất Soạn Rule &amp; Kiểm định Agent B
            </h1>
            <p className="harvest-subtitle">
              Một luồng duy nhất từ CVE hoặc mô tả / báo cáo CTI → tiến trình backend thật theo từng bước → sửa YAML nháp → Agent B kiểm định → Duyệt sang Policies (mặc định chỉ cảnh báo).
            </p>
          </div>
          <Button variant="secondary" size="sm" iconLeft={<FiShield size={13} />} onClick={() => navigate('/policies')}>
            Mở Response Policies
          </Button>
        </div>
      </div>

      {agentStatus && agentStatus.enabled === false && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.55rem',
            padding: '0.75rem 1rem',
            borderRadius: '10px',
            background: 'var(--sev-medium-bg)',
            border: '1px solid var(--sev-medium-border)',
            color: 'var(--sev-medium-fg)',
            fontSize: '0.82rem',
          }}
        >
          <FiAlertCircle size={16} style={{ flexShrink: 0 }} />
          <span>
            Tính năng Harvest Job đang tắt trên backend (<code>AI_CVE_AGENT_ENABLED=false</code>). Hãy bật cờ này trong cấu hình Manager để chạy pipeline streaming job.
          </span>
        </div>
      )}

      {/* Unified Single Input Card (Text/CTI OR CVE ID) */}
      <form
        onSubmit={handleStartJob}
        className="ai-surface-card"
        style={{ padding: '1.15rem 1.3rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
          <strong style={{ fontSize: '0.92rem', color: 'var(--text-primary)' }}>
            Nhập mô tả hành vi / dán CTI hoặc đính kèm mã CVE
          </strong>
          <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
            {QUICK_SAMPLES.map((s) => (
              <button
                key={s.label}
                type="button"
                onClick={() => {
                  setCveIdInput(s.cve);
                  setInputText(s.text);
                }}
                style={{
                  background: 'var(--bg-subtle)',
                  border: '1px solid var(--border-strong)',
                  color: 'var(--text-secondary)',
                  fontSize: '0.73rem',
                  fontWeight: 600,
                  padding: '0.26rem 0.6rem',
                  borderRadius: '999px',
                  cursor: 'pointer',
                }}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>

        <div style={{ display: 'flex', gap: '0.65rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
            <label htmlFor="harvest-cve-input" style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
              Đính kèm CVE (tuỳ chọn):
            </label>
            <input
              id="harvest-cve-input"
              type="text"
              value={cveIdInput}
              onChange={(e) => setCveIdInput(e.target.value)}
              placeholder="CVE-2021-44228"
              maxLength={32}
              style={{
                width: 175,
                background: 'var(--bg-input)',
                color: 'var(--text-primary)',
                border: '1px solid var(--border-strong)',
                borderRadius: '8px',
                padding: '0.42rem 0.65rem',
                fontSize: '0.82rem',
                fontFamily: 'var(--font-mono)',
              }}
            />
          </div>
          {attachedCitations.length > 0 && (
            <span
              style={{
                fontSize: '0.73rem',
                fontWeight: 600,
                padding: '3px 9px',
                borderRadius: '999px',
                background: 'var(--sev-info-bg)',
                color: 'var(--sev-info-fg)',
                border: '1px solid var(--sev-info-border)',
              }}
            >
              +{attachedCitations.length} trích dẫn từ Threat Intel
            </span>
          )}
        </div>

        <textarea
          rows={3}
          value={inputText}
          onChange={(e) => setInputText(e.target.value)}
          placeholder="Mô tả bằng tiếng Việt hành vi cần phát hiện HOẶC dán đoạn báo cáo CTI..."
          style={{
            width: '100%',
            background: 'var(--bg-input)',
            color: 'var(--text-primary)',
            border: '1px solid var(--border-strong)',
            borderRadius: '10px',
            padding: '0.65rem 0.85rem',
            fontSize: '0.84rem',
            resize: 'vertical',
          }}
        />

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
          <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
            An toàn Draft-only: Job không ghi vào <code>detection_rules</code> hay <code>response_policies</code> cho đến khi quản trị viên bấm <strong>Duyệt</strong>.
          </span>
          <button
            type="submit"
            className="btn-ai"
            disabled={submitting || agentStatus?.enabled === false}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.45rem',
              padding: '0.56rem 1.15rem',
              borderRadius: '9px',
              fontSize: '0.83rem',
              fontWeight: 700,
              cursor: submitting || agentStatus?.enabled === false ? 'not-allowed' : 'pointer',
              opacity: submitting || agentStatus?.enabled === false ? 0.55 : 1,
            }}
          >
            <FiSend size={14} />
            {submitting ? 'Đang tạo job...' : 'Phân tích & Soạn Rule nháp'}
          </button>
        </div>
      </form>

      {/* Recent Jobs Quick Bar (compact & subordinate) */}
      {recentJobs.length > 0 && (
        <div
          style={{
            padding: '0.5rem 0.85rem',
            borderRadius: '10px',
            background: 'var(--bg-subtle)',
            border: '1px solid var(--border-subtle)',
            display: 'flex',
            alignItems: 'center',
            gap: '0.45rem',
            flexWrap: 'wrap',
          }}
        >
          <span style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--text-muted)', display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
            <FiClock size={12} /> Gần đây:
          </span>
          {recentJobs.slice(0, 8).map((rj) => {
            const active = rj.job_id === urlJobId;
            const m = JOB_STATUS_META[rj.status] || { tone: 'neutral' };
            const st = statusBadgeStyle(m.tone);
            return (
              <button
                key={rj.job_id}
                type="button"
                onClick={() => setSearchParams({ job_id: rj.job_id })}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '0.26rem 0.65rem',
                  borderRadius: '8px',
                  fontSize: '0.74rem',
                  fontWeight: active ? 700 : 500,
                  cursor: 'pointer',
                  background: active ? 'var(--primary)' : 'var(--bg-subtle)',
                  color: active ? '#FFFFFF' : 'var(--text-primary)',
                  border: `1px solid ${active ? 'var(--primary)' : 'var(--border-strong)'}`,
                }}
              >
                <span>{rj.source_cve_id || (rj.rule_name || 'Job').slice(0, 28)}</span>
                <span
                  style={{
                    fontSize: '0.66rem',
                    fontWeight: 700,
                    padding: '1px 6px',
                    borderRadius: '999px',
                    background: active ? 'rgba(255,255,255,0.22)' : st.bg,
                    color: active ? '#FFFFFF' : st.fg,
                  }}
                >
                  {rj.status}
                </span>
              </button>
            );
          })}
        </div>
      )}

      {/* Active Job Workspace: Real Step Stream + Editable Draft + Agent B + Approve */}
      {job && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          {/* Progress & Real Backend Steps Card */}
          <div className="ai-surface-card" style={{ padding: '1.05rem 1.25rem', display: 'flex', flexDirection: 'column', gap: '0.8rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap' }}>
                <strong style={{ fontSize: '0.92rem', color: 'var(--text-primary)' }}>
                  Tiến trình xử lý Job #{job.job_id?.slice(0, 8)}
                </strong>
                {job.source_cve_id && (
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem', fontWeight: 700, padding: '2px 7px', borderRadius: '6px', background: 'var(--sev-critical-bg)', color: 'var(--sev-critical-fg)', border: '1px solid var(--sev-critical-border)' }}>
                    {job.source_cve_id}
                  </span>
                )}
                <span
                  style={{
                    fontSize: '0.74rem',
                    fontWeight: 700,
                    padding: '2px 9px',
                    borderRadius: '999px',
                    background: badgeStyle.bg,
                    color: badgeStyle.fg,
                    border: `1px solid ${badgeStyle.border}`,
                  }}
                >
                  {statusMeta.label}
                </span>
              </div>
            </div>

            {/* Ba chặng thật của lượt soạn luật: mỗi chặng gom các bước backend bên dưới, không có bước trang trí */}
            <div className="harvest-phases" aria-live="polite">
              {phases.map((ph, i) => (
                <div key={ph.key} className={`harvest-phase harvest-phase--${ph.state}`}>
                  <div className="harvest-phase__bar" />
                  <div className="harvest-phase__label">
                    {i + 1}. {ph.label}
                  </div>
                  <div className="harvest-phase__note">
                    {ph.state === 'pending' && 'chưa tới'}
                    {ph.state === 'running' && `đang chạy · ${formatElapsed(ph.elapsedMs) || '…'}`}
                    {ph.state === 'done' && `xong · ${formatElapsed(ph.elapsedMs)}`}
                    {ph.state === 'failed' && 'lỗi'}
                  </div>
                </div>
              ))}
            </div>

            {(streamError || job.error_message) && (
              <div style={{ padding: '0.6rem 0.85rem', borderRadius: '8px', background: 'var(--sev-critical-bg)', border: '1px solid var(--sev-critical-border)', color: 'var(--sev-critical-fg)', fontSize: '0.8rem' }}>
                {streamError || job.error_message}
              </div>
            )}

            {/* Real Backend Step Rows */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
              {steps.length === 0 && streaming && (
                <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                  <FiLoader size={14} className="animate-spin" /> Đang kết nối luồng sự kiện từ backend...
                </div>
              )}
              {steps.map((st) => {
                const isDone = st.status === 'completed';
                const isFail = st.status === 'failed';
                return (
                  <div
                    key={st.step}
                    title={st.source ? `Nguồn dữ liệu của bước: ${st.source}` : undefined}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'flex-start',
                      gap: '0.75rem',
                      padding: '0.6rem 0.8rem',
                      borderRadius: '10px',
                      background: 'var(--bg-subtle)',
                      border: `1px solid ${isDone ? 'var(--sev-success-border)' : isFail ? 'var(--sev-critical-border)' : 'var(--border-strong)'}`,
                    }}
                  >
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem', minWidth: 0, flex: 1 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                        {isDone ? (
                          <FiCheckCircle size={14} color="#047857" />
                        ) : isFail ? (
                          <FiXCircle size={14} color="#DC2626" />
                        ) : (
                          <FiRefreshCw size={14} color="var(--primary)" className="animate-spin" />
                        )}
                        <strong style={{ fontSize: '0.82rem', color: 'var(--text-primary)' }}>
                          {st.seq}. {st.label}
                        </strong>
                      </div>
                      <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', paddingLeft: '1.35rem' }}>
                        {st.detail}
                      </div>
                      {st.status === 'running' && SLOW_STEP_HINTS[st.step] && (
                        <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)', paddingLeft: '1.35rem' }}>
                          {SLOW_STEP_HINTS[st.step]}
                        </div>
                      )}
                    </div>
                    {stepElapsedMs(st, now) != null && (
                      <span style={{ fontSize: '0.74rem', color: st.status === 'running' ? 'var(--primary)' : 'var(--text-muted)', fontVariantNumeric: 'tabular-nums', flexShrink: 0, fontWeight: st.status === 'running' ? 700 : 400 }}>
                        {st.status === 'running' ? `đang chạy · ${formatElapsed(stepElapsedMs(st, now))}` : formatElapsed(stepElapsedMs(st, now))}
                      </span>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Editable Draft YAML + Agent B + Approve -> Policies */}
          {(editableYaml || job.draft_yaml) && (
            <div className="card" style={{ padding: '1rem 1.2rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.6rem' }}>
                <div>
                  <h2 style={{ margin: 0, fontSize: '0.94rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                    Rule Nháp (Sigma YAML) — {job.rule_name || 'Draft'}
                  </h2>
                  {Array.isArray(job.source_links) && job.source_links.length > 0 && (
                    <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', marginTop: '0.35rem' }}>
                      {job.source_links.map((url) => (
                        <a
                          key={url}
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '4px',
                            fontSize: '0.72rem',
                            fontWeight: 600,
                            padding: '2px 8px',
                            borderRadius: '6px',
                            background: 'var(--sev-info-bg)',
                            border: '1px solid var(--sev-info-border)',
                            color: 'var(--sev-info-fg)',
                            textDecoration: 'none',
                          }}
                        >
                          <span>{url}</span>
                          <FiExternalLink size={11} />
                        </a>
                      ))}
                    </div>
                  )}
                </div>

                <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
                  <Button
                    variant="secondary"
                    size="sm"
                    iconLeft={previewMode ? <FiEdit3 size={13} /> : <FiEye size={13} />}
                    onClick={() => setPreviewMode((v) => !v)}
                  >
                    {previewMode ? 'Chỉnh sửa tay' : 'Xem Highlight'}
                  </Button>
                  {job.status !== 'active' && (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={revalidating}
                      iconLeft={<FiPlay size={13} />}
                      onClick={handleSaveAndRevalidate}
                    >
                      {revalidating ? 'Agent B đang kiểm...' : yamlChanged ? 'Lưu sửa & kiểm định lại (Agent B)' : 'Kiểm định lại (Agent B)'}
                    </Button>
                  )}
                  {job.status === 'needs_review' && (
                    <>
                      <Button
                        variant="success"
                        size="sm"
                        disabled={approving}
                        iconLeft={<FiCheckCircle size={13} />}
                        onClick={handleApprove}
                      >
                        {approving ? 'Đang duyệt...' : 'Duyệt → Policies'}
                      </Button>
                      <Button
                        variant="danger"
                        size="sm"
                        disabled={rejecting}
                        iconLeft={<FiXCircle size={13} />}
                        onClick={handleReject}
                      >
                        Từ chối
                      </Button>
                    </>
                  )}
                  {job.status === 'active' && (
                    <Button
                      variant="primary"
                      size="sm"
                      iconRight={<FiExternalLink size={13} />}
                      onClick={() => navigate('/policies')}
                    >
                      Xem trong Policies
                    </Button>
                  )}
                </div>
              </div>

              {previewMode || job.status === 'active' ? (
                <CodeViewer code={editableYaml || job.draft_yaml} language="yaml" />
              ) : (
                <textarea
                  rows={14}
                  value={editableYaml}
                  onChange={(e) => setEditableYaml(e.target.value)}
                  spellCheck={false}
                  style={{
                    width: '100%',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '0.8rem',
                    lineHeight: 1.55,
                    background: 'var(--code-bg)',
                    color: 'var(--code-fg)',
                    border: '1px solid var(--code-border)',
                    borderRadius: '10px',
                    padding: '0.8rem 0.95rem',
                    resize: 'vertical',
                  }}
                />
              )}

              {job.status === 'active' && (
                <div
                  style={{
                    padding: '0.75rem 0.95rem',
                    borderRadius: '10px',
                    background: 'var(--sev-success-bg)',
                    border: '1px solid var(--sev-success-border)',
                    color: 'var(--sev-success-fg)',
                    fontSize: '0.82rem',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: '0.5rem',
                  }}
                >
                  <span>
                    ✓ Rule đã được duyệt và đồng bộ: <strong>RuleCandidate</strong> ({job.rule_candidate_id?.slice(0, 8)}) &amp;{' '}
                    <strong>ResponsePolicy</strong> ({job.policy_id}) ở chế độ mặc định <code>alert_only</code>.
                  </span>
                  <Button variant="primary" size="sm" onClick={() => navigate('/policies')}>
                    Mở Response Policies →
                  </Button>
                </div>
              )}

              {/* Agent B Validation Result Card */}
              {job.validation_result && (
                <div>
                  <ValidationResultPanel result={job.validation_result} />
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
