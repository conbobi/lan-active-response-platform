import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  FiSend,
  FiExternalLink,
  FiShield,
  FiAlertCircle,
  FiSquare,
  FiClock,
  FiSearch,
  FiChevronDown,
  FiChevronRight,
  FiCheckCircle,
  FiCpu,
} from 'react-icons/fi';
import Button from '../ui/Button';
import toast from 'react-hot-toast';
import { createRuleJob, getCveAgentStatus, streamCveAgentChat } from '../../api/cveAgent';
import { PATCH_LABELS } from '../../api/vulnIntel';

function nowHHMM() {
  return new Date().toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit', hour12: false });
}

function severityPillColors(cvss, severity) {
  const sev = String(severity || '').toUpperCase();
  const score = Number(cvss);
  if (sev === 'CRITICAL' || score >= 9.0) {
    return { bg: '#DC2626', fg: '#FFFFFF', label: `CRITICAL${Number.isFinite(score) && score > 0 ? ` ${score.toFixed(1)}` : ''}` };
  }
  if (sev === 'HIGH' || score >= 7.0) {
    return { bg: '#EA580C', fg: '#FFFFFF', label: `HIGH${Number.isFinite(score) && score > 0 ? ` ${score.toFixed(1)}` : ''}` };
  }
  if (sev === 'MEDIUM' || score >= 4.0) {
    return { bg: '#D97706', fg: '#FFFFFF', label: `MEDIUM${Number.isFinite(score) && score > 0 ? ` ${score.toFixed(1)}` : ''}` };
  }
  return { bg: '#2563EB', fg: '#FFFFFF', label: sev || 'INFO' };
}

export default function CveAgentChat({
  agents = [],
  selectedAgent = '',
  onSelectAgent,
  findings = [],
  onInspectFinding,
}) {
  const navigate = useNavigate();
  const [status, setStatus] = useState(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [question, setQuestion] = useState('');
  const [streaming, setStreaming] = useState(false);
  const [messages, setMessages] = useState([]);
  const [expandedTrace, setExpandedTrace] = useState({});
  const [showHistoryOnly, setShowHistoryOnly] = useState(false);
  const abortRef = useRef(null);

  const loadStatus = useCallback(() => {
    setStatusLoading(true);
    getCveAgentStatus()
      .then((res) => setStatus(res))
      .catch((err) => setStatus({ enabled: false, detail: err?.message || 'Không kiểm tra được trạng thái CVE Agent' }))
      .finally(() => setStatusLoading(false));
  }, []);

  useEffect(() => {
    loadStatus();
    return () => abortRef.current?.abort();
  }, [loadStatus]);

  const targetName = selectedAgent || agents[0]?.agent_id || '';

  const quickPrompts = useMemo(
    () => [
      {
        label: `Tìm lỗ hổng CISA KEV trên ${targetName || 'hệ thống'}`,
        tone: 'info',
      },
      {
        label: `Phân tích CVE nghiêm trọng nhất trên ${targetName || 'máy trạm'}`,
        tone: 'critical',
      },
      {
        label: `Gợi ý rule phòng thủ cho CVE nguy kịch`,
        tone: 'medium',
      },
    ],
    [targetName]
  );

  // Real top CVE cards for the selected agent (prioritizing KEV & high CVSS)
  const topAgentFindings = useMemo(() => {
    const scoped = targetName
      ? findings.filter((f) => f.agent_id === targetName)
      : findings;
    return [...scoped]
      .sort((a, b) => {
        if (Boolean(b.kev) !== Boolean(a.kev)) return b.kev ? 1 : -1;
        return (Number(b.cvss_score) || 0) - (Number(a.cvss_score) || 0);
      })
      .slice(0, 4);
  }, [findings, targetName]);

  const matchCardsForMessage = useCallback(
    (msg) => {
      const cveRegex = /CVE-\d{4}-\d{4,7}/gi;
      const mentioned = new Set();
      for (const m of (msg.text || '').matchAll(cveRegex)) {
        mentioned.add(m[0].toUpperCase());
      }
      for (const c of msg.citations || []) {
        const raw = typeof c === 'string' ? c : `${c?.cve_id || ''} ${c?.label || ''} ${c?.url || ''}`;
        for (const m of raw.matchAll(cveRegex)) {
          mentioned.add(m[0].toUpperCase());
        }
      }
      if (mentioned.size === 0) return [];
      const matched = findings.filter((f) => mentioned.has(String(f.cve_id || '').toUpperCase()));
      const seen = new Set();
      return matched.filter((f) => {
        const k = `${f.cve_id}:${f.source_package}`;
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      }).slice(0, 4);
    },
    [findings]
  );

  const pendingRuleMsg = useMemo(
    () =>
      [...messages]
        .reverse()
        .find((m) => m.role === 'assistant' && m.action?.type === 'rule_confirm' && !m.actionResolved),
    [messages]
  );

  const handleStop = () => {
    abortRef.current?.abort();
    setStreaming(false);
  };

  const handleAsk = async (e, presetText) => {
    if (e) e.preventDefault();
    const q = (presetText ?? question).trim();
    if (streaming || q.length === 0) return;
    // VIỆC 2: a short "có"/"ok" right after a rule-confirm prompt means "yes, create the draft"
    const affirmed = /^(có|co|ok|oke|okay|đồng ý|dong y|tạo đi|tao di|duyệt|duyet|yes|y)[\s.!]*$/i.test(q);
    if (affirmed && pendingRuleMsg) {
      setMessages((prev) => [...prev, { id: `u_${Date.now()}`, role: 'user', text: q, sentAt: nowHHMM() }]);
      if (!presetText) setQuestion('');
      await confirmRuleFromAction(pendingRuleMsg);
      return;
    }
    if (q.length < 3) return;

    const assistantId = `msg_${Date.now()}`;
    const sentAt = nowHHMM();
    setMessages((prev) => [
      ...prev,
      { id: `u_${Date.now()}`, role: 'user', text: q, sentAt },
      { id: assistantId, role: 'assistant', text: '', citations: [], missing: [], meta: null, error: null, done: false },
    ]);
    if (!presetText) setQuestion('');

    const controller = new AbortController();
    abortRef.current = controller;
    setStreaming(true);

    try {
      await streamCveAgentChat(
        q,
        {
          onMeta: (meta) => {
            setMessages((prev) => prev.map((m) => (m.id === assistantId ? { ...m, meta } : m)));
          },
          onToken: (chunk) => {
            setMessages((prev) =>
              prev.map((m) => (m.id === assistantId ? { ...m, text: m.text + chunk } : m))
            );
          },
          onCitations: (payload) => {
            setMessages((prev) =>
              prev.map((m) =>
                m.id === assistantId
                  ? {
                      ...m,
                      citations: Array.isArray(payload.citations) ? payload.citations : [],
                      missing: Array.isArray(payload.missing) ? payload.missing : [],
                    }
                  : m
              )
            );
          },
          onAction: (payload) => {
            setMessages((prev) => prev.map((m) => (m.id === assistantId ? { ...m, action: payload } : m)));
          },
          onSuggestions: (payload) => {
            const items = Array.isArray(payload?.items) ? payload.items.filter((s) => typeof s === 'string').slice(0, 4) : [];
            setMessages((prev) => prev.map((m) => (m.id === assistantId ? { ...m, suggestions: items } : m)));
          },
          onError: (detail) => {
            setMessages((prev) => prev.map((m) => (m.id === assistantId ? { ...m, error: detail } : m)));
          },
          onDone: () => {
            setMessages((prev) => prev.map((m) => (m.id === assistantId ? { ...m, done: true } : m)));
          },
        },
        controller.signal
      );
    } catch (err) {
      if (err?.name !== 'AbortError') {
        setMessages((prev) =>
          prev.map((m) =>
            m.id === assistantId
              ? { ...m, error: err?.message || 'Lỗi kết nối stream trợ lý CVE', done: true }
              : m
          )
        );
      }
    } finally {
      abortRef.current = null;
      setStreaming(false);
    }
  };

  const [creatingJobKey, setCreatingJobKey] = useState(null);

  const openRuleDrafterForFinding = async (f, extraCitations = []) => {
    const key = f?.id || f?.cve_id;
    const urls = [
      ...extraCitations,
      ...(f?.cve_id ? [`https://nvd.nist.gov/vuln/detail/${f.cve_id}`] : []),
    ].filter(Boolean);
    const seedText = `Phát hiện khai thác hoặc hành vi bất thường liên quan đến ${f.cve_id} trên gói ${f.source_package} (${f.installed_version}) tại máy ${f.agent_id}`;
    setCreatingJobKey(key);
    try {
      const job = await createRuleJob({
        cve_id: f.cve_id,
        input_text: seedText,
        citations: urls,
      });
      navigate(`/ai-dashboard/harvest?job_id=${encodeURIComponent(job.job_id)}`);
    } catch (err) {
      if (err?.status === 404 || err?.response?.status === 404) {
        toast.error('CVE Agent đang tắt (AI_CVE_AGENT_ENABLED=false) — mở trang Harvest thủ công');
        navigate(`/ai-dashboard/harvest?cve=${encodeURIComponent(f.cve_id || '')}`, {
          state: { cveCitations: urls, seedPrompt: seedText },
        });
      } else {
        toast.error(err?.message || 'Không thể tạo job soạn Rule từ CVE này');
      }
    } finally {
      setCreatingJobKey(null);
    }
  };

  const confirmRuleFromAction = async (msg) => {
    const action = msg?.action;
    if (!action?.cve_id) return;
    const jobKey = `confirm_${msg.id}`;
    setCreatingJobKey(jobKey);
    try {
      const job = await createRuleJob({
        cve_id: action.cve_id,
        input_text: action.input_text || undefined,
        citations: Array.isArray(action.citations) ? action.citations : [],
      });
      setMessages((prev) => prev.map((m) => (m.id === msg.id ? { ...m, actionResolved: 'created' } : m)));
      toast.success(`Đã tạo bản nháp rule cho ${action.cve_id} (chỉ cảnh báo) — mở AI Harvest để duyệt`);
      navigate(`/ai-dashboard/harvest?job_id=${encodeURIComponent(job.job_id)}`);
    } catch (err) {
      if (err?.status === 404 || err?.response?.status === 404) {
        toast.error('CVE Agent đang tắt (AI_CVE_AGENT_ENABLED=false) — mở trang Harvest thủ công');
        navigate(`/ai-dashboard/harvest?cve=${encodeURIComponent(action.cve_id)}`, {
          state: { cveCitations: action.citations || [] },
        });
      } else {
        toast.error(err?.message || 'Không thể tạo job soạn Rule từ CVE này');
      }
    } finally {
      setCreatingJobKey(null);
    }
  };

  const declineRuleFromAction = (msg) => {
    setMessages((prev) => prev.map((m) => (m.id === msg.id ? { ...m, actionResolved: 'declined' } : m)));
  };

  const renderFindingCard = (f, extraCitations = []) => {
    const pill = severityPillColors(f.cvss_score, f.severity);
    const nvdUrl = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(f.cve_id)}`;
    return (
      <div
        key={`${f.id || f.cve_id}:${f.source_package}`}
        style={{
          background: 'var(--bg-surface)',
          border: '1px solid var(--border-subtle)',
          borderRadius: '12px',
          padding: '0.8rem 0.95rem',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.45rem',
          boxShadow: 'var(--shadow-sm)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
          <strong style={{ fontSize: '0.86rem', color: 'var(--text-primary)', fontFamily: 'var(--font-mono)' }}>
            {f.cve_id}
          </strong>
          <span
            style={{
              background: pill.bg,
              color: pill.fg,
              fontSize: '0.68rem',
              fontWeight: 700,
              padding: '2px 7px',
              borderRadius: '999px',
            }}
          >
            {pill.label}
          </span>
          {f.kev && (
            <span
              style={{
                background: '#991B1B',
                color: '#FFFFFF',
                fontSize: '0.68rem',
                fontWeight: 700,
                padding: '2px 7px',
                borderRadius: '999px',
              }}
            >
              CISA KEV
            </span>
          )}
          <span
            style={{
              background: 'var(--bg-subtle)',
              color: 'var(--text-secondary)',
              border: '1px solid var(--border-strong)',
              fontSize: '0.72rem',
              fontFamily: 'var(--font-mono)',
              padding: '1px 8px',
              borderRadius: '999px',
            }}
          >
            {f.source_package} ({f.installed_version})
          </span>
        </div>

        <div style={{ fontSize: '0.8rem', color: 'var(--text-body)', lineHeight: 1.45 }}>
          {f.summary || f.description || `Phát hiện trên gói ${f.source_package} · Trạng thái vá: ${PATCH_LABELS[f.patch_status] || f.patch_status || 'Chưa rõ'}${f.fixed_version ? ` (bản vá ${f.fixed_version})` : ''}.`}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap', marginTop: '0.15rem' }}>
          <button
            type="button"
            className="btn-ai"
            disabled={creatingJobKey === (f?.id || f?.cve_id)}
            onClick={() => openRuleDrafterForFinding(f, extraCitations)}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '5px',
              borderRadius: '8px',
              padding: '0.36rem 0.78rem',
              fontSize: '0.76rem',
              fontWeight: 700,
              cursor: creatingJobKey === (f?.id || f?.cve_id) ? 'wait' : 'pointer',
              opacity: creatingJobKey === (f?.id || f?.cve_id) ? 0.7 : 1,
            }}
          >
            <FiShield size={12} /> {creatingJobKey === (f?.id || f?.cve_id) ? 'Đang tạo job...' : 'Soạn Rule từ CVE này'}
          </button>
          <button
            type="button"
            onClick={() => navigate(`/investigate?tab=process&agent=${encodeURIComponent(f.agent_id || targetName)}`)}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '5px',
              background: 'var(--btn-primary-bg)',
              color: '#FFFFFF',
              border: 'none',
              borderRadius: '7px',
              padding: '0.32rem 0.7rem',
              fontSize: '0.75rem',
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            <FiSearch size={12} /> Xem tiến trình
          </button>
          {onInspectFinding && (
            <button
              type="button"
              onClick={() => onInspectFinding(f.id)}
              style={{
                background: 'var(--bg-subtle)',
                color: 'var(--text-secondary)',
                border: '1px solid var(--border-strong)',
                borderRadius: '7px',
                padding: '0.3rem 0.65rem',
                fontSize: '0.74rem',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              Chi tiết bằng chứng
            </button>
          )}
          <a
            href={nvdUrl}
            target="_blank"
            rel="noreferrer"
            style={{
              marginLeft: 'auto',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '4px',
              fontSize: '0.73rem',
              color: 'var(--text-muted)',
              textDecoration: 'none',
            }}
          >
            <span>Nguồn: {f.kev ? 'CISA / NVD' : 'NVD / OSV'}</span>
            <FiExternalLink size={11} />
          </a>
        </div>
      </div>
    );
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
      <h2 style={{ margin: 0, fontSize: '0.95rem', fontWeight: 700, color: 'var(--text-primary)' }}>
        Trợ lý AI Tìm kiếm &amp; Phân tích Lỗ hổng (AI CVE Assistant)
      </h2>

      <div
        className="ai-surface-card"
        style={{
          padding: 0,
          overflow: 'hidden',
          display: 'flex',
          flexDirection: 'column',
          minHeight: 560,
          borderTop: 'none',
        }}
      >
        {/* Top Banner inside Assistant Card */}
        <div
          style={{
            background: 'var(--ai-gradient)',
            color: '#FFFFFF',
            padding: '0.82rem 1.05rem',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '0.6rem',
            flexWrap: 'wrap',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap' }}>
            <FiCpu size={16} />
            <strong style={{ fontSize: '0.88rem' }}>Trợ lý AI Khai thác &amp; Khảo sát CVE</strong>
            <span
              style={{
                background: 'rgba(255, 255, 255, 0.18)',
                border: '1px solid rgba(255, 255, 255, 0.28)',
                color: '#FFFFFF',
                fontSize: '0.7rem',
                fontWeight: 600,
                padding: '2px 8px',
                borderRadius: '999px',
              }}
            >
              {statusLoading
                ? 'Đang kiểm tra...'
                : status?.enabled
                ? 'CVE Agent: Đang bật'
                : 'CVE Agent: Tắt (chế độ xem dữ liệu)'}
            </span>
          </div>
          <button
            type="button"
            onClick={() => setShowHistoryOnly((v) => !v)}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '5px',
              background: 'rgba(255, 255, 255, 0.16)',
              color: '#FFFFFF',
              border: '1px solid rgba(255, 255, 255, 0.25)',
              borderRadius: '8px',
              padding: '0.28rem 0.65rem',
              fontSize: '0.74rem',
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            <FiClock size={12} /> Lịch sử chat ({Math.floor(messages.length / 2)})
          </button>
        </div>

        {/* Suggestion Prompt Pills */}
        <div
          style={{
            padding: '0.65rem 0.9rem',
            borderBottom: '1px solid var(--border-subtle)',
            background: 'var(--bg-surface)',
            display: 'flex',
            gap: '0.45rem',
            flexWrap: 'wrap',
          }}
        >
          {quickPrompts.map((p) => {
            const toneStyle =
              p.tone === 'critical'
                ? { bg: 'var(--sev-critical-bg)', border: 'var(--sev-critical-border)', fg: 'var(--sev-critical-fg)' }
                : p.tone === 'medium'
                ? { bg: 'var(--sev-medium-bg)', border: 'var(--sev-medium-border)', fg: 'var(--sev-medium-fg)' }
                : { bg: 'var(--sev-info-bg)', border: 'var(--sev-info-border)', fg: 'var(--sev-info-fg)' };
            return (
              <button
                key={p.label}
                type="button"
                disabled={streaming || !status?.enabled}
                onClick={() => handleAsk(null, p.label)}
                style={{
                  background: toneStyle.bg,
                  border: `1px solid ${toneStyle.border}`,
                  color: toneStyle.fg,
                  fontSize: '0.73rem',
                  fontWeight: 600,
                  padding: '0.28rem 0.65rem',
                  borderRadius: '999px',
                  cursor: streaming || !status?.enabled ? 'not-allowed' : 'pointer',
                  opacity: !status?.enabled ? 0.65 : 1,
                }}
              >
                {p.label}
              </button>
            );
          })}
        </div>

        {/* Conversation & Real CVE Cards Area */}
        <div
          style={{
            flex: 1,
            padding: '0.9rem',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.75rem',
            overflowY: 'auto',
            maxHeight: 540,
            background: 'var(--bg-subtle)',
          }}
        >
          {!statusLoading && !status?.enabled && (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                padding: '0.6rem 0.85rem',
                borderRadius: '10px',
                background: 'var(--sev-medium-bg)',
                border: '1px solid var(--sev-medium-border)',
                color: 'var(--sev-medium-fg)',
                fontSize: '0.78rem',
              }}
            >
              <FiAlertCircle size={15} style={{ flexShrink: 0 }} />
              <span>
                Chat stream đang tắt trên backend (<code>AI_CVE_AGENT_ENABLED=false</code>). Bên dưới vẫn hiển thị trực tiếp các lỗ hổng thật ưu tiên cao nhất từ dữ liệu đã quét của máy trạm.
              </span>
            </div>
          )}

          {/* Initial grounded overview cards from real findings before first chat message */}
          {messages.length === 0 && !showHistoryOnly && (
            <div
              style={{
                background: 'var(--bg-surface)',
                border: '1px solid var(--border-subtle)',
                borderRadius: '12px',
                padding: '0.85rem 0.95rem',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.65rem',
              }}
            >
              <div style={{ fontSize: '0.82rem', color: 'var(--text-body)', lineHeight: 1.45 }}>
                {topAgentFindings.length > 0 ? (
                  <>
                    Dựa trên dữ liệu CISA KEV / OSV / NVD đã đối chiếu trên{' '}
                    <strong>{targetName || 'hệ thống'}</strong>, dưới đây là{' '}
                    <strong>{topAgentFindings.length}</strong> lỗ hổng ưu tiên cao nhất hiện có:
                  </>
                ) : (
                  'Chưa có lỗ hổng ảnh hưởng nào được ghi nhận cho máy trạm đang chọn. Hãy chạy thu thập Inventory và Kiểm tra lỗ hổng ở bảng bên phải hoặc đặt câu hỏi cho trợ lý CVE.'
                )}
              </div>

              {topAgentFindings.map((f) => renderFindingCard(f))}
            </div>
          )}

          {/* Live Streamed Conversation Messages */}
          {messages.map((m) => {
            if (m.role === 'user') {
              return (
                <div
                  key={m.id}
                  style={{
                    alignSelf: 'flex-end',
                    maxWidth: '82%',
                    background: 'var(--btn-primary-bg)',
                    color: '#FFFFFF',
                    padding: '0.65rem 0.9rem',
                    borderRadius: '12px 12px 2px 12px',
                    fontSize: '0.82rem',
                    lineHeight: 1.45,
                    boxShadow: 'var(--shadow-sm)',
                  }}
                >
                  <div>{m.text}</div>
                  {m.sentAt && (
                    <div style={{ fontSize: '0.68rem', opacity: 0.8, textAlign: 'right', marginTop: '0.2rem' }}>
                      Sent at {m.sentAt}
                    </div>
                  )}
                </div>
              );
            }

            const matchedCards = matchCardsForMessage(m);
            const citationUrls = (m.citations || [])
              .map((c) => (typeof c === 'string' ? c : c?.url))
              .filter(Boolean);
            const traceOpen = Boolean(expandedTrace[m.id]);

            return (
              <div
                key={m.id}
                style={{
                  background: 'var(--bg-surface)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: '12px',
                  padding: '0.85rem 0.95rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.65rem',
                }}
              >
                <div style={{ fontSize: '0.82rem', color: 'var(--text-primary)', lineHeight: 1.55, whiteSpace: 'pre-wrap' }}>
                  {m.text || (streaming ? 'Đang truy vấn dữ liệu CISA KEV / NVD và tổng hợp câu trả lời...' : '')}
                </div>

                {m.error && (
                  <div style={{ fontSize: '0.76rem', color: 'var(--sev-critical-fg)' }}>
                    Lưu ý: {m.error}
                  </div>
                )}

                {m.action?.type === 'rule_confirm' && !m.actionResolved && (
                  <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center', padding: '0.55rem 0.7rem', borderRadius: '10px', background: 'var(--sev-info-bg)', border: '1px solid var(--sev-info-border)' }}>
                    <span style={{ fontSize: '0.76rem', color: 'var(--sev-info-fg)', fontWeight: 600, marginRight: 'auto' }}>
                      Tạo rule nháp cho {m.action.cve_id}? (chỉ cảnh báo · bạn duyệt bật ở AI Harvest)
                    </span>
                    <button
                      type="button"
                      disabled={creatingJobKey === `confirm_${m.id}`}
                      onClick={() => confirmRuleFromAction(m)}
                      style={{ background: 'var(--btn-primary-bg)', color: '#FFFFFF', border: 'none', borderRadius: '8px', padding: '0.3rem 0.7rem', fontSize: '0.75rem', fontWeight: 700, cursor: creatingJobKey === `confirm_${m.id}` ? 'wait' : 'pointer' }}
                    >
                      {creatingJobKey === `confirm_${m.id}` ? 'Đang tạo…' : 'Có, tạo bản nháp'}
                    </button>
                    <button
                      type="button"
                      disabled={creatingJobKey === `confirm_${m.id}`}
                      onClick={() => declineRuleFromAction(m)}
                      style={{ background: 'var(--bg-subtle)', color: 'var(--text-secondary)', border: '1px solid var(--border-strong)', borderRadius: '8px', padding: '0.3rem 0.7rem', fontSize: '0.75rem', fontWeight: 600, cursor: 'pointer' }}
                    >
                      Không
                    </button>
                  </div>
                )}
                {m.actionResolved === 'created' && (
                  <div style={{ fontSize: '0.76rem', color: 'var(--sev-info-fg)' }}>
                    ✓ Đã tạo bản nháp rule (chỉ cảnh báo). Mở AI Harvest để xem các bước và duyệt kích hoạt.
                  </div>
                )}
                {m.actionResolved === 'declined' && (
                  <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                    Đã bỏ qua — không tạo rule.
                  </div>
                )}

                {Array.isArray(m.suggestions) && m.suggestions.length > 0 && m.done && (
                  <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center' }}>
                    <span style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>Hỏi tiếp:</span>
                    {m.suggestions.map((s) => (
                      <button
                        key={s}
                        type="button"
                        disabled={streaming}
                        onClick={() => handleAsk(null, s)}
                        style={{ background: 'var(--bg-subtle)', color: 'var(--text-primary)', border: '1px solid var(--border-strong)', borderRadius: '999px', padding: '0.28rem 0.7rem', fontSize: '0.75rem', fontWeight: 600, cursor: streaming ? 'not-allowed' : 'pointer' }}
                      >
                        {s}
                      </button>
                    ))}
                  </div>
                )}

                {matchedCards.length > 0 && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                    {matchedCards.map((f) => renderFindingCard(f, citationUrls))}
                  </div>
                )}

                {Array.isArray(m.citations) && m.citations.length > 0 && (
                  <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                    {m.citations.map((c, idx) => {
                      const url = typeof c === 'string' ? c : c?.url;
                      const label = typeof c === 'string' ? c : c?.label || c?.cve_id || c?.id || url;
                      return (
                        <a
                          key={idx}
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '4px',
                            padding: '2px 8px',
                            borderRadius: '6px',
                            background: 'var(--sev-info-bg)',
                            border: '1px solid var(--sev-info-border)',
                            color: 'var(--sev-info-fg)',
                            fontSize: '0.72rem',
                            fontWeight: 600,
                            textDecoration: 'none',
                          }}
                        >
                          <span>{label}</span>
                          <FiExternalLink size={11} />
                        </a>
                      );
                    })}
                  </div>
                )}

                {/* Collapsible Evidence Collection Trace Strip */}
                {(m.meta || m.done) && m.meta?.source !== 'clarify' && (
                  <div
                    style={{
                      borderTop: '1px solid var(--border-subtle)',
                      paddingTop: '0.5rem',
                    }}
                  >
                    <button
                      type="button"
                      onClick={() => setExpandedTrace((prev) => ({ ...prev, [m.id]: !prev[m.id] }))}
                      style={{
                        width: '100%',
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        background: 'var(--sev-success-bg)',
                        border: '1px solid var(--sev-success-border)',
                        color: 'var(--sev-success-fg)',
                        borderRadius: '8px',
                        padding: '0.4rem 0.7rem',
                        fontSize: '0.75rem',
                        fontWeight: 600,
                        cursor: 'pointer',
                      }}
                    >
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                        {traceOpen ? <FiChevronDown size={13} /> : <FiChevronRight size={13} />}
                        {m.meta?.source === 'internal'
                          ? 'Nguồn: dữ liệu của chính hệ thống này (tính trực tiếp, không gửi ra ngoài)'
                          : `Xem các bước thu thập (CVE Agent · Đọc CISA KEV / NVD · ${m.meta?.rows ?? 0} bản ghi)`}
                      </span>
                      <FiCheckCircle size={13} />
                    </button>
                    {traceOpen && (
                      <div style={{ marginTop: '0.45rem', fontSize: '0.75rem', color: 'var(--text-secondary)', padding: '0.45rem 0.65rem', background: 'var(--bg-subtle)', borderRadius: '8px' }}>
                        {m.meta?.source === 'internal'
                          ? <div>• Số liệu đếm từ cơ sở dữ liệu của hệ thống lúc hỏi (sự cố, máy trạm, kết quả quét lỗ hổng).</div>
                          : <div>• Bản ghi khớp trong cache CVE/KEV: <strong>{m.meta?.rows ?? 0}</strong></div>}
                        <div>• Độ đầy đủ căn cứ: <strong>{m.meta?.sufficient ? 'Đủ dữ liệu đối chiếu' : 'Thiếu một phần dữ liệu'}</strong></div>
                        {Array.isArray(m.missing) && m.missing.length > 0 && (
                          <div>• Dữ liệu còn thiếu: {m.missing.join(', ')}</div>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Bottom Chat Input Bar */}
        <form
          onSubmit={handleAsk}
          style={{
            padding: '0.75rem 0.9rem',
            borderTop: '1px solid var(--border-subtle)',
            background: 'var(--bg-surface)',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.5rem',
          }}
        >
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Hỏi về lỗ hổng, CVE hoặc yêu cầu phân tích cho máy trạm..."
              maxLength={500}
              disabled={streaming || !status?.enabled}
              style={{
                flex: 1,
                background: 'var(--bg-input)',
                color: 'var(--text-primary)',
                border: '1px solid var(--border-strong)',
                borderRadius: '10px',
                padding: '0.55rem 0.85rem',
                fontSize: '0.83rem',
              }}
            />
            {streaming ? (
              <Button type="button" variant="danger" size="sm" iconLeft={<FiSquare size={13} />} onClick={handleStop}>
                Dừng
              </Button>
            ) : (
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={!status?.enabled || question.trim().length < 3}
                iconLeft={<FiSend size={13} />}
              >
                Gửi
              </Button>
            )}
          </div>
          {agents.length > 0 && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.74rem', color: 'var(--text-muted)' }}>
              <select
                value={targetName}
                onChange={(e) => onSelectAgent && onSelectAgent(e.target.value)}
                aria-label="Chọn máy trạm ngữ cảnh"
                style={{
                  background: 'var(--bg-subtle)',
                  color: 'var(--text-primary)',
                  border: '1px solid var(--border-strong)',
                  borderRadius: '7px',
                  padding: '0.22rem 0.55rem',
                  fontSize: '0.75rem',
                  fontFamily: 'var(--font-mono)',
                }}
              >
                {agents.map((a) => (
                  <option key={a.agent_id} value={a.agent_id}>
                    {a.agent_id}
                  </option>
                ))}
              </select>
              {status?.enabled && (
                <span>
                  Cache: {status.cve_cached ?? 0} CVE · {status.kev_cached ?? 0} KEV
                </span>
              )}
            </div>
          )}
        </form>
      </div>
    </div>
  );
}
