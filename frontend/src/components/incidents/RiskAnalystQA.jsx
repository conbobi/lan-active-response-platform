import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import {
  FiCheckCircle,
  FiChevronDown,
  FiCpu,
  FiDatabase,
  FiMaximize2,
  FiMessageSquare,
  FiMinimize2,
  FiSend,
  FiShield,
  FiUser,
  FiXCircle,
} from 'react-icons/fi';
import { askRiskAnalyst, cancelQuestionRun, listQuestionRuns, similarQuestions } from '../../api/threatMemory';
import useRunTrace from '../../hooks/useRunTrace';
import ReasoningTracePanel from '../ai/ReasoningTracePanel';
import CertaintyBadge from '../ai/CertaintyBadge';
import { CERTAINTY_LABELS } from '../ai/traceModel';
import { shortenId } from '../../i18n/viVN';

// AI Risk Analyst: the analyst asks, the backend answers with a verified, structured explanation.
// The score shown is the Detection Engine's; the model can only explain it.

const card = {
  background: 'var(--bg-secondary)', border: '1px solid var(--border-color)', borderRadius: 'var(--radius-md)',
  padding: '0.9rem 1.05rem', display: 'flex', flexDirection: 'column', gap: '0.6rem',
};
const heading = { fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-primary)', marginTop: '0.2rem' };

function Section({ title, children, testId }) {
  return (
    <div data-testid={testId} style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem' }}>
      <div style={heading}>{title}</div>
      {children}
    </div>
  );
}

function EvidenceChips({ ids, onSelect }) {
  if (!ids?.length) return null;
  return (
    <span style={{ display: 'inline-flex', gap: '0.25rem', flexWrap: 'wrap', marginLeft: '0.35rem' }}>
      {ids.slice(0, 4).map((id) => (
        <button key={id} type="button" onClick={() => onSelect?.(id)} title={`Bằng chứng ${id}`}
                style={{ background: 'rgba(59,130,246,0.1)', border: '1px solid rgba(59,130,246,0.28)', color: '#93c5fd',
                         borderRadius: '4px', padding: '0 0.3rem', fontSize: '0.66rem', fontFamily: 'monospace', cursor: 'pointer' }}>
          {shortenId(id)}
        </button>
      ))}
    </span>
  );
}

// A short, neutral note on why the model did not answer — only for genuine model unavailability.
// fast_path / pending need no note: the badge ("Trả lời từ dữ liệu sự cố (tầng 1)") already says it.
function fallbackNote(result) {
  const reason = result?.fallback_reason;
  if (!reason || result?.conclusion_source === 'AI_INFERENCE') return null;
  const seconds = result.timeout_seconds ? ` sau ${Math.round(result.timeout_seconds)} giây` : '';
  return {
    llm_timeout: `Mô hình AI chưa trả lời kịp${seconds}; câu trả lời dưới đây tổng hợp từ dữ liệu sự cố.`,
    llm_error: 'Mô hình AI tạm thời không phản hồi; câu trả lời dưới đây tổng hợp từ dữ liệu sự cố.',
    llm_busy: 'Mô hình AI đang bận một câu hỏi khác; câu trả lời dưới đây tổng hợp từ dữ liệu sự cố.',
    verification_failed: 'Câu trả lời của mô hình chưa qua kiểm chứng nên dùng bản tổng hợp từ dữ liệu sự cố.',
    cancelled: 'Đã hủy phân tích AI; hiển thị bản tổng hợp từ dữ liệu sự cố.',
    fast_path: null,
    pending: null,
  }[reason] ?? null;
}

// Tier-1 data sentences followed by the model's verified answer to the rest of the question (MIXED): each part
// keeps its own label so a data sentence is never read as the model's.
function MixedConclusion({ sentences }) {
  return (
    <div data-testid="answer-conclusion" style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
      {sentences.map((s, i) => {
        const fromAi = s.source === 'AI_INFERENCE';
        return (
          <div key={`${i}-${s.intent}`} style={{ fontSize: '0.98rem', fontWeight: 600, color: 'var(--text-primary)', lineHeight: 1.5 }}>
            <span style={{ fontSize: '0.62rem', fontWeight: 700, marginRight: '0.4rem', verticalAlign: 'middle',
                           padding: '0.04rem 0.4rem', borderRadius: '999px',
                           color: fromAi ? '#a78bfa' : '#94a3b8', border: `1px solid ${fromAi ? '#a78bfa55' : '#94a3b855'}` }}>
              {fromAi ? 'kiểm chứng AI' : 'từ dữ liệu'}
            </span>
            {s.text}
            <SentenceLinks links={s.links} />
          </div>
        );
      })}
    </div>
  );
}

// Deep links (e.g. to the Process Tree) attached to a data sentence by the intent-tree handlers.
function SentenceLinks({ links }) {
  if (!links?.length) return null;
  return (
    <span style={{ display: 'inline-flex', gap: '0.5rem', marginLeft: '0.5rem', flexWrap: 'wrap' }}>
      {links.map((l) => (
        <Link key={l.href} to={l.href} data-testid="answer-deeplink" style={{ fontSize: '0.78rem', color: '#60a5fa' }}>
          🌳 {l.label}
        </Link>
      ))}
    </span>
  );
}

function formatCachedAt(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso
    : d.toLocaleString('vi-VN', { hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit' });
}

// Default view: the certainty as a plain-language dot + label (no raw enum like "CONFIRMED").
function CertaintyLabel({ certainty }) {
  const meta = CERTAINTY_LABELS[certainty] || CERTAINTY_LABELS.UNKNOWN;
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', fontSize: '0.72rem', color: meta.color, whiteSpace: 'nowrap', flexShrink: 0 }}>
      <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: meta.color, display: 'inline-block' }} />
      {meta.label}
    </span>
  );
}

// Default view: "N bằng chứng" — a human-worded jump to the evidence, hiding raw ids (flow_/inc_/F1).
function EvidenceCount({ ids, onSelect }) {
  if (!ids?.length) return null;
  return (
    <button type="button" onClick={() => onSelect?.(ids[0])} title="Xem bằng chứng gốc"
            style={{ marginLeft: '0.4rem', background: 'none', border: 'none', padding: 0, cursor: onSelect ? 'pointer' : 'default',
                     color: '#60a5fa', fontSize: '0.72rem', textDecoration: onSelect ? 'underline dotted' : 'none' }}>
      {ids.length} bằng chứng
    </button>
  );
}

export function StructuredAnswer({ result, onSelectEvidenceRef, onOpenAssist }) {
  const [showDetails, setShowDetails] = useState(false);
  if (!result) return null;
  const mixed = result.conclusion_source === 'MIXED';
  const ai = result.conclusion_source === 'AI_INFERENCE' || mixed;
  const text = { fontSize: '0.78rem', color: 'var(--text-secondary)', lineHeight: 1.5 };
  // Point #1: lead with the answer. The conclusion reads first and largest; source/score are small badges below it.
  const topFacts = (result.observed_facts || []).slice(0, 3);
  const allFacts = result.observed_facts || [];
  const accent = ai ? '#a78bfa' : '#64748b';
  const note = fallbackNote(result);
  // Point #3: everything technical (model, raw fact ids, matched rules, validation…) lives in one fold, closed by default.
  const hasDetails = allFacts.length > 0
    || result.matched_rules?.length > 0 || result.alternative_explanations?.length > 0
    || result.missing_evidence?.length > 0 || result.validation_results?.length > 0
    || result.recommendations?.length > 0 || (result.limitations?.length || 0) > 0;
  return (
    <div data-testid="structured-answer" style={{ display: 'flex', flexDirection: 'column', gap: '0.7rem' }}>
      {/* 1. LEAD — the answer, first and largest */}
      {mixed && result.conclusion_sentences?.length ? <MixedConclusion sentences={result.conclusion_sentences} /> : (
        <div data-testid="answer-conclusion" style={{
          fontSize: '1.02rem', fontWeight: 650, color: 'var(--text-primary)', lineHeight: 1.5,
          padding: '0.1rem 0 0.1rem 0.75rem', borderLeft: `3px solid ${accent}`,
        }}>
          {result.conclusion}
          {result.conclusion_sentences?.some((s) => s.links?.length) && (
            <div style={{ marginTop: '0.35rem' }}>
              {result.conclusion_sentences.map((s, i) => <SentenceLinks key={i} links={s.links} />)}
            </div>
          )}
        </div>
      )}

      {result.intents?.includes('action_request') && onOpenAssist && (
        <div>
          <button data-testid="answer-open-assist" type="button" onClick={onOpenAssist}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.78rem',
                           padding: '0.3rem 0.7rem', borderRadius: '6px', cursor: 'pointer',
                           border: '1px solid rgba(16,185,129,0.45)', background: 'rgba(16,185,129,0.12)', color: '#6ee7b7' }}>
            <FiShield size={13} /> Mở Trợ lý ứng phó AI
          </button>
        </div>
      )}

      {/* 2. Small, neutral badges — source + score — below the answer (point #4: a badge, not a warning banner) */}
      <div style={{ display: 'flex', gap: '0.45rem', alignItems: 'center', flexWrap: 'wrap' }}>
        <span data-testid="answer-source" style={{
          fontSize: '0.68rem', fontWeight: 700, padding: '0.1rem 0.5rem', borderRadius: '999px',
          display: 'inline-flex', alignItems: 'center', gap: '0.3rem',
          color: ai ? '#a78bfa' : '#94a3b8', border: `1px solid ${ai ? '#a78bfa55' : '#94a3b855'}`,
        }}>
          {mixed ? <><FiCpu size={11} /> Dữ liệu + kiểm chứng AI</>
            : ai ? <><FiCpu size={11} /> Có kiểm chứng AI</>
              : <><FiDatabase size={11} /> Trả lời từ dữ liệu sự cố (tầng 1)</>}
          {result.cached_at && ai && (
            <span data-testid="answer-cached"> · đã lưu {formatCachedAt(result.cached_at)}</span>
          )}
        </span>
        <span data-testid="answer-risk-score" style={{
          fontSize: '0.68rem', fontWeight: 700, padding: '0.1rem 0.5rem', borderRadius: '999px',
          color: 'var(--text-secondary)', border: '1px solid var(--border-color)',
        }}>
          Risk {result.risk_score?.value}/100 · {result.risk_score?.severity}
        </span>
      </div>

      {note && (
        <div data-testid="answer-fallback-note" style={{ fontSize: '0.74rem', color: 'var(--text-tertiary)', lineHeight: 1.5 }}>
          {note}
        </div>
      )}

      {/* 3. Evidence in plain language — no raw fact ids or enums; "N bằng chứng" jumps to the source */}
      {topFacts.length > 0 && (
        <Section title="Bằng chứng" testId="answer-facts">
          {topFacts.map((f) => (
            <div key={f.fact_id} style={{ display: 'flex', gap: '0.5rem', alignItems: 'flex-start', ...text }}>
              <CertaintyLabel certainty={f.certainty} />
              <span>{f.statement}<EvidenceCount ids={f.evidence_ids} onSelect={onSelectEvidenceRef} /></span>
            </div>
          ))}
        </Section>
      )}

      {hasDetails && (
        <button
          data-testid="answer-toggle-details"
          type="button"
          onClick={() => setShowDetails((v) => !v)}
          style={{
            alignSelf: 'flex-start', display: 'inline-flex', alignItems: 'center', gap: '0.3rem',
            fontSize: '0.76rem', fontWeight: 600, cursor: 'pointer', color: 'var(--text-secondary)',
            background: 'var(--bg-secondary)', border: '1px solid var(--border-color)',
            borderRadius: '6px', padding: '0.28rem 0.65rem',
          }}
        >
          <motion.span animate={{ rotate: showDetails ? 180 : 0 }} transition={{ duration: 0.2 }} style={{ display: 'inline-flex' }}>
            <FiChevronDown size={13} />
          </motion.span>
          {showDetails ? 'Ẩn chi tiết kỹ thuật' : 'Chi tiết kỹ thuật'}
        </button>
      )}

      <AnimatePresence initial={false}>
        {showDetails && hasDetails && (
          <motion.div
            data-testid="answer-details"
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.22, ease: 'easeOut' }}
            style={{ overflow: 'hidden' }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem', paddingTop: '0.2rem' }}>
              {(result.model_name || result.attempts > 1) && (
                <div style={{ ...text, color: 'var(--text-tertiary)', fontSize: '0.74rem' }}>
                  {result.model_name && <>Mô hình: <code style={{ color: 'var(--text-secondary)' }}>{result.model_name}</code></>}
                  {result.attempts > 1 && <> · {result.attempts} lần sinh</>}
                </div>
              )}
              {allFacts.length > 0 && (
                <Section title="Dữ kiện (mã kỹ thuật & bằng chứng gốc)">
                  {allFacts.map((f) => (
                    <div key={f.fact_id} style={{ display: 'flex', gap: '0.45rem', alignItems: 'flex-start', ...text }}>
                      <code style={{ fontSize: '0.68rem', color: 'var(--text-tertiary)' }}>{f.fact_id}</code>
                      <CertaintyBadge certainty={f.certainty} />
                      <span>{f.statement}<EvidenceChips ids={f.evidence_ids} onSelect={onSelectEvidenceRef} /></span>
                    </div>
                  ))}
                </Section>
              )}

              {result.matched_rules?.length > 0 && (
                <Section title="Rule đã khớp">
                  {result.matched_rules.map((r) => (
                    <div key={r.rule_id} style={text}>
                      <code>{r.rule_id}</code>{r.label ? ` — ${r.label}` : ''}
                      {r.contribution != null ? <strong style={{ color: '#60a5fa' }}> +{r.contribution}</strong> : ''}
                      {r.reason ? ` · ${r.reason}` : ''}
                    </div>
                  ))}
                </Section>
              )}

              {result.alternative_explanations?.length > 0 && (
                <Section title="Giải thích khác cần cân nhắc">
                  {result.alternative_explanations.map((a) => (
                    <div key={a.alt_id} style={{ display: 'flex', gap: '0.45rem', alignItems: 'flex-start', ...text }}>
                      <CertaintyBadge certainty={a.certainty} />
                      <span>{a.explanation} <span style={{ color: 'var(--text-tertiary)' }}>({a.basis})</span></span>
                    </div>
                  ))}
                </Section>
              )}

              {result.missing_evidence?.length > 0 && (
                <Section title="Dữ liệu còn thiếu" testId="answer-missing">
                  {result.missing_evidence.map((m) => <div key={m} style={text}>• {m}</div>)}
                </Section>
              )}

              {result.validation_results?.length > 0 && (
                <Section title="Kết quả kiểm chứng" testId="answer-validation">
                  {result.validation_results.map((c) => (
                    <div key={c.check_id} style={{ display: 'flex', gap: '0.4rem', alignItems: 'flex-start', ...text }}>
                      {c.passed ? <FiCheckCircle size={13} color="#10b981" style={{ marginTop: '0.15rem' }} />
                        : <FiXCircle size={13} color="#ef4444" style={{ marginTop: '0.15rem' }} />}
                      <span><strong>{c.label}</strong> — {c.detail}</span>
                    </div>
                  ))}
                </Section>
              )}

              {result.recommendations?.length > 0 && (
                <Section title="Khuyến nghị (cần phân tích viên phê duyệt, hệ thống không tự thực thi)">
                  {result.recommendations.map((r) => <div key={r.text} style={text}>• {r.text}</div>)}
                </Section>
              )}

              {result.limitations?.length > 0 && (
                <Section title="Giới hạn">
                  {result.limitations.map((l) => <div key={l} style={{ ...text, color: 'var(--text-tertiary)' }}>• {l}</div>)}
                </Section>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

export default function RiskAnalystQA({ incident, onSelectEvidenceRef, onOpenAssist }) {
  const incidentId = incident?.id;
  const trace = useRunTrace(incidentId ? `risk-question-run:${incidentId}` : null);
  const [question, setQuestion] = useState('');
  const [runs, setRuns] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [expandedChat, setExpandedChat] = useState(false);
  const [presetOpen, setPresetOpen] = useState(false);
  const chatScrollRef = useRef(null);
  const presetWrapRef = useRef(null);
  // Earlier turns of the current conversation (oldest first); the latest turn is the run ``trace`` follows.
  const [thread, setThread] = useState({ incidentId, turns: [] });
  const turns = thread.incidentId === incidentId ? thread.turns : [];
  const suggestions = [
    `Vì sao incident này có risk score ${incident?.risk_score ?? ''}?`.replace(' ?', '?'),
    'Bằng chứng nào cho thấy đây là tấn công thật?',
    'Còn thiếu dữ liệu gì để kết luận?',
  ];
  const presetGroups = [
    {
      group: 'Đánh giá mức độ & Điểm số',
      items: [
        `Vì sao incident này có risk score ${incident?.risk_score ?? ''}?`.replace(' ?', '?'),
        'Rule phát hiện nào đã khớp và đóng góp điểm ra sao?',
      ],
    },
    {
      group: 'Xác minh tấn công & Bằng chứng',
      items: [
        'Bằng chứng nào cho thấy đây là tấn công thật?',
        'Có dấu hiệu thực thi lệnh hay chiếm quyền root không?',
        'Còn thiếu dữ liệu gì để kết luận chắc chắn?',
      ],
    },
    {
      group: 'Hướng xử lý cho SOC',
      items: [
        'Bước kiểm tra tiếp theo cho SOC Analyst là gì?',
      ],
    },
  ];

  useEffect(() => {
    const closePreset = (e) => {
      if (presetWrapRef.current && !presetWrapRef.current.contains(e.target)) {
        setPresetOpen(false);
      }
    };
    document.addEventListener('mousedown', closePreset);
    return () => document.removeEventListener('mousedown', closePreset);
  }, []);

  useEffect(() => {
    const el = chatScrollRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [turns.length, trace.runId, trace.run?.result, trace.status]);

  // Similar earlier questions on this incident: shown as hints the analyst may click, never used as the answer.
  const [similar, setSimilar] = useState([]);
  useEffect(() => {
    const q = question.trim();
    const tooShort = !incidentId || q.length < 6;
    const timer = setTimeout(() => {
      if (tooShort) { setSimilar([]); return; }
      similarQuestions(incidentId, q).then((res) => setSimilar(Array.isArray(res?.similar) ? res.similar : []))
        .catch(() => setSimilar([]));
    }, tooShort ? 0 : 400);
    return () => clearTimeout(timer);
  }, [incidentId, question]);

  const refreshRuns = () => incidentId && listQuestionRuns(incidentId)
    .then((res) => setRuns(Array.isArray(res?.runs) ? res.runs : []))
    .catch(() => {});

  useEffect(() => { refreshRuns(); }, [incidentId]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (trace.status && trace.status !== 'RUNNING') refreshRuns(); }, [trace.status]); // eslint-disable-line react-hooks/exhaustive-deps

  const canFollowUp = Boolean(trace.runId && trace.run?.result);
  const ask = async (text, { followUp = false } = {}) => {
    const q = (text ?? question).trim();
    if (q.length < 3 || busy) return;
    setBusy(true);
    setError(null);
    const previous = followUp && canFollowUp ? trace.runId : null;
    try {
      const res = await askRiskAnalyst(incidentId, q, previous);
      setThread({
        incidentId,
        turns: previous ? [...turns, { runId: previous, question: trace.run.question, result: trace.run.result }] : [],
      });
      trace.attach(res.run_id);
      setQuestion('');
    } catch (err) {
      setError(err?.message || 'Không gửi được câu hỏi');
    } finally {
      setBusy(false);
    }
  };

  const running = trace.status === 'RUNNING' || trace.status === 'CREATED';
  const startedAt = trace.run?.started_at || trace.run?.created_at;
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!running) return undefined;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [running]);
  const waited = running && startedAt ? Math.max(0, Math.round((now - Date.parse(startedAt)) / 1000)) : 0;
  // The backend answers from data first (provisional) and replaces it with the model's answer when it arrives.
  const provisional = running
    ? [...(trace.events || [])].reverse().find((e) => e.safe_result?.provisional)?.safe_result?.result
    : null;
  // Real progress from the backend: queue position, reading the prompt, tokens written (streamed from Ollama).
  // The clock runs against the same per-call limit the backend uses (AI_ANALYST_TIMEOUT_SECONDS); never cut earlier.
  const progressEvents = running ? (trace.events || []).filter((e) => e.safe_result?.progress) : [];
  const lastProgress = progressEvents.at(-1)?.safe_result;
  const readingSince = [...progressEvents].reverse().find((e) => e.safe_result?.phase === 'reading');
  const limit = lastProgress?.timeout_seconds || provisional?.timeout_seconds;
  const callStarted = readingSince ? Date.parse(readingSince.started_at || readingSince.created_at) : NaN;
  const callWaited = Number.isFinite(callStarted) ? Math.max(0, Math.round((now - callStarted) / 1000)) : waited;
  const clock = (sec) => `${Math.floor(sec / 60)}:${String(Math.floor(sec % 60)).padStart(2, '0')}`;
  const ofLimit = limit ? ` / ${clock(limit)}` : '';
  const progressText = !lastProgress ? `AI đang phân tích… ${clock(waited)}`
    : lastProgress.phase === 'queued' ? `Đang chờ AI: vị trí ${lastProgress.position} trong hàng chờ · ${clock(waited)}`
      : lastProgress.phase === 'writing'
        ? `AI đang viết… ${lastProgress.tokens}/${lastProgress.num_predict} token · ${clock(callWaited)}${ofLimit}`
        : `AI đang đọc dữ liệu… ${clock(callWaited)}${ofLimit}`;
  const [cancelling, setCancelling] = useState(false);
  const cancel = async () => {
    if (!trace.runId || cancelling) return;
    setCancelling(true);
    try {
      await cancelQuestionRun(trace.runId);
    } catch (err) {
      setError(err?.message || 'Không hủy được');
    } finally {
      setCancelling(false);
    }
  };
  return (
    <div
      data-testid="risk-analyst-qa"
      style={{
        ...card,
        padding: '1.1rem 1.2rem',
        border: '1px solid var(--sev-ai-border)',
        background: 'var(--bg-surface)',
        boxShadow: 'var(--shadow-md)',
        gap: '0.85rem',
      }}
    >
      {/* Copilot Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.6rem', borderBottom: '1px solid rgba(148, 163, 184, 0.16)', paddingBottom: '0.65rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
          <div style={{ width: '32px', height: '32px', borderRadius: '8px', background: 'rgba(167, 139, 250, 0.18)', border: '1px solid rgba(167, 139, 250, 0.4)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <FiMessageSquare size={16} color="#c4b5fd" />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
              <strong style={{ fontSize: '0.98rem', color: 'var(--text-primary)' }}>Trợ lý Hỏi đáp AI Risk Analyst</strong>
              <span style={{ fontSize: '0.68rem', fontWeight: 700, padding: '0.1rem 0.5rem', borderRadius: '999px', background: 'rgba(56, 189, 248, 0.12)', color: '#7dd3fc', border: '1px solid rgba(56, 189, 248, 0.3)' }}>
                Chỉ đọc · An toàn
              </span>
            </div>
            <div style={{ fontSize: '0.73rem', color: 'var(--text-tertiary)', marginTop: '0.1rem' }}>
              Giải thích điểm số, đối chiếu bằng chứng và kiểm chứng giả thuyết (không tự thay đổi điểm hoặc thực thi ngăn chặn).
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
          <div ref={presetWrapRef} style={{ position: 'relative' }}>
            <button
              type="button"
              disabled={busy || running}
              onClick={() => setPresetOpen((prev) => !prev)}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.35rem',
                padding: '0.35rem 0.7rem',
                borderRadius: '7px',
                border: '1px solid var(--sev-ai-border)',
                background: 'var(--sev-ai-bg)',
                color: 'var(--sev-ai-fg)',
                fontSize: '0.76rem',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              💡 Câu hỏi mẫu <FiChevronDown size={13} />
            </button>
            <AnimatePresence>
            {presetOpen && (
              <motion.div
                initial={{ opacity: 0, y: -6, scale: 0.98 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: -6, scale: 0.98 }}
                transition={{ duration: 0.18, ease: 'easeOut' }}
                style={{
                  position: 'absolute',
                  top: 'calc(100% + 6px)',
                  right: 0,
                  zIndex: 45,
                  width: '320px',
                  transformOrigin: 'top right',
                  background: 'var(--bg-elevated, #1e293b)',
                  border: '1px solid var(--border-strong, #475569)',
                  borderRadius: '10px',
                  padding: '0.5rem',
                  boxShadow: '0 16px 36px rgba(2, 6, 23, 0.7)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.45rem',
                }}
              >
                {presetGroups.map((grp) => (
                  <div key={grp.group} style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                    <span style={{ fontSize: '0.67rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.05em', color: '#94a3b8', padding: '0 0.35rem' }}>
                      {grp.group}
                    </span>
                    {grp.items.map((item) => (
                      <button
                        key={item}
                        type="button"
                        onClick={() => {
                          setPresetOpen(false);
                          ask(item, { followUp: canFollowUp });
                        }}
                        style={{
                          textAlign: 'left',
                          padding: '0.42rem 0.55rem',
                          borderRadius: '6px',
                          border: 'none',
                          background: 'transparent',
                          color: 'var(--text-primary)',
                          fontSize: '0.77rem',
                          cursor: 'pointer',
                        }}
                      >
                        {item}
                      </button>
                    ))}
                  </div>
                ))}
              </motion.div>
            )}
            </AnimatePresence>
          </div>

          <button
            type="button"
            onClick={() => setExpandedChat((prev) => !prev)}
            title={expandedChat ? 'Thu gọn khung chat' : 'Mở rộng khung chat'}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.3rem',
              padding: '0.35rem 0.65rem',
              borderRadius: '7px',
              border: '1px solid var(--border-strong)',
              background: 'var(--bg-subtle)',
              color: 'var(--text-secondary)',
              fontSize: '0.75rem',
              cursor: 'pointer',
            }}
          >
            {expandedChat ? <FiMinimize2 size={13} /> : <FiMaximize2 size={13} />}
            {expandedChat ? 'Thu gọn' : 'Mở rộng'}
          </button>
        </div>
      </div>

      {/* Quick Suggestions */}
      <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
        <span style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)' }}>Hỏi nhanh:</span>
        {suggestions.map((s) => (
          <button
            key={s}
            type="button"
            disabled={busy || running}
            onClick={() => ask(s)}
            style={{
              fontSize: '0.74rem',
              padding: '0.26rem 0.7rem',
              borderRadius: '999px',
              cursor: 'pointer',
              border: '1px solid var(--sev-ai-border)',
              background: 'var(--sev-ai-bg)',
              color: 'var(--sev-ai-fg)',
            }}
          >
            {s}
          </button>
        ))}
      </div>

      {/* Conversation Viewport */}
      <div
        ref={chatScrollRef}
        style={{
          minHeight: turns.length > 0 || trace.run || running ? '260px' : '150px',
          maxHeight: expandedChat ? '640px' : '440px',
          overflowY: 'auto',
          padding: '0.85rem',
          borderRadius: '10px',
          background: 'var(--bg-subtle)',
          border: '1px solid var(--border-strong)',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.85rem',
        }}
      >
        {turns.length === 0 && !trace.run && !running && (
          <div style={{ margin: 'auto', textAlign: 'center', maxWidth: '460px', color: 'var(--text-tertiary)', fontSize: '0.82rem', lineHeight: 1.6 }}>
            Nhập câu hỏi bên dưới hoặc chọn từ <strong>💡 Câu hỏi mẫu</strong> để AI Risk Analyst giải thích bằng chứng, phân rã điểm rủi ro và điểm còn thiếu của sự cố này.
          </div>
        )}

        {turns.length > 0 && (
          <div data-testid="risk-question-thread" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            {turns.map((t) => (
              <div key={t.runId} style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <div style={{ maxWidth: '82%', padding: '0.55rem 0.85rem', borderRadius: '12px 12px 2px 12px', background: 'var(--sev-ai-bg)', border: '1px solid var(--sev-ai-border)', color: 'var(--text-primary)', fontSize: '0.84rem', lineHeight: 1.5 }}>
                    <div style={{ fontSize: '0.67rem', color: 'var(--sev-ai-fg)', marginBottom: '0.15rem', display: 'flex', alignItems: 'center', gap: '0.3rem', fontWeight: 700 }}>
                      <FiUser size={11} /> SOC Analyst
                    </div>
                    {t.question}
                  </div>
                </div>
                <div style={{ display: 'flex', justifyContent: 'flex-start' }}>
                  <div style={{ maxWidth: '90%', padding: '0.65rem 0.9rem', borderRadius: '12px 12px 12px 2px', background: 'var(--bg-surface)', border: '1px solid var(--border-strong)', color: 'var(--text-primary)', fontSize: '0.83rem', lineHeight: 1.55 }}>
                    <div style={{ fontSize: '0.68rem', color: t.result?.conclusion_source === 'AI_INFERENCE' ? 'var(--sev-ai-fg)' : 'var(--text-muted)', marginBottom: '0.2rem', fontWeight: 700 }}>
                      {t.result?.conclusion_source === 'AI_INFERENCE' ? 'Có kiểm chứng AI' : 'Trả lời từ dữ liệu sự cố (tầng 1)'}
                    </div>
                    {t.result?.conclusion}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {trace.run && (
          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <div style={{ maxWidth: '82%', padding: '0.55rem 0.85rem', borderRadius: '12px 12px 2px 12px', background: 'var(--sev-ai-bg)', border: '1px solid var(--sev-ai-border)', color: 'var(--text-primary)', fontSize: '0.84rem', lineHeight: 1.5 }}>
              <div style={{ fontSize: '0.67rem', color: 'var(--sev-ai-fg)', marginBottom: '0.15rem', display: 'flex', alignItems: 'center', gap: '0.3rem', fontWeight: 700 }}>
                <FiUser size={11} /> SOC Analyst
              </div>
              <em>{trace.run.question}</em>
            </div>
          </div>
        )}

        {running && (
          <div data-testid="risk-question-waiting" style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '0.8rem', color: '#c4b5fd', padding: '0.4rem 0.65rem', borderRadius: '8px', background: 'rgba(167,139,250,0.08)', border: '1px solid rgba(167,139,250,0.25)' }}>
            <span data-testid="risk-question-progress">{progressText}</span>
            <button
              data-testid="risk-question-cancel"
              type="button"
              onClick={cancel}
              disabled={cancelling}
              style={{
                fontSize: '0.72rem',
                padding: '0.18rem 0.6rem',
                borderRadius: '6px',
                cursor: 'pointer',
                border: '1px solid rgba(239,68,68,0.45)',
                background: 'rgba(239,68,68,0.12)',
                color: '#fca5a5',
              }}
            >
              {cancelling ? 'Đang hủy…' : 'Hủy'}
            </button>
          </div>
        )}

        {/* Answer leads (point #1); the step-by-step trace sits below it and self-collapses once the run finishes. */}
        {!trace.run?.result && provisional && (
          <div style={{ padding: '0.75rem 0.9rem', borderRadius: '10px', background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}>
            <StructuredAnswer result={provisional} onSelectEvidenceRef={onSelectEvidenceRef} onOpenAssist={onOpenAssist} />
          </div>
        )}
        {trace.run?.result && (
          <div style={{ padding: '0.75rem 0.9rem', borderRadius: '10px', background: 'var(--bg-surface)', border: '1px solid var(--sev-ai-border)' }}>
            <StructuredAnswer result={trace.run.result} onSelectEvidenceRef={onSelectEvidenceRef} onOpenAssist={onOpenAssist} />
          </div>
        )}

        {(trace.runId || runs.length > 0) && (
          <ReasoningTracePanel
            runs={runs}
            activeRun={trace.run}
            events={trace.events}
            streaming={trace.streaming}
            onSelectRun={(id) => trace.attach(id)}
            onSelectEvidenceRef={onSelectEvidenceRef}
            onRetry={trace.run?.question ? () => ask(trace.run.question) : undefined}
            emptyText="Chọn một câu hỏi trước đó hoặc đặt câu hỏi mới."
          />
        )}
      </div>

      {error && <div style={{ fontSize: '0.78rem', color: 'var(--error)' }}>{error}</div>}
      {trace.error && <div style={{ fontSize: '0.78rem', color: 'var(--warning)' }}>{trace.error}</div>}

      {similar.length > 0 && (
        <div data-testid="risk-question-similar" style={{ fontSize: '0.73rem', color: 'var(--text-secondary)', display: 'flex', gap: '0.35rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <span>Câu tương tự đã hỏi:</span>
          {similar.map((s) => (
            <button
              key={s.run_id}
              type="button"
              onClick={() => setQuestion(s.question)}
              style={{
                fontSize: '0.72rem',
                padding: '0.15rem 0.55rem',
                borderRadius: '999px',
                cursor: 'pointer',
                border: '1px solid var(--border-strong)',
                background: 'var(--bg-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              {s.question}
            </button>
          ))}
        </div>
      )}

      {/* Spacious Multi-line Chat Composer */}
      <div style={{ display: 'flex', gap: '0.6rem', alignItems: 'flex-end' }}>
        <textarea
          data-testid="risk-question-input"
          rows={2}
          value={question}
          maxLength={500}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              ask(undefined, { followUp: canFollowUp });
            }
          }}
          placeholder="Đặt câu hỏi cho AI Risk Analyst (Enter để gửi, Shift+Enter xuống dòng)… Ví dụ: Vì sao incident này có risk score 75?"
          style={{
            flex: 1,
            minHeight: '58px',
            maxHeight: '130px',
            resize: 'vertical',
            background: 'var(--bg-input)',
            border: '1px solid var(--border-strong)',
            color: 'var(--text-primary)',
            borderRadius: '10px',
            padding: '0.6rem 0.85rem',
            fontSize: '0.86rem',
            lineHeight: 1.5,
            fontFamily: 'inherit',
          }}
        />
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
          <button
            data-testid="risk-question-send"
            type="button"
            onClick={() => ask(undefined, { followUp: canFollowUp })}
            disabled={busy || running || question.trim().length < 3}
            title={canFollowUp ? 'Hỏi tiếp trong cùng chuỗi hội thoại' : 'Gửi câu hỏi'}
            style={{
              background: 'linear-gradient(135deg, #7c3aed, #2563eb)',
              border: '1px solid rgba(167,139,250,0.55)',
              color: '#ffffff',
              borderRadius: '10px',
              padding: '0.65rem 1rem',
              cursor: busy || running || question.trim().length < 3 ? 'not-allowed' : 'pointer',
              opacity: busy || running || question.trim().length < 3 ? 0.5 : 1,
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '0.4rem',
              fontSize: '0.84rem',
              fontWeight: 700,
              minWidth: '104px',
            }}
          >
            <FiSend size={14} /> {canFollowUp ? 'Hỏi tiếp' : 'Hỏi AI'}
          </button>
          {(canFollowUp || turns.length > 0) && (
            <button
              data-testid="risk-question-new"
              type="button"
              disabled={busy || running}
              onClick={() => {
                setThread({ incidentId, turns: [] });
                trace.attach(null);
              }}
              style={{
                background: 'transparent',
                border: '1px solid var(--border-color)',
                color: 'var(--text-secondary)',
                borderRadius: '8px',
                padding: '0.3rem 0.65rem',
                cursor: 'pointer',
                fontSize: '0.73rem',
              }}
            >
              Cuộc trò chuyện mới
            </button>
          )}
        </div>
      </div>

      <div style={{ fontSize: '0.71rem', color: 'var(--text-tertiary)' }}>
        Câu hỏi về điểm rủi ro, bằng chứng (HTTP, đăng nhập, IP, tiến trình, kết nối), luật khớp và dữ liệu thiếu được đối chiếu trực tiếp từ Telemetry. Trợ lý nhớ tối đa 3 câu gần nhất.
      </div>
    </div>
  );
}
