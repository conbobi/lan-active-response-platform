// src/components/incidents/ScoreExplanationPanel.jsx
// "Risk score được tính thế nào": phép tính từng bước, luật đóng góp (bấm để mở rule thật) và bằng chứng gốc.
// Mọi con số lấy từ API /incidents/{id}/score-explanation, vốn làm lại phép tính từ số đã lưu và đối chiếu
// với điểm của sự cố; giao diện không tự tính thêm gì.
import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { FiCheckCircle, FiAlertTriangle, FiExternalLink, FiChevronDown, FiChevronRight } from 'react-icons/fi';
import { getIncidentScoreExplanation } from '../../api/incidents';
import { formatDateTimeVN } from '../../i18n/viVN';

const KIND_LABEL = {
  ai_rule: 'Rule AI harvest',
  core_rule: 'Luật lõi Detection Engine',
  builtin: 'Luật tích hợp trong code',
};

const PATH_LABEL = {
  behavior_finding: 'Sự cố hành vi: điểm của một phát hiện cụ thể',
  risk_aggregate: 'Tổng hợp nhiều luật theo chu kỳ chấm điểm',
  web_chain: 'Chuỗi tấn công web: cộng trọng số các giai đoạn',
  sigma_rule: 'Rule Sigma: điểm cố định theo mức nghiêm trọng',
  unknown: 'Không có phân rã điểm',
};

const fmt = (value) => (typeof value === 'number' ? Number(value.toFixed(2)).toString() : '?');

function EvidenceList({ items, onSelectEvidenceRef }) {
  const [open, setOpen] = useState(false);
  if (!items?.length) {
    return <div style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)' }}>Luật này không lưu mã bằng chứng.</div>;
  }
  return (
    <div>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="btn btn-ghost btn-sm"
        style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', fontSize: '0.76rem', padding: '0.15rem 0.4rem' }}
      >
        {open ? <FiChevronDown size={13} /> : <FiChevronRight size={13} />}
        {items.length} bằng chứng gốc
      </button>
      {open && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', marginTop: '0.35rem' }}>
          {items.map((ev) => (
            <div
              key={ev.id}
              style={{ display: 'grid', gridTemplateColumns: 'minmax(120px, 160px) 1fr', gap: '0.5rem', fontSize: '0.75rem', alignItems: 'baseline' }}
            >
              <button
                type="button"
                title="Sao chép mã bằng chứng"
                onClick={() => onSelectEvidenceRef?.(ev.id)}
                style={{
                  fontFamily: 'var(--font-mono, monospace)', fontSize: '0.7rem', color: 'var(--primary)', background: 'none',
                  border: 'none', padding: 0, cursor: 'pointer', textAlign: 'left', overflow: 'hidden', textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
              >
                {ev.id}
              </button>
              <span style={{ color: ev.status === 'success' ? 'var(--error)' : 'var(--text-secondary)' }}>
                {ev.text ? (
                  <>
                    {ev.time && <span style={{ color: 'var(--text-tertiary)' }}>{formatDateTimeVN(ev.time)} · </span>}
                    {ev.text}
                  </>
                ) : (
                  <span style={{ color: 'var(--text-tertiary)', fontStyle: 'italic' }}>Không tra được bản ghi gốc của mã này</span>
                )}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function Contribution({ item, onOpen, onSelectEvidenceRef }) {
  const rule = item.rule || {};
  const clickable = Boolean(rule.link && rule.exists);
  return (
    <div style={{ border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', padding: '0.6rem 0.75rem', background: 'var(--bg-secondary)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: '0.6rem', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'baseline', gap: '0.45rem', flexWrap: 'wrap', minWidth: 0 }}>
          {clickable ? (
            <button
              type="button"
              onClick={() => onOpen(rule.link)}
              title="Mở trang của luật này"
              style={{
                display: 'inline-flex', alignItems: 'center', gap: '0.3rem', background: 'none', border: 'none', padding: 0,
                color: 'var(--primary)', fontWeight: 600, fontSize: '0.86rem', cursor: 'pointer',
              }}
            >
              {rule.name || item.label} <FiExternalLink size={12} />
            </button>
          ) : (
            <span style={{ fontWeight: 600, fontSize: '0.86rem' }} title="Luật tích hợp trong code, không có trang riêng">
              {rule.name || item.label}
            </span>
          )}
          <span style={{ fontSize: '0.7rem', color: 'var(--text-tertiary)', fontFamily: 'var(--font-mono, monospace)' }}>{item.rule_id}</span>
          {rule.kind && <span style={{ fontSize: '0.7rem', color: 'var(--text-tertiary)' }}>· {KIND_LABEL[rule.kind] || rule.kind}</span>}
        </div>
        <strong style={{ fontSize: '0.9rem', color: 'var(--text-primary)' }}>+{fmt(item.contribution)}</strong>
      </div>
      {item.basis && (
        <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: '0.3rem' }}>
          <strong>Tiêu chí đạt:</strong> {item.basis.condition} = <strong>{item.basis.points} điểm</strong>
          {item.basis.observed && <> · Quan sát: {item.basis.observed}</>}
        </div>
      )}
      {item.formula && (
        <div style={{ fontSize: '0.76rem', color: 'var(--text-tertiary)', marginTop: '0.2rem', fontFamily: 'var(--font-mono, monospace)' }}>
          {item.formula} = {fmt(item.contribution)}{item.formula_note}
        </div>
      )}
      {item.reason && !item.basis && (
        <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)', marginTop: '0.2rem' }}>{item.reason}</div>
      )}
      <div style={{ marginTop: '0.35rem' }}>
        <EvidenceList items={item.evidence} onSelectEvidenceRef={onSelectEvidenceRef} />
      </div>
    </div>
  );
}

export default function ScoreExplanationPanel({ incidentId, onNavigate, onSelectEvidenceRef }) {
  const navigate = useNavigate();
  const [state, setState] = useState({ id: null, data: null, error: null });

  useEffect(() => {
    let cancelled = false;
    getIncidentScoreExplanation(incidentId)
      .then((res) => { if (!cancelled) setState({ id: incidentId, data: res, error: null }); })
      .catch((err) => { if (!cancelled) setState({ id: incidentId, data: null, error: err.message || 'Không tải được phép tính điểm' }); });
    return () => { cancelled = true; };
  }, [incidentId]);

  const { data, error } = state.id === incidentId ? state : { data: null, error: null };
  const open = (link) => {
    onNavigate?.();
    navigate(link);
  };

  if (error) return <div style={{ color: 'var(--error)', fontSize: '0.82rem' }}>{error}</div>;
  if (!data) return <div style={{ color: 'var(--text-secondary)', fontSize: '0.82rem' }}>Đang tải phép tính điểm…</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap', fontSize: '0.8rem' }}>
        {data.reconciled ? (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', color: 'var(--success)' }}>
            <FiCheckCircle size={14} /> Phép tính khớp với điểm đã lưu ({fmt(data.final_score)}/100)
          </span>
        ) : (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', color: 'var(--warning)' }}>
            <FiAlertTriangle size={14} /> Chưa làm lại được trọn phép tính từ dữ liệu đã lưu
          </span>
        )}
        <span style={{ color: 'var(--text-tertiary)' }}>· {PATH_LABEL[data.path] || data.path}</span>
      </div>

      {data.steps.length > 0 && (
        <ol style={{ margin: 0, paddingLeft: '1.2rem', display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
          {data.steps.map((step) => (
            <li key={step.key} style={{ fontSize: '0.82rem' }}>
              <div style={{ color: 'var(--text-secondary)' }}>{step.label}</div>
              <div style={{
                fontFamily: 'var(--font-mono, monospace)', fontSize: '0.8rem', color: 'var(--text-primary)',
                fontWeight: step.key === 'final' ? 700 : 500,
              }}
              >
                {step.formula}
              </div>
              {step.note && <div style={{ fontSize: '0.74rem', color: 'var(--text-tertiary)' }}>{step.note}</div>}
            </li>
          ))}
        </ol>
      )}

      {data.notes.length > 0 && (
        <div style={{
          fontSize: '0.78rem', padding: '0.5rem 0.7rem', borderRadius: 'var(--radius-sm)',
          border: '1px solid var(--warning)', color: 'var(--text-primary)', background: 'var(--bg-secondary)',
        }}
        >
          {data.notes.map((note) => <div key={note}>{note}</div>)}
        </div>
      )}

      <div>
        <div style={{ fontWeight: 600, fontSize: '0.84rem', marginBottom: '0.4rem' }}>
          Luật đóng góp điểm ({data.contributions.length})
        </div>
        {data.contributions.length === 0 ? (
          <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
            Không có luật nào góp điểm vào sự cố này.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
            {data.contributions.map((item) => (
              <Contribution key={item.rule_id} item={item} onOpen={open} onSelectEvidenceRef={onSelectEvidenceRef} />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
