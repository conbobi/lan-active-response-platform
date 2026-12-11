// src/components/incidents/RelatedRulesPanel.jsx
// Bảng "Rule liên quan": rule đã kích hoạt sự cố và rule AI harvest cùng kỹ thuật MITRE.
import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { FiExternalLink, FiPlusCircle, FiInfo } from 'react-icons/fi';
import Badge from '../ui/Badge';
import { getIncidentRelatedRules } from '../../api/incidents';

const KIND_LABEL = {
  ai_rule: 'Rule AI harvest',
  monitor_rule: 'Rule đang giám sát',
  core_rule: 'Rule lõi',
  builtin: 'Rule tích hợp sẵn',
};

const STATUS_BADGE = {
  active: { status: 'online', label: 'Đang chạy' },
  validated: { status: 'info', label: 'Đã kiểm định' },
  pending: { status: 'warning', label: 'Chờ duyệt' },
  validating: { status: 'warning', label: 'Đang kiểm định' },
  disabled: { status: 'offline', label: 'Đã tắt' },
};

const MATCH_LABEL = {
  fired: 'Đã kích hoạt sự cố này',
  monitor: 'Khớp bằng chứng (chế độ giám sát, không tạo sự cố)',
  exact: 'Cùng kỹ thuật MITRE',
  parent: 'Cùng nhóm kỹ thuật MITRE',
};

function RuleRow({ rule, onOpen }) {
  const badge = STATUS_BADGE[rule.status];
  const techniques = rule.matched_techniques || rule.mitre_techniques || [];
  const clickable = Boolean(rule.link);
  return (
    <div
      onClick={clickable ? () => onOpen(rule.link) : undefined}
      title={clickable ? 'Mở rule này' : 'Rule tích hợp trong code, không có trang chi tiết'}
      style={{
        display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem',
        padding: '0.65rem 0.85rem', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)',
        background: 'var(--bg-secondary)', cursor: clickable ? 'pointer' : 'default',
      }}
    >
      <div style={{ minWidth: 0 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
          <span style={{ fontWeight: 600, color: clickable ? 'var(--primary)' : 'var(--text-primary)', fontSize: '0.875rem' }}>
            {rule.name}
          </span>
          {badge && <Badge status={badge.status} label={badge.label} showDot={false} />}
          <span style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)' }}>{KIND_LABEL[rule.kind] || rule.kind}</span>
        </div>
        <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '0.2rem' }}>
          {MATCH_LABEL[rule.match] || ''}
          {techniques.length > 0 && <> · {techniques.join(', ')}</>}
        </div>
      </div>
      {clickable && <FiExternalLink size={14} style={{ color: 'var(--text-tertiary)', flexShrink: 0 }} />}
    </div>
  );
}

function Section({ title, hint, rules, empty, onOpen }) {
  return (
    <div style={{ marginBottom: '1.25rem' }}>
      <div style={{ fontWeight: 700, fontSize: '0.9rem', marginBottom: '0.2rem' }}>{title}</div>
      <div style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)', marginBottom: '0.6rem' }}>{hint}</div>
      {rules.length === 0 ? (
        <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>{empty}</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          {rules.map((rule) => <RuleRow key={`${rule.kind}-${rule.rule_id}`} rule={rule} onOpen={onOpen} />)}
        </div>
      )}
    </div>
  );
}

export default function RelatedRulesPanel({ incident, onNavigate }) {
  const navigate = useNavigate();
  const [result, setResult] = useState({ id: null, data: null, error: null });

  useEffect(() => {
    let cancelled = false;
    getIncidentRelatedRules(incident.id)
      .then((res) => { if (!cancelled) setResult({ id: incident.id, data: res, error: null }); })
      .catch((err) => {
        if (!cancelled) setResult({ id: incident.id, data: null, error: err.message || 'Không tải được danh sách rule' });
      });
    return () => { cancelled = true; };
  }, [incident.id]);

  const current = result.id === incident.id ? result : { data: null, error: null };
  const { data, error } = current;

  const open = (link) => {
    if (onNavigate) onNavigate();
    navigate(link);
  };

  const createRule = (technique) => {
    const prompt = [
      `Viết rule phát hiện kỹ thuật MITRE ${technique}.`,
      `Ngữ cảnh: sự cố ${incident.id} — ${incident.title}.`,
      incident.description ? `Mô tả: ${incident.description}` : '',
    ].filter(Boolean).join('\n');
    open(`/ai-dashboard/harvest?mode=cti&prompt=${encodeURIComponent(prompt)}`);
  };

  if (error) return <div style={{ color: 'var(--error)', fontSize: '0.85rem' }}>{error}</div>;
  if (!data) return <div style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>Đang tải rule liên quan…</div>;

  return (
    <div>
      <Section
        title="Rule đã kích hoạt"
        hint="Các rule thực sự khớp và tạo ra (hoặc góp điểm vào) sự cố này."
        rules={data.fired}
        empty="Không xác định được rule cụ thể nào đã kích hoạt sự cố này."
        onOpen={open}
      />
      <Section
        title="Rule có thể liên quan"
        hint="Chỉ là gợi ý: rule AI harvest có cùng kỹ thuật MITRE với bằng chứng AI, KHÔNG phải nguyên nhân gây ra sự cố."
        rules={data.related}
        empty={data.techniques.length ? 'Chưa có rule AI harvest nào cùng kỹ thuật.' : 'Chưa có kỹ thuật MITRE nào từ phân tích AI để đối chiếu.'}
        onOpen={open}
      />

      {data.uncovered_techniques.length > 0 && (
        <div style={{ padding: '0.75rem 0.9rem', border: '1px dashed var(--border)', borderRadius: 'var(--radius-sm)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.5rem' }}>
            <FiInfo size={13} /> Kỹ thuật chưa có rule nào phát hiện
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            {data.uncovered_techniques.map((technique) => (
              <button
                key={technique}
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => createRule(technique)}
                style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.8rem' }}
              >
                <FiPlusCircle size={13} /> Tạo rule cho {technique}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
