import { useEffect, useState } from 'react';
import { FiShield } from 'react-icons/fi';
import { getSuggestionPolicy } from '../../api/incidents';
import AISuggestionPanel from './AISuggestionPanel';

// AI Response Assist is the one place to create response proposals. The quick suggestion panel is shown only
// when the backend's policy allows it for this incident; otherwise the analyst is sent to Response Assist.
export function OpenAssistCard({ text, onOpenAssist, testId = 'open-assist-card' }) {
  return (
    <div data-testid={testId} style={{
      display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap',
      padding: '0.75rem 1rem', borderRadius: 'var(--radius-md)', border: '1px solid rgba(16,185,129,0.35)',
      background: 'rgba(16,185,129,0.07)', fontSize: '0.82rem', color: 'var(--text-secondary)',
    }}>
      <span>{text}</span>
      {onOpenAssist && (
        <button type="button" data-testid={`${testId}-button`} onClick={onOpenAssist}
                style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.78rem',
                         padding: '0.3rem 0.75rem', borderRadius: '6px', cursor: 'pointer',
                         border: '1px solid rgba(16,185,129,0.5)', background: 'rgba(16,185,129,0.15)', color: '#6ee7b7' }}>
          <FiShield size={13} /> Mở Trợ lý ứng phó AI
        </button>
      )}
    </div>
  );
}

export default function SuggestionPolicyGate({ incidentId, onRefresh, onOpenAssist }) {
  const [policy, setPolicy] = useState({ id: null, allowed: null });

  useEffect(() => {
    if (!incidentId) return undefined;
    let alive = true;
    getSuggestionPolicy(incidentId)
      .then((res) => alive && setPolicy({ id: incidentId, allowed: Boolean(res?.allowed) }))
      // Unknown policy: do not offer a panel the backend may refuse.
      .catch(() => alive && setPolicy({ id: incidentId, allowed: false }));
    return () => { alive = false; };
  }, [incidentId]);

  if (policy.id !== incidentId) return null;
  if (!policy.allowed) {
    return (
      <OpenAssistCard testId="suggestion-moved-card" onOpenAssist={onOpenAssist}
                      text={<>Đề xuất hành động cho sự cố này nằm ở <strong>Trợ lý ứng phó AI</strong>.</>} />
    );
  }
  return <AISuggestionPanel incidentId={incidentId} onRefresh={onRefresh} />;
}
