// src/components/common/Criticality.jsx
// Hiển thị & chỉnh mức quan trọng của máy/nhóm (Feature A: Mức quan trọng của máy).
import React, { useState } from 'react';
import Badge from '../ui/Badge';
import Modal from '../ui/Modal';
import Button from '../ui/Button';
import { FiLock } from 'react-icons/fi';

export const CRITICALITY_ORDER = ['low', 'normal', 'high', 'critical'];

export const CRITICALITY_META = {
  low: { label: 'Thấp', badgeStatus: 'low', multiplier: 0.7 },
  normal: { label: 'Bình thường', badgeStatus: 'info', multiplier: 1.0 },
  high: { label: 'Cao', badgeStatus: 'high', multiplier: 1.25 },
  critical: { label: 'Rất quan trọng', badgeStatus: 'critical', multiplier: 1.5 },
};

export function criticalityLabel(level) {
  return CRITICALITY_META[level]?.label || level || 'Bình thường';
}

export function CriticalityBadge({ level, source, showSource = false }) {
  const meta = CRITICALITY_META[level] || CRITICALITY_META.normal;
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
      <Badge status={meta.badgeStatus} label={meta.label} showDot={false} />
      {showSource && source && (
        <span style={{ fontSize: '0.7rem', color: 'var(--text-tertiary)' }}>({source})</span>
      )}
    </span>
  );
}

/**
 * Dropdown chỉnh mức quan trọng. Chỉ Admin được sửa — Analyst thấy khóa với tooltip.
 * Tự động hỏi xác nhận khi hạ mức quan trọng xuống thấp hơn hiện tại.
 */
export default function CriticalityEditor({ value, canEdit, onSave, saving = false, entityLabel = 'mục này' }) {
  const [pending, setPending] = useState(null); // giá trị đang chờ xác nhận hạ mức

  const handleChange = (e) => {
    const next = e.target.value;
    if (next === value) return;
    const isDowngrade = CRITICALITY_ORDER.indexOf(next) < CRITICALITY_ORDER.indexOf(value);
    if (isDowngrade) {
      setPending(next);
    } else {
      onSave(next);
    }
  };

  if (!canEdit) {
    return (
      <span title="Chỉ Admin được sửa" style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
        <CriticalityBadge level={value} />
        <FiLock size={12} style={{ color: 'var(--text-tertiary)' }} />
      </span>
    );
  }

  return (
    <>
      <select
        value={value || 'normal'}
        onChange={handleChange}
        disabled={saving}
        title="Mức quan trọng nhân vào điểm rủi ro của mọi máy trong nhóm này: Thấp ×0,7, Bình thường ×1,0, Cao ×1,25, Rất quan trọng ×1,5."
        style={{
          padding: '0.3rem 0.5rem',
          border: '1px solid var(--border)',
          borderRadius: 'var(--radius-sm)',
          fontSize: '0.8rem',
          background: 'var(--bg)',
          color: 'var(--text-primary)',
          outline: 'none',
        }}
        onClick={(e) => e.stopPropagation()}
      >
        {CRITICALITY_ORDER.map((level) => (
          <option key={level} value={level}>
            {criticalityLabel(level)} (×{CRITICALITY_META[level].multiplier.toLocaleString('vi-VN')})
          </option>
        ))}
      </select>

      <Modal
        isOpen={pending !== null}
        onClose={() => setPending(null)}
        title="Xác nhận hạ mức quan trọng"
        maxWidth={480}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            Bạn đang hạ mức quan trọng của <strong>{entityLabel}</strong> từ{' '}
            <strong>{criticalityLabel(value)}</strong> xuống <strong>{criticalityLabel(pending)}</strong>.
            Điều này sẽ làm giảm điểm rủi ro tính cho máy này trong các sự cố sắp tới. Bạn có chắc chắn muốn tiếp tục?
          </p>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
            <Button variant="ghost" onClick={() => setPending(null)}>Hủy bỏ</Button>
            <Button
              variant="danger"
              onClick={() => { const v = pending; setPending(null); onSave(v); }}
            >
              Xác nhận hạ mức
            </Button>
          </div>
        </div>
      </Modal>
    </>
  );
}
