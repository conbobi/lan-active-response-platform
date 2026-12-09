import React from 'react';
import { FiInfo } from 'react-icons/fi';

export default function AISuggestionReasoning({ reasoning }) {
  return (
    <div
      style={{
        background: 'var(--bg-primary)',
        padding: '0.95rem',
        borderRadius: 'var(--radius-sm)',
        border: '1px solid var(--border)',
        display: 'flex',
        flexDirection: 'column',
        gap: '0.65rem',
      }}
    >
      <div
        style={{
          fontSize: '0.84rem',
          fontWeight: 700,
          color: 'var(--text-primary)',
          display: 'flex',
          alignItems: 'center',
          gap: '5px',
          borderBottom: '1px solid var(--border)',
          paddingBottom: '0.45rem',
        }}
      >
        <FiInfo size={14} color="var(--primary)" /> Căn cứ đề xuất &amp; Lập luận (Rationale)
      </div>

      <div
        style={{
          fontSize: '0.82rem',
          color: 'var(--text-secondary)',
          lineHeight: 1.6,
          whiteSpace: 'pre-line',
        }}
      >
        {reasoning || 'Không có mô tả chi tiết từ mô hình AI.'}
      </div>
    </div>
  );
}

