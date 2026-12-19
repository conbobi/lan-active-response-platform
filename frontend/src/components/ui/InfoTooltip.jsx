import { useState } from 'react';

export default function InfoTooltip({ term, definition, children }) {
  const [show, setShow] = useState(false);
  
  return (
    <span 
      className="relative inline-block"
      onMouseEnter={() => setShow(true)}
      onMouseLeave={() => setShow(false)}
    >
      <span className="border-b border-dotted border-gray-400 cursor-help">
        {children || term}
      </span>
      {show && (
        <div
          className="absolute bottom-full left-1/2 -translate-x-1/2 mb-2 text-xs rounded-lg p-3 w-64 z-50 pointer-events-none"
          style={{
            background: 'var(--bg-elevated)',
            color: 'var(--text-primary)',
            border: '1px solid var(--border-strong)',
            boxShadow: 'var(--shadow-md)',
          }}
        >
          <div className="font-semibold mb-1">{term}</div>
          <div style={{ color: 'var(--text-secondary)' }}>{definition}</div>
        </div>
      )}
    </span>
  );
}
