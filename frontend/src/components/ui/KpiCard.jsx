import React from 'react';
import { FiCpu, FiAlertCircle, FiShield, FiSlash, FiTrendingUp, FiTrendingDown } from 'react-icons/fi';

const configs = {
  agents: {
    icon: <FiCpu size={20} />,
    label: 'Agents Online',
    color: 'var(--primary)',
    gradient: 'linear-gradient(135deg, #06B6D4 0%, #10B981 100%)',
    shadow: '0 6px 14px rgba(16, 185, 129, 0.26)',
  },
  alerts: {
    icon: <FiAlertCircle size={20} />,
    label: 'Alerts Today',
    color: 'var(--error)',
    gradient: 'linear-gradient(135deg, #F59E0B 0%, #EF4444 100%)',
    shadow: '0 6px 14px rgba(239, 68, 68, 0.26)',
  },
  risk: {
    icon: <FiShield size={20} />,
    label: 'Avg Risk Score',
    color: 'var(--warning)',
    gradient: 'linear-gradient(135deg, #EC4899 0%, #8B5CF6 100%)',
    shadow: '0 6px 14px rgba(139, 92, 246, 0.28)',
  },
  blocked: {
    icon: <FiSlash size={20} />,
    label: 'IPs Blocked',
    color: 'var(--success)',
    gradient: 'linear-gradient(135deg, #3B82F6 0%, #6366F1 100%)',
    shadow: '0 6px 14px rgba(59, 130, 246, 0.26)',
  },
};

const COLOR_GRADIENTS = {
  error: { gradient: 'linear-gradient(135deg, #F59E0B 0%, #EF4444 100%)', shadow: '0 6px 14px rgba(239, 68, 68, 0.26)' },
  success: { gradient: 'linear-gradient(135deg, #06B6D4 0%, #10B981 100%)', shadow: '0 6px 14px rgba(16, 185, 129, 0.26)' },
  warning: { gradient: 'linear-gradient(135deg, #F59E0B 0%, #EA580C 100%)', shadow: '0 6px 14px rgba(234, 88, 12, 0.26)' },
  primary: { gradient: 'linear-gradient(135deg, #EC4899 0%, #8B5CF6 100%)', shadow: '0 6px 14px rgba(139, 92, 246, 0.28)' },
  info: { gradient: 'linear-gradient(135deg, #3B82F6 0%, #6366F1 100%)', shadow: '0 6px 14px rgba(59, 130, 246, 0.26)' },
};

export default function KpiCard({
  type,
  title,
  label,
  subtitle,
  icon,
  color,
  value,
  trend,
  trendValue,
  emphasis = false,
}) {
  const cfg = (type && configs[type]) || {
    icon: icon || null,
    label: title || label || type,
    color: color ? (color.startsWith('var(') ? color : `var(--${color}, var(--primary))`) : 'var(--primary)',
    gradient: COLOR_GRADIENTS[color]?.gradient || 'linear-gradient(135deg, #7C3AED 0%, #4F46E5 100%)',
    shadow: COLOR_GRADIENTS[color]?.shadow || '0 6px 14px rgba(109, 40, 217, 0.25)',
  };

  const cardIcon = icon || cfg.icon;
  const cardLabel = title || label || cfg.label;
  const cardColor = color
    ? color.startsWith('var(') || color.startsWith('#') || color.startsWith('rgb')
      ? color
      : `var(--${color}, var(--primary))`
    : cfg.color;
  const iconGradient = COLOR_GRADIENTS[color]?.gradient || cfg.gradient;
  const iconShadow = COLOR_GRADIENTS[color]?.shadow || cfg.shadow;

  const isUp = trendValue > 0;

  const isAlert = type === 'alerts' || color === 'error';
  const dotCore = isAlert ? '#EF4444' : '#10B981';
  const dotHalo = isAlert ? '0 0 0 4px rgba(239, 68, 68, 0.18)' : '0 0 0 4px rgba(16, 185, 129, 0.18)';

  const cardStyle = emphasis
    ? {
        position: 'relative',
        borderLeft: `4px solid ${cardColor}`,
        boxShadow: 'var(--shadow-card, var(--shadow-sm))',
      }
    : { position: 'relative' };

  return (
    <div className="kpi-card" style={cardStyle}>
      <span
        aria-hidden="true"
        style={{
          position: 'absolute',
          top: 14,
          right: 14,
          width: 8,
          height: 8,
          borderRadius: '50%',
          background: dotCore,
          boxShadow: dotHalo,
        }}
      />
      <div
        className="kpi-icon-wrap"
        style={{
          width: 46,
          height: 46,
          borderRadius: 12,
          background: iconGradient,
          color: '#FFFFFF',
          boxShadow: iconShadow,
        }}
      >
        {cardIcon}
      </div>
      <div className="kpi-label" style={emphasis ? { fontWeight: 700, color: 'var(--text-secondary)' } : undefined}>{cardLabel}</div>
      <div
        className="kpi-value"
        style={{
          fontVariantNumeric: 'tabular-nums',
          ...(emphasis ? { fontSize: '2.4rem', fontWeight: 800, color: cardColor, lineHeight: 1.05 } : {}),
        }}
      >
        {value}
      </div>
      {subtitle && (
        <div style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)', marginTop: '0.2rem' }}>
          {subtitle}
        </div>
      )}
      {trendValue != null && (
        <div className={`kpi-trend ${isUp ? 'up' : 'down'}`}>
          {isUp ? <FiTrendingUp size={13} /> : <FiTrendingDown size={13} />}
          <span>{Math.abs(trendValue)}% vs yesterday</span>
        </div>
      )}
    </div>
  );
}