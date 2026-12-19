import React from 'react';
import { FiCpu, FiAlertCircle, FiShield, FiSlash, FiTrendingUp, FiTrendingDown } from 'react-icons/fi';

const configs = {
  agents: {
    icon: <FiCpu size={20} />,
    label: 'Agents Online',
    color: 'var(--primary)',
    gradient: 'linear-gradient(135deg, #0284C7 0%, #2563EB 100%)',
    shadow: '0 6px 14px rgba(37, 99, 235, 0.25)',
  },
  alerts: {
    icon: <FiAlertCircle size={20} />,
    label: 'Alerts Today',
    color: 'var(--error)',
    gradient: 'linear-gradient(135deg, #EA580C 0%, #F59E0B 100%)',
    shadow: '0 6px 14px rgba(234, 88, 12, 0.25)',
  },
  risk: {
    icon: <FiShield size={20} />,
    label: 'Avg Risk Score',
    color: 'var(--warning)',
    gradient: 'linear-gradient(135deg, #7C3AED 0%, #4F46E5 100%)',
    shadow: '0 6px 14px rgba(109, 40, 217, 0.25)',
  },
  blocked: {
    icon: <FiSlash size={20} />,
    label: 'IPs Blocked',
    color: 'var(--success)',
    gradient: 'linear-gradient(135deg, #047857 0%, #0D9488 100%)',
    shadow: '0 6px 14px rgba(4, 120, 87, 0.24)',
  },
};

const COLOR_GRADIENTS = {
  error: { gradient: 'linear-gradient(135deg, #E11D48 0%, #DC2626 100%)', shadow: '0 6px 14px rgba(225, 29, 72, 0.25)' },
  success: { gradient: 'linear-gradient(135deg, #047857 0%, #0D9488 100%)', shadow: '0 6px 14px rgba(4, 120, 87, 0.24)' },
  warning: { gradient: 'linear-gradient(135deg, #EA580C 0%, #F59E0B 100%)', shadow: '0 6px 14px rgba(234, 88, 12, 0.25)' },
  primary: { gradient: 'linear-gradient(135deg, #7C3AED 0%, #4F46E5 100%)', shadow: '0 6px 14px rgba(109, 40, 217, 0.25)' },
  info: { gradient: 'linear-gradient(135deg, #0284C7 0%, #2563EB 100%)', shadow: '0 6px 14px rgba(2, 132, 199, 0.25)' },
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

  const emphasisStyle = emphasis
    ? {
        borderLeft: `4px solid ${cardColor}`,
        boxShadow: 'var(--shadow-card, var(--shadow-sm))',
      }
    : undefined;

  return (
    <div className="kpi-card" style={emphasisStyle}>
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
      <div className="kpi-value" style={emphasis ? { fontSize: '2.4rem', fontWeight: 800, color: cardColor, lineHeight: 1.05 } : undefined}>{value}</div>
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