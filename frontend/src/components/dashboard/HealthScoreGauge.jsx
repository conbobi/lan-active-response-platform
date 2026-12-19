import React from 'react';
import { FiServer, FiCheckCircle, FiAlertCircle, FiClock, FiShield } from 'react-icons/fi';
import { useTheme } from '../../hooks/useTheme';

export default function HealthScoreGauge({ summary, activityVerified }) {
  const { resolvedTheme } = useTheme();
  const isLight = resolvedTheme === 'light';

  if (!summary) return null;

  const counts = summary.health_counts || {};
  const online = counts.online || 0;
  const stale = counts.stale || 0;
  const offline = counts.offline || 0;
  const decommissioned = counts.decommissioned || 0;
  const total = summary.total_agents || (online + stale + offline + decommissioned) || 1;

  const onlinePct = Math.round((online / total) * 100);
  const stalePct = Math.round((stale / total) * 100);
  const offlinePct = Math.round((offline / total) * 100);

  const activeIncidents = activityVerified ? (summary.active_incidents || 0) : 0;
  const queueCount = summary.incident_queue || 0;
  const asOfTime = summary.as_of ? new Date(summary.as_of).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—';

  const isLightSecured = isLight && activeIncidents === 0;
  const isLightAlert = isLight && activeIncidents > 0;

  const sectionStyle = isLightSecured
    ? {
        padding: '1rem 1.35rem',
        marginBottom: '1.25rem',
        background: 'linear-gradient(135deg, #0E9F6E 0%, #10B981 55%, #14B8A6 100%)',
        border: '1px solid rgba(255, 255, 255, 0.24)',
        borderRadius: '16px',
        boxShadow: '0 8px 20px rgba(16, 185, 129, 0.25)',
        color: '#FFFFFF',
      }
    : isLightAlert
    ? {
        padding: '1rem 1.35rem',
        marginBottom: '1.25rem',
        background: '#FFE4E6',
        border: '1px solid #FDA4AF',
        borderRadius: '16px',
        boxShadow: '0 8px 20px rgba(225, 29, 72, 0.14)',
        color: '#9F1239',
      }
    : {
        padding: '0.875rem 1.25rem',
        marginBottom: '1.25rem',
        background: 'var(--bg-secondary)',
        border: '1px solid var(--border-primary)',
        borderRadius: 'var(--radius-md, 10px)',
      };

  return (
    <section className="card" style={sectionStyle}>
      {/* Top Header Row */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.65rem', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
          {isLightSecured ? (
            <span
              className="heimdal-pulse-ring"
              style={{
                width: 30,
                height: 30,
                borderRadius: '50%',
                background: 'rgba(255, 255, 255, 0.2)',
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#FFFFFF',
                flexShrink: 0,
              }}
            >
              <FiShield size={16} />
            </span>
          ) : (
            <FiServer size={15} color={isLightAlert ? '#E11D48' : 'var(--primary)'} />
          )}
          <span style={{
            fontWeight: 700,
            fontSize: '0.9rem',
            color: isLightSecured ? '#FFFFFF' : isLightAlert ? '#9F1239' : 'var(--text-primary)',
            letterSpacing: '0.01em',
          }}>
            Endpoint Fleet Observation
          </span>
          <span style={{
            fontSize: '0.72rem',
            color: isLightSecured ? 'rgba(255,255,255,0.92)' : isLightAlert ? '#9F1239' : 'var(--text-tertiary)',
            background: isLightSecured ? 'rgba(255,255,255,0.18)' : isLightAlert ? 'rgba(225,29,72,0.1)' : 'var(--bg-tertiary)',
            padding: '0.15rem 0.5rem',
            borderRadius: '6px',
            border: isLightSecured ? '1px solid rgba(255,255,255,0.28)' : isLightAlert ? '1px solid #FDA4AF' : '1px solid var(--border-subtle)',
            fontVariantNumeric: 'tabular-nums',
          }}>
            Snapshot: {asOfTime}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', fontSize: '0.75rem' }}>
          {activeIncidents > 0 ? (
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.35rem',
              color: isLightAlert ? '#FFFFFF' : 'var(--error)',
              fontWeight: 700,
              background: isLightAlert ? '#E11D48' : 'var(--error-dim)',
              padding: '0.2rem 0.65rem',
              borderRadius: '9999px',
            }}>
              <span style={{ width: 6, height: 6, borderRadius: '50%', background: isLightAlert ? '#FFFFFF' : 'var(--error)' }} />
              {activeIncidents} Active Threat{activeIncidents > 1 ? 's' : ''}
            </span>
          ) : (
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.35rem',
              color: isLightSecured ? '#065F46' : 'var(--success)',
              fontWeight: 700,
              background: isLightSecured ? '#FFFFFF' : 'var(--success-dim)',
              padding: '0.2rem 0.65rem',
              borderRadius: '9999px',
              boxShadow: isLightSecured ? '0 2px 6px rgba(6, 95, 70, 0.18)' : 'none',
            }}>
              <FiCheckCircle size={12} /> Fleet Normal
            </span>
          )}

          <span style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '0.3rem',
            color: isLightSecured
              ? 'rgba(255, 255, 255, 0.94)'
              : isLightAlert
              ? '#9F1239'
              : queueCount > 0 ? 'var(--warning)' : 'var(--text-tertiary)',
            fontWeight: 600,
            fontVariantNumeric: 'tabular-nums',
          }}>
            <FiShield size={12} />
            {queueCount} in SOC queue
          </span>
        </div>
      </div>

      {/* Segmented Progress Bar */}
      <div style={{
        height: '7px',
        width: '100%',
        background: isLightSecured
          ? 'rgba(255, 255, 255, 0.28)'
          : isLightAlert
          ? 'rgba(159, 18, 57, 0.16)'
          : 'rgba(51, 65, 85, 0.4)',
        borderRadius: '9999px',
        overflow: 'hidden',
        display: 'flex',
        marginBottom: '0.75rem',
      }} title={`Online: ${onlinePct}% · Stale: ${stalePct}% · Offline: ${offlinePct}%`}>
        <div style={{ width: `${onlinePct}%`, background: isLightSecured ? '#FFFFFF' : 'var(--success, #10b981)', transition: 'width 0.3s' }} />
        <div style={{ width: `${stalePct}%`, background: isLightSecured ? '#FEF3C7' : 'var(--warning, #f59e0b)', transition: 'width 0.3s' }} />
        <div style={{ width: `${offlinePct}%`, background: isLightSecured ? 'rgba(255,255,255,0.45)' : 'var(--text-disabled, #64748b)', transition: 'width 0.3s' }} />
      </div>

      {/* Status Chips Row */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', flexWrap: 'wrap', fontVariantNumeric: 'tabular-nums' }}>
        {/* Online Chip */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.78rem' }}>
          <span style={{ width: 8, height: 8, borderRadius: '50%', background: isLightSecured ? '#FFFFFF' : 'var(--success, #10b981)' }} />
          <span style={{ fontWeight: 700, color: isLightSecured ? '#FFFFFF' : isLightAlert ? '#9F1239' : 'var(--text-primary)' }}>{online}</span>
          <span style={{ color: isLightSecured ? 'rgba(255,255,255,0.9)' : isLightAlert ? '#9F1239' : 'var(--text-secondary)' }}>Online ({onlinePct}%)</span>
        </div>

        {/* Stale Chip */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.78rem' }}>
          <span style={{ width: 8, height: 8, borderRadius: '50%', background: isLightSecured ? '#FEF3C7' : 'var(--warning, #f59e0b)' }} />
          <span style={{ fontWeight: 700, color: isLightSecured ? '#FFFFFF' : isLightAlert ? '#9F1239' : 'var(--text-primary)' }}>{stale}</span>
          <span style={{ color: isLightSecured ? 'rgba(255,255,255,0.9)' : isLightAlert ? '#9F1239' : 'var(--text-secondary)' }}>Stale</span>
        </div>

        {/* Offline Chip */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.78rem' }}>
          <span style={{ width: 8, height: 8, borderRadius: '50%', background: isLightSecured ? 'rgba(255,255,255,0.55)' : '#64748b' }} />
          <span style={{ fontWeight: 700, color: isLightSecured ? '#FFFFFF' : isLightAlert ? '#9F1239' : 'var(--text-primary)' }}>{offline}</span>
          <span style={{ color: isLightSecured ? 'rgba(255,255,255,0.9)' : isLightAlert ? '#9F1239' : 'var(--text-secondary)' }}>Offline</span>
        </div>

        {decommissioned > 0 && (
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.78rem' }}>
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: isLightSecured ? 'rgba(255,255,255,0.4)' : '#475569' }} />
            <span style={{ fontWeight: 700, color: isLightSecured ? 'rgba(255,255,255,0.85)' : 'var(--text-tertiary)' }}>{decommissioned}</span>
            <span style={{ color: isLightSecured ? 'rgba(255,255,255,0.85)' : 'var(--text-tertiary)' }}>Decommissioned</span>
          </div>
        )}
      </div>
    </section>
  );
}
