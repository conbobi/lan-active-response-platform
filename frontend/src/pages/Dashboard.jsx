import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  XAxis,
  YAxis,
  CartesianGrid,
} from 'recharts';
import {
  FiAlertTriangle,
  FiBell,
  FiCheckCircle,
  FiMonitor,
  FiRotateCw,
  FiShield,
  FiZap,
  FiArrowRight,
} from 'react-icons/fi';
import api from '../api/api';
import { mapAgent } from '../api/agents';
import { mapIncident } from '../api/incidents';
import { useDashboardSummary } from '../hooks/useDashboardSummary';
import { useTheme } from '../hooks/useTheme';
import { getChartThemeTokens } from '../utils/chartTheme';
import Button from '../components/ui/Button';
import ErrorState from '../components/ui/ErrorState';
import { SkeletonCard } from '../components/ui/Skeleton';
import AgentDetailModal from '../components/ui/AgentDetailModal';
import IncidentDetailModal from '../components/incidents/IncidentDetailModal';
import {
  ACTIVE_INCIDENT_STATUSES,
  AGENT_HEALTH_META,
  INCIDENT_SEVERITY,
  INCIDENT_SEVERITY_ORDER,
  SEVERITY_META,
  buildVerifiedMitreMatrix,
  extractIncidentCategory,
  getSeverityMeta,
  normalizeSeverity,
  severityFromRiskScore,
} from '../constants/socEnums';

function formatClock(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (!Number.isFinite(d.getTime())) return '—';
  return d.toLocaleTimeString('vi-VN', { hour12: false });
}

function formatRelative(iso, nowMs) {
  if (!iso) return '—';
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return '—';
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} mins ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}

function buildHourlyTrend(incidents, events, nowMs) {
  // 12 two-hour buckets across the last 24h (only real backend timestamps)
  const bucketCount = 12;
  const bucketMs = 2 * 3600 * 1000;
  const endMs = Math.ceil(nowMs / bucketMs) * bucketMs;
  const startMs = endMs - bucketCount * bucketMs;

  const buckets = Array.from({ length: bucketCount }, (_, i) => {
    const t = new Date(startMs + i * bucketMs);
    const label = `${String(t.getHours()).padStart(2, '0')}:00`;
    return {
      label,
      start: startMs + i * bucketMs,
      end: startMs + (i + 1) * bucketMs,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      total: 0,
    };
  });

  const addRecord = (tsRaw, severityRaw, scoreRaw) => {
    const ts = Date.parse(tsRaw);
    if (!Number.isFinite(ts) || ts < startMs || ts > endMs) return;
    const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor((ts - startMs) / bucketMs)));
    const sev = severityRaw ? normalizeSeverity(severityRaw) : severityFromRiskScore(scoreRaw);
    buckets[idx][sev] += 1;
    buckets[idx].total += 1;
  };

  for (const inc of incidents) {
    addRecord(inc.created_at || inc.updated_at, inc.severity, inc.risk_score);
  }
  for (const ev of events) {
    addRecord(ev.timestamp || ev.created_at, ev.severity, 0);
  }

  return buckets;
}

function getMitreChipStyle(count, isDark) {
  if (count >= 5) {
    return {
      bg: isDark ? 'rgba(239, 68, 68, 0.25)' : '#FEE2E2',
      border: isDark ? 'rgba(248, 113, 113, 0.55)' : '#FCA5A5',
      fg: isDark ? '#FCA5A5' : '#991B1B',
      badgeBg: '#DC2626',
    };
  }
  if (count >= 2) {
    return {
      bg: isDark ? 'rgba(249, 115, 22, 0.22)' : '#FFEDD5',
      border: isDark ? 'rgba(251, 146, 60, 0.50)' : '#FDBA74',
      fg: isDark ? '#FDBA74' : '#9A3412',
      badgeBg: '#EA580C',
    };
  }
  return {
    bg: isDark ? 'rgba(234, 179, 8, 0.20)' : '#FEF3C7',
    border: isDark ? 'rgba(251, 191, 36, 0.45)' : '#FCD34D',
    fg: isDark ? '#FDE68A' : '#92400E',
    badgeBg: '#D97706',
  };
}

export default function Dashboard() {
  const navigate = useNavigate();
  const { resolvedTheme } = useTheme();
  const isDark = resolvedTheme === 'dark';
  const chartTokens = useMemo(() => getChartThemeTokens(resolvedTheme), [resolvedTheme]);

  const { summary, error, loading, isConnected, snapshotReady, refresh } = useDashboardSummary();
  const [now, setNow] = useState(Date.now);
  const [selectedAgent, setSelectedAgent] = useState(null);
  const [selectedAgentTab, setSelectedAgentTab] = useState('Overview');
  const [selectedIncident, setSelectedIncident] = useState(null);

  // Auxiliary real backend telemetry (policies, active IP blocks, AI MITRE metrics & rules)
  const [aux, setAux] = useState({
    policies: [],
    activeBlocks: [],
    aiMetrics: null,
    rules: [],
    loaded: false,
  });

  const loadAux = useCallback(() => {
    Promise.allSettled([
      api.get('/policies'),
      api.get('/access-control/blocks', { params: { state: 'active', limit: 200 } }),
      api.get('/dashboard/ai-metrics', { params: { period: '7d' } }),
      api.get('/rules/'),
    ]).then(([polRes, blkRes, aiRes, rulesRes]) => {
      setAux({
        policies: polRes.status === 'fulfilled' && Array.isArray(polRes.value) ? polRes.value : [],
        activeBlocks:
          blkRes.status === 'fulfilled' && Array.isArray(blkRes.value?.items)
            ? blkRes.value.items
            : [],
        aiMetrics: aiRes.status === 'fulfilled' ? aiRes.value : null,
        rules: rulesRes.status === 'fulfilled' && Array.isArray(rulesRes.value) ? rulesRes.value : [],
        loaded: true,
      });
    });
  }, []);

  useEffect(() => {
    loadAux();
    const t = setInterval(loadAux, 30000);
    return () => clearInterval(t);
  }, [loadAux]);

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 5000);
    return () => clearInterval(timer);
  }, []);

  const handleRefreshAll = () => {
    refresh();
    loadAux();
  };

  // Deduplicated, real mapped records
  const agents = useMemo(
    () => (summary?.agents || []).map(mapAgent),
    [summary]
  );

  const incidents = useMemo(() => {
    if (!summary) return [];
    const managerNow = now + (summary.browserClockOffset || 0);
    const merged = new Map();
    for (const raw of [...(summary.incidents || []), ...(summary.network_findings || [])]) {
      if (raw?.id && !merged.has(raw.id)) {
        const mapped = mapIncident(raw);
        if (
          mapped.detection_activity === 'active' &&
          (!isConnected || !snapshotReady || error || Date.parse(mapped.activity_expires_at) <= managerNow)
        ) {
          merged.set(raw.id, { ...mapped, detection_activity: 'stale' });
        } else {
          merged.set(raw.id, mapped);
        }
      }
    }
    return Array.from(merged.values());
  }, [summary, now, isConnected, snapshotReady, error]);

  const activeIncidents = useMemo(
    () =>
      incidents.filter((inc) =>
        ACTIVE_INCIDENT_STATUSES.has(String(inc.incident_status || inc.status || 'open').toLowerCase())
      ),
    [incidents]
  );

  // Severity counts strictly by backend IncidentSeverity enum
  const severityCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    const source = activeIncidents.length > 0 ? activeIncidents : incidents;
    for (const inc of source) {
      const sev = normalizeSeverity(inc.severity);
      counts[sev] += 1;
    }
    return counts;
  }, [activeIncidents, incidents]);

  const totalSeverityCount =
    severityCounts.critical + severityCounts.high + severityCounts.medium + severityCounts.low;

  const donutData = useMemo(
    () =>
      INCIDENT_SEVERITY_ORDER.map((key) => ({
        key,
        name: SEVERITY_META[key].label,
        value: severityCounts[key],
        color: isDark ? SEVERITY_META[key].darkColor : SEVERITY_META[key].chartColor,
      })).filter((d) => d.value > 0),
    [severityCounts, isDark]
  );

  // Live critical incident banner — ONLY when a real critical open/active incident exists
  const liveCriticalIncident = useMemo(() => {
    if (summary?.active_behavior) {
      const mapped = mapIncident(summary.active_behavior);
      if (normalizeSeverity(mapped.severity) === INCIDENT_SEVERITY.CRITICAL || (mapped.risk_score || 0) >= 85) {
        return mapped;
      }
    }
    const sortedCrit = activeIncidents
      .filter((inc) => normalizeSeverity(inc.severity) === INCIDENT_SEVERITY.CRITICAL || (inc.risk_score || 0) >= 85)
      .sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));
    return sortedCrit[0] || null;
  }, [summary, activeIncidents]);

  // 24h stacked area trend from real timestamps
  const trendData = useMemo(
    () => buildHourlyTrend(incidents, summary?.events || [], now),
    [incidents, summary, now]
  );
  const hasTrendData = trendData.some((b) => b.total > 0);

  // Top Targets by Risk (real agents ranked by max incident risk score)
  const topTargets = useMemo(() => {
    const maxScoreByAgent = new Map();
    for (const inc of activeIncidents.length > 0 ? activeIncidents : incidents) {
      const aid = inc.agent_id;
      if (!aid) continue;
      const sc = Number(inc.risk_score || 0);
      if (!maxScoreByAgent.has(aid) || sc > maxScoreByAgent.get(aid)) {
        maxScoreByAgent.set(aid, sc);
      }
    }
    const rows = Array.from(maxScoreByAgent.entries())
      .map(([agentId, score]) => {
        const ag = agents.find((a) => a.id === agentId || a.agent_id === agentId);
        return {
          agentId,
          label: ag?.hostname || agentId,
          score: Math.round(score),
          severity: severityFromRiskScore(score),
        };
      })
      .sort((a, b) => b.score - a.score)
      .slice(0, 5);
    return rows;
  }, [activeIncidents, incidents, agents]);

  // Verified MITRE ATT&CK matrix strictly from backend KB + real rules/incidents
  const mitreMatrix = useMemo(
    () => buildVerifiedMitreMatrix({ aiMetrics: aux.aiMetrics, incidents, rules: aux.rules }),
    [aux.aiMetrics, aux.rules, incidents]
  );

  // Priority Triage Queue (real active incidents sorted descending by risk_score)
  const triageQueue = useMemo(
    () =>
      [...activeIncidents]
        .sort((a, b) => (Number(b.risk_score || 0) - Number(a.risk_score || 0)) || Date.parse(b.updated_at || 0) - Date.parse(a.updated_at || 0))
        .slice(0, 8),
    [activeIncidents]
  );

  const critHighQueueCount = activeIncidents.filter((i) =>
    [INCIDENT_SEVERITY.CRITICAL, INCIDENT_SEVERITY.HIGH].includes(normalizeSeverity(i.severity))
  ).length;

  // Active Responses KPI metrics (real from /policies & /access-control/blocks)
  const activeRulesCount = aux.policies.filter((p) => p.is_active).length;
  const verifiedBlocks = aux.activeBlocks.filter((b) =>
    String(b.effective_state || '').toUpperCase().includes('BLOCKED')
  );
  const packetsDropped = aux.activeBlocks.reduce((sum, b) => {
    const pkts =
      b.last_verification?.packets_blocked ??
      b.last_verification?.packets ??
      b.receipt?.packets_blocked ??
      b.packets_blocked ??
      0;
    return sum + (Number(pkts) || 0);
  }, 0);

  if (!summary && error) {
    return <ErrorState title="Không thể kết nối Manager" message={error.message} onRetry={handleRefreshAll} />;
  }
  if (!summary && loading) return <SkeletonCard />;
  if (!summary) return null;

  const healthCounts = summary.health_counts || {};
  const onlineCount = healthCounts.online || 0;
  const offlineCount = healthCounts.offline || 0;
  const staleCount = healthCounts.stale || 0;
  const totalAgents = summary.total_agents || agents.length;
  const activeQueueCount = summary.incident_queue ?? activeIncidents.length;
  const alerts24h = summary.alerts_today ?? 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', paddingBottom: '2rem' }}>
      {/* Top Title Strip */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div>
          <h1 className="page-title" style={{ margin: 0, fontSize: '1.35rem', fontWeight: 800 }}>
            Security Operations Dashboard
          </h1>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', marginTop: '0.2rem', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
            <span
              style={{
                width: 8,
                height: 8,
                borderRadius: '50%',
                background: isConnected ? '#10B981' : '#D97706',
                display: 'inline-block',
              }}
            />
            <span>
              {isConnected ? 'Live Monitoring' : 'Reconnecting WebSocket'} · Updated at {formatClock(summary.as_of)}
            </span>
          </div>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
          <Button variant="secondary" size="sm" iconLeft={<FiRotateCw size={13} />} onClick={handleRefreshAll}>
            Làm mới
          </Button>
          <Button variant="primary" size="sm" iconLeft={<FiShield size={13} />} onClick={() => navigate('/incidents')}>
            Hàng đợi ({activeQueueCount})
          </Button>
        </div>
      </div>

      {/* LIVE CRITICAL INCIDENT Banner (strictly data-driven; hidden when none) */}
      {liveCriticalIncident && (
        <div
          role="alert"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '1rem',
            flexWrap: 'wrap',
            padding: '0.85rem 1.15rem',
            borderRadius: 'var(--radius-md)',
            background: 'var(--sev-critical-bg)',
            border: '1px solid var(--sev-critical-border)',
            borderLeft: '4px solid var(--sev-critical-solid)',
            boxShadow: 'var(--shadow-sm)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', minWidth: 0, flex: 1 }}>
            <FiAlertTriangle size={20} color={isDark ? '#FCA5A5' : '#DC2626'} style={{ flexShrink: 0 }} />
            <div style={{ fontSize: '0.88rem', color: 'var(--sev-critical-fg)', lineHeight: 1.4 }}>
              <strong style={{ letterSpacing: '0.02em' }}>SỰ CỐ NGHIÊM TRỌNG ĐANG MỞ:</strong>{' '}
              <span style={{ fontWeight: 700 }}>{liveCriticalIncident.title}</span>{' '}
              <span style={{ opacity: 0.9, fontSize: '0.8rem' }}>
                (Điểm: {Math.round(liveCriticalIncident.risk_score || 0)}) ·{' '}
                {liveCriticalIncident.detection_activity === 'active' ? 'Đang diễn ra' : liveCriticalIncident.status || 'Open'} ·{' '}
                {formatRelative(liveCriticalIncident.updated_at || liveCriticalIncident.created_at, now)}
              </span>
            </div>
          </div>
          <Button
            variant="danger"
            size="sm"
            onClick={() => setSelectedIncident(liveCriticalIncident)}
            style={{ flexShrink: 0, fontWeight: 700 }}
          >
            Điều tra ngay
          </Button>
        </div>
      )}

      {/* Row 1: 4 KPI Cards */}
      <div className="soc-kpi-grid">
        {/* 1. Endpoints Fleet */}
        <div className="card" style={{ padding: '1rem 1.15rem', display: 'flex', flexDirection: 'column', gap: '0.5rem', borderTop: '3px solid var(--primary)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.03em', color: 'var(--text-muted)' }}>
            <FiMonitor size={15} color="var(--primary)" />
            <span>Endpoints Fleet</span>
          </div>
          <div style={{ fontSize: '1.9rem', fontWeight: 800, color: 'var(--text-primary)', fontVariantNumeric: 'tabular-nums', letterSpacing: '-0.025em', lineHeight: 1.1 }}>
            {onlineCount} / {totalAgents} <span style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--sev-success-fg)' }}>Online</span>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.76rem', color: 'var(--text-muted)' }}>
            <span>
              {offlineCount} Offline · {onlineCount} Active{staleCount > 0 ? ` · ${staleCount} Stale` : ''}
            </span>
            <span style={{ display: 'inline-flex', gap: '5px', alignItems: 'center' }} aria-hidden="true">
              <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#94A3B8' }} />
              <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#DC2626' }} />
              <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#D97706' }} />
              <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#10B981' }} />
            </span>
          </div>
        </div>

        {/* 2. Active Incidents */}
        <div
          className="card"
          onClick={() => navigate('/incidents')}
          style={{ padding: '1rem 1.15rem', display: 'flex', flexDirection: 'column', gap: '0.5rem', cursor: 'pointer', borderTop: '3px solid var(--sev-critical-solid)' }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.03em', color: 'var(--text-muted)' }}>
            <FiAlertTriangle size={15} color="#EA580C" />
            <span>Active Incidents</span>
          </div>
          <div style={{ fontSize: '1.9rem', fontWeight: 800, color: 'var(--text-primary)', fontVariantNumeric: 'tabular-nums', letterSpacing: '-0.025em', lineHeight: 1.1 }}>
            {activeQueueCount}
          </div>
          <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
            <span
              style={{
                fontSize: '0.72rem',
                fontWeight: 700,
                padding: '2px 7px',
                borderRadius: '6px',
                background: 'var(--sev-critical-bg)',
                color: 'var(--sev-critical-fg)',
                border: '1px solid var(--sev-critical-border)',
              }}
            >
              {severityCounts.critical} Crit
            </span>
            <span
              style={{
                fontSize: '0.72rem',
                fontWeight: 700,
                padding: '2px 7px',
                borderRadius: '6px',
                background: 'var(--sev-high-bg)',
                color: 'var(--sev-high-fg)',
                border: '1px solid var(--sev-high-border)',
              }}
            >
              {severityCounts.high} High
            </span>
            <span
              style={{
                fontSize: '0.72rem',
                fontWeight: 700,
                padding: '2px 7px',
                borderRadius: '6px',
                background: 'var(--sev-medium-bg)',
                color: 'var(--sev-medium-fg)',
                border: '1px solid var(--sev-medium-border)',
              }}
            >
              {severityCounts.medium + severityCounts.low} Med/Low
            </span>
          </div>
        </div>

        {/* 3. Alerts (Past 24h) */}
        <div className="card" style={{ padding: '1rem 1.15rem', display: 'flex', flexDirection: 'column', gap: '0.45rem', borderTop: '3px solid var(--ai-primary)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.03em', color: 'var(--text-muted)' }}>
            <FiBell size={15} color="var(--ai-primary)" />
            <span>Alerts (Past 24h)</span>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', gap: '0.5rem' }}>
            <div>
              <div style={{ fontSize: '1.9rem', fontWeight: 800, color: 'var(--text-primary)', fontVariantNumeric: 'tabular-nums', letterSpacing: '-0.025em', lineHeight: 1.1 }}>
                {alerts24h}
              </div>
              <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', marginTop: '0.15rem' }}>
                Today (UTC) · {(summary.events || []).length} events
              </div>
            </div>
            <div style={{ width: 96, height: 36, flexShrink: 0 }}>
              {hasTrendData ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={trendData} margin={{ top: 2, right: 2, left: 2, bottom: 2 }}>
                    <Area
                      type="monotone"
                      dataKey="total"
                      stroke="#10B981"
                      strokeWidth={2}
                      fill="rgba(16, 185, 129, 0.18)"
                      isAnimationActive={false}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textAlign: 'right', paddingTop: '14px' }}>No trend</div>
              )}
            </div>
          </div>
        </div>

        {/* 4. Active Responses */}
        <div
          className="card"
          onClick={() => navigate('/actions?tab=blocks')}
          style={{ padding: '1rem 1.15rem', display: 'flex', flexDirection: 'column', gap: '0.5rem', cursor: 'pointer', borderTop: '3px solid var(--sev-success-solid)' }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.4rem' }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.78rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.03em', color: 'var(--text-muted)' }}>
              <FiZap size={15} color="var(--sev-success-solid)" />
              <span>Active Responses</span>
            </span>
            <span
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '4px',
                fontSize: '0.7rem',
                fontWeight: 700,
                padding: '2px 7px',
                borderRadius: '9999px',
                background: verifiedBlocks.length > 0 ? 'var(--sev-success-bg)' : 'var(--sev-neutral-bg)',
                color: verifiedBlocks.length > 0 ? 'var(--sev-success-fg)' : 'var(--sev-neutral-fg)',
                border: `1px solid ${verifiedBlocks.length > 0 ? 'var(--sev-success-border)' : 'var(--sev-neutral-border)'}`,
              }}
            >
              <FiCheckCircle size={11} />
              {verifiedBlocks.length > 0 ? 'Verified' : 'Standby'}
            </span>
          </div>
          <div style={{ fontSize: '1.55rem', fontWeight: 800, color: 'var(--text-primary)', fontVariantNumeric: 'tabular-nums' }}>
            {activeRulesCount} {activeRulesCount === 1 ? 'Rule' : 'Rules'} Active
          </div>
          <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
            {verifiedBlocks.length} IPs Blocked · {packetsDropped} Packets Dropped
          </div>
        </div>
      </div>

      {/* Row 2: 3 Analytics Cards */}
      <div className="soc-analytics-grid">
        {/* 2.1 Incident & Alert Trend (Past 24h) */}
        <div className="card" style={{ padding: '1rem 1.15rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h2 style={{ margin: 0, fontSize: '0.92rem', fontWeight: 700, color: 'var(--text-primary)' }}>
              Incident &amp; Alert Trend (Past 24h)
            </h2>
            <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>Stacked by Severity</span>
          </div>
          <div style={{ width: '100%', height: 205 }}>
            {hasTrendData ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke={chartTokens.gridColor} vertical={false} />
                  <XAxis dataKey="label" tick={{ fontSize: 11, fill: chartTokens.tickColor }} axisLine={false} tickLine={false} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: chartTokens.tickColor }} axisLine={false} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      background: chartTokens.tooltipBg,
                      border: `1px solid ${chartTokens.tooltipBorder}`,
                      borderRadius: 8,
                      fontSize: '0.76rem',
                      color: chartTokens.tooltipTitle,
                    }}
                  />
                  <Area type="monotone" dataKey="low" stackId="1" name="Low" stroke={SEVERITY_META.low.chartColor} fill={SEVERITY_META.low.chartFill} strokeWidth={1.8} />
                  <Area type="monotone" dataKey="medium" stackId="1" name="Medium" stroke={SEVERITY_META.medium.chartColor} fill={SEVERITY_META.medium.chartFill} strokeWidth={1.8} />
                  <Area type="monotone" dataKey="high" stackId="1" name="High" stroke={SEVERITY_META.high.chartColor} fill={SEVERITY_META.high.chartFill} strokeWidth={1.8} />
                  <Area type="monotone" dataKey="critical" stackId="1" name="Critical" stroke={SEVERITY_META.critical.chartColor} fill={SEVERITY_META.critical.chartFill} strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div style={{ height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)', fontSize: '0.82rem' }}>
                Chưa có dữ liệu sự cố/cảnh báo trong 24 giờ qua.
              </div>
            )}
          </div>
        </div>

        {/* 2.2 Severity Distribution */}
        <div className="card" style={{ padding: '1rem 1.15rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <h2 style={{ margin: 0, fontSize: '0.92rem', fontWeight: 700, color: 'var(--text-primary)' }}>
            Severity Distribution
          </h2>
          {totalSeverityCount > 0 ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', height: 205 }}>
              <div style={{ position: 'relative', width: 155, height: 155, flexShrink: 0 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={donutData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={48}
                      outerRadius={70}
                      paddingAngle={2}
                      stroke="none"
                    >
                      {donutData.map((entry) => (
                        <Cell key={entry.key} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        background: chartTokens.tooltipBg,
                        border: `1px solid ${chartTokens.tooltipBorder}`,
                        borderRadius: 8,
                        fontSize: '0.76rem',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div
                  style={{
                    position: 'absolute',
                    inset: 0,
                    display: 'flex',
                    flexDirection: 'column',
                    alignItems: 'center',
                    justifyContent: 'center',
                    pointerEvents: 'none',
                  }}
                >
                  <span style={{ fontSize: '1.35rem', fontWeight: 800, color: 'var(--text-primary)', lineHeight: 1.1, fontVariantNumeric: 'tabular-nums' }}>
                    {totalSeverityCount}
                  </span>
                  <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Total</span>
                </div>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem', flex: 1 }}>
                {INCIDENT_SEVERITY_ORDER.map((key) => {
                  const meta = SEVERITY_META[key];
                  return (
                    <div key={key} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.8rem' }}>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem', color: 'var(--text-secondary)' }}>
                        <span style={{ width: 9, height: 9, borderRadius: '50%', background: isDark ? meta.darkColor : meta.chartColor }} />
                        <span>{meta.label}</span>
                      </span>
                      <strong style={{ color: 'var(--text-primary)', fontVariantNumeric: 'tabular-nums' }}>
                        {severityCounts[key]}
                      </strong>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            <div style={{ height: 205, display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)', fontSize: '0.82rem' }}>
              Chưa có sự cố nào để phân bố mức độ.
            </div>
          )}
        </div>

        {/* 2.3 Top Targets by Risk */}
        <div className="card" style={{ padding: '1rem 1.15rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <h2 style={{ margin: 0, fontSize: '0.92rem', fontWeight: 700, color: 'var(--text-primary)' }}>
            Top Targets by Risk
          </h2>
          {topTargets.length > 0 ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem', justifyContent: 'center', flex: 1 }}>
              {topTargets.map((item) => {
                const sevMeta = getSeverityMeta(item.severity);
                return (
                  <div key={item.agentId} style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.8rem' }}>
                      <span
                        style={{ fontWeight: 600, color: 'var(--text-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '70%' }}
                        title={item.agentId}
                      >
                        {item.label}
                      </span>
                      <span style={{ fontWeight: 700, color: sevMeta.fgVar, fontVariantNumeric: 'tabular-nums' }}>
                        Risk {item.score}
                      </span>
                    </div>
                    <div style={{ width: '100%', height: 8, borderRadius: 999, background: 'var(--bg-muted)', overflow: 'hidden' }}>
                      <div
                        style={{
                          width: `${Math.min(100, Math.max(4, item.score))}%`,
                          height: '100%',
                          borderRadius: 999,
                          background: 'var(--primary)',
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div style={{ height: 205, display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)', fontSize: '0.82rem' }}>
              Chưa có mục tiêu nào ghi nhận điểm rủi ro.
            </div>
          )}
        </div>
      </div>

      {/* Row 3: MITRE ATT&CK Tactics & Detections (Strictly Verified Backend KB Only) */}
      <div className="card" style={{ padding: '1rem 1.15rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
          <h2 style={{ margin: 0, fontSize: '0.92rem', fontWeight: 700, color: 'var(--text-primary)' }}>
            MITRE ATT&amp;CK Tactics &amp; Detections
          </h2>
          <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
            {mitreMatrix.totalTechniques > 0
              ? `${mitreMatrix.totalTechniques} kỹ thuật đã xác minh (${mitreMatrix.totalHits} lượt khớp từ luật & sự cố thật)`
              : 'Chưa phát hiện kỹ thuật ATT&CK nào trong dữ liệu hiện tại'}
          </span>
        </div>

        {mitreMatrix.totalTechniques > 0 ? (
          <div className="soc-mitre-grid">
            {mitreMatrix.columns.map((col) => (
              <div
                key={col.id}
                style={{
                  background: 'var(--bg-subtle)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: '10px',
                  padding: '0.55rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.4rem',
                  minHeight: 84,
                }}
              >
                <div
                  style={{
                    fontSize: '0.74rem',
                    fontWeight: 700,
                    color: 'var(--text-secondary)',
                    paddingBottom: '0.35rem',
                    borderBottom: '1px solid var(--border-subtle)',
                    whiteSpace: 'nowrap',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                  }}
                  title={col.label}
                >
                  {col.label}
                </div>
                {col.techniques.length === 0 ? (
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-disabled)', padding: '0.35rem 0.1rem' }}>—</div>
                ) : (
                  col.techniques.map((tech) => {
                    const st = getMitreChipStyle(tech.count, isDark);
                    return (
                      <div
                        key={tech.id}
                        title={`${tech.id} — ${tech.name} (${tech.count} lượt từ ${tech.sources.join(', ')})`}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: '0.35rem',
                          padding: '0.3rem 0.45rem',
                          borderRadius: '7px',
                          background: st.bg,
                          border: `1px solid ${st.border}`,
                          color: st.fg,
                          fontSize: '0.75rem',
                          fontWeight: 700,
                          fontFamily: 'var(--font-mono)',
                        }}
                      >
                        <span>{tech.id}</span>
                        <span
                          style={{
                            background: st.badgeBg,
                            color: '#FFFFFF',
                            fontSize: '0.68rem',
                            fontWeight: 700,
                            padding: '0 6px',
                            borderRadius: '999px',
                            lineHeight: 1.5,
                          }}
                        >
                          {tech.count}
                        </span>
                      </div>
                    );
                  })
                )}
              </div>
            ))}
          </div>
        ) : (
          <div
            style={{
              padding: '1.25rem',
              textAlign: 'center',
              background: 'var(--bg-subtle)',
              borderRadius: '10px',
              border: '1px dashed var(--border-strong)',
              color: 'var(--text-muted)',
              fontSize: '0.82rem',
            }}
          >
            Chưa có kỹ thuật MITRE ATT&amp;CK nào được ghi nhận từ luật đang hoạt động hoặc bằng chứng sự cố.
          </div>
        )}
      </div>

      {/* Row 4: Priority Triage Queue + Endpoints Status Overview */}
      <div className="soc-bottom-grid">
        {/* 4.1 Priority Triage Queue */}
        <div className="card" style={{ padding: '1rem 1.15rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h2 style={{ margin: 0, fontSize: '0.92rem', fontWeight: 700, color: 'var(--text-primary)' }}>
              Priority Triage Queue ({critHighQueueCount} Critical/High)
            </h2>
            <button
              type="button"
              onClick={() => navigate('/incidents')}
              style={{
                background: 'none',
                border: 'none',
                color: 'var(--primary)',
                fontSize: '0.78rem',
                fontWeight: 600,
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '4px',
              }}
            >
              Xem tất cả <FiArrowRight size={13} />
            </button>
          </div>

          {triageQueue.length > 0 ? (
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem', textAlign: 'left' }}>
                <thead>
                  <tr style={{ color: 'var(--text-muted)', borderBottom: '1px solid var(--border-subtle)', fontSize: '0.74rem' }}>
                    <th style={{ padding: '0.5rem 0.5rem 0.5rem 0.65rem', width: 58 }}>Score</th>
                    <th style={{ padding: '0.5rem' }}>Incident Name</th>
                    <th style={{ padding: '0.5rem' }}>Target Agent</th>
                    <th style={{ padding: '0.5rem' }}>Category</th>
                    <th style={{ padding: '0.5rem' }}>Time</th>
                    <th style={{ padding: '0.5rem', textAlign: 'right' }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {triageQueue.map((inc) => {
                    const sevMeta = getSeverityMeta(inc.severity);
                    const score = Math.round(inc.risk_score || 0);
                    return (
                      <tr
                        key={inc.id}
                        style={{ borderBottom: '1px solid var(--border-subtle)' }}
                      >
                        <td
                          style={{
                            padding: '0.6rem 0.5rem 0.6rem 0.65rem',
                            fontWeight: 800,
                            color: sevMeta.fgVar,
                            borderLeft: `3px solid ${sevMeta.solidVar}`,
                            fontVariantNumeric: 'tabular-nums',
                          }}
                        >
                          {score}
                        </td>
                        <td
                          style={{
                            padding: '0.6rem 0.5rem',
                            fontWeight: 600,
                            color: 'var(--text-primary)',
                            maxWidth: 260,
                            whiteSpace: 'nowrap',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                          }}
                          title={inc.title}
                        >
                          {inc.title}
                        </td>
                        <td style={{ padding: '0.6rem 0.5rem', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                          {inc.agent_id || '—'}
                        </td>
                        <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-secondary)', fontSize: '0.76rem' }}>
                          {extractIncidentCategory(inc)}
                        </td>
                        <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-muted)', fontSize: '0.75rem', fontVariantNumeric: 'tabular-nums' }}>
                          {formatClock(inc.updated_at || inc.created_at)}
                        </td>
                        <td style={{ padding: '0.6rem 0.5rem', textAlign: 'right' }}>
                          <Button variant="secondary" size="sm" onClick={() => setSelectedIncident(inc)}>
                            Triage
                          </Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div style={{ padding: '2rem 1rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.82rem' }}>
              Không có sự cố nào đang mở trong hàng đợi ưu tiên.
            </div>
          )}
        </div>

        {/* 4.2 Endpoints Status Overview */}
        <div className="card" style={{ padding: '1rem 1.15rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h2 style={{ margin: 0, fontSize: '0.92rem', fontWeight: 700, color: 'var(--text-primary)' }}>
              Endpoints Status Overview
            </h2>
            <button
              type="button"
              onClick={() => navigate('/agents')}
              style={{
                background: 'none',
                border: 'none',
                color: 'var(--primary)',
                fontSize: '0.78rem',
                fontWeight: 600,
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '4px',
              }}
            >
              Quản lý <FiArrowRight size={13} />
            </button>
          </div>

          {agents.length > 0 ? (
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem', textAlign: 'left' }}>
                <thead>
                  <tr style={{ color: 'var(--text-muted)', borderBottom: '1px solid var(--border-subtle)', fontSize: '0.74rem' }}>
                    <th style={{ padding: '0.5rem' }}>Hostname</th>
                    <th style={{ padding: '0.5rem' }}>Status</th>
                    <th style={{ padding: '0.5rem' }}>CPU %</th>
                    <th style={{ padding: '0.5rem' }}>RAM %</th>
                    <th style={{ padding: '0.5rem' }}>Firewall</th>
                  </tr>
                </thead>
                <tbody>
                  {agents.slice(0, 8).map((ag) => {
                    const healthKey = String(ag.health || (ag.status === 'active' ? 'online' : 'offline')).toLowerCase();
                    const hMeta = AGENT_HEALTH_META[healthKey] || AGENT_HEALTH_META.offline;
                    const isOnline = healthKey === 'online';
                    const fwState = ag.is_isolated
                      ? { label: 'Isolated', color: 'var(--sev-critical-fg)' }
                      : isOnline
                      ? { label: 'Active', color: 'var(--sev-success-fg)' }
                      : { label: 'Inactive', color: 'var(--text-muted)' };
                    return (
                      <tr
                        key={ag.id}
                        onClick={() => {
                          setSelectedAgent(ag);
                          setSelectedAgentTab('Overview');
                        }}
                        style={{ borderBottom: '1px solid var(--border-subtle)', cursor: 'pointer' }}
                      >
                        <td style={{ padding: '0.6rem 0.5rem', fontWeight: 600, color: 'var(--text-primary)' }} title={ag.id}>
                          {ag.hostname || ag.id}
                        </td>
                        <td style={{ padding: '0.6rem 0.5rem' }}>
                          <span
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '5px',
                              padding: '2px 8px',
                              borderRadius: '9999px',
                              fontSize: '0.72rem',
                              fontWeight: 700,
                              background: hMeta.bgVar,
                              color: hMeta.fgVar,
                              border: `1px solid ${hMeta.borderVar}`,
                            }}
                          >
                            <span style={{ width: 6, height: 6, borderRadius: '50%', background: hMeta.dot }} />
                            {hMeta.label}
                          </span>
                        </td>
                        <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-secondary)', fontVariantNumeric: 'tabular-nums' }}>
                          {isOnline && ag.cpu != null ? `${Number(ag.cpu).toFixed(1)}%` : '--'}
                        </td>
                        <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-secondary)', fontVariantNumeric: 'tabular-nums' }}>
                          {isOnline && ag.ram != null ? `${Number(ag.ram).toFixed(1)}%` : '--'}
                        </td>
                        <td style={{ padding: '0.6rem 0.5rem', fontWeight: 600, color: fwState.color }}>
                          {fwState.label}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div style={{ padding: '2rem 1rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.82rem' }}>
              Chưa có Endpoint nào đăng ký với Manager.
            </div>
          )}
        </div>
      </div>

      {/* Incident Detail & AI Triage Modal (Task 9) */}
      {selectedIncident && (
        <IncidentDetailModal
          incident={selectedIncident}
          onClose={() => setSelectedIncident(null)}
          onUpdated={handleRefreshAll}
        />
      )}

      {/* Agent Detail Modal */}
      {selectedAgent && (
        <AgentDetailModal
          agent={selectedAgent}
          initialTab={selectedAgentTab}
          onClose={() => setSelectedAgent(null)}
          onActionComplete={handleRefreshAll}
        />
      )}
    </div>
  );
}
