import { getIncident } from '../api/incidents';
import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';
import toast from 'react-hot-toast';
import useProcessTree from '../hooks/useProcessTree';
import { useAgents } from '../hooks/useAgents';
import Dropdown from '../components/ui/Dropdown';
import Button from '../components/ui/Button';
import ErrorState from '../components/ui/ErrorState';
import EmptyState from '../components/ui/EmptyState';
import InfoTooltip from '../components/ui/InfoTooltip';
import { TOOLTIPS } from '../constants/tooltips';
import KillProcessModal from '../components/process/KillProcessModal';
import ProcessGraph from '../components/process/ProcessGraph';
import IncidentProcessGraph from '../components/process/IncidentProcessGraph';
import {
  FiCpu,
  FiAlertOctagon,
  FiRotateCw,
  FiXCircle,
  FiMaximize2,
  FiMinimize2,
  FiLayers,
  FiTerminal,
  FiCheckCircle,
  FiX,
  FiShield,
  FiList,
} from 'react-icons/fi';

/** Tab button with optional count pill */
function TabButton({ active, onClick, icon, label, count, countTone = 'default' }) {
  const tones = {
    default:  { bg: 'var(--bg-tertiary)', color: 'var(--text-secondary)', border: 'var(--border-primary)' },
    critical: { bg: 'var(--critical-dim)', color: 'var(--critical)',      border: 'var(--critical)' },
    success:  { bg: 'var(--success-dim)',  color: 'var(--success)',       border: 'var(--success)' },
  };
  const t = tones[countTone] || tones.default;
  return (
    <button
      type="button"
      onClick={onClick}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: '0.5rem',
        padding: '0.65rem 1rem',
        background: active ? 'var(--bg-elevated)' : 'transparent',
        color: active ? 'var(--primary)' : 'var(--text-secondary)',
        border: 'none',
        borderBottom: `2px solid ${active ? 'var(--primary)' : 'transparent'}`,
        cursor: 'pointer',
        fontWeight: active ? 700 : 500,
        fontSize: '0.875rem',
        transition: 'all 0.15s ease',
        marginBottom: '-1px',
      }}
    >
      {icon}
      <span>{label}</span>
      {count !== undefined && count !== null && (
        <span
          style={{
            padding: '0.1rem 0.5rem',
            fontSize: '0.7rem',
            fontWeight: 700,
            borderRadius: 'var(--radius-full)',
            background: t.bg,
            color: t.color,
            border: `1px solid ${t.border}`,
            minWidth: 22,
            textAlign: 'center',
          }}
        >
          {count}
        </span>
      )}
    </button>
  );
}

export default function ProcessTree({ embedded = false }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const queryAgent = searchParams.get('agent') || searchParams.get('agent_id');
  const requestedPid = searchParams.get('pid');
  const requestedStart = searchParams.get('started');
  const requestedIncidentId = searchParams.get('incident');
  const { agents } = useAgents();
  const [selectedAgent, setSelectedAgent] = useState('');
  const [activeTab, setActiveTab] = useState('all'); // 'priority' | 'all'

  const {
    processTree,
    suspiciousProcesses,
    processLive,
    loading,
    killing,
    error,
    actionSuccess,
    clearActionSuccess,
    clearError,
    refreshProcessData,
    queueTermination,
  } = useProcessTree(selectedAgent);

  const queryPid = useMemo(() => {
    if (!requestedPid || !requestedStart || !processLive) return null;
    if (!processTree || selectedAgent !== queryAgent) return null;
    const nodes = [...(processTree.tree || (Array.isArray(processTree) ? processTree : [processTree]))];
    while (nodes.length) {
      const node = nodes.pop();
      if (Number(node.pid) === Number(requestedPid) && node.process_start_time != null &&
        Number(node.process_start_time) === Number(requestedStart)) return requestedPid;
      nodes.push(...(node.children || []));
    }
    return null;
  }, [requestedPid, requestedStart, queryAgent, selectedAgent, processTree, processLive]);

  const [expandedPids, setExpandedPids] = useState(new Set());
  const [killTarget, setKillTarget] = useState(null);
  const [threatMode, setThreatMode] = useState(true); // SOC default: show only the threat lineage
  const [pinnedFocus, setPinnedFocus] = useState(null); // pid clicked from the flagged list
  const effectiveFocus = pinnedFocus != null ? pinnedFocus : queryPid;

  const relatedProcess = suspiciousProcesses.find((p) => p.chain_incident_id &&
    (!requestedIncidentId || p.chain_incident_id === requestedIncidentId) &&
    (effectiveFocus == null || Number(p.pid) === Number(effectiveFocus)));
  const historicalIncidentId = requestedIncidentId || relatedProcess?.chain_incident_id;
  const [historicalIncident, setHistoricalIncident] = useState(null);
  useEffect(() => {
    let current = true;
    if (!historicalIncidentId) setHistoricalIncident(null);
    if (historicalIncidentId) {
      getIncident(historicalIncidentId).then((incident) => {
        if (current) setHistoricalIncident(incident);
      }).catch((error) => console.warn('Could not load historical process evidence', error));
    }
    return () => { current = false; };
  }, [historicalIncidentId, relatedProcess?.chain_digest]);

  const matchingIncident = historicalIncident?.agent_id === selectedAgent &&
    historicalIncident.id === historicalIncidentId;
  const chain = matchingIncident ? historicalIncident.detection_evidence?.chain : null;

  // Auto-dismiss success after 4.5s
  useEffect(() => {
    if (actionSuccess) {
      const timer = setTimeout(() => {
        if (clearActionSuccess) clearActionSuccess();
      }, 4500);
      return () => clearTimeout(timer);
    }
  }, [actionSuccess, clearActionSuccess]);

  // Dedup agents by hostname (prefer active, then latest last_seen)
  const dedupedAgents = useMemo(() => {
    if (!agents || agents.length === 0) return [];
    const byHostname = {};
    for (const a of agents) {
      const key = a.hostname || a.id;
      const existing = byHostname[key];
      if (!existing) { byHostname[key] = a; continue; }
      const aActive = ['active', 'online'].includes((a.status || '').toLowerCase());
      const eActive = ['active', 'online'].includes((existing.status || '').toLowerCase());
      if (aActive && !eActive) byHostname[key] = a;
      else if (!aActive && eActive) continue;
      else {
        const aTs = a.last_seen || a.created_at;
        const eTs = existing.last_seen || existing.created_at;
        if (aTs && (!eTs || new Date(aTs) > new Date(eTs))) byHostname[key] = a;
      }
    }
    return Object.values(byHostname);
  }, [agents]);

  // Query param agent selection
  useEffect(() => {
    if (!queryAgent || dedupedAgents.length === 0) return;
    const match = dedupedAgents.find(
      (a) => a.id.toLowerCase() === queryAgent.toLowerCase() || (a.hostname && a.hostname.toLowerCase() === queryAgent.toLowerCase())
    );
    if (match && match.id !== selectedAgent) {
      setSelectedAgent(match.id);
    }
  }, [queryAgent, dedupedAgents, selectedAgent]);

  // Default agent selection → prefer active if no valid agent selected
  useEffect(() => {
    if (dedupedAgents.length === 0) return;
    const isCurrentValid = dedupedAgents.some((a) => a.id === selectedAgent);
    if (!selectedAgent || !isCurrentValid) {
      if (queryAgent) {
        const match = dedupedAgents.find(
          (a) => a.id.toLowerCase() === queryAgent.toLowerCase() || (a.hostname && a.hostname.toLowerCase() === queryAgent.toLowerCase())
        );
        if (match) {
          setSelectedAgent(match.id);
          return;
        }
      }
      const active =
        dedupedAgents.find((a) => ['active', 'online'].includes((a.status || '').toLowerCase())) ||
        dedupedAgents[0];
      if (active) setSelectedAgent(active.id);
    }
  }, [dedupedAgents, selectedAgent, queryAgent]);

  // Auto-expand only the threat lineage (focused PID + flagged processes and
  // their ancestors). We no longer blanket-expand every top-level daemon, so the
  // full tree stays tidy — unrelated roots show collapsed instead of a wide wall.
  useEffect(() => {
    if (!processTree || !selectedAgent) return;
    const roots = processTree.tree || (Array.isArray(processTree) ? processTree : [processTree]);
    if (!Array.isArray(roots)) return;

    setExpandedPids((prev) => {
      const next = new Set(prev);
      let changed = false;

      const expandAncestors = (targetPid) => {
        const target = Number(targetPid);
        const rec = (nodes) => {
          for (const n of nodes || []) {
            if (Number(n.pid) === target) return true;
            if (Array.isArray(n.children) && n.children.length > 0 && rec(n.children)) {
              if (!next.has(n.pid)) { next.add(n.pid); changed = true; }
              return true;
            }
          }
          return false;
        };
        rec(roots);
      };

      if (effectiveFocus) {
        expandAncestors(effectiveFocus);
        if (!next.has(Number(effectiveFocus))) { next.add(Number(effectiveFocus)); changed = true; }
      }

      // Flagged processes: expand them and their ancestor chain.
      const walk = (nodes) => {
        for (const n of nodes || []) {
          if (n.is_suspicious) {
            if (!next.has(n.pid)) { next.add(n.pid); changed = true; }
            expandAncestors(n.pid);
          }
          if (Array.isArray(n.children)) walk(n.children);
        }
      };
      walk(roots);
      return changed ? next : prev;
    });

    if (effectiveFocus) setActiveTab('all');
  }, [processTree, selectedAgent, effectiveFocus]);

  // Focus the graph on one process's lineage (from the flagged list / alert).
  const focusProcess = useCallback((pid) => {
    setPinnedFocus(pid);
    setThreatMode(true);
    setActiveTab('all');
  }, []);

  const agentOptions = useMemo(
    () =>
      dedupedAgents.map((a) => {
        const isActive = ['active', 'online'].includes((a.status || '').toLowerCase());
        return {
          value: a.id,
          label: `${a.name || a.hostname || a.id} (${a.ip || a.ip_address || 'N/A'})${isActive ? ' 🟢' : ' ⚪'}`,
        };
      }),
    [dedupedAgents]
  );

  const handleToggle = useCallback((pid) => {
    setExpandedPids((prev) => {
      const next = new Set(prev);
      next.has(pid) ? next.delete(pid) : next.add(pid);
      return next;
    });
  }, []);

  const handleKillPidAction = useCallback((proc) => openKillModal(proc, false), []); // eslint-disable-line
  const handleKillTreeAction = useCallback((proc) => openKillModal(proc, true), []); // eslint-disable-line

  const expandAll = () => {
    const allPids = new Set();
    const collect = (nodes) => nodes.forEach((n) => {
      if (n && n.pid) {
        allPids.add(n.pid);
        if (Array.isArray(n.children)) collect(n.children);
      }
    });
    const roots = processTree?.tree || (Array.isArray(processTree) ? processTree : [processTree]);
    if (Array.isArray(roots)) collect(roots);
    setExpandedPids(allPids);
  };

  const collapseAll = () => setExpandedPids(new Set());

  const openKillModal = (proc, isTreeMode = true) => {
    if (!processLive) return;
    setKillTarget({ ...proc, defaultKillTree: isTreeMode });
  };

  const handleKill = async ({ pid, reason, killTree, target }) => {
    try {
      const result = await queueTermination({ pid, reason, killTree, target });
      toast.success(`Đã gửi lệnh ${result?.action_type || (killTree ? 'kill_tree' : 'kill_process')} cho PID ${pid}`);
      if (clearError) clearError();
    } catch (err) {
      if (err.response?.status === 429) {
        const detail = err.response.data?.detail || '';
        const match = detail.match(/(\d+)s remaining/);
        toast.error(`⏳ Agent đang cooldown. Còn ${match ? match[1] : 'unknown'}s`, { duration: 6000 });
      } else {
        toast.error(`Kill failed: ${err.response?.data?.detail || err.message}`);
      }
      throw err;
    }
  };

  /** Render full process tree. allowKillAll → show kill buttons on ALL non-PPL processes. */
  const renderTreeContent = (allowKillAll = false) => {
    if (!processTree) {
      return (
        <EmptyState
          icon="🌳"
          title="Chưa có dữ liệu process"
          description={`Process tree sẽ hiển thị khi agent ${selectedAgent || ''} gửi telemetry.`}
        />
      );
    }
    const treeData = processTree.tree || (Array.isArray(processTree) ? processTree : [processTree]);
    if (!Array.isArray(treeData) || treeData.length === 0) {
      return (
        <EmptyState
          icon="🌳"
          title="Chưa có dữ liệu process"
          description={`Process tree sẽ hiển thị khi agent ${selectedAgent || ''} gửi telemetry.`}
        />
      );
    }
    return (
      <div className="process-tree-container">
        <div style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)', marginBottom: '0.6rem' }}>
          {threatMode
            ? 'Chế độ mối đe dọa: chỉ hiện tiến trình đáng ngờ và chuỗi cha–con của nó. Chạm node để xem chi tiết/dừng tiến trình; cuộn để zoom, kéo nền để di chuyển.'
            : 'Toàn bộ cây: node viền đứt là nhánh đang thu gọn (chạm để mở). Chạm node để xem chi tiết/dừng tiến trình; cuộn để zoom, kéo nền để di chuyển.'}
        </div>
        <ProcessGraph
          roots={treeData}
          expandedPids={expandedPids}
          focusPid={effectiveFocus}
          focusMode={threatMode}
          onToggle={handleToggle}
          onKillPid={handleKillPidAction}
          onKillTree={handleKillTreeAction}
          onShowAll={() => { setThreatMode(false); setPinnedFocus(null); }}
          killing={killing}
          allowKillAll={allowKillAll}
          openIncidentCount={processTree?.open_incident_count ?? 0}
          height={560}
        />
      </div>
    );
  };

  if (error && !processTree) {
    return (
      <ErrorState
        title="Không thể tải Process Tree"
        message={`${error}. Vui lòng kiểm tra kết nối với agent hoặc backend.`}
        onRetry={refreshProcessData}
      />
    );
  }

  return (
    <div>
      {/* ===== Page header or compact toolbar ===== */}
      {!embedded ? (
        <div className="page-header">
          <div>
            <h1 className="page-title">Process & Root Cause Analysis</h1>
            <p className="page-subtitle">
              Inspect host process trees, identify anomalous parent-child relationships, and terminate malicious execution
            </p>
          </div>
          <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
            {killing && (
              <span style={{ fontSize: '0.85rem', color: 'var(--warning)', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <FiRotateCw size={14} className="spin" /> Dispatching Kill & Syncing...
              </span>
            )}
            <div style={{ width: 260 }} title="Các agent cũ cùng hostname đã được tự động ẩn để tránh nhầm lẫn">
              <Dropdown options={agentOptions} value={selectedAgent} onChange={setSelectedAgent} disabled={killing} />
            </div>
            <Button
              variant="outline"
              iconLeft={<FiRotateCw size={15} className={killing ? 'spin' : ''} />}
              onClick={refreshProcessData}
              disabled={killing}
            >
              {killing ? 'Syncing...' : 'Refresh'}
            </Button>
          </div>
        </div>
      ) : (
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-secondary)' }}>Target Agent:</span>
            <div style={{ width: 280 }} title="Các agent cũ cùng hostname đã được tự động ẩn để tránh nhầm lẫn">
              <Dropdown options={agentOptions} value={selectedAgent} onChange={setSelectedAgent} disabled={killing} />
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
            {killing && (
              <span style={{ fontSize: '0.85rem', color: 'var(--warning)', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <FiRotateCw size={14} className="spin" /> Dispatching Kill & Syncing...
              </span>
            )}
            <Button
              variant="outline"
              size="sm"
              iconLeft={<FiRotateCw size={14} className={killing ? 'spin' : ''} />}
              onClick={refreshProcessData}
              disabled={killing}
            >
              {killing ? 'Syncing...' : 'Refresh'}
            </Button>
          </div>
        </div>
      )}

      {/* ===== Success alert ===== */}
      {actionSuccess && (
        <div style={{
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
          padding: '0.75rem 1rem', background: 'var(--success-dim)',
          border: '1px solid var(--success)', borderRadius: 'var(--radius-md)',
          marginBottom: '1.25rem', color: 'var(--success)',
          fontSize: '0.875rem', fontWeight: 600, boxShadow: '0 0 12px var(--success-glow)',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <FiCheckCircle size={17} />
            <span>{actionSuccess}</span>
          </div>
          <button onClick={clearActionSuccess} style={{ background: 'none', border: 'none', color: 'var(--success)', cursor: 'pointer' }}>
            <FiX size={16} />
          </button>
        </div>
      )}

      {processTree && !processLive && <p role="status">Process snapshot chưa được xác minh hiện tại.
        {processTree.observation?.last_seen && ` Last Seen ${new Date(processTree.observation.last_seen).toLocaleString()}`}
      </p>}
      {Array.isArray(chain?.process_tree) && chain.process_tree.length > 0 ? (
        <section className="card" style={{ marginBottom: '1rem' }}>
          <IncidentProcessGraph chain={chain} />
          <a href={`/incidents?id=${encodeURIComponent(historicalIncident.id)}`}>Xem sự cố</a>
        </section>
      ) : matchingIncident && !queryPid && (() => {
        const process = historicalIncident.culprit_process;
        return <section className="card" style={{ marginBottom: '1rem' }}>
          <h3>{process ? 'Historical Process Evidence' : 'Network-only Detection'}</h3>
          {process && <p>{process.name} · PID {process.pid} · PPID {process.parent_pid} · {historicalIncident.process_activity}</p>}
          {process?.cmdline && <code>{process.cmdline}</code>}
          {historicalIncident.detection_evidence?.ancestry?.map((parent) =>
            <p key={parent.pid}>{parent.name} · PID {parent.pid} · PPID {parent.parent_pid}</p>)}
          <p>Last Seen {historicalIncident.process_last_seen ? new Date(historicalIncident.process_last_seen).toLocaleString() : '—'}</p>
          <a href={`/incidents?id=${encodeURIComponent(historicalIncident.id)}`}>View Incident</a>
        </section>;
      })()}
      {/* ===== Focus PID alert ===== */}
      {requestedPid && requestedStart && !queryPid && processTree && !loading && (
        <p role="status">Chưa xác minh được process instance này trong cây hiện tại.</p>
      )}
      {queryPid && (
        <div style={{
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
          padding: '0.6rem 1rem', background: 'var(--primary-dim)',
          border: '1px solid var(--primary)', borderRadius: 'var(--radius-md)',
          marginBottom: '1.25rem', color: 'var(--primary)',
          fontSize: '0.85rem', fontWeight: 600,
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <FiAlertOctagon size={16} />
            <span>Investigating target PID: <strong className="pid-mono">{queryPid}</strong> on agent {selectedAgent}. Ancestor tree auto-expanded.</span>
          </div>
          <button
            onClick={() => {
              searchParams.delete('pid');
              setSearchParams(searchParams);
            }}
            style={{
              background: 'var(--bg-elevated)',
              border: '1px solid var(--border-primary)',
              borderRadius: 'var(--radius-sm)',
              color: 'var(--text-primary)',
              padding: '2px 8px',
              fontSize: '0.75rem',
              cursor: 'pointer'
            }}
          >
            Clear Focus
          </button>
        </div>
      )}

      {/* ===== Error alert ===== */}
      {error && (
        <div style={{
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
          padding: '0.75rem 1rem', background: 'var(--error-dim)',
          border: '1px solid var(--error)', borderRadius: 'var(--radius-md)',
          marginBottom: '1.25rem', color: 'var(--error)',
          fontSize: '0.875rem', fontWeight: 600, boxShadow: '0 0 12px var(--error-glow)',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <FiAlertOctagon size={17} />
            <span>{error}</span>
          </div>
          <button onClick={clearError} style={{ background: 'none', border: 'none', color: 'var(--error)', cursor: 'pointer' }}>
            <FiX size={16} />
          </button>
        </div>
      )}

      {/* ===== Red threat alert (flagged processes present) ===== */}
      {suspiciousProcesses.length > 0 && (
        <div style={{
          display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem',
          padding: '0.75rem 1rem', background: 'var(--critical-dim, rgba(239,68,68,0.10))',
          border: '1px solid var(--critical, #ef4444)', borderRadius: 'var(--radius-md)',
          marginBottom: '1rem', color: 'var(--critical, #ef4444)',
          boxShadow: 'inset 4px 0 12px -4px var(--critical-glow, rgba(239,68,68,0.4))',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '0.9rem', fontWeight: 700 }}>
            <FiAlertOctagon size={18} />
            <span>
              Phát hiện {suspiciousProcesses.length} tiến trình nghi ngờ trên agent {selectedAgent}.
              {' '}Bấm để xem sơ đồ liên kết cha–con của tiến trình độc hại.
            </span>
          </div>
          <Button
            variant="danger" size="sm" iconLeft={<FiAlertOctagon size={14} />}
            onClick={() => focusProcess(suspiciousProcesses[0].pid)}
          >
            Xem cây liên kết
          </Button>
        </div>
      )}

      {/* ===== Tab bar ===== */}
      <div style={{ display: 'flex', gap: '0.25rem', borderBottom: '1px solid var(--border-primary)', marginBottom: '1.25rem' }}>
        <TabButton
          active={activeTab === 'priority'}
          onClick={() => setActiveTab('priority')}
          icon={<FiShield size={14} />}
          label="Priority / Flagged Processes"
          count={suspiciousProcesses.length}
          countTone={suspiciousProcesses.length > 0 ? 'critical' : 'success'}
        />
        <TabButton
          active={activeTab === 'all'}
          onClick={() => setActiveTab('all')}
          icon={<FiList size={14} />}
          label="All Processes"
          count={processTree?.total_processes}
        />
      </div>

      {/* ===== TAB: Priority / Flagged ===== */}
      {activeTab === 'priority' && (
        <div className="card" style={{
          borderLeft: '4px solid var(--critical)',
          background: 'var(--bg-secondary)',
          boxShadow: 'inset 4px 0 12px -4px var(--critical-glow)',
        }}>
          <p>Tiến trình bị gắn cờ trong mẫu hiện tại. <a href="/incidents?finding=network">Network Findings</a></p>
          <h3 style={{
            fontSize: '1rem', fontWeight: 700, marginBottom: '0.75rem',
            color: 'var(--critical)', display: 'flex', alignItems: 'center',
            gap: '0.5rem', letterSpacing: '-0.01em',
          }}>
            <FiAlertOctagon size={18} /> Flagged Suspicious Processes ({suspiciousProcesses.length})
          </h3>

          {!processLive ? (
            <p role="status">Chưa có mẫu đủ mới để xác minh tiến trình đang chạy.</p>
          ) : suspiciousProcesses.length === 0 ? (
            (processTree?.open_incident_count ?? 0) > 0 ? (
              <div style={{ fontSize: '0.85rem', color: 'var(--warning)' }}>
                ⚠ Không có tiến trình đang chạy bị gắn cờ trong snapshot hiện tại, nhưng agent <strong>{selectedAgent}</strong> đang có {processTree.open_incident_count} sự cố mở (tiến trình tấn công có thể đã thoát). Kiểm tra chi tiết trong trang Incidents.
              </div>
            ) : (
              <div style={{ fontSize: '0.85rem', color: 'var(--success)' }}>
                ✓ No active suspicious processes detected on agent <strong>{selectedAgent}</strong>.
              </div>
            )
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
              {suspiciousProcesses.map((proc) => (
                <div key={proc.pid} style={{
                  display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                  padding: '0.75rem 1rem', background: 'rgba(239,68,68,0.06)',
                  borderRadius: 'var(--radius-sm)', border: '1px solid rgba(239,68,68,0.25)',
                }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                      <span style={{ fontWeight: 700, fontFamily: 'monospace', color: 'var(--error)' }}>
                        <InfoTooltip {...TOOLTIPS.PID}>PID {proc.pid}</InfoTooltip>
                      </span>
                      <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{proc.name}</span>
                      <span style={{ fontSize: '0.78rem', color: 'var(--text-tertiary)', fontFamily: 'monospace' }}>
                        {proc.exe || proc.path || proc.cmdline || ''}
                      </span>
                    </div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
                      Reason: <strong>{proc.reason || 'Malicious heuristic flagged'}</strong>
                    </div>
                    {Array.isArray(proc.parent_chain) && proc.parent_chain.length > 0 && (
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)', marginTop: '0.2rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
                        <FiTerminal size={12} /> <InfoTooltip {...TOOLTIPS.PPID}>Parent Execution Lineage:</InfoTooltip>{' '}
                        {proc.parent_chain.map((p, idx) => (
                          <span key={p.pid || idx} style={{ fontFamily: 'monospace' }}>
                            {idx > 0 && ' → '}
                            {p.name} (<InfoTooltip {...TOOLTIPS.PID}>PID {p.pid}</InfoTooltip>)
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <div style={{ display: 'flex', gap: '0.5rem' }}>
                    <Button
                      variant="outline" size="sm" iconLeft={<FiCpu size={14} />}
                      onClick={() => focusProcess(proc.pid)}
                      title="Xem sơ đồ liên kết cha–con của tiến trình này"
                    >
                      Xem cây liên kết
                    </Button>
                    <Button
                      variant="ghost" size="sm" iconLeft={<FiXCircle size={14} />}
                      onClick={() => openKillModal(proc, false)} disabled={killing}
                      title="Dừng tiến trình này"
                    >
                      Kill PID {proc.pid}
                    </Button>
                    <Button
                      variant="danger" size="sm" iconLeft={<FiLayers size={14} />}
                      onClick={() => openKillModal(proc, true)} disabled={killing}
                      title="Dừng tiến trình độc hại (kèm process con)"
                    >
                      Kill Tree {proc.pid}
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ===== TAB: All Processes ===== */}
      {activeTab === 'all' && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
            <h3 style={{ fontSize: '1rem', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <FiCpu color="var(--primary)" /> Complete Execution Tree Hierarchy
              {processTree?.total_processes ? (
                <span style={{ fontSize: '0.8rem', color: 'var(--text-tertiary)', fontWeight: 400 }}>
                  ({processTree.total_processes} processes)
                </span>
              ) : null}
            </h3>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
              {/* View mode: threat lineage (default) vs full tree */}
              <div style={{ display: 'inline-flex', border: '1px solid var(--border-primary)', borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
                <button
                  type="button"
                  onClick={() => setThreatMode(true)}
                  style={{
                    display: 'inline-flex', alignItems: 'center', gap: '0.35rem', padding: '0.4rem 0.7rem',
                    fontSize: '0.78rem', fontWeight: 700, cursor: 'pointer', border: 'none',
                    background: threatMode ? 'var(--critical-dim, rgba(239,68,68,0.15))' : 'transparent',
                    color: threatMode ? 'var(--critical, #ef4444)' : 'var(--text-secondary)',
                  }}
                >
                  <FiShield size={13} /> Chỉ mối đe dọa
                </button>
                <button
                  type="button"
                  onClick={() => { setThreatMode(false); setPinnedFocus(null); }}
                  style={{
                    display: 'inline-flex', alignItems: 'center', gap: '0.35rem', padding: '0.4rem 0.7rem',
                    fontSize: '0.78rem', fontWeight: 700, cursor: 'pointer', border: 'none',
                    borderLeft: '1px solid var(--border-primary)',
                    background: !threatMode ? 'var(--bg-elevated)' : 'transparent',
                    color: !threatMode ? 'var(--primary)' : 'var(--text-secondary)',
                  }}
                >
                  <FiList size={13} /> Toàn bộ cây
                </button>
              </div>
              {!threatMode && (
                <>
                  <Button variant="ghost" size="sm" iconLeft={<FiMaximize2 size={13} />} onClick={expandAll} disabled={killing}>
                    Expand All
                  </Button>
                  <Button variant="ghost" size="sm" iconLeft={<FiMinimize2 size={13} />} onClick={collapseAll} disabled={killing}>
                    Collapse All
                  </Button>
                </>
              )}
            </div>
          </div>

          <div style={{ fontSize: '0.78rem', color: 'var(--text-tertiary)', marginBottom: '0.75rem', fontStyle: 'italic' }}>
            {threatMode
              ? '💡 Đang lọc theo mối đe dọa: chỉ hiện tiến trình đáng ngờ và chuỗi cha–con liên quan. Chuyển "Toàn bộ cây" để duyệt mọi tiến trình.'
              : '💡 Kill buttons available for all non-PPL processes. PPL processes (lsass, csrss, wininit, ...) are protected by Windows and cannot be terminated.'}
          </div>

          {loading ? (
            <div className="skeleton" style={{ height: '320px' }} />
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column' }}>
              {renderTreeContent(true)}
            </div>
          )}
        </div>
      )}

      {/* ===== Kill modal ===== */}
      <KillProcessModal
        isOpen={!!killTarget}
        process={killTarget}
        agentId={selectedAgent}
        onClose={() => setKillTarget(null)}
        onConfirm={handleKill}
      />
    </div>
  );
}
