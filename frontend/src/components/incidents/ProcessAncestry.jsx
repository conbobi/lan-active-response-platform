// src/components/incidents/ProcessAncestry.jsx
import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import Button from '../ui/Button';
import Badge from '../ui/Badge';
import api from '../../api/api';
import ProcessGraph from '../process/ProcessGraph';
import IncidentProcessGraph from '../process/IncidentProcessGraph';
import { isKernelOrSystem } from '../../constants/processExclusions';
import {
  FiLayers,
  FiCpu,
  FiAlertTriangle,
} from 'react-icons/fi';

export default function ProcessAncestry({
  incident,
  onAction,
  actionLoading,
}) {
  const navigate = useNavigate();
  const [incData, setIncData] = useState(incident);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (incident?.id) {
      if (!incident.culpritProcess && !incident.culprit_process && !incident.parentProcess && !incident.parent_process) {
        setLoading(true);
        api.get(`/incidents/${incident.id}`)
          .then((res) => {
            if (res) {
              setIncData(res);
            }
          })
          .catch((err) => {
            console.warn('Failed to load incident detail for ancestry:', err);
          })
          .finally(() => setLoading(false));
      } else {
        setIncData(incident);
      }
    }
  }, [incident]);

  const culprit = incData?.culpritProcess || incData?.culprit_process || null;
  const parent = incData?.parentProcess || incData?.parent_process || null;
  const evidence = incData?.detection_evidence;

  const chain = evidence?.chain;
  const hasChainTree = Array.isArray(chain?.process_tree) && chain.process_tree.length > 0;
  if (!culprit && !parent && !hasChainTree) {
    return (
      <div
        className="empty-state"
        style={{
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          padding: '2.5rem',
          background: 'var(--bg-secondary)',
          border: '1px dashed var(--border)',
          borderRadius: 'var(--radius-md)',
          color: 'var(--text-tertiary)',
          fontSize: '0.9rem',
          textAlign: 'center',
        }}
      >
        <FiAlertTriangle size={24} style={{ marginBottom: '0.5rem', color: 'var(--warning)' }} />
        <span>Chưa có dữ liệu process tree</span>
      </div>
    );
  }

  const ancestors = evidence?.ancestry ? [...evidence.ancestry].reverse() : (parent ? [parent] : []);
  const ancestryChain = [
    ...ancestors.map((proc, depth) => ({ ...proc, depth, level: 'Ancestor', role: 'parent' })),
    ...(culprit ? [{ ...culprit, depth: ancestors.length, level: evidence ? 'Verified Socket Holder' : 'Related Process', role: 'culprit' }] : []),
  ];
  const depthByPid = new Map(ancestryChain.map((proc) => [proc.pid, proc.depth]));
  for (const proc of evidence?.descendants || []) {
    const depth = (depthByPid.get(proc.parent_pid) ?? ancestors.length) + 1;
    depthByPid.set(proc.pid, depth);
    ancestryChain.push({ ...proc, depth, level: 'Descendant', role: 'child' });
  }

  const culpritPid = culprit?.pid;
  const culpritName = culprit?.name || culprit?.process_name || 'process';
  const targetAgentId = incData?.agent_id || incData?.agentId || '';

  // Flatten the lineage into graph nodes. Ancestors + culprit form a linear chain
  // (each node's parent is the previous chain entry); descendants keep their real parent_pid.
  const graphNodes = ancestryChain.map((n, i) => {
    const role = n.role === 'culprit' ? 'culprit' : n.role === 'parent' ? 'parent' : 'child';
    const parent_pid = role === 'child' ? n.parent_pid : (i > 0 ? ancestryChain[i - 1].pid : null);
    return {
      pid: n.pid,
      parent_pid,
      name: n.name || n.process_name || 'process',
      exe: n.exe_path || n.exe || n.path,
      cmdline: n.cmdline,
      process_start_time: n.process_start_time,
      is_suspicious: role === 'culprit' || !!n.is_suspicious,
      _role: role,
    };
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      {/* Top Controls & Status */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div>
          <h4 style={{ fontSize: '0.95rem', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
            Process Ancestry Tree
          </h4>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-tertiary)' }}>
            Trace execution lineage from parent launcher down to culprit process
          </span>
        </div>

        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          {targetAgentId && (
            <Button
              variant="outline"
              size="sm"
              iconLeft={<FiCpu size={13} />}
              onClick={() => {
                navigate(`/investigate?tab=process&agent=${encodeURIComponent(targetAgentId)}&incident=${encodeURIComponent(incData.id)}&pid=${culpritPid || ''}&started=${culprit?.process_start_time || ''}`);
              }}
            >
              🌳 View in Process Tree
            </Button>
          )}
          <Button
            variant="danger"
            size="sm"
            disabled={actionLoading || !evidence?.process || incData?.process_activity !== 'running' || !culpritPid || isKernelOrSystem({ pid: culpritPid, name: culpritName })}
            iconLeft={<FiLayers size={13} />}
            onClick={() => onAction && onAction('kill_process_tree', { pid: culpritPid, process_name: culpritName })}
          >
            Kill Full Tree
          </Button>
        </div>
      </div>

      {/* Mini Visual Process Tree — real graph with edges; culprit node stands out */}
      <div
        style={{
          background: 'var(--bg-secondary)',
          border: '1px solid var(--border)',
          borderRadius: 'var(--radius-md)',
          padding: '0.75rem',
        }}
      >
        {hasChainTree ? <IncidentProcessGraph chain={chain} /> : <ProcessGraph
          flatNodes={graphNodes}
          focusPid={culpritPid}
          compact
          height={320}
        />}
      </div>

      {/* Culprit Forensic Details Card */}
      {culprit && (
        <div
          style={{
            background: 'var(--bg-secondary)',
            border: '1px solid var(--border)',
            borderRadius: 'var(--radius-md)',
            padding: '1rem 1.25rem',
          }}
        >
          <h5 style={{ fontSize: '0.85rem', fontWeight: 700, color: 'var(--text-tertiary)', textTransform: 'uppercase', marginBottom: '0.75rem' }}>
            Process Details
          </h5>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '0.75rem', fontSize: '0.85rem' }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
              <span style={{ color: 'var(--text-tertiary)', fontSize: '0.75rem' }}>Executable Full Path</span>
              <code style={{ color: 'var(--text-primary)', wordBreak: 'break-all' }}>
                {culprit.exe_path || culprit.exe || culprit.path || 'N/A'}
              </code>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
              <span style={{ color: 'var(--text-tertiary)', fontSize: '0.75rem' }}>Commandline Execution</span>
              <code style={{ color: 'var(--warning)', wordBreak: 'break-all' }}>
                {culprit.cmdline || 'N/A'}
              </code>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
              <span style={{ color: 'var(--text-tertiary)', fontSize: '0.75rem' }}>SHA256 File Hash</span>
              <code style={{ color: 'var(--primary)', wordBreak: 'break-all', fontSize: '0.78rem' }}>
                {culprit.sha256 || 'N/A'}
              </code>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
              <span style={{ color: 'var(--text-tertiary)', fontSize: '0.75rem' }}>Tiến trình liên quan</span>
              <span style={{ color: culprit.is_suspicious ? 'var(--error)' : 'var(--text-secondary)', fontWeight: 600 }}>
                {culpritName} · PID {culpritPid} · PPID {culprit.parent_pid ?? '—'}
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
