/**
 * Centralized backend schemas, enums, risk thresholds, and MITRE ATT&CK KB.
 * Source of truth (read-only mirror from manager/app):
 *   - manager/app/schemas/enums.py (IncidentSeverity, IncidentStatus, AgentStatus, ResponseActionType, ResponseActionStatus)
 *   - manager/app/services/dashboard/dashboard_service.py (Agent health: online | stale | offline | decommissioned)
 *   - manager/app/services/common/setting_service.py & risk_assessment_service.py (Risk thresholds: 20 / 50 / 70 / 85)
 *   - manager/app/models/rule_candidate.py (RuleCandidate status)
 *   - manager/app/services/ai/knowledge/mitre_techniques.json (65 verified ATT&CK techniques -> tactics)
 */

export const INCIDENT_SEVERITY = Object.freeze({
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
});

export const INCIDENT_SEVERITY_ORDER = [
  INCIDENT_SEVERITY.CRITICAL,
  INCIDENT_SEVERITY.HIGH,
  INCIDENT_SEVERITY.MEDIUM,
  INCIDENT_SEVERITY.LOW,
];

export const SEVERITY_META = Object.freeze({
  [INCIDENT_SEVERITY.CRITICAL]: {
    key: 'critical',
    label: 'Critical',
    viLabel: 'Nghiêm trọng',
    color: '#DC2626',
    darkColor: '#F87171',
    bgVar: 'var(--sev-critical-bg)',
    borderVar: 'var(--sev-critical-border)',
    fgVar: 'var(--sev-critical-fg)',
    solidVar: 'var(--sev-critical-solid)',
    chartColor: '#DC2626',
    chartFill: 'rgba(220, 38, 38, 0.20)',
  },
  [INCIDENT_SEVERITY.HIGH]: {
    key: 'high',
    label: 'High',
    viLabel: 'Cao',
    color: '#EA580C',
    darkColor: '#FB923C',
    bgVar: 'var(--sev-high-bg)',
    borderVar: 'var(--sev-high-border)',
    fgVar: 'var(--sev-high-fg)',
    solidVar: 'var(--sev-high-solid)',
    chartColor: '#EA580C',
    chartFill: 'rgba(234, 88, 12, 0.20)',
  },
  [INCIDENT_SEVERITY.MEDIUM]: {
    key: 'medium',
    label: 'Medium',
    viLabel: 'Trung bình',
    color: '#D97706',
    darkColor: '#FBBF24',
    bgVar: 'var(--sev-medium-bg)',
    borderVar: 'var(--sev-medium-border)',
    fgVar: 'var(--sev-medium-fg)',
    solidVar: 'var(--sev-medium-solid)',
    chartColor: '#EAB308',
    chartFill: 'rgba(234, 179, 8, 0.22)',
  },
  [INCIDENT_SEVERITY.LOW]: {
    key: 'low',
    label: 'Low',
    viLabel: 'Thấp',
    color: '#2563EB',
    darkColor: '#60A5FA',
    bgVar: 'var(--sev-info-bg)',
    borderVar: 'var(--sev-info-border)',
    fgVar: 'var(--sev-info-fg)',
    solidVar: 'var(--sev-info-solid)',
    chartColor: '#2563EB',
    chartFill: 'rgba(37, 99, 235, 0.18)',
  },
});

export function normalizeSeverity(value) {
  const v = String(value || '').trim().toLowerCase();
  return SEVERITY_META[v] ? v : INCIDENT_SEVERITY.LOW;
}

export function getSeverityMeta(value) {
  return SEVERITY_META[normalizeSeverity(value)];
}

export const INCIDENT_STATUS = Object.freeze({
  OPEN: 'open',
  INVESTIGATING: 'investigating',
  CONTAINED: 'contained',
  RESOLVED: 'resolved',
  FALSE_POSITIVE: 'false_positive',
  CLOSED: 'closed',
});

export const ACTIVE_INCIDENT_STATUSES = new Set([
  INCIDENT_STATUS.OPEN,
  INCIDENT_STATUS.INVESTIGATING,
  INCIDENT_STATUS.CONTAINED,
]);

export const INCIDENT_STATUS_META = Object.freeze({
  open: { label: 'Open', viLabel: 'Đang mở', tone: 'critical' },
  investigating: { label: 'Investigating', viLabel: 'Đang điều tra', tone: 'high' },
  contained: { label: 'Contained', viLabel: 'Đã cô lập', tone: 'info' },
  resolved: { label: 'Resolved', viLabel: 'Đã giải quyết', tone: 'success' },
  false_positive: { label: 'False Positive', viLabel: 'Cảnh báo giả', tone: 'neutral' },
  closed: { label: 'Closed', viLabel: 'Đã đóng', tone: 'neutral' },
});

export const AGENT_STATUS = Object.freeze({
  ACTIVE: 'active',
  ISOLATED: 'isolated',
  QUARANTINE: 'quarantine',
  INACTIVE: 'inactive',
  DEAD: 'dead',
});

export const AGENT_HEALTH = Object.freeze({
  ONLINE: 'online',
  STALE: 'stale',
  OFFLINE: 'offline',
  DECOMMISSIONED: 'decommissioned',
});

export const AGENT_HEALTH_META = Object.freeze({
  online: { label: 'Online', bgVar: 'var(--sev-success-bg)', borderVar: 'var(--sev-success-border)', fgVar: 'var(--sev-success-fg)', dot: '#10B981' },
  stale: { label: 'Stale', bgVar: 'var(--sev-medium-bg)', borderVar: 'var(--sev-medium-border)', fgVar: 'var(--sev-medium-fg)', dot: '#D97706' },
  offline: { label: 'Offline', bgVar: 'var(--sev-critical-bg)', borderVar: 'var(--sev-critical-border)', fgVar: 'var(--sev-critical-fg)', dot: '#DC2626' },
  decommissioned: { label: 'Archived', bgVar: 'var(--sev-neutral-bg)', borderVar: 'var(--sev-neutral-border)', fgVar: 'var(--sev-neutral-fg)', dot: '#64748B' },
});

export const RISK_THRESHOLDS = Object.freeze({
  LOG: 20,
  ALERT: 50,
  INCIDENT_CREATION: 50,
  ALERT_WITH_BUTTONS: 70,
  AUTO_ACTION: 85,
  CRITICAL_BYPASS_EMA: 85,
});

export function severityFromRiskScore(score) {
  const n = Number(score) || 0;
  if (n >= RISK_THRESHOLDS.AUTO_ACTION) return INCIDENT_SEVERITY.CRITICAL;
  if (n >= RISK_THRESHOLDS.ALERT_WITH_BUTTONS) return INCIDENT_SEVERITY.HIGH;
  if (n >= RISK_THRESHOLDS.ALERT) return INCIDENT_SEVERITY.MEDIUM;
  return INCIDENT_SEVERITY.LOW;
}

export const RESPONSE_MODE = Object.freeze({
  MONITOR: 'monitor',
  SEMI: 'semi',
  AUTO: 'auto',
});

export const RESPONSE_MODE_OPTIONS = [
  { value: RESPONSE_MODE.MONITOR, label: 'Monitor', short: 'Monitor', desc: 'Chỉ cảnh báo, không tự thực thi' },
  { value: RESPONSE_MODE.SEMI, label: 'Semi-Auto', short: 'Semi', desc: 'Đề xuất hành động, chờ duyệt' },
  { value: RESPONSE_MODE.AUTO, label: 'Full-Auto', short: 'Full-Auto', desc: 'Tự động thực thi khi vượt ngưỡng' },
];

export const RESPONSE_ACTION_TYPE = Object.freeze({
  ISOLATE: 'isolate',
  UNISOLATE: 'unisolate',
  KILL: 'kill',
  KILL_PROCESS: 'kill_process',
  KILL_PROCESS_TREE: 'kill_process_tree',
  BLOCK_IP: 'block_ip',
  QUARANTINE: 'quarantine',
  REMOVE_REGISTRY: 'remove_registry',
  RESTORE_FILE: 'restore_file',
  RESTORE_REGISTRY: 'restore_registry',
  SYN_PROTECT: 'syn_protect',
});

export const RESPONSE_ACTION_LABELS = Object.freeze({
  alert: 'Alert Only',
  isolate: 'Isolate Host',
  unisolate: 'Unisolate Host',
  kill: 'Kill Process',
  kill_process: 'Kill Process',
  kill_process_tree: 'Kill Process Tree',
  block_ip: 'Block IP',
  quarantine: 'Quarantine File',
  remove_registry: 'Remove Registry',
  restore_file: 'Restore File',
  restore_registry: 'Restore Registry',
  syn_protect: 'SYN Protect',
});

export const RULE_CANDIDATE_STATUS = Object.freeze({
  PENDING: 'pending',
  VALIDATING: 'validating',
  VALIDATED: 'validated',
  MONITORING: 'monitoring',
  REJECTED: 'rejected',
  ACTIVE: 'active',
  DISABLED: 'disabled',
});

/**
 * Exact 65-technique mirror of manager/app/services/ai/knowledge/mitre_techniques.json.
 * Every technique rendered in the MITRE ATT&CK Tactics & Detections grid MUST exist here
 * and be placed strictly in its backend tactic column.
 */
export const MITRE_TECHNIQUE_KB = Object.freeze({
  T1059: { name: 'Command and Scripting Interpreter', tactic: 'execution' },
  'T1059.001': { name: 'PowerShell', tactic: 'execution' },
  'T1059.003': { name: 'Windows Command Shell', tactic: 'execution' },
  'T1059.004': { name: 'Unix Shell', tactic: 'execution' },
  'T1059.005': { name: 'Visual Basic', tactic: 'execution' },
  T1204: { name: 'User Execution', tactic: 'execution' },
  'T1204.002': { name: 'Malicious File', tactic: 'execution' },
  T1047: { name: 'Windows Management Instrumentation', tactic: 'execution' },
  T1053: { name: 'Scheduled Task/Job', tactic: 'execution' },
  'T1053.005': { name: 'Scheduled Task', tactic: 'execution' },
  T1218: { name: 'System Binary Proxy Execution', tactic: 'defense-evasion' },
  'T1218.007': { name: 'System Binary Proxy Execution: MSBuild', tactic: 'defense-evasion' },
  'T1218.005': { name: 'System Binary Proxy Execution: Mshta', tactic: 'defense-evasion' },
  'T1218.010': { name: 'System Binary Proxy Execution: Regsvr32', tactic: 'defense-evasion' },
  'T1218.011': { name: 'System Binary Proxy Execution: Rundll32', tactic: 'defense-evasion' },
  T1055: { name: 'Process Injection', tactic: 'defense-evasion' },
  'T1055.001': { name: 'Dynamic-link Library Injection', tactic: 'defense-evasion' },
  'T1055.002': { name: 'Portable Executable Injection', tactic: 'defense-evasion' },
  T1070: { name: 'Indicator Removal', tactic: 'defense-evasion' },
  'T1070.004': { name: 'File Deletion', tactic: 'defense-evasion' },
  T1036: { name: 'Masquerading', tactic: 'defense-evasion' },
  'T1036.005': { name: 'Match Legitimate Name or Location', tactic: 'defense-evasion' },
  T1027: { name: 'Obfuscated/Encoded Files or Information', tactic: 'defense-evasion' },
  T1562: { name: 'Impair Defenses', tactic: 'defense-evasion' },
  'T1562.001': { name: 'Disable or Modify Tools', tactic: 'defense-evasion' },
  T1112: { name: 'Modify Registry', tactic: 'defense-evasion' },
  T1547: { name: 'Boot or Logon Autostart Execution', tactic: 'persistence' },
  'T1547.001': { name: 'Registry Run Keys / Startup Folder', tactic: 'persistence' },
  T1543: { name: 'Create or Modify System Process', tactic: 'persistence' },
  'T1543.003': { name: 'Windows Service', tactic: 'persistence' },
  T1136: { name: 'Create Account', tactic: 'persistence' },
  T1548: { name: 'Abuse Elevation Control Mechanism', tactic: 'privilege-escalation' },
  'T1548.002': { name: 'Bypass User Account Control', tactic: 'privilege-escalation' },
  T1134: { name: 'Access Token Manipulation', tactic: 'privilege-escalation' },
  T1003: { name: 'OS Credential Dumping', tactic: 'credential-access' },
  'T1003.001': { name: 'LSASS Memory', tactic: 'credential-access' },
  'T1003.002': { name: 'Security Account Manager', tactic: 'credential-access' },
  'T1003.003': { name: 'LSA Secrets', tactic: 'credential-access' },
  T1110: { name: 'Brute Force', tactic: 'credential-access' },
  'T1110.001': { name: 'Brute Force: Password Guessing', tactic: 'credential-access' },
  T1555: { name: 'Credentials from Password Stores', tactic: 'credential-access' },
  T1552: { name: 'Unsecured Credentials', tactic: 'credential-access' },
  T1190: { name: 'Exploit Public-Facing Application', tactic: 'initial-access' },
  T1046: { name: 'Network Service Discovery', tactic: 'discovery' },
  T1082: { name: 'System Information Discovery', tactic: 'discovery' },
  T1083: { name: 'File and Directory Discovery', tactic: 'discovery' },
  T1057: { name: 'Process Discovery', tactic: 'discovery' },
  T1049: { name: 'System Network Connections Discovery', tactic: 'discovery' },
  T1018: { name: 'Remote System Discovery', tactic: 'discovery' },
  T1069: { name: 'Permission Groups Discovery', tactic: 'discovery' },
  T1021: { name: 'Remote Services', tactic: 'lateral-movement' },
  'T1021.001': { name: 'Remote Desktop Protocol', tactic: 'lateral-movement' },
  'T1021.002': { name: 'SMB/Windows Admin Shares', tactic: 'lateral-movement' },
  T1570: { name: 'Lateral Tool Transfer', tactic: 'lateral-movement' },
  T1071: { name: 'Application Layer Protocol', tactic: 'command-and-control' },
  'T1071.001': { name: 'Web Protocols', tactic: 'command-and-control' },
  'T1071.004': { name: 'DNS', tactic: 'command-and-control' },
  T1105: { name: 'Ingress Tool Transfer', tactic: 'command-and-control' },
  T1573: { name: 'Encrypted Channel', tactic: 'command-and-control' },
  T1572: { name: 'Protocol Tunneling', tactic: 'command-and-control' },
  T1095: { name: 'Non-Application Layer Protocol', tactic: 'command-and-control' },
  T1041: { name: 'Exfiltration Over C2 Channel', tactic: 'exfiltration' },
  T1486: { name: 'Data Encrypted for Impact', tactic: 'impact' },
  T1490: { name: 'Inhibit System Recovery', tactic: 'impact' },
  T1489: { name: 'Service Stop', tactic: 'impact' },
  T1595: { name: 'Active Scanning', tactic: 'reconnaissance' },
});

export const MITRE_TACTIC_COLUMNS = [
  { id: 'reconnaissance', label: 'Reconnaissance', core: false },
  { id: 'initial-access', label: 'Initial Access', core: true },
  { id: 'execution', label: 'Execution', core: true },
  { id: 'persistence', label: 'Persistence', core: true },
  { id: 'privilege-escalation', label: 'Privilege Escalation', core: true },
  { id: 'defense-evasion', label: 'Defense Evasion', core: false },
  { id: 'credential-access', label: 'Credential Access', core: true },
  { id: 'discovery', label: 'Discovery', core: true },
  { id: 'lateral-movement', label: 'Lateral Movement', core: true },
  { id: 'command-and-control', label: 'Command & Control', core: true },
  { id: 'exfiltration', label: 'Exfiltration', core: false },
  { id: 'impact', label: 'Impact', core: false },
];

const MITRE_ID_REGEX = /^T\d{4}(?:\.\d{3})?$/;

export function resolveMitreTechnique(rawId) {
  if (!rawId || typeof rawId !== 'string') return null;
  const clean = rawId.trim().toUpperCase().replace(/^ATTACK\./, '');
  if (!MITRE_ID_REGEX.test(clean)) return null;
  if (MITRE_TECHNIQUE_KB[clean]) {
    return { id: clean, ...MITRE_TECHNIQUE_KB[clean] };
  }
  // Sub-technique fallback to parent technique ONLY if parent exists in backend KB
  const parent = clean.split('.')[0];
  if (MITRE_TECHNIQUE_KB[parent]) {
    return { id: clean, ...MITRE_TECHNIQUE_KB[parent] };
  }
  return null;
}

/**
 * Derive a truthful category label from real backend IncidentOut fields.
 */
export function extractIncidentCategory(incident) {
  if (!incident) return '—';
  const ev = incident.detection_evidence || {};
  const parts = new Set();
  const hasNet =
    (Array.isArray(incident.network_indicators) && incident.network_indicators.length > 0) ||
    ev.finding_type === 'network' ||
    Boolean(ev.network_evidence || ev.source_ip || ev.dst_port);
  const hasProc =
    Boolean(incident.culprit_process && (incident.culprit_process.pid || incident.culprit_process.name)) ||
    Boolean(ev.chain?.process_tree?.length);
  const cls = String(ev.classification || ev.behavior_type || '').toLowerCase();
  const title = String(incident.title || '').toLowerCase();

  if (cls.includes('brute') || cls.includes('auth') || title.includes('brute')) {
    parts.add('Auth');
  }
  if (cls.includes('scan') || title.includes('scan') || title.includes('nmap')) {
    parts.add('Discovery');
  }
  if (cls.includes('sqli') || title.includes('web') || title.includes('http')) {
    parts.add('Web');
  }
  if (hasNet) parts.add('Network');
  if (hasProc) parts.add('Process');

  if (parts.size === 0) {
    const factors = Array.isArray(incident.factors_breakdown) ? incident.factors_breakdown : [];
    const ruleNames = factors.map((f) => String(f.rule || f.rule_id || '').toLowerCase());
    if (ruleNames.some((r) => r.includes('shell') || r.includes('exec') || r.includes('lolbin'))) {
      parts.add('Execution');
    } else if (ruleNames.some((r) => r.includes('fim') || r.includes('yara'))) {
      parts.add('File');
    } else if (ruleNames.some((r) => r.includes('syn') || r.includes('ddos') || r.includes('c2'))) {
      parts.add('Network');
    }
  }
  return parts.size > 0 ? Array.from(parts).slice(0, 2).join(' · ') : 'Host';
}

/**
 * Aggregate ONLY verified MITRE ATT&CK techniques from real backend data:
 *  - aiMetrics.top_mitre_techniques (from RuleCandidate.mitre_techniques)
 *  - rules list (RuleCandidate.mitre_techniques for active/validated rules)
 *  - incidents (detection_evidence.mitre_techniques / mapped_techniques / verified_technique)
 */
export function buildVerifiedMitreMatrix({ aiMetrics, incidents = [], rules = [] }) {
  const counts = new Map();

  const addTech = (rawId, increment = 1, source = 'rule') => {
    const info = resolveMitreTechnique(rawId);
    if (!info) return;
    const prev = counts.get(info.id) || {
      id: info.id,
      name: info.name,
      tactic: info.tactic,
      count: 0,
      sources: new Set(),
    };
    prev.count += increment;
    prev.sources.add(source);
    counts.set(info.id, prev);
  };

  // 1. Real incident evidence MITRE mappings
  for (const inc of incidents) {
    const ev = inc?.detection_evidence || {};
    const techList = [
      ...(Array.isArray(ev.mitre_techniques) ? ev.mitre_techniques : []),
      ...(Array.isArray(ev.mapped_techniques) ? ev.mapped_techniques : []),
      ...(ev.verified_technique ? [ev.verified_technique] : []),
    ];
    const seenInIncident = new Set();
    for (const item of techList) {
      const tid = typeof item === 'string' ? item : item?.id || item?.technique_id;
      const info = resolveMitreTechnique(tid);
      if (info && !seenInIncident.has(info.id)) {
        seenInIncident.add(info.id);
        addTech(info.id, 1, 'incident');
      }
    }
  }

  // 2. Real rules from DB (only active/monitoring/validated rules if provided)
  if (Array.isArray(rules) && rules.length > 0) {
    for (const r of rules) {
      if (r.status && !['active', 'monitoring', 'validated'].includes(String(r.status).toLowerCase())) continue;
      if (Array.isArray(r.mitre_techniques)) {
        for (const t of r.mitre_techniques) {
          addTech(t, 1, 'rule');
        }
      }
    }
  } else if (Array.isArray(aiMetrics?.top_mitre_techniques)) {
    for (const item of aiMetrics.top_mitre_techniques) {
      if (item?.id && Number(item.count) > 0) {
        addTech(item.id, Number(item.count), 'rule');
      }
    }
  }

  // Group into strict backend tactic columns
  const byTactic = new Map();
  for (const entry of counts.values()) {
    const list = byTactic.get(entry.tactic) || [];
    list.push({
      id: entry.id,
      name: entry.name,
      tactic: entry.tactic,
      count: entry.count,
      sources: Array.from(entry.sources),
    });
    byTactic.set(entry.tactic, list);
  }
  for (const list of byTactic.values()) {
    list.sort((a, b) => b.count - a.count || a.id.localeCompare(b.id));
  }

  // Include all 8 core columns + any extra tactic column that actually has verified detections
  const columns = MITRE_TACTIC_COLUMNS.filter((col) => col.core || byTactic.has(col.id)).map((col) => ({
    ...col,
    techniques: byTactic.get(col.id) || [],
  }));

  return {
    columns,
    totalTechniques: counts.size,
    totalHits: Array.from(counts.values()).reduce((acc, x) => acc + x.count, 0),
  };
}

