// src/components/process/ProcessGraph.jsx
// Reusable process-tree graph: real edges (lines) parent -> child, auto hierarchical
// layout (dagre), zoom/pan, and a culprit/suspicious node that stands out at a glance.
// Used by the full Process page (ProcessTree.jsx) and the incident mini-tree (ProcessAncestry.jsx).
import React, { useEffect, useRef, useState, useMemo, useCallback } from 'react';
import cytoscape from 'cytoscape';
import dagre from 'cytoscape-dagre';
import {
  FiXCircle, FiLayers, FiZoomIn, FiZoomOut, FiMaximize2, FiCrosshair,
  FiX, FiChevronDown, FiChevronRight, FiAlertTriangle, FiLock, FiShieldOff,
} from 'react-icons/fi';
import { useTheme } from '../../hooks/useTheme';

// Register the dagre layout exactly once (module-level guard).
if (!cytoscape.__larpDagreRegistered) {
  try { cytoscape.use(dagre); } catch { /* already registered */ }
  cytoscape.__larpDagreRegistered = true;
}

// --- process categories (mirrors TreeNode.jsx so the two views agree) ---------
const PPL_REGEX = /csrss\.exe|wininit\.exe|winlogon\.exe|services\.exe|smss\.exe|lsass\.exe|^System$|^\[?System/i;
const SYSTEM_REGEX = /svchost\.exe|dwm\.exe|taskhostw\.exe|RuntimeBroker\.exe|spoolsv\.exe|audiodg\.exe|ctfmon\.exe|fontdrvhost\.exe|^System$|^\[System/i;
const USER_REGEX = /notepad\.exe|msedge\.exe|chrome\.exe|firefox\.exe|Code\.exe|code\.exe|electron\.exe|powershell\.exe|cmd\.exe/i;

export function categoryOf(node) {
  if (!node) return 'normal';
  if (node.is_suspicious || node._role === 'culprit') return 'suspicious';
  if (node._role === 'parent' || node._role === 'ancestor') return 'parent';
  const name = node.name || '';
  if (USER_REGEX.test(name)) return 'user';
  if (PPL_REGEX.test(name)) return 'ppl';
  if (SYSTEM_REGEX.test(name)) return 'system';
  return 'normal';
}
export const isProtectedName = (name) => PPL_REGEX.test(name || '');

// Red warning triangle drawn at the top-right corner of a suspicious node.
const WARN_BADGE =
  'data:image/svg+xml;utf8,' +
  encodeURIComponent(
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'>" +
      "<path d='M12 2 L23 21 L1 21 Z' fill='%23ef4444' stroke='%23ffffff' stroke-width='1.5' stroke-linejoin='round'/>" +
      "<rect x='11' y='8' width='2' height='7' rx='1' fill='%23ffffff'/>" +
      "<circle cx='12' cy='18' r='1.4' fill='%23ffffff'/>" +
    '</svg>'
  );

const isAnchorNode = (node, focusPid) =>
  !!node && (node.is_suspicious || node._role === 'culprit' ||
    (focusPid != null && String(node.pid) === String(focusPid)));

// --------------------------------------------------------------------------
// Build cytoscape elements from either a nested tree (`roots`) or a flat list
// (`flatNodes`, linked by parent_pid).
// - Full mode: honors expand/collapse via expandedPids (null = show all).
// - focusMode (threat view): shows ONLY the subtrees relevant to an analyst —
//   every flagged/suspicious process (and the focused PID) plus its ancestor
//   chain to the root and its descendants. Unrelated daemons are hidden, so a
//   64-process host collapses to just the attack lineage. threatEmpty=true when
//   there is nothing flagged to show.
// --------------------------------------------------------------------------
function buildGraphModel({ roots, flatNodes, expandedPids, focusPid, focusMode }) {
  const nodeEntries = [];
  const edgeEntries = [];
  const nodeByElId = new Map(); // elementId -> original process node
  const usedIds = new Set();

  const uniqueId = (pid) => {
    let id = String(pid);
    if (!usedIds.has(id)) { usedIds.add(id); return id; }
    let k = 2;
    while (usedIds.has(`${id}#${k}`)) k += 1;
    id = `${id}#${k}`;
    usedIds.add(id);
    return id;
  };

  // 1) Index pids -> node, parent, children (structural).
  const nodeByPid = new Map();
  const parentOf = new Map();
  const childrenOf = new Map();
  const addIndex = (node, parentPid) => {
    nodeByPid.set(node.pid, node);
    if (parentPid != null) {
      parentOf.set(node.pid, parentPid);
      if (!childrenOf.has(parentPid)) childrenOf.set(parentPid, []);
      childrenOf.get(parentPid).push(node.pid);
    }
  };
  if (Array.isArray(roots)) {
    const idx = (node, pp) => { if (!node) return; addIndex(node, pp); (node.children || []).forEach((c) => idx(c, node.pid)); };
    roots.forEach((r) => idx(r, null));
  } else if (Array.isArray(flatNodes)) {
    const present = new Set(flatNodes.map((n) => Number(n.pid)));
    flatNodes.forEach((n) => {
      const pp = (n.parent_pid != null && Number(n.parent_pid) !== Number(n.pid) && present.has(Number(n.parent_pid)))
        ? Number(n.parent_pid) : null;
      addIndex(n, pp);
    });
  }

  // 2) Threat-focus: compute the set of pids to keep (anchors + ancestors + descendants).
  let keep = null;
  if (focusMode) {
    const anchors = [];
    nodeByPid.forEach((node, pid) => { if (isAnchorNode(node, focusPid)) anchors.push(pid); });
    if (anchors.length === 0) {
      return { elements: [], nodeByElId: new Map(), nodeCount: 0, threatEmpty: true };
    }
    keep = new Set();
    const seen = new Set();
    anchors.forEach((a) => {
      // ancestors (chain up)
      let p = a, guard = 0;
      while (p != null && guard++ < 4000) { keep.add(p); p = parentOf.has(p) ? parentOf.get(p) : null; }
      // descendants (full subtree)
      const stack = [a];
      while (stack.length) {
        const x = stack.pop();
        if (seen.has(x)) continue;
        seen.add(x); keep.add(x);
        (childrenOf.get(x) || []).forEach((c) => stack.push(c));
      }
    });
  }

  // 3) Emit nodes/edges. Focus mode shows kept nodes fully expanded; full mode
  //    honors expand/collapse.
  if (Array.isArray(roots)) {
    const showAll = !expandedPids;
    const visit = (node, parentId) => {
      if (!node) return;
      if (focusMode && !keep.has(node.pid)) return;
      const id = uniqueId(node.pid);
      nodeByElId.set(id, node);
      const allChildren = Array.isArray(node.children) ? node.children : [];
      const children = focusMode ? allChildren.filter((c) => keep.has(c.pid)) : allChildren;
      const hasChildren = children.length > 0;
      const expanded = focusMode || showAll || expandedPids.has(node.pid);
      nodeEntries.push({ node, id, hasChildren, collapsed: !focusMode && hasChildren && !expanded, childCount: children.length });
      if (parentId != null) edgeEntries.push({ source: parentId, target: id, toNode: node });
      if (hasChildren && expanded) children.forEach((c) => visit(c, id));
    };
    roots.forEach((r) => visit(r, null));
  } else if (Array.isArray(flatNodes)) {
    const byPid = new Map();
    const idByNode = new Map();
    flatNodes.forEach((n) => {
      if (focusMode && keep && !keep.has(n.pid)) return;
      const id = uniqueId(n.pid);
      idByNode.set(n, id);
      const pid = Number(n.pid);
      if (!byPid.has(pid)) byPid.set(pid, []);
      byPid.get(pid).push(n);
      nodeByElId.set(id, n);
      nodeEntries.push({ node: n, id, hasChildren: false, collapsed: false, childCount: 0 });
    });
    flatNodes.forEach((n) => {
      const ppid = n.parent_pid;
      if (ppid == null) return;
      if (Number(ppid) === Number(n.pid)) return;
      if (!idByNode.has(n)) return;
      // Historical chains can include different instances of the same PID.
      const parents = (byPid.get(Number(ppid)) || []).filter((p) => {
        if (n.process_start_time == null || p.process_start_time == null) return true;
        if (p.process_start_time > n.process_start_time) return false;
        return !p.exited_at || Date.parse(p.exited_at) >= n.process_start_time * 1000;
      });
      if (parents.length !== 1) return;
      edgeEntries.push({ source: idByNode.get(parents[0]), target: idByNode.get(n), toNode: n });
    });
  }

  const focus = focusPid != null ? String(focusPid) : null;
  const elements = [];
  for (const e of nodeEntries) {
    const cat = categoryOf(e.node);
    const name = e.node.name || 'unknown';
    let label = `${name}\nPID ${e.node.pid}`;
    if (e.collapsed) label += `\n▸ ${e.childCount} con`;
    elements.push({
      data: {
        id: e.id,
        label,
        pid: e.node.pid,
        cat,
        suspicious: cat === 'suspicious',
        collapsed: e.collapsed,
        hasChildren: e.hasChildren,
        focus: focus != null && String(e.node.pid) === focus,
      },
    });
  }
  for (let i = 0; i < edgeEntries.length; i += 1) {
    const ed = edgeEntries[i];
    elements.push({
      data: {
        id: `e${i}_${ed.source}_${ed.target}`,
        source: ed.source,
        target: ed.target,
        toSuspicious: categoryOf(ed.toNode) === 'suspicious',
      },
    });
  }
  return { elements, nodeByElId, nodeCount: nodeEntries.length, threatEmpty: false };
}

// --- cytoscape stylesheet (canvas: colors follow Light / Dark theme) ---------
function buildStylesheet(compact, isLight = false) {
  const base = compact ? { font: 10, pad: 7, maxw: 120 } : { font: 12, pad: 11, maxw: 160 };
  if (isLight) {
    return [
      {
        selector: 'node',
        style: {
          shape: 'round-rectangle',
          width: 'label',
          height: 'label',
          padding: base.pad,
          label: 'data(label)',
          'text-wrap': 'wrap',
          'text-max-width': base.maxw,
          'text-valign': 'center',
          'text-halign': 'center',
          'font-family': 'ui-monospace, SFMono-Regular, Menlo, monospace',
          'font-size': base.font,
          'line-height': 1.25,
          color: '#1E1B4B',
          'background-color': '#FFFFFF',
          'border-width': 1.5,
          'border-color': '#BFCDF2',
          'text-outline-width': 0,
        },
      },
      { selector: 'node[cat = "normal"]',  style: { 'border-color': '#BFCDF2', color: '#1E1B4B', 'background-color': '#FFFFFF' } },
      { selector: 'node[cat = "system"]',  style: { 'border-color': '#BFCDF2', color: '#434A70', 'background-color': '#FFFFFF' } },
      { selector: 'node[cat = "user"]',    style: { 'border-color': '#38BDF8', color: '#0369A1', 'background-color': '#E0F2FE' } },
      { selector: 'node[cat = "ppl"]',     style: { 'border-color': '#A78BFA', color: '#5B21B6', 'background-color': '#EDE9FE' } },
      { selector: 'node[cat = "parent"]',  style: { 'border-color': '#EA580C', color: '#9A3412', 'background-color': '#FFEDD5' } },
      {
        selector: 'node[cat = "suspicious"]',
        style: {
          'border-width': 3.5,
          'border-color': '#E11D48',
          color: '#9F1239',
          'background-color': '#FFE4E6',
          'font-size': base.font + 1,
          'font-weight': 'bold',
          'overlay-color': '#E11D48',
          'overlay-opacity': 0.14,
          'overlay-padding': compact ? 7 : 10,
          'background-image': WARN_BADGE,
          'background-width': compact ? 14 : 18,
          'background-height': compact ? 14 : 18,
          'background-position-x': '100%',
          'background-position-y': '0%',
          'background-clip': 'none',
          'background-image-opacity': 1,
          'z-index': 20,
        },
      },
      { selector: 'node[?collapsed]', style: { 'border-style': 'dashed' } },
      {
        selector: 'node[?focus][cat != "suspicious"]',
        style: { 'border-color': '#2563EB', 'border-width': 3.5, 'overlay-color': '#2563EB', 'overlay-opacity': 0.15, 'overlay-padding': compact ? 7 : 10 },
      },
      { selector: 'node:selected', style: { 'overlay-color': '#2563EB', 'overlay-opacity': 0.2, 'overlay-padding': compact ? 8 : 12 } },
      {
        selector: 'edge',
        style: {
          width: 2,
          'line-color': '#64748B',
          'target-arrow-color': '#64748B',
          'target-arrow-shape': 'triangle',
          'arrow-scale': compact ? 0.9 : 1.1,
          'curve-style': 'taxi',
          'taxi-direction': 'downward',
          'taxi-turn': '50%',
        },
      },
      { selector: 'edge[?toSuspicious]', style: { 'line-color': '#E11D48', 'target-arrow-color': '#E11D48', width: 2.5, 'z-index': 15 } },
    ];
  }
  return [
    {
      selector: 'node',
      style: {
        shape: 'round-rectangle',
        width: 'label',
        height: 'label',
        padding: base.pad,
        label: 'data(label)',
        'text-wrap': 'wrap',
        'text-max-width': base.maxw,
        'text-valign': 'center',
        'text-halign': 'center',
        'font-family': 'ui-monospace, SFMono-Regular, Menlo, monospace',
        'font-size': base.font,
        'line-height': 1.25,
        color: '#e5e7eb',
        'background-color': '#1e293b',
        'border-width': 1.5,
        'border-color': '#334155',
        'text-outline-width': 0,
      },
    },
    { selector: 'node[cat = "normal"]',  style: { 'border-color': '#334155', color: '#e2e8f0' } },
    { selector: 'node[cat = "system"]',  style: { 'border-color': '#475569', color: '#cbd5e1' } },
    { selector: 'node[cat = "user"]',    style: { 'border-color': '#60a5fa', color: '#bfdbfe', 'background-color': '#17233b' } },
    { selector: 'node[cat = "ppl"]',     style: { 'border-color': '#a78bfa', color: '#ddd6fe', 'background-color': '#241d3b' } },
    { selector: 'node[cat = "parent"]',  style: { 'border-color': '#f59e0b', color: '#fde68a', 'background-color': '#2a2213' } },
    // Suspicious / culprit — dominant: thick red border, red halo, larger, warning badge.
    {
      selector: 'node[cat = "suspicious"]',
      style: {
        'border-width': 4,
        'border-color': '#ef4444',
        color: '#fecaca',
        'background-color': '#3b1d1d',
        'font-size': base.font + 1,
        'font-weight': 'bold',
        'overlay-color': '#ef4444',
        'overlay-opacity': 0.22,
        'overlay-padding': compact ? 7 : 10,
        'background-image': WARN_BADGE,
        'background-width': compact ? 14 : 18,
        'background-height': compact ? 14 : 18,
        'background-position-x': '100%',
        'background-position-y': '0%',
        'background-clip': 'none',
        'background-image-opacity': 1,
        'z-index': 20,
      },
    },
    // Collapsed node: dashed border + hint it can be expanded.
    { selector: 'node[?collapsed]', style: { 'border-style': 'dashed' } },
    // Focused node (jumped-to PID): blue ring halo (unless already suspicious).
    {
      selector: 'node[?focus][cat != "suspicious"]',
      style: { 'border-color': '#3b82f6', 'border-width': 4, 'overlay-color': '#3b82f6', 'overlay-opacity': 0.2, 'overlay-padding': compact ? 7 : 10 },
    },
    { selector: 'node:selected', style: { 'overlay-color': '#38bdf8', 'overlay-opacity': 0.25, 'overlay-padding': compact ? 8 : 12 } },
    {
      selector: 'edge',
      style: {
        width: 2,
        'line-color': '#475569',
        'target-arrow-color': '#475569',
        'target-arrow-shape': 'triangle',
        'arrow-scale': compact ? 0.9 : 1.1,
        'curve-style': 'taxi',
        'taxi-direction': 'downward',
        'taxi-turn': '50%',
      },
    },
    { selector: 'edge[?toSuspicious]', style: { 'line-color': '#ef4444', 'target-arrow-color': '#ef4444', width: 2.5, 'z-index': 15 } },
  ];
}

export default function ProcessGraph({
  roots,
  flatNodes,
  expandedPids = null,
  focusPid = null,
  focusMode = false,
  onToggle,
  onKillPid,
  onKillTree,
  onShowAll,
  killing = false,
  allowKillAll = false,
  compact = false,
  height = compact ? 340 : 540,
  openIncidentCount = 0,
}) {
  const { resolvedTheme } = useTheme();
  const isLight = resolvedTheme === 'light';
  const containerRef = useRef(null);
  const cyRef = useRef(null);
  const nodeMapRef = useRef(new Map());
  const firstFitRef = useRef(true);
  const [selected, setSelected] = useState(null); // { node, id, hasChildren }

  const model = useMemo(
    () => buildGraphModel({ roots, flatNodes, expandedPids, focusPid, focusMode }),
    [roots, flatNodes, expandedPids, focusPid, focusMode]
  );
  nodeMapRef.current = model.nodeByElId;
  const threatEmpty = !!model.threatEmpty;

  // Signature: only re-layout when the visible node/edge set or focus actually changes.
  const sig = useMemo(() => {
    return JSON.stringify(model.elements.map((e) => e.data));
  }, [model]);

  const runLayout = useCallback((fit) => {
    const cy = cyRef.current;
    if (!cy) return;
    const layout = cy.layout({
      name: 'dagre',
      rankDir: 'TB',
      nodeSep: compact ? 16 : 24,
      rankSep: compact ? 40 : 62,
      edgeSep: 10,
      animate: false,
      fit,
      padding: compact ? 18 : 28,
    });
    layout.run();
  }, [compact]);

  // Init cytoscape once.
  useEffect(() => {
    if (!containerRef.current) return undefined;
    const cy = cytoscape({
      container: containerRef.current,
      elements: [],
      style: buildStylesheet(compact, isLight),
      layout: { name: 'preset' },
      minZoom: 0.2,
      maxZoom: 2.5,
      wheelSensitivity: 0.2,
      boxSelectionEnabled: false,
      autoungrabify: true, // nodes follow layout, user can't drag them off
    });
    cyRef.current = cy;

    const onTap = (evt) => {
      const n = evt.target;
      const id = n.id();
      const node = nodeMapRef.current.get(id);
      if (!node) return;
      setSelected({ node, id, hasChildren: n.data('hasChildren'), collapsed: n.data('collapsed') });
      // Tapping a collapsed node expands it (common graph UX).
      if (n.data('collapsed') && onToggle) onToggle(node.pid);
    };
    const onBgTap = (evt) => { if (evt.target === cy) setSelected(null); };
    cy.on('tap', 'node', onTap);
    cy.on('tap', onBgTap);

    return () => { cy.destroy(); cyRef.current = null; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [compact]);

  // Update Cytoscape stylesheet dynamically when theme switches.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.style().fromJson(buildStylesheet(compact, isLight)).update();
  }, [compact, isLight]);

  // Update elements + layout when the visible set changes.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const prevPan = cy.pan();
    const prevZoom = cy.zoom();
    cy.batch(() => {
      cy.elements().remove();
      cy.add(model.elements);
    });
    const firstFit = firstFitRef.current || compact;
    runLayout(firstFit);
    if (!firstFit) {
      // Keep the user's viewport steady on incremental expand/collapse.
      cy.viewport({ zoom: prevZoom, pan: prevPan });
    }
    firstFitRef.current = model.nodeCount === 0;
    // Drop selection if the selected node is gone (e.g. collapsed away).
    setSelected((s) => (s && cy.getElementById(s.id).nonempty() ? s : null));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sig]);

  // When the focused PID changes, center on it.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || focusPid == null) return;
    const el = cy.getElementById(String(focusPid));
    if (el && el.nonempty()) {
      cy.animate({ center: { eles: el }, zoom: Math.min(1.1, cy.maxZoom()) }, { duration: 350 });
    }
  }, [focusPid, sig]);

  const zoomBy = (factor) => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.animate({ zoom: Math.min(cy.maxZoom(), Math.max(cy.minZoom(), cy.zoom() * factor)), center: { eles: cy.elements() } }, { duration: 150 });
  };
  const fitAll = () => { const cy = cyRef.current; if (cy) cy.animate({ fit: { eles: cy.elements(), padding: compact ? 18 : 28 } }, { duration: 200 }); };
  const centerFocus = () => {
    const cy = cyRef.current;
    if (!cy) return;
    const el = focusPid != null ? cy.getElementById(String(focusPid)) : cy.$('node[?suspicious]').first();
    if (el && el.nonempty()) cy.animate({ center: { eles: el }, zoom: Math.min(1.1, cy.maxZoom()) }, { duration: 250 });
  };

  // Action panel for the selected node.
  const sel = selected?.node || null;
  const selCat = sel ? categoryOf(sel) : 'normal';
  const selProtected = sel ? isProtectedName(sel.name) : false;
  const selFlagged = selCat === 'suspicious' || selCat === 'user';
  const showActions = !compact && sel && !selProtected && (selFlagged || allowKillAll);

  const btnTool = {
    display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
    width: 30, height: 30,
    background: isLight ? '#FFFFFF' : '#1e293b',
    color: isLight ? '#334155' : '#cbd5e1',
    border: isLight ? '1px solid #CBD5E1' : '1px solid #334155',
    borderRadius: 6, cursor: 'pointer',
    boxShadow: isLight ? 'var(--shadow-sm)' : 'none',
  };

  return (
    <div style={{
      position: 'relative',
      width: '100%',
      height,
      border: isLight ? '1px solid #C7D2FE' : '1px solid #243049',
      borderRadius: 14,
      backgroundColor: isLight ? '#F4F7FF' : '#0b1220',
      backgroundImage: isLight ? 'radial-gradient(#C7D2FE 1px, transparent 1px)' : 'none',
      backgroundSize: isLight ? '18px 18px' : undefined,
      overflow: 'hidden',
    }}>
      <div ref={containerRef} style={{ width: '100%', height: '100%' }} />

      {/* Threat-focus mode with nothing flagged */}
      {threatEmpty && (
        <div style={{
          position: 'absolute', inset: 0, zIndex: 7, display: 'flex', flexDirection: 'column',
          alignItems: 'center', justifyContent: 'center', gap: 12, textAlign: 'center',
          background: isLight ? 'rgba(248, 250, 252, 0.96)' : '#0b1220',
          color: isLight ? '#475569' : '#94a3b8',
          padding: 20,
        }}>
          <FiShieldOff size={30} color={openIncidentCount > 0 ? (isLight ? '#D97706' : '#f59e0b') : (isLight ? '#047857' : '#22c55e')} />
          <div style={{ fontSize: 15, fontWeight: 600, color: isLight ? '#0F172A' : '#e2e8f0' }}>
            {openIncidentCount > 0
              ? `Không còn tiến trình đang chạy bị gắn cờ (${openIncidentCount} sự cố đang mở)`
              : 'Không có tiến trình bị gắn cờ'}
          </div>
          <div style={{ fontSize: 12.5, maxWidth: 460 }}>
            {openIncidentCount > 0
              ? 'Agent đang có sự cố mở nhưng tiến trình độc hại (như shell sống <1 giây) có thể đã thoát trước chu kỳ chụp snapshot live. Hãy xem cây tiến trình lịch sử trong Hồ sơ sự cố hoặc xem toàn bộ cây hiện tại.'
              : 'Mẫu tiến trình này chưa có nút bị gắn cờ. Xem cây trong hồ sơ sự cố để kiểm tra lịch sử.'}
          </div>
          {onShowAll && (
            <button type="button" onClick={onShowAll} style={{ ...btnTool, width: 'auto', height: 'auto', padding: '7px 14px', color: isLight ? '#1E293B' : '#e5e7eb', fontSize: 13 }}>
              Xem toàn bộ cây tiến trình
            </button>
          )}
        </div>
      )}

      {/* Zoom / fit toolbar */}
      <div style={{ position: 'absolute', top: 10, right: 10, display: threatEmpty ? 'none' : 'flex', flexDirection: 'column', gap: 6, zIndex: 5 }}>
        <button type="button" title="Phóng to" style={btnTool} onClick={() => zoomBy(1.25)}><FiZoomIn size={15} /></button>
        <button type="button" title="Thu nhỏ" style={btnTool} onClick={() => zoomBy(0.8)}><FiZoomOut size={15} /></button>
        <button type="button" title="Vừa khung" style={btnTool} onClick={fitAll}><FiMaximize2 size={14} /></button>
        <button type="button" title={focusPid != null ? 'Về tiến trình đang điều tra' : 'Về tiến trình đáng ngờ'} style={btnTool} onClick={centerFocus}><FiCrosshair size={14} /></button>
      </div>

      {/* Legend */}
      <div style={{
        position: 'absolute', bottom: 10, left: 10, display: 'flex', gap: 10, flexWrap: 'wrap', fontSize: 11,
        color: isLight ? '#475569' : '#94a3b8',
        background: isLight ? 'rgba(255, 255, 255, 0.94)' : 'rgba(11,18,32,0.78)',
        padding: '5px 9px', borderRadius: 8,
        border: isLight ? '1px solid #CBD5E1' : '1px solid #243049',
        boxShadow: isLight ? 'var(--shadow-sm)' : 'none',
        zIndex: 5,
      }}>
        <LegendDot color={isLight ? '#DC2626' : '#ef4444'} label="Đáng ngờ" />
        {!compact && <LegendDot color={isLight ? '#2563EB' : '#60a5fa'} label="Người dùng" />}
        {!compact && <LegendDot color={isLight ? '#7C3AED' : '#a78bfa'} label="Bảo vệ (PPL)" />}
        {compact && <LegendDot color={isLight ? '#EA580C' : '#f59e0b'} label="Tiến trình cha" />}
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
          <span style={{ width: 16, height: 0, borderTop: `2px solid ${isLight ? '#94A3B8' : '#475569'}` }} /> cha → con
        </span>
      </div>

      {/* Selected-node detail / action panel */}
      {sel && (
        <div style={{
          position: 'absolute', top: 10, left: 10, maxWidth: compact ? 300 : 360, zIndex: 6,
          background: isLight ? '#FFFFFF' : 'rgba(15,23,42,0.96)',
          border: `1px solid ${selCat === 'suspicious' ? (isLight ? '#DC2626' : '#ef4444') : (isLight ? '#CBD5E1' : '#334155')}`,
          borderRadius: 10, padding: '0.7rem 0.8rem',
          boxShadow: isLight ? 'var(--shadow-md)' : '0 8px 24px rgba(0,0,0,0.45)',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, marginBottom: 6 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
              {selCat === 'suspicious' && <FiAlertTriangle size={14} color={isLight ? '#DC2626' : '#ef4444'} style={{ flexShrink: 0 }} />}
              {selProtected && <FiLock size={13} color={isLight ? '#7C3AED' : '#a78bfa'} style={{ flexShrink: 0 }} />}
              <strong style={{ color: selCat === 'suspicious' ? (isLight ? '#991B1B' : '#fecaca') : (isLight ? '#0F172A' : '#e2e8f0'), fontSize: '0.9rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {sel.name || 'unknown'}
              </strong>
            </div>
            <button type="button" onClick={() => { setSelected(null); const cy = cyRef.current; if (cy) cy.$(':selected').unselect(); }} style={{ background: 'none', border: 'none', color: isLight ? '#64748B' : '#94a3b8', cursor: 'pointer', flexShrink: 0 }}>
              <FiX size={15} />
            </button>
          </div>
          <div style={{ fontFamily: 'monospace', fontSize: '0.72rem', color: isLight ? '#475569' : '#94a3b8', display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 6 }}>
            <span>PID <strong style={{ color: isLight ? '#0F172A' : '#e2e8f0' }}>{sel.pid}</strong></span>
            {sel.parent_pid != null && <span>PPID {sel.parent_pid}</span>}
            {sel.process_start_time != null && <span>start {sel.process_start_time}</span>}
          </div>
          {(sel.exe || sel.path) && (
            <div style={{ fontFamily: 'monospace', fontSize: '0.7rem', color: isLight ? '#334155' : '#cbd5e1', wordBreak: 'break-all', marginBottom: 4 }}>{sel.exe || sel.path}</div>
          )}
          {sel.cmdline && (
            <div style={{ fontFamily: 'monospace', fontSize: '0.7rem', color: isLight ? '#B45309' : '#fcd34d', background: isLight ? '#FFFBEB' : 'transparent', padding: isLight ? '3px 6px' : 0, borderRadius: 4, wordBreak: 'break-all', marginBottom: 4, maxHeight: 60, overflow: 'auto' }}>{sel.cmdline}</div>
          )}
          {sel.is_suspicious && sel.reason && (
            <div style={{ fontSize: '0.72rem', color: isLight ? '#991B1B' : '#fca5a5', marginBottom: 4 }}>Lý do: {sel.reason}</div>
          )}
          {selProtected && (
            <div style={{ fontSize: '0.7rem', color: isLight ? '#5B21B6' : '#c4b5fd', marginBottom: 4 }}>Protected Process Light — Windows không cho dừng.</div>
          )}

          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 8 }}>
            {!compact && selected.hasChildren && onToggle && (
              <button type="button" onClick={() => onToggle(sel.pid)} style={panelBtn(isLight ? '#CBD5E1' : '#334155', isLight ? '#334155' : '#cbd5e1', isLight ? '#F8FAFC' : '#1e293b')}>
                {selected.collapsed ? <FiChevronRight size={12} /> : <FiChevronDown size={12} />}
                {selected.collapsed ? 'Mở rộng' : 'Thu gọn'}
              </button>
            )}
            {showActions && (
              <>
                <button type="button" disabled={killing} onClick={() => onKillPid && onKillPid(sel)} style={panelBtn(isLight ? '#FCD34D' : '#334155', isLight ? '#92400E' : '#fbbf24', isLight ? '#FFFBEB' : '#1e293b')}>
                  <FiXCircle size={12} /> Kill PID
                </button>
                <button type="button" disabled={killing} onClick={() => onKillTree && onKillTree(sel)} style={panelBtn(isLight ? '#FCA5A5' : '#ef4444', isLight ? '#991B1B' : '#fecaca', isLight ? '#FEF2F2' : 'rgba(239,68,68,0.15)')}>
                  <FiLayers size={12} /> Kill Tree
                </button>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function panelBtn(border, color, bg = '#1e293b') {
  return {
    display: 'inline-flex', alignItems: 'center', gap: 4, padding: '0.3rem 0.6rem',
    background: bg, color, border: `1px solid ${border}`, borderRadius: 6,
    cursor: 'pointer', fontSize: '0.72rem', fontWeight: 600,
  };
}

function LegendDot({ color, label }) {
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
      <span style={{ width: 9, height: 9, borderRadius: 3, background: color, display: 'inline-block' }} />
      {label}
    </span>
  );
}
