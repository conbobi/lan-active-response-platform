/**
 * CVE Lookup Agent & Harvest Job API Client.
 * Backed by manager/app/routers/v1/cve_agent_router.py (/api/v1/cve-agent/*).
 * Handles dormant state (HTTP 404 when AI_CVE_AGENT_ENABLED=false) gracefully.
 */
import api, { BASE_URL, refreshAccessToken } from './api';
import { readSession } from './operatorSession';

export async function getCveAgentStatus() {
  try {
    return await api.get('/cve-agent/status');
  } catch (err) {
    if (err?.status === 404 || err?.response?.status === 404) {
      return { enabled: false, detail: err?.message || 'CVE agent đang tắt (AI_CVE_AGENT_ENABLED=false)' };
    }
    throw err;
  }
}

export function triggerCveAgentSync() {
  return api.post('/cve-agent/sync');
}

export function askCveAgent(question) {
  return api.post('/cve-agent/ask', { question });
}

export function draftRuleFromCve({ description = '', state = null, confirm = false, citations = null }) {
  return api.post('/cve-agent/rule/draft', {
    description,
    state,
    confirm,
    citations,
  });
}

export function validateDraftRule(draftYaml) {
  return api.post('/cve-agent/rule/validate', { draft_yaml: draftYaml });
}

// ── Phase B/C: Unified Harvest Job API ──────────────────────────────────

export function createRuleJob({ cve_id = null, input_text = null, citations = null }) {
  return api.post('/cve-agent/rule/job', {
    ...(cve_id ? { cve_id } : {}),
    ...(input_text ? { input_text } : {}),
    ...(citations && citations.length > 0 ? { citations } : {}),
  });
}

export async function listRuleJobs(limit = 25) {
  try {
    const res = await api.get('/cve-agent/rule/jobs', { params: { limit } });
    return Array.isArray(res?.items) ? res.items : [];
  } catch (err) {
    if (err?.status === 404 || err?.response?.status === 404) return [];
    throw err;
  }
}

export function getRuleJob(jobId) {
  return api.get(`/cve-agent/rule/job/${encodeURIComponent(jobId)}`);
}

export function updateRuleJobDraft(jobId, draftYaml) {
  return api.put(`/cve-agent/rule/job/${encodeURIComponent(jobId)}/draft`, { draft_yaml: draftYaml });
}

export function approveRuleJob(jobId, { draft_yaml = null, citations = null } = {}) {
  return api.post(`/cve-agent/rule/job/${encodeURIComponent(jobId)}/approve`, {
    ...(draft_yaml ? { draft_yaml } : {}),
    ...(citations ? { citations } : {}),
  });
}

export function rejectRuleJob(jobId) {
  return api.post(`/cve-agent/rule/job/${encodeURIComponent(jobId)}/reject`, {});
}

async function consumeSseResponse(response, handlers) {
  if (!response.body) {
    throw new Error('Trình duyệt không hỗ trợ SSE streaming');
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';

  const dispatchBlock = (block) => {
    if (!block.trim() || block.trim().startsWith(':')) return;
    let eventName = 'message';
    const dataLines = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('event:')) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trim());
      }
    }
    if (dataLines.length === 0) return;
    let payload = {};
    try {
      payload = JSON.parse(dataLines.join('\n'));
    } catch {
      payload = { raw: dataLines.join('\n') };
    }
    const cb = handlers[eventName];
    if (cb) cb(payload);
  };

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const parts = buffer.split(/\r?\n\r?\n/);
    buffer = parts.pop() || '';
    for (const part of parts) dispatchBlock(part);
  }
  if (buffer.trim()) dispatchBlock(buffer);
}

async function fetchWithAuthRetry(url, init, signal) {
  const run = (token) =>
    fetch(url, {
      ...init,
      credentials: 'include',
      signal,
      headers: {
        ...(init.headers || {}),
        Accept: 'text/event-stream',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    });
  let res = await run(readSession());
  if (res.status === 401) {
    const next = await refreshAccessToken();
    if (next) res = await run(next);
  }
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const json = await res.json();
      detail = json?.detail || json?.message || detail;
    } catch {
      // ignore
    }
    const err = new Error(detail);
    err.status = res.status;
    throw err;
  }
  return res;
}

/**
 * Stream SSE chat from POST /api/v1/cve-agent/chat.
 */
export async function streamCveAgentChat(question, handlers = {}, signal = undefined) {
  const response = await fetchWithAuthRetry(
    `${BASE_URL}/cve-agent/chat`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question }),
    },
    signal
  );
  await consumeSseResponse(response, {
    meta: handlers.onMeta,
    token: (p) => handlers.onToken && handlers.onToken(p.text || ''),
    action: (p) => handlers.onAction && handlers.onAction(p),
    suggestions: (p) => handlers.onSuggestions && handlers.onSuggestions(p),
    citations: handlers.onCitations,
    error: (p) => handlers.onError && handlers.onError(p.detail || 'Stream error'),
    done: handlers.onDone,
  });
}

/**
 * Stream real backend steps for a harvest job from GET /api/v1/cve-agent/rule/job/{id}/stream.
 */
export async function streamRuleJob(jobId, handlers = {}, signal = undefined) {
  const response = await fetchWithAuthRetry(
    `${BASE_URL}/cve-agent/rule/job/${encodeURIComponent(jobId)}/stream`,
    { method: 'GET' },
    signal
  );
  await consumeSseResponse(response, {
    snapshot: handlers.onSnapshot,
    step: handlers.onStep,
    status: handlers.onStatus,
    draft: handlers.onDraft,
    validation: handlers.onValidation,
    error: (p) => handlers.onError && handlers.onError(p.detail || 'Stream error'),
    done: handlers.onDone,
  });
}
