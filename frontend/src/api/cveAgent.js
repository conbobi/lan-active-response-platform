/**
 * CVE Lookup Agent API Client (Tasks 1–6).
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

/**
 * Stream SSE chat from POST /api/v1/cve-agent/chat.
 * Backend emits: event: meta | token | citations | error | done.
 */
export async function streamCveAgentChat(question, handlers = {}, signal = undefined) {
  const doFetch = async (token) =>
    fetch(`${BASE_URL}/cve-agent/chat`, {
      method: 'POST',
      credentials: 'include',
      signal,
      headers: {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ question }),
    });

  let response = await doFetch(readSession());
  if (response.status === 401) {
    const refreshed = await refreshAccessToken();
    if (refreshed) response = await doFetch(refreshed);
  }

  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const json = await response.json();
      detail = json?.detail || json?.message || detail;
    } catch {
      // ignore parse failure
    }
    const err = new Error(detail);
    err.status = response.status;
    throw err;
  }

  if (!response.body) {
    throw new Error('Trình duyệt không hỗ trợ SSE streaming');
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';

  const dispatchBlock = (block) => {
    if (!block.trim()) return;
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
    if (eventName === 'meta' && handlers.onMeta) handlers.onMeta(payload);
    else if (eventName === 'token' && handlers.onToken) handlers.onToken(payload.text || '');
    else if (eventName === 'citations' && handlers.onCitations) handlers.onCitations(payload);
    else if (eventName === 'error' && handlers.onError) handlers.onError(payload.detail || 'Stream error');
    else if (eventName === 'done' && handlers.onDone) handlers.onDone(payload);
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

