import assert from 'node:assert/strict';
import { test } from 'node:test';
import { RULE_PHASES, SLOW_STEP_HINTS, formatElapsed, rulePhases, stepElapsedMs } from './ruleProgress.js';

const T0 = Date.parse('2026-12-24T10:00:00Z');
const at = (s) => new Date(T0 + s * 1000).toISOString();
const step = (key, status, extra = {}) => ({ step: key, status, started_at: at(0), ...extra });
const states = (rows) => rows.map((r) => r.state);

test('while the local model reads the request, phase 1 runs with the real elapsed time and the rest wait', () => {
  const steps = [
    step('load_context', 'completed', { duration_ms: 19 }),
    step('extract_intent', 'running', { started_at: at(1) }),
  ];
  const rows = rulePhases(steps, 'drafting', T0 + 24000);
  assert.deepEqual(states(rows), ['running', 'pending', 'pending']);
  assert.equal(rows[0].elapsedMs, 19 + 23000);
  assert.equal(rows[1].elapsedMs, null);
});

test('a job waiting for review shows all three phases done with backend durations', () => {
  const steps = [
    step('load_context', 'completed', { duration_ms: 19 }),
    step('extract_intent', 'completed', { duration_ms: 29070 }),
    step('check_telemetry', 'completed', { duration_ms: 50 }),
    step('bind_incident', 'completed', { duration_ms: 0 }),
    step('compile_draft', 'completed', { duration_ms: 10 }),
    step('verify_detection', 'completed', { duration_ms: 0 }),
    step('validate_agent_b', 'completed', { duration_ms: 1500 }),
  ];
  const rows = rulePhases(steps, 'needs_review', T0 + 99000);
  assert.deepEqual(states(rows), ['done', 'done', 'done']);
  assert.deepEqual(rows.map((r) => r.elapsedMs), [29089, 60, 1500]);
});

test('Agent B still running: phases 1-2 are done, phase 3 runs', () => {
  const steps = [
    step('extract_intent', 'completed', { duration_ms: 30000 }),
    step('compile_draft', 'completed', { duration_ms: 10 }),
    step('validate_agent_b', 'running', { started_at: at(31) }),
  ];
  assert.deepEqual(states(rulePhases(steps, 'validating', T0 + 33000)), ['done', 'done', 'running']);
});

test('a failed step fails its phase and later phases stay pending', () => {
  const steps = [
    step('load_context', 'completed', { duration_ms: 5 }),
    step('extract_intent', 'completed', { duration_ms: 9 }),
    step('compile_draft', 'failed', { duration_ms: 3 }),
  ];
  assert.deepEqual(states(rulePhases(steps, 'failed', T0)), ['done', 'failed', 'pending']);
});

test('a job that failed between steps does not show the unfinished phase as done', () => {
  const steps = [step('load_context', 'completed', { duration_ms: 5 })];
  assert.deepEqual(states(rulePhases(steps, 'failed', T0)), ['failed', 'pending', 'pending']);
});

test('no steps yet: nothing is claimed', () => {
  assert.deepEqual(states(rulePhases([], 'queued', T0)), ['pending', 'pending', 'pending']);
  assert.deepEqual(states(rulePhases(undefined, undefined, T0)), ['pending', 'pending', 'pending']);
});

test('elapsed time comes from the backend: duration when finished, started_at when running', () => {
  assert.equal(stepElapsedMs(step('extract_intent', 'completed', { duration_ms: 29070 }), T0 + 5), 29070);
  assert.equal(stepElapsedMs(step('extract_intent', 'running', { started_at: at(2) }), T0 + 9000), 7000);
  assert.equal(stepElapsedMs(step('extract_intent', 'running', { started_at: null }), T0), null);
  assert.equal(stepElapsedMs(step('extract_intent', 'completed', { duration_ms: null }), T0), null);
});

test('durations read naturally in Vietnamese', () => {
  assert.equal(formatElapsed(7), 'dưới 0,1 giây');
  assert.equal(formatElapsed(2440), '2,4 giây');
  assert.equal(formatElapsed(29070), '29 giây');
  assert.equal(formatElapsed(72000), '1 phút 12 giây');
  assert.equal(formatElapsed(null), '');
});

test('every phase maps to real backend step keys and only the model step carries the wait hint', () => {
  const keys = RULE_PHASES.flatMap((p) => p.steps);
  assert.equal(new Set(keys).size, keys.length);
  assert.deepEqual(Object.keys(SLOW_STEP_HINTS), ['extract_intent']);
  assert.ok(keys.includes('extract_intent') && keys.includes('validate_agent_b'));
});
