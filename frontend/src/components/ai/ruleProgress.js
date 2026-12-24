// Tiến trình một lượt soạn luật (AI Rule Harvest), gom thành ba chặng người dùng hiểu được:
// trích ý → sinh nháp → Agent B kiểm định. Mỗi chặng là một nhóm BƯỚC THẬT do backend ghi và đẩy qua SSE
// (job_worker._record_step): không có bước nào được vẽ thêm cho đẹp, và số giây là thời gian thật — duration_ms
// của backend khi bước đã xong, hoặc tính từ started_at của backend tới bây giờ khi bước còn đang chạy.

export const RULE_PHASES = [
  { key: 'extract', label: 'Trích ý từ yêu cầu', steps: ['load_context', 'extract_intent'] },
  { key: 'draft', label: 'Sinh bản nháp luật',
    steps: ['check_telemetry', 'bind_incident', 'enrich_poc', 'compile_draft', 'verify_detection'] },
  { key: 'validate', label: 'Agent B kiểm định', steps: ['validate_agent_b'] },
];

// Bước duy nhất gọi mô hình ngôn ngữ (chạy tại chỗ bằng CPU) nên là bước chờ lâu nhất.
export const SLOW_STEP_HINTS = {
  extract_intent: 'Mô hình AI chạy ngay trên máy chủ bằng CPU nên bước này thường mất 20–60 giây.',
};

const DONE = new Set(['completed', 'skipped']);
const parse = (iso) => (iso ? Date.parse(iso) : NaN);

/** Số mili-giây thật của một bước: đã xong → duration_ms của backend; đang chạy → từ started_at tới nowMs. */
export function stepElapsedMs(step, nowMs) {
  if (!step) return null;
  if (step.status !== 'running') {
    return Number.isFinite(Number(step.duration_ms)) && step.duration_ms != null ? Number(step.duration_ms) : null;
  }
  const started = parse(step.started_at);
  return Number.isFinite(started) ? Math.max(0, nowMs - started) : null;
}

/** "dưới 0,1 giây" · "2,4 giây" · "29 giây" · "1 phút 12 giây" — số thập phân kiểu Việt (dấu phẩy). */
export function formatElapsed(ms) {
  if (ms == null || !Number.isFinite(ms)) return '';
  if (ms < 100) return 'dưới 0,1 giây';
  if (ms < 10000) return `${(Math.round(ms / 100) / 10).toString().replace('.', ',')} giây`;
  const total = Math.round(ms / 1000);
  if (total < 60) return `${total} giây`;
  return `${Math.floor(total / 60)} phút ${total % 60} giây`;
}

/**
 * steps: mảng bước của job (đúng như backend gửi). jobStatus: trạng thái job. nowMs: thời điểm hiện tại.
 * Trả về một phần tử cho mỗi chặng: { key, label, state, elapsedMs }.
 * state: pending | running | done | failed
 */
export function rulePhases(steps, jobStatus, nowMs) {
  const list = Array.isArray(steps) ? steps : [];
  const finished = ['needs_review', 'approved', 'active', 'rejected'].includes(jobStatus);
  const rows = RULE_PHASES.map((phase) => ({ phase, mine: list.filter((s) => phase.steps.includes(s.step)) }));
  return rows.map(({ phase, mine }, index) => {
    const elapsed = mine.reduce((sum, s) => sum + (stepElapsedMs(s, nowMs) || 0), 0);
    const base = { key: phase.key, label: phase.label, elapsedMs: mine.length ? elapsed : null };
    if (mine.some((s) => s.status === 'failed')) return { ...base, state: 'failed' };
    if (mine.some((s) => s.status === 'running')) return { ...base, state: 'running' };
    if (mine.length === 0) return { ...base, state: 'pending' };
    const laterStarted = rows.slice(index + 1).some((r) => r.mine.length > 0);
    // Chặng chỉ được coi là xong khi backend đã sang chặng sau hoặc job đã kết thúc; một job lỗi giữa chừng
    // không biến chặng đang dở thành "xong".
    if (mine.every((s) => DONE.has(s.status)) && (laterStarted || finished)) return { ...base, state: 'done' };
    return { ...base, state: jobStatus === 'failed' ? 'failed' : 'running' };
  });
}
