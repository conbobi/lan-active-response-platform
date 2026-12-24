// Display helpers: Vietnamese labels, GMT+7 timestamps, state colours (no enum names shown to users).
export const formatTime = (iso) => {
  if (!iso) return '—';
  return new Intl.DateTimeFormat('vi-VN', {
    timeZone: 'Asia/Ho_Chi_Minh', hour: '2-digit', minute: '2-digit', second: '2-digit',
    day: '2-digit', month: '2-digit', year: 'numeric',
  }).format(new Date(iso)) + ' (GMT+7)';
};

export const STATE_STYLE = {
  PENDING_APPROVAL: { color: 'var(--sev-neutral-fg)', bg: 'var(--sev-neutral-bg)', border: 'var(--sev-neutral-border)' },
  BLOCKING: { color: 'var(--sev-info-fg)', bg: 'var(--sev-info-bg)', border: 'var(--sev-info-border)' },
  UNBLOCKING: { color: 'var(--sev-info-fg)', bg: 'var(--sev-info-bg)', border: 'var(--sev-info-border)' },
  BLOCKED: { color: 'var(--sev-critical-fg)', bg: 'var(--sev-critical-bg)', border: 'var(--sev-critical-border)' },
  PARTIALLY_BLOCKED: { color: 'var(--sev-medium-fg)', bg: 'var(--sev-medium-bg)', border: 'var(--sev-medium-border)' },
  UNBLOCKED: { color: 'var(--sev-success-fg)', bg: 'var(--sev-success-bg)', border: 'var(--sev-success-border)' },
  UNKNOWN: { color: 'var(--sev-medium-fg)', bg: 'var(--sev-medium-bg)', border: 'var(--sev-medium-border)' },
  NOT_BLOCKED: { color: 'var(--sev-neutral-fg)', bg: 'var(--sev-neutral-bg)', border: 'var(--sev-neutral-border)' },
  FAILED: { color: 'var(--sev-critical-fg)', bg: 'var(--sev-critical-bg)', border: 'var(--sev-critical-border)' },
};

export function displayState(block) {
  if (block.status === 'PENDING_APPROVAL') return { key: 'PENDING_APPROVAL', label: 'Chờ phê duyệt chặn' };
  if (block.status === 'REJECTED') return { key: 'NOT_BLOCKED', label: 'Yêu cầu chặn bị từ chối' };
  if (block.status === 'FAILED' && block.effective_state === 'NOT_BLOCKED') return { key: 'FAILED', label: 'Chặn thất bại — chưa có rule' };
  if (block.effective_state === 'UNBLOCKED') {
    const access = block.unblock?.access_state;
    if (access === 'RESTORED') return { key: 'UNBLOCKED', label: 'Đã bỏ chặn & khôi phục truy cập' };
    if (access === 'STILL_BLOCKED') return { key: 'PARTIALLY_BLOCKED', label: 'Đã gỡ rule này — IP vẫn bị chặn bởi chặn khác' };
    return { key: 'UNKNOWN', label: 'Đã gỡ rule — chưa xác minh kết nối' };
  }
  return { key: block.effective_state, label: block.effective_label };
}

export const EVENT_LABEL = {
  requested: 'Yêu cầu chặn', approved: 'Phê duyệt chặn', rejected: 'Từ chối yêu cầu chặn',
  telegram_confirmed: 'Quản trị viên bấm Xác nhận trên Telegram (vừa yêu cầu vừa phê duyệt)',
  dispatched: 'Gửi lệnh chặn tới Agent', verified: 'Agent áp dụng và đọc lại rule chặn', failed: 'Agent báo chặn thất bại',
  timeout: 'Chưa nhận phản hồi từ Agent (lệnh có thể đã chạy)', state_blocked: 'Firewall xác nhận đang chặn',
  state_partially_blocked: 'Firewall chỉ còn chặn một chiều', state_not_blocked: 'Firewall không còn rule chặn',
  state_unblocked: 'Firewall xác nhận đã gỡ chặn', unblock_requested: 'Yêu cầu bỏ chặn',
  unblock_approved: 'Phê duyệt bỏ chặn', unblock_rejected: 'Từ chối bỏ chặn', unblock_dispatched: 'Gửi lệnh bỏ chặn tới Agent',
  unblock_verified: 'Agent gỡ rule và xác minh không còn rule', unblock_failed: 'Agent báo bỏ chặn thất bại',
  unblock_timeout: 'Chưa nhận phản hồi bỏ chặn (rule có thể đã được gỡ)', access_restored: 'Client kết nối lại thành công',
};

export const ACTOR_LABEL = { agent: 'Agent', manager: 'Manager', policy_engine: 'Chính sách tự động', 'telegram:admin': 'Telegram (admin)' };

// Câu báo sau khi bấm "Xác nhận chặn": nói đúng việc máy chủ vừa làm (đã gửi lệnh, hay còn nằm ở hàng chờ và vì sao).
export function blockConfirmMessage(view) {
  if (view?.approve_error) return `Đã lưu yêu cầu chặn ${view.target_ip} nhưng chưa gửi được lệnh: ${view.approve_error}`;
  if (view?.status === 'PENDING_APPROVAL') return `Đã tạo yêu cầu chặn ${view.target_ip}, đang chờ phê duyệt`;
  if (view?.effective_state === 'BLOCKED') return `${view.target_ip} đang được chặn`;
  return `Đã gửi lệnh chặn ${view?.target_ip || 'IP'} tới máy trạm, đang chờ máy xác nhận…`;
}
