import { useCallback, useEffect, useRef, useState } from 'react';
import toast from 'react-hot-toast';
import { FiAlertOctagon, FiFileText, FiCpu, FiGlobe, FiShield, FiLink, FiList, FiCheck, FiX } from 'react-icons/fi';
import Button from '../ui/Button';
import Modal from '../ui/Modal';
import { getContainment, requestContainment, decideContainment } from '../../api/containment';
import { confirmBlock } from '../../api/accessControl';
import { isolateAgent } from '../../api/agents';
import { useRole } from '../access/useAccessControl';
import { blockConfirmMessage, formatTime } from '../access/format';

// Intrusion response for one incident: correlated evidence, suspicious file, processes, control channel
// and the state of every response action — all as reported and verified by the Manager/Agent.
const STAGE = {
  auth_bypass: 'Đăng nhập vượt xác thực', suspicious_upload: 'Upload file đáng ngờ', command_injection: 'Command injection',
  web_spawned_shell: 'Web process sinh shell', uploaded_file_execution: 'Thực thi file đáng ngờ',
  outbound_connection: 'Kết nối điều khiển ngược', privileged_execution: 'Thực thi quyền root',
};
const STAGE_STATE = { OBSERVED: ['Quan sát trực tiếp', 'var(--sev-critical-fg)'], CORRELATED: ['Liên kết bằng chứng', 'var(--sev-medium-fg)'], NOT_OBSERVED: ['Chưa quan sát', 'var(--text-muted)'] };
const FILE_STATE = {
  UPLOADED: 'Đã upload, chưa thấy thực thi', SUSPICIOUS: 'Đáng ngờ', EXECUTION_OBSERVED: 'Đã thấy tiến trình chạy file',
  QUARANTINED: 'Đã cách ly & xác minh', RESTORED: 'Đã khôi phục',
  FILE_UPLOADED: 'Đã upload, chưa thấy thực thi', FILE_SUSPICIOUS: 'Đáng ngờ',
  FILE_EXECUTION_OBSERVED: 'Đã thấy tiến trình chạy file', FILE_EXECUTION_CORRELATED: 'Đã tương quan upload & thực thi',
  FILE_QUARANTINED: 'Đã cách ly & xác minh', FILE_REMOVED: 'Không còn trên ổ đĩa',
};
const ACTION_COLOR = {
  PENDING_APPROVAL: 'var(--sev-neutral-fg)', DISPATCHED: 'var(--sev-info-fg)', SUCCEEDED: 'var(--sev-info-fg)', VERIFIED: 'var(--sev-success-fg)', FAILED: 'var(--sev-critical-fg)',
  REJECTED: 'var(--sev-neutral-fg)', TIMEOUT: 'var(--sev-medium-fg)', VERIFICATION_FAILED: 'var(--sev-critical-fg)', ROLLED_BACK: 'var(--sev-neutral-fg)',
};
const EVENT = {
  requested: 'Yêu cầu', approved: 'Phê duyệt', rejected: 'Từ chối', dispatched: 'Gửi lệnh tới Agent', verified: 'Agent thực hiện và xác minh',
  agent_result: 'Agent trả kết quả', timeout: 'Chưa nhận phản hồi (lệnh có thể đã chạy)', preserved: 'Đã đóng gói bằng chứng', restored: 'Đã khôi phục',
};
const box = { border: '1px solid var(--border-strong)', borderRadius: '0.6rem', padding: '0.85rem 1rem', background: 'var(--bg-surface)', boxShadow: 'var(--shadow-sm)' };
const title = { display: 'flex', alignItems: 'center', gap: '0.45rem', color: 'var(--text-primary)', fontWeight: 700, marginBottom: '0.5rem' };

function ReasonDialog({ dialog, onClose }) {
  const [reason, setReason] = useState(dialog?.reason || '');
  if (!dialog) return null;
  return (
    <Modal isOpen onClose={onClose} title={dialog.title} maxWidth={520}>
      <div style={{ fontSize: '0.85rem', color: 'var(--text-primary)', whiteSpace: 'pre-line', marginBottom: '0.6rem' }}>{dialog.message}</div>
      {dialog.warning && <div style={{ fontSize: '0.82rem', color: 'var(--sev-medium-fg)', marginBottom: '0.6rem' }}>{dialog.warning}</div>}
      {dialog.needsReason && (
        <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} placeholder="Lý do"
                  style={{ width: '100%', background: 'var(--bg-input)', color: 'var(--text-primary)', border: '1px solid var(--border-strong)', borderRadius: '0.4rem', padding: '0.5rem' }} />
      )}
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.75rem' }}>
        <Button variant="ghost" onClick={onClose}>Huỷ</Button>
        <Button disabled={dialog.needsReason && reason.trim().length < 5} onClick={() => { onClose(); dialog.onConfirm(reason.trim()); }}>
          {dialog.confirmLabel}
        </Button>
      </div>
    </Modal>
  );
}

function Badge({ color, bg, border, children }) {
  return <span style={{ fontSize: '0.75rem', fontWeight: 600, color, background: bg || 'transparent', border: `1px solid ${border || color}`, borderRadius: 999,
                         padding: '0.1rem 0.55rem', whiteSpace: 'nowrap' }}>{children}</span>;
}

const STEP_STATE = {
  done: ['Đã xong', 'var(--sev-success-fg)'], in_progress: ['Đang xử lý', 'var(--sev-info-fg)'], available: ['Cần làm', 'var(--sev-medium-fg)'],
  blocked: ['Chưa thể làm', 'var(--sev-neutral-fg)'], not_needed: ['Không cần', 'var(--text-muted)'],
};

// Ordered plan computed by the Manager from stored evidence and action states (no AI, nothing auto-executed).
function PlanSteps({ steps, busy, canRequest, onAction }) {
  const next = steps.find((s) => s.status === 'available' && s.action);
  return (
    <div style={box}>
      <div style={title}><FiList color="var(--warning)" /> Kế hoạch xử lý theo thứ tự</div>
      <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: '0.5rem' }}>
        Tính từ bằng chứng và trạng thái hành động hiện tại. Mỗi nút chỉ tạo yêu cầu; hành động thay đổi máy cần SOC Admin phê duyệt.
      </div>
      {steps.map((s) => {
        const [label, color] = STEP_STATE[s.status] || STEP_STATE.blocked;
        const isNext = next && next.id === s.id;
        return (
          <div key={s.id} style={{ display: 'flex', gap: '0.6rem', padding: '0.5rem 0', borderTop: '1px solid var(--border-subtle)',
            opacity: s.status === 'not_needed' ? 0.6 : 1 }}>
            <div style={{ minWidth: 22, height: 22, borderRadius: 11, border: `1px solid ${color}`, color, display: 'flex',
              alignItems: 'center', justifyContent: 'center', fontSize: '0.75rem', fontWeight: 700 }}>
              {s.status === 'done' ? <FiCheck size={12} /> : s.order}
            </div>
            <div style={{ flex: 1, fontSize: '0.83rem', color: 'var(--text-primary)' }}>
              <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                <strong>{s.title}</strong><Badge color={color}>{label}</Badge>
                {isNext && <Badge color="var(--sev-critical-fg)" bg="var(--sev-critical-bg)" border="var(--sev-critical-border)">Bước tiếp theo</Badge>}
              </div>
              <div style={{ color: 'var(--text-body, var(--text-secondary))', marginTop: '0.2rem' }}>{s.why}</div>
              {s.reason && s.status !== 'done' && <div style={{ color: 'var(--text-muted)', fontSize: '0.78rem' }}>{s.reason}</div>}
              {s.id === 'verify' && (
                <ul style={{ margin: '0.3rem 0 0', paddingLeft: '1rem', listStyle: 'none' }}>
                  {s.items.map((c) => (
                    <li key={c.label} style={{ color: c.ok ? 'var(--sev-success-fg)' : 'var(--sev-critical-fg)' }}>
                      {c.ok ? <FiCheck size={12} /> : <FiX size={12} />} {c.label}</li>))}
                </ul>)}
              {s.id === 'remediate' && (
                <ul style={{ margin: '0.3rem 0 0', paddingLeft: '1.1rem', color: 'var(--text-body, var(--text-secondary))' }}>
                  {s.items.map((item) => <li key={item}>{item}</li>)}
                </ul>)}
              {s.action && s.status === 'available' && (
                <Button size="sm" variant={isNext ? undefined : 'ghost'} style={{ marginTop: '0.35rem' }}
                  disabled={busy || !canRequest} onClick={() => onAction(s.action)}>
                  {s.action.label}{s.action.approval ? ' (cần phê duyệt)' : ''}</Button>)}
            </div>
          </div>
        );
      })}
    </div>
  );
}

export default function ContainmentPanel({ incidentId, onOpenIncident }) {
  const role = useRole();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [dialog, setDialog] = useState(null);
  const [busy, setBusy] = useState(false);
  const previous = useRef({});

  const load = useCallback(async () => {
    try {
      const next = await getContainment(incidentId);
      (next.actions || []).forEach((a) => {
        const before = previous.current[a.id];
        if (before && before !== 'VERIFIED' && a.status === 'VERIFIED') toast.success(`${a.kind_label}: đã thực hiện và xác minh`);
        if (before && before !== 'FAILED' && a.status === 'FAILED') toast.error(`${a.kind_label} thất bại`);
      });
      previous.current = Object.fromEntries((next.actions || []).map((a) => [a.id, a.status]));
      setData(next);
      setError(null);
    } catch (err) {
      setError(err.message);
    }
  }, [incidentId]);

  useEffect(() => { const t = setTimeout(load, 0); return () => clearTimeout(t); }, [load]);
  const inFlight = data?.actions?.some((a) => a.status === 'DISPATCHED');
  useEffect(() => {
    if (!inFlight) return undefined;
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  }, [inFlight, load]);

  const run = async (fn, pending) => {
    setBusy(true);
    try {
      await fn();
      if (pending) toast(pending, { icon: '⏳' });
    } catch (err) {
      toast.error(err.status === 403 ? 'Bạn không có quyền thực hiện thao tác này' : err.message || 'Thao tác thất bại');
    } finally {
      setBusy(false);
      load();
    }
  };

  if (error) return <div style={{ ...box, color: 'var(--sev-critical-fg)', marginBottom: '1rem' }}>Không tải được dữ liệu ứng phó: {error}</div>;
  if (!data) return null;
  if (!data.is_chain) {
    if (!data.correlated_chain) return null;
    const inferred = data.correlated_chain.link === 'INFERRED';
    return (
      <div style={{ ...box, borderColor: 'var(--sev-medium-border)', background: 'var(--sev-medium-bg)', marginBottom: '1rem', fontSize: '0.85rem', color: 'var(--text-primary)' }}>
        <FiLink style={{ marginRight: 6 }} />
        Incident này {inferred ? 'có thể thuộc' : 'thuộc'} chuỗi xâm nhập <strong>{data.correlated_chain.incident_id}</strong>
        {inferred ? ' (suy luận theo thời gian và web service, chưa xác nhận bằng PID)' : ''}. Xử lý ứng phó tại incident chuỗi.
        {onOpenIncident && <Button size="sm" variant="ghost" style={{ marginLeft: 8 }} onClick={() => onOpenIncident(data.correlated_chain.incident_id)}>Mở incident chuỗi</Button>}
      </div>
    );
  }

  const caps = data.capabilities || {};
  const canAct = role.canRequest && data.agent_online;
  // Requests that wait for approval (or are built by the Manager) can be filed while the Agent is offline;
  // only commands dispatched straight away (file inspection) need it online.
  const canRequest = role.canRequest;
  const actionsFor = (kind, key) => data.actions.filter((a) => a.kind === kind && key(a.target));
  const ask = (opts) => setDialog(opts);
  const req = (kind, target, label) => ask({
    title: label, needsReason: true, confirmLabel: 'Gửi yêu cầu', message: kindMessage(kind, target),
    warning: kind === 'quarantine_file' ? 'Cách ly file không ngắt tiến trình đang chạy từ file đó; hãy xử lý tiến trình/kết nối riêng.' : null,
    onConfirm: (reason) => run(() => requestContainment(incidentId, kind, target, reason),
      ['inspect_file', 'collect_process_evidence'].includes(kind) ? 'Đang thu thập bằng chứng…' : 'Đã tạo đề xuất, chờ SOC Admin phê duyệt'),
  });

  const blockIp = (ip) => ask({ title: 'Chặn IP', needsReason: true, confirmLabel: 'Xác nhận chặn',
    message: `Chặn mọi kết nối tới/từ ${ip} trên Agent ${data.agent_id}. Agent tự từ chối nếu IP thuộc kênh quản trị.`,
    onConfirm: (reason) => run(async () => {
      const view = await confirmBlock({ agent_id: data.agent_id, target_ip: ip, incident_id: incidentId, reason });
      toast(blockConfirmMessage(view), { icon: view?.status === 'PENDING_APPROVAL' ? '⏳' : '🚫' });
    }) });
  const isolateHost = () => ask({ title: 'Đề xuất cô lập máy', needsReason: true, confirmLabel: 'Gửi yêu cầu cô lập',
    warning: `Cắt toàn bộ mạng của Agent ${data.agent_id} (trừ kênh quản trị). Dịch vụ trên máy sẽ mất kết nối cho tới khi gỡ cô lập.`,
    message: 'Hành động mạnh, có thể hoàn tác bằng “gỡ cô lập”. Agent tự giữ lại kênh quản trị để điều tra.',
    onConfirm: (reason) => run(() => isolateAgent(data.agent_id, true, reason),
      'Đã gửi yêu cầu cô lập máy') });
  const planAction = (a) => (
    a.type === 'block_ip' ? blockIp(a.ip)
      : a.type === 'isolate' ? isolateHost()
        : req(a.kind, a.target, a.label));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', marginBottom: '1rem' }}>
      <ReasonDialog dialog={dialog} onClose={() => setDialog(null)} />
      {data.plan?.length > 0 && <PlanSteps steps={data.plan} busy={busy} canRequest={canRequest} onAction={planAction} />}
      <div style={box}>
        <div style={title}><FiAlertOctagon color="var(--error)" /> Phát hiện xâm nhập · {data.agent_id}
          <Badge color={data.severity === 'critical' ? 'var(--sev-critical-fg)' : 'var(--sev-medium-fg)'}
                 bg={data.severity === 'critical' ? 'var(--sev-critical-bg)' : 'var(--sev-medium-bg)'}
                 border={data.severity === 'critical' ? 'var(--sev-critical-border)' : 'var(--sev-medium-border)'}>
            {data.severity === 'critical' ? 'Nghiêm trọng' : data.severity}
          </Badge>
          {!data.agent_online && <Badge color="var(--sev-medium-fg)" bg="var(--sev-medium-bg)" border="var(--sev-medium-border)">Agent offline — đề xuất vẫn tạo được, thực thi khi Agent kết nối lại</Badge>}
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
          {data.stages.map((s) => {
            const [label, color] = STAGE_STATE[s.status] || STAGE_STATE.NOT_OBSERVED;
            return <span key={s.id} title={s.detail} style={{ fontSize: '0.78rem', border: '1px solid var(--border-strong)', background: 'var(--bg-subtle)', color, borderRadius: '0.4rem', padding: '0.2rem 0.5rem' }}>
              {STAGE[s.id] || s.id} · {label}</span>;
          })}
        </div>
        {data.inferred_requests.map((r) => (
          <div key={r.evidence_id} style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.4rem' }}>
            Suy luận: request {r.method} {r.path} (HTTP {r.status}) có thể đã khởi chạy shell PID {r.shell_pid}.
          </div>
        ))}
        <div style={{ marginTop: '0.6rem' }}>
          <Button size="sm" variant="ghost" disabled={!canRequest || busy} onClick={() => req('collect_process_evidence', {}, 'Bảo toàn bằng chứng')}>
            Bảo toàn bằng chứng (tiến trình, kết nối, file)
          </Button>
        </div>
      </div>

      {data.files.length > 0 && (
        <div style={box}>
          <div style={title}><FiFileText color="var(--warning)" /> File đáng ngờ</div>
          {data.files.map((f) => {
            const inspecting = actionsFor('inspect_file', (t) => t.path === f.path).some((a) => a.status === 'DISPATCHED');
            const quarantine = actionsFor('quarantine_file', (t) => t.path === f.path).at(-1);
            // Quarantine needs a live inspection (file present + on-disk hash) — the Agent re-hashes before moving,
            // so the chain upload hash in f.sha256 alone is not enough. Gate the button on the inspection, not f.sha256.
            const inspected = !!(f.inspection?.sha256 && f.inspection?.exists);
            return (
              <div key={f.path} style={{ fontSize: '0.83rem', color: 'var(--text-primary)', marginBottom: '0.6rem' }}>
                <div style={{ fontFamily: 'monospace' }}>{f.path}</div>
                <div style={{ color: 'var(--text-muted)' }}>
                  SHA-256: {f.sha256 ? <span style={{ fontFamily: 'monospace' }}>{f.sha256.slice(0, 16)}…</span> : 'chưa thu thập'} ·
                  {' '}Trạng thái: {FILE_STATE[f.state === 'RESTORED' ? 'RESTORED' : (f.file_status || f.state)] || f.file_status || f.state}
                  {f.inspection && <> · Chủ sở hữu: {f.inspection.owner?.user ?? f.inspection.owner?.uid} · Quyền: {f.inspection.mode} · {f.inspection.exists ? `${f.inspection.size} byte` : 'không còn ở vị trí gốc'}</>}
                </div>
                <div style={{ display: 'flex', gap: '0.4rem', marginTop: '0.35rem', flexWrap: 'wrap' }}>
                  {caps.inspect_file && <Button size="sm" variant="ghost" disabled={!canAct || busy || inspecting}
                    onClick={() => req('inspect_file', { path: f.path }, 'Thu thập bằng chứng file')}>{inspecting ? 'Đang thu thập…' : 'Thu thập bằng chứng'}</Button>}
                  {caps.quarantine_file && f.state !== 'QUARANTINED' && (!quarantine || ['FAILED', 'REJECTED', 'ROLLED_BACK'].includes(quarantine.status)) && (
                    <Button size="sm" disabled={!canRequest || busy || !inspected} onClick={() => req('quarantine_file', { path: f.path }, 'Đề xuất cách ly file')}>
                      {inspected ? 'Đề xuất cách ly' : 'Thu thập SHA-256 trước'}</Button>)}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {data.processes.length > 0 && (
        <div style={box}>
          <div style={title}><FiCpu color="var(--primary)" /> Tiến trình liên quan</div>
          {data.processes.map((p) => {
            const pending = actionsFor('terminate_process', (t) => t.pid === p.pid).some((a) => ['PENDING_APPROVAL', 'DISPATCHED'].includes(a.status));
            return (
              <div key={`${p.pid}-${p.process_start_time}`} style={{ fontSize: '0.83rem', color: 'var(--text-primary)', marginBottom: '0.5rem' }}>
                <span style={{ fontFamily: 'monospace' }}>PID {p.pid}</span> · {p.exe} · cha PID {p.parent_pid} ·
                {' '}người dùng: {p.euid === 0 ? 'root' : p.euid ?? 'chưa rõ'} · <Badge color={p.live.state === 'RUNNING' ? 'var(--sev-critical-fg)' : p.live.state === 'EXITED' ? 'var(--sev-success-fg)' : 'var(--sev-medium-fg)'}>{p.live.label}</Badge>
                <div style={{ color: 'var(--text-muted)', fontFamily: 'monospace', fontSize: '0.78rem' }}>{p.cmdline}</div>
                {p.stopped_with && p.live.state === 'RUNNING' && (
                  <div style={{ color: 'var(--text-muted)', fontSize: '0.78rem', marginTop: '0.2rem' }}>
                    Dừng cùng cây của PID {p.stopped_with} (không cần yêu cầu riêng).</div>)}
                {caps.terminate_process && p.live.state === 'RUNNING' && !p.stopped_with && (
                  <Button size="sm" style={{ marginTop: '0.3rem' }} disabled={!canRequest || busy || pending}
                    onClick={() => req('terminate_process', { pid: p.pid, process_start_time: p.process_start_time }, 'Đề xuất dừng tiến trình')}>
                    {pending ? 'Đã có đề xuất đang xử lý' : 'Đề xuất dừng cả cây tiến trình'}</Button>)}
              </div>
            );
          })}
        </div>
      )}

      {data.network.length > 0 && (
        <div style={box}>
          <div style={title}><FiGlobe color="var(--error)" /> Kết nối điều khiển</div>
          {data.network.map((n) => {
            const ip = n.dst.split(':')[0];
            const blocked = data.ip_blocks.some((b) => b.target_ip === ip && !['UNBLOCKED', 'NOT_BLOCKED'].includes(b.effective_state));
            return (
              <div key={n.flow_id || n.dst} style={{ fontSize: '0.83rem', color: 'var(--text-primary)', marginBottom: '0.5rem' }}>
                {n.src} → <strong>{n.dst}</strong> · PID {n.pid}{n.socket_stdio ? ' · stdin/stdout gắn vào socket' : ''} ·
                {' '}<Badge color={n.live.state === 'ESTABLISHED' ? 'var(--sev-critical-fg)' : 'var(--sev-neutral-fg)'}>{n.live.label}</Badge>
                {caps.block_ip && !blocked && (
                  <Button size="sm" style={{ marginLeft: '0.5rem' }} disabled={!canRequest || busy}
                    onClick={() => blockIp(ip)}>Đề xuất chặn IP</Button>)}
                {blocked && <span style={{ marginLeft: 8, color: 'var(--text-muted)' }}>Đã có yêu cầu/chặn — xem mục Kiểm soát truy cập</span>}
              </div>
            );
          })}
        </div>
      )}

      {data.actions.length > 0 && (
        <div style={box}>
          <div style={title}><FiShield color="var(--success)" /> Trạng thái ứng phó</div>
          {data.actions.map((a) => (
            <div key={a.id} style={{ fontSize: '0.82rem', color: 'var(--text-primary)', padding: '0.45rem 0', borderTop: '1px solid var(--border-subtle)' }}>
              <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                <strong>{a.kind_label}</strong>
                <span style={{ fontFamily: 'monospace', color: 'var(--text-muted)' }}>{a.target.path || (a.target.pid ? `PID ${a.target.pid}` : '')}</span>
                <Badge color={ACTION_COLOR[a.status] || 'var(--sev-neutral-fg)'}>{a.status_label}</Badge>
                {a.command_id && <span style={{ fontFamily: 'monospace', fontSize: '0.74rem', color: 'var(--text-muted)' }}>cmd: {a.command_id}</span>}
                {a.status === 'PENDING_APPROVAL' && role.isAdmin && (<>
                  <Button size="sm" disabled={busy || !data.agent_online} onClick={() => ask({ title: `Phê duyệt: ${a.kind_label}`, confirmLabel: 'Phê duyệt',
                    message: `${kindMessage(a.kind, a.target)}\nLý do: ${a.reason}`, onConfirm: () => run(() => decideContainment(a.id, 'approve'), 'Đã gửi lệnh tới Agent, đang chờ xác minh…') })}>Phê duyệt</Button>
                  <Button size="sm" variant="ghost" disabled={busy} onClick={() => run(() => decideContainment(a.id, 'reject'))}>Từ chối</Button>
                </>)}
                {a.status === 'PENDING_APPROVAL' && !role.isAdmin && <span style={{ color: 'var(--text-muted)' }}>Chờ SOC Admin phê duyệt</span>}
                {a.kind === 'quarantine_file' && a.effect === 'QUARANTINED' && caps.restore_file && role.canRequest && (
                  <Button size="sm" variant="ghost" disabled={busy || !data.agent_online} onClick={() => ask({ title: 'Khôi phục file', needsReason: true,
                    confirmLabel: 'Gửi yêu cầu khôi phục', message: `Đưa ${a.target.path} trở lại vị trí gốc (cần SOC Admin phê duyệt).`,
                    onConfirm: (reason) => run(() => decideContainment(a.id, 'restore', reason), 'Đã tạo yêu cầu khôi phục, chờ phê duyệt') })}>Khôi phục file</Button>)}
              </div>
              {a.error && <div style={{ color: 'var(--sev-critical-fg)' }}>Lỗi: {a.error.replace(/^[A-Z_]+: /, '')}</div>}
              {a.verification?.processes_still_running?.length > 0 && (
                <div style={{ color: 'var(--sev-medium-fg)' }}>File đã cách ly nhưng vẫn còn {a.verification.processes_still_running.length} tiến trình đang chạy từ file này.</div>)}
              <div style={{ color: 'var(--text-muted)', fontSize: '0.76rem' }}>
                {a.history.map((h) => `${EVENT[h.event] || h.event} (${h.actor}) ${formatTime(h.at)}`).join(' → ')}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function kindMessage(kind, t) {
  switch (kind) {
    case 'inspect_file': return `Agent đọc metadata, SHA-256, chủ sở hữu và tiến trình đang dùng ${t.path} (chỉ đọc).`;
    case 'quarantine_file': return `Agent chuyển ${t.path} vào kho cách ly của LARP (giữ nguyên nội dung để điều tra, có thể khôi phục). Chỉ thực hiện nếu SHA-256 còn khớp.`;
    case 'terminate_process': return `Agent dừng tiến trình PID ${t.pid} và các tiến trình con, sau khi xác minh lại PID và thời điểm khởi chạy.`;
    case 'collect_process_evidence': return 'Đóng gói bằng chứng hiện có (chuỗi tấn công, tiến trình, kết nối, kết quả kiểm tra file) và lưu mã băm.';
    case 'restore_file': return `Đưa ${t.path} về vị trí gốc.`;
    default: return '';
  }
}
