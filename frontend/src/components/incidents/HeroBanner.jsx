import React, { useMemo, useState, useSyncExternalStore } from 'react';
import { useNavigate } from 'react-router-dom';
import Badge from '../ui/Badge';
import Button from '../ui/Button';
import Modal from '../ui/Modal';
import InfoTooltip from '../ui/InfoTooltip';
import { CriticalityBadge, criticalityLabel } from '../common/Criticality';
import { TOOLTIPS } from '../../constants/tooltips';
import { isKernelOrSystem } from '../../constants/processExclusions';
import { readUser, subscribeSession } from '../../api/operatorSession';
import { createNetworkAllowlistEntry } from '../../api/networkAllowlist';
import { updateIncidentStatus } from '../../api/incidents';
import { FiShield as FiShieldAllow } from 'react-icons/fi';

// Sự cố ghi lại classification (ví dụ "sqli_probing"), không phải rule_id của risk rule
// (ví dụ "web_attack"). sqli_probing có thể đến từ web_attack_rule HOẶC brute_force_rule
// (web_probe) — chọn web_attack làm mặc định hợp lý nhất, người dùng vẫn sửa được trong form.
const CLASSIFICATION_TO_ALLOWLIST_RULE = {
  network_service_scanning: 'network_service_scanning',
  authentication_brute_force: 'brute_force',
  repeated_auth_failures: 'brute_force',
  sqli_probing: 'web_attack',
  sqli_tool_indicator: 'web_attack',
  sqli_probe_observed: 'web_attack',
  sqli_exploitation_suspected: 'web_attack',
  sqli_exploitation_confirmed: 'web_attack',
  automated_http_activity: 'web_attack',
  unknown_automated_activity: 'web_attack',
};
import {
  formatDateTimeVN,
  translateActivity,
  translateClassification,
  translateIncidentStatus,
  translateSeverity,
} from '../../i18n/viVN';
import {
  FiAlertTriangle,
  FiShield,
  FiLock,
  FiUnlock,
  FiSlash,
  FiActivity,
  FiClock,
  FiServer,
  FiDownload,
  FiTerminal
} from 'react-icons/fi';

export default function HeroBanner({
  incident,
  httpIncident = false,
  onOpenAssist,
  onAction,
  actionLoading,
  isIsolated,
}) {
  const navigate = useNavigate();
  const user = useSyncExternalStore(subscribeSession, readUser);
  const isAdmin = user?.role === 'admin';
  const [allowModalOpen, setAllowModalOpen] = useState(false);
  const [allowReason, setAllowReason] = useState('');
  const [alsoMarkFalsePositive, setAlsoMarkFalsePositive] = useState(true);
  const [allowError, setAllowError] = useState('');
  const [allowSaved, setAllowSaved] = useState(false);
  if (!incident) return null;

  const culprit = incident.culpritProcess || incident.culprit_process || null;
  const behavior = incident.detection_evidence?.behavior;
  const allowlistRuleId = behavior?.classification
    ? CLASSIFICATION_TO_ALLOWLIST_RULE[behavior.classification]
    : null;

  const submitMarkSourceAllowed = async () => {
    setAllowError('');
    if (allowReason.trim().length < 10) {
      setAllowError('Lý do phải có ít nhất 10 ký tự.');
      return;
    }
    try {
      await createNetworkAllowlistEntry({
        cidr: behavior.source_ip,
        rule_ids: [allowlistRuleId],
        scope_type: 'all',
        reason: allowReason.trim(),
      });
      if (alsoMarkFalsePositive) {
        await updateIncidentStatus(incident.id, 'false_positive');
      }
      setAllowSaved(true);
    } catch (err) {
      setAllowError(err?.message || 'Không tạo được mục allowlist.');
    }
  };
  const criticality = incident.detection_evidence?.risk_snapshot?.criticality;
  const criticalityLevel = incident.criticality_level || criticality?.level || 'normal';
  const rawScore = incident.raw_score ?? criticality?.raw_score;
  const adjustedScore = incident.adjusted_score ?? criticality?.adjusted_score;
  const multiplier = incident.multiplier ?? criticality?.effective_multiplier ?? criticality?.multiplier;
  const criticalitySource = criticality?.source;
  const showCriticalityBreakdown =
    rawScore != null && adjustedScore != null && multiplier != null && Math.abs(multiplier - 1.0) > 0.001;
  const discountSuppressed = criticality && criticality.multiplier < 1.0 && Math.abs(criticality.effective_multiplier - 1.0) < 0.001;

  const generateNarrative = () => incident.story || incident.description || 'Chưa có bằng chứng chi tiết.';
  const isFalsePositive = incident.status === 'false_positive' || incident.label === 'false_positive';
  const isResolved = incident.status === 'resolved' || incident.status === 'closed' || incident.label === 'benign';
  const isInactive = isFalsePositive || isResolved;

  const severityColor =
    isFalsePositive
      ? '#9ca3af'
      : incident.severity === 'critical'
      ? 'var(--error)'
      : incident.severity === 'high'
      ? 'var(--warning)'
      : 'var(--primary)';

  const mitreTags = useMemo(() => {
    if (isInactive) {
      return [];
    }
    if (Array.isArray(incident.mitreTags) && incident.mitreTags.length > 0) {
      return incident.mitreTags;
    }
    if (Array.isArray(incident.mitre_techniques) && incident.mitre_techniques.length > 0) {
      return incident.mitre_techniques.map(t => typeof t === 'string' ? { id: t, name: t } : t);
    }
    const text = `${incident.title || ''} ${incident.description || ''} ${JSON.stringify(incident.details || {})}`;
    const matches = text.match(/T\d{4}(?:\.\d{3})?/g) || [];
    const unique = Array.from(new Set(matches));
    if (unique.length > 0) {
      return unique.map(id => ({ id, name: TOOLTIPS[id]?.term || id }));
    }
    return [];
  }, [incident, isInactive]);

  return (
    <div
      style={{
        background: 'var(--bg-surface)',
        border: '1px solid var(--border-strong)',
        borderRadius: 'var(--radius-md)',
        padding: '1.25rem 1.5rem',
        marginBottom: '1.25rem',
        position: 'relative',
        overflow: 'hidden',
        boxShadow: 'var(--shadow-sm)',
      }}
    >
      {/* Top Bar: Title & Severity */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '1rem', flexWrap: 'wrap' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.35rem' }}>
            <span
              style={{
                background: `${severityColor}20`,
                color: severityColor,
                border: `1px solid ${severityColor}`,
                padding: '0.2rem 0.6rem',
                borderRadius: 'var(--radius-sm)',
                fontSize: '0.75rem',
                fontWeight: 800,
                letterSpacing: '0.05em',
                textTransform: 'uppercase',
                display: 'flex',
                alignItems: 'center',
                gap: '0.3rem',
              }}
            >
              <FiAlertTriangle size={12} />
              {isFalsePositive
                ? 'BÁO ĐỘNG GIẢ'
                : isResolved
                ? 'ĐÃ KHẮC PHỤC'
                : `MỨC ĐỘ ${translateSeverity(incident.severity).label.toUpperCase()}`}
            </span>
            <span style={{ fontSize: '0.8rem', color: 'var(--text-tertiary)' }}>
              Mã sự cố: <strong style={{ color: 'var(--text-secondary)' }}>{incident.id}</strong>
            </span>
          </div>
          <h2 style={{ fontSize: '1.2rem', fontWeight: 800, color: 'var(--text-primary)', margin: 0 }}>
            {incident.title}
          </h2>
          {behavior?.compromise_suspected === true && (
            <div
              role="alert"
              style={{
                marginTop: '0.5rem', display: 'inline-flex', alignItems: 'center', gap: '0.45rem',
                background: 'rgba(239, 68, 68, 0.12)', color: 'var(--error, #ef4444)',
                border: '1px solid var(--error, #ef4444)', borderRadius: 'var(--radius-sm)',
                padding: '0.35rem 0.7rem', fontWeight: 800, fontSize: '0.85rem',
              }}
            >
              <FiUnlock size={14} />
              Đăng nhập thành công — nghi ngờ máy bị chiếm
              <span style={{ fontWeight: 600 }}>
                · {behavior.failures_before_success ?? behavior.failed_attempts} thất bại · {behavior.successful_attempts ?? 1} thành công
                {behavior.success_username && <> · tài khoản {behavior.success_username}</>}
                {behavior.first_success_at && <> · lúc {formatDateTimeVN(behavior.first_success_at)}</>}
              </span>
            </div>
          )}
          {behavior?.classification && (
            <div style={{ marginTop: '0.4rem', color: 'var(--text-secondary)', fontSize: '0.85rem' }}>
              <strong>{translateClassification(behavior.classification)}</strong>
              {behavior.source_ip && <span> · Nguồn {behavior.source_ip}</span>}
              {behavior.service && <span> · Dịch vụ {behavior.service}</span>}
              {Number.isInteger(behavior.failed_attempts) && (
                <span> · {behavior.failed_attempts} bản ghi thất bại</span>
              )}
              {Number.isInteger(behavior.successful_attempts) && (
                <span> · {behavior.successful_attempts} bản ghi thành công</span>
              )}
              {behavior.legacy_duplicate_status === 'unresolved_mirrors' && (
                <div>Có thể có bản ghi trùng giữa các file log.</div>
              )}
              {behavior.exploitation_outcome === 'undetermined' && <div>Kết quả khai thác chưa xác định.</div>}
              {behavior.source_ip && isAdmin && allowlistRuleId && (
                <div style={{ marginTop: '0.4rem' }}>
                  <Button
                    variant="outline" size="sm" iconLeft={<FiShieldAllow size={13} />}
                    onClick={() => { setAllowReason(''); setAllowError(''); setAllowSaved(false); setAllowModalOpen(true); }}
                  >
                    Đánh dấu nguồn hợp lệ…
                  </Button>
                </div>
              )}
            </div>
          )}

          <Modal isOpen={allowModalOpen} onClose={() => setAllowModalOpen(false)} title="Đánh dấu nguồn hợp lệ" maxWidth={440}>
            {allowSaved ? (
              <div>
                <p>Từ nay luật <strong>{allowlistRuleId}</strong> từ <strong>{behavior?.source_ip}</strong> sẽ được bỏ qua trong 30 ngày.</p>
                <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '1rem' }}>
                  <Button variant="primary" onClick={() => setAllowModalOpen(false)}>Đóng</Button>
                </div>
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                  IP nguồn: <strong>{behavior?.source_ip}</strong> · Luật: <strong>{allowlistRuleId}</strong>
                </div>
                <div>
                  <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '0.25rem' }}>
                    Lý do *
                  </label>
                  <textarea
                    rows={2} value={allowReason} onChange={(e) => setAllowReason(e.target.value)}
                    placeholder="Vì sao nguồn này hợp lệ? (ít nhất 10 ký tự)"
                    style={{ width: '100%', padding: '0.5rem', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)', background: 'var(--bg-secondary)', color: 'var(--text-primary)' }}
                  />
                </div>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.85rem' }}>
                  <input type="checkbox" checked={alsoMarkFalsePositive} onChange={(e) => setAlsoMarkFalsePositive(e.target.checked)} />
                  Đồng thời gắn nhãn sự cố này là Báo nhầm
                </label>
                {allowError && <div style={{ color: 'var(--danger, #ef4444)', fontSize: '0.85rem' }}>{allowError}</div>}
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                  <Button variant="ghost" onClick={() => setAllowModalOpen(false)}>Hủy</Button>
                  <Button variant="primary" onClick={submitMarkSourceAllowed}>Lưu</Button>
                </div>
              </div>
            )}
          </Modal>
          <div style={{ display: 'flex', gap: '0.4rem', marginTop: '0.4rem', flexWrap: 'wrap' }}>
            {mitreTags.map(tag => (
              <span key={tag.id} className="badge" style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', background: 'rgba(59, 130, 246, 0.15)', border: '1px solid rgba(59, 130, 246, 0.3)', padding: '2px 8px', borderRadius: '4px', fontSize: '0.78rem' }}>
                🎯 <InfoTooltip 
                  term={TOOLTIPS[tag.id]?.term || tag.id}
                  definition={TOOLTIPS[tag.id]?.definition || tag.name}
                >
                  {tag.id}
                </InfoTooltip>
              </span>
            ))}
            {incident.label && (
              <span
                className="badge"
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '4px',
                  padding: '2px 8px',
                  borderRadius: '4px',
                  fontSize: '0.78rem',
                  fontWeight: 600,
                  background:
                    incident.label === 'true_positive'
                      ? 'rgba(239, 68, 68, 0.15)'
                      : incident.label === 'false_positive'
                      ? 'rgba(156, 163, 175, 0.15)'
                      : incident.label === 'benign'
                      ? 'rgba(16, 185, 129, 0.15)'
                      : 'rgba(245, 158, 11, 0.15)',
                  border:
                    incident.label === 'true_positive'
                      ? '1px solid rgba(239, 68, 68, 0.4)'
                      : incident.label === 'false_positive'
                      ? '1px solid rgba(156, 163, 175, 0.4)'
                      : incident.label === 'benign'
                      ? '1px solid rgba(16, 185, 129, 0.4)'
                      : '1px solid rgba(245, 158, 11, 0.4)',
                  color:
                    incident.label === 'true_positive'
                      ? '#ef4444'
                      : incident.label === 'false_positive'
                      ? '#9ca3af'
                      : incident.label === 'benign'
                      ? '#10b981'
                      : '#f59e0b',
                }}
                title={`Nhãn xác thực: ${incident.label} (bởi ${incident.labeledBy || 'Chưa rõ'})${incident.labelReason ? `\nLý do: ${incident.labelReason}` : ''}`}
              >
                🏷️ Nhãn xác thực AI: {incident.label === 'false_positive' ? 'BÁO ĐỘNG GIẢ' : incident.label === 'benign' ? 'LÀNH TÍNH' : incident.label.toUpperCase()}
              </span>
            )}
          </div>
        </div>

        {/* Action Quick Buttons */}
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          {isInactive ? (
            <span
              style={{
                fontSize: '0.85rem',
                color: 'var(--text-tertiary)',
                alignSelf: 'center',
                fontStyle: 'italic',
                padding: '0.25rem 0.5rem',
                background: 'var(--bg-subtle)',
                borderRadius: 'var(--radius-sm)',
                border: '1px dashed var(--border)'
              }}
            >
              ✓ Sự cố {isFalsePositive ? 'được phân loại Báo Động Giả (False Positive)' : 'đã được xử lý'} — Không cần can thiệp.
            </span>
          ) : (
            <>
              {httpIncident && !isIsolated ? (
                <Button
                  variant="primary"
                  size="sm"
                  iconLeft={<FiTerminal size={14} />}
                  onClick={() => onOpenAssist && onOpenAssist()}
                  title="Cô lập máy chủ cần bằng chứng process/socket đã xác minh; sự cố HTTP dùng đề xuất theo bằng chứng."
                >
                  Trợ lý ứng phó AI
                </Button>
              ) : isIsolated ? (
                <Button
                  variant="outline"
                  size="sm"
                  iconLeft={<FiUnlock size={14} />}
                  disabled={actionLoading}
                  onClick={() => onAction && onAction('unisolate')}
                >
                  Gỡ cô lập máy
                </Button>
              ) : (
                <Button
                  variant="danger"
                  size="sm"
                  iconLeft={<FiLock size={14} />}
                  disabled={actionLoading}
                  onClick={() => onAction && onAction('isolate')}
                >
                  Cô lập máy
                </Button>
              )}

              {incident.detection_evidence?.process && incident.process_activity === 'running' && culprit?.pid && !isKernelOrSystem(culprit) && (
                <Button
                  variant="warning"
                  size="sm"
                  iconLeft={<FiSlash size={14} />}
                  disabled={actionLoading}
                  onClick={() => onAction && onAction('kill_process_tree', { pid: culprit.pid, process_name: culprit.name })}
                >
                  Diệt cây tiến trình ({culprit.name})
                </Button>
              )}
            </>
          )}

          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              const targetAgent = incident.agentId || incident.agent_id || incident.agent_hostname || '';
              const target = culprit?.pid && culprit.process_start_time ? `&pid=${culprit.pid}&started=${culprit.process_start_time}` : '';
              navigate(`/investigate?tab=process${targetAgent ? `&agent=${encodeURIComponent(targetAgent)}` : ''}&incident=${encodeURIComponent(incident.id)}${target}`);
            }}
            title="Mở tiến trình nghi vấn trong cây nguồn gốc tương tác"
          >
            🌳 Xem cây tiến trình
          </Button>
        </div>
      </div>

      {/* Auto-generated Human Narrative Box */}
      <div
        style={{
          marginTop: '1rem',
          padding: '0.85rem 1rem',
          background: 'var(--surface-card-inset, var(--bg-subtle))',
          border: '1px solid var(--border-subtle)',
          borderLeft: `4px solid ${severityColor}`,
          borderRadius: '0 var(--radius-sm) var(--radius-sm) 0',
          fontSize: '0.88rem',
          color: 'var(--text-primary)',
          lineHeight: 1.5,
        }}
      >
        <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-tertiary)', textTransform: 'uppercase', marginBottom: '0.25rem' }}>
          📖 Tóm tắt diễn biến sự cố
        </div>
        {generateNarrative()}
                  <span style={{ display: 'block' }}>
                    {translateActivity(incident.detection_activity || 'historical')} · {translateIncidentStatus(incident.incident_status || incident.status)}
                    {incident.disposition && ` · ${incident.disposition}`}
                  </span>
      </div>

      {/* Metric Cards Row */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))',
          gap: '0.75rem',
          marginTop: '1rem',
        }}
      >
        <div style={{ background: 'var(--bg-secondary)', padding: '0.6rem 0.8rem', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
          <div style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
            <FiServer size={12} /> Máy được quản lý (Agent)
          </div>
          <div style={{ fontSize: '0.95rem', fontWeight: 700, color: 'var(--primary)', marginTop: '0.15rem' }}>
            {incident.agentId || 'Không rõ'}
          </div>
        </div>

        <div style={{ background: 'var(--bg-secondary)', padding: '0.6rem 0.8rem', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
          <div style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
            <FiActivity size={12} /> Đánh giá rủi ro
          </div>
          <div style={{ fontSize: '1.1rem', fontWeight: 800, color: severityColor, marginTop: '0.15rem' }}>
            {incident.riskScore} <span style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)', fontWeight: 500 }}>/ 100</span>
          </div>
        </div>

        <div style={{ background: 'var(--bg-secondary)', padding: '0.6rem 0.8rem', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
          <div style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
            <FiShield size={12} /> Trạng thái cô lập máy
          </div>
          <div style={{ fontSize: '0.85rem', fontWeight: 700, marginTop: '0.25rem' }}>
            {isIsolated ? (
              <span style={{ color: 'var(--error)', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
                <FiLock size={12} /> ĐÃ CÔ LẬP
              </span>
            ) : (
              <span style={{ color: 'var(--success)', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
                <FiUnlock size={12} /> BÌNH THƯỜNG
              </span>
            )}
          </div>
        </div>

        <div style={{ background: 'var(--bg-secondary)', padding: '0.6rem 0.8rem', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
          <div style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
            <FiClock size={12} /> Phát hiện lúc (GMT+7)
          </div>
          <div style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
            {incident.createdAt ? formatDateTimeVN(incident.createdAt) : 'Chưa rõ'}
          </div>
        </div>

        <div style={{ background: 'var(--bg-secondary)', padding: '0.6rem 0.8rem', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
          <div style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
            <FiServer size={12} /> Mức quan trọng của máy
          </div>
          <div style={{ marginTop: '0.25rem' }}>
            <CriticalityBadge level={criticalityLevel} source={criticalitySource} showSource />
          </div>
        </div>
      </div>

      {showCriticalityBreakdown && (
        <div style={{ marginTop: '0.75rem', fontSize: '0.8rem', color: 'var(--text-secondary)', background: 'var(--bg-secondary)', padding: '0.6rem 0.8rem', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
          Điểm rủi ro: <strong>{adjustedScore}</strong> = Điểm hành vi <strong>{rawScore}</strong> × <strong>{multiplier.toLocaleString('vi-VN')}</strong>
          {' '}(máy {criticalityLabel(criticalityLevel)}{criticalitySource ? `, ${criticalitySource}` : ''})
        </div>
      )}
      {discountSuppressed && (
        <div style={{ marginTop: '0.5rem', fontSize: '0.78rem', color: 'var(--warning)', background: 'rgba(245, 158, 11, 0.1)', padding: '0.5rem 0.8rem', borderRadius: 'var(--radius-sm)', border: '1px solid rgba(245, 158, 11, 0.3)' }}>
          ⚠️ Máy này có hệ số giảm điểm (mức {criticalityLabel(criticalityLevel)}), nhưng không được áp dụng vì đây có khả năng là một tấn công thật (điểm cao hoặc có dấu hiệu IOC).
        </div>
      )}
    </div>
  );
}
