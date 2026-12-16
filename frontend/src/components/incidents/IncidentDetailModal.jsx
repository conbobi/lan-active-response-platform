import React, { useState, useEffect, useRef } from 'react';
import toast from 'react-hot-toast';
import { FiChevronDown } from 'react-icons/fi';
import Modal from '../ui/Modal';
import Button from '../ui/Button';
import HeroBanner from './HeroBanner';
import StoryTimeline from './StoryTimeline';
import ProcessAncestry from './ProcessAncestry';
import NetworkCorrelation from './NetworkCorrelation';
import ActionSuggestions from './ActionSuggestions';
import IncidentNotes from './IncidentNotes';
import { executeIncidentAction, updateIncidentStatus, getIncident, closeIncident } from '../../api/incidents';
import { useAgents } from '../../hooks/useAgents';

import ResponseAssist from './ResponseAssist';
import AccessControlPanel from '../access/AccessControlPanel';
import ContainmentPanel from './ContainmentPanel';
import AIAnalysisTab from './AIAnalysisTab';
import RelatedRulesPanel from './RelatedRulesPanel';

const PRIMARY_TABS = [
  { value: 'story', label: '📖 Diễn biến sự cố', hint: 'Bước 1: Xem tổng quan diễn biến và mốc thời gian sự cố' },
  { value: 'ai', label: '🤖 Phân tích AI', hint: 'Bước 2: Hỏi đáp với AI Risk Analyst và xem bằng chứng suy luận' },
  { value: 'assist', label: '🛡️ Trợ lý ứng phó AI', hint: 'Bước 3: Xem đề xuất, phê duyệt và xác minh hành động ngăn chặn' },
];

const TECHNICAL_DROPDOWN = [
  { value: 'process', label: '🌳 Cây tiến trình', desc: 'PID, PPID, tiến trình cha-con và dòng lệnh' },
  { value: 'network', label: '🌐 Kết nối mạng', desc: 'Luồng mạng inbound/outbound, cổng và IP liên quan' },
  { value: 'rules', label: '🧩 Rule liên quan', desc: 'Các Sigma / Detection rule đã kích hoạt sự cố' },
];

const OPS_DROPDOWN = [
  { value: 'actions', label: '⚡ Hành động & Hoàn tác', desc: 'Lịch sử thực thi lệnh, TTL và nút rollback' },
  { value: 'notes', label: '📝 Ghi chú', desc: 'Ghi chú điều tra và trao đổi của đội SOC' },
];

const ALL_TAB_HINTS = {
  story: 'Bước 1 — Xem toàn cảnh sự cố trước khi đi sâu vào kỹ thuật hoặc gọi AI.',
  ai: 'Bước 2 — Hỏi đáp trực tiếp với AI Risk Analyst, kiểm tra phân rã điểm và bằng chứng.',
  assist: 'Bước 3 — Đề xuất, phê duyệt và theo dõi kết quả thực thi ngăn chặn.',
  process: 'Góc nhìn kỹ thuật — Kiểm tra quan hệ tiến trình cha-con trên máy chủ Agent.',
  network: 'Góc nhìn kỹ thuật — Kiểm tra socket, cổng kết nối và đích ra ngoài của Agent.',
  rules: 'Góc nhìn kỹ thuật — Xem điều kiện detection rule nào đã khớp sự cố.',
  actions: 'Quản trị phản ứng — Theo dõi tiến trình lệnh đã chạy và hoàn tác nếu cần.',
  notes: 'Cộng tác SOC — Lưu ghi chú điều tra phục vụ bàn giao ca.',
};

const LABEL_OPTIONS = [
  { value: 'true_positive', label: 'True Positive (tấn công thật)', color: 'var(--error)', desc: 'Sự cố an ninh xác thực cần xử lý' },
  { value: 'false_positive', label: 'False Positive (báo động giả)', color: 'var(--text-tertiary)', desc: 'Báo động sai do rule quá nhạy hoặc hành vi thông thường' },
  { value: 'benign', label: 'Benign (không phải tấn công)', color: 'var(--success)', desc: 'Hành vi bình thường được phê duyệt của người dùng/hệ thống' },
  { value: 'inconclusive', label: 'Inconclusive', color: 'var(--warning)', desc: 'Không đủ telemetry hoặc bằng chứng để kết luận' },
];

const LABEL_BADGE_CONFIG = {
  true_positive: { label: 'True Positive', bg: 'rgba(239, 68, 68, 0.15)', border: 'rgba(239, 68, 68, 0.4)', color: '#ef4444' },
  false_positive: { label: 'False Positive', bg: 'rgba(156, 163, 175, 0.15)', border: 'rgba(156, 163, 175, 0.4)', color: '#9ca3af' },
  benign: { label: 'Benign', bg: 'rgba(16, 185, 129, 0.15)', border: 'rgba(16, 185, 129, 0.4)', color: '#10b981' },
  inconclusive: { label: 'Inconclusive', bg: 'rgba(245, 158, 11, 0.15)', border: 'rgba(245, 158, 11, 0.4)', color: '#f59e0b' },
};

export default function IncidentDetailModal({
  incident,
  isOpen = true,
  onClose,
  onRefresh,
}) {
  const [tab, setTab] = useState('story');
  const [openMenu, setOpenMenu] = useState(null);
  const menuWrapRef = useRef(null);
  const tabTouched = useRef(false);
  const selectTab = (value) => {
    tabTouched.current = true;
    setTab(value);
    setOpenMenu(null);
  };

  useEffect(() => {
    const closeOnOutside = (e) => {
      if (menuWrapRef.current && !menuWrapRef.current.contains(e.target)) {
        setOpenMenu(null);
      }
    };
    document.addEventListener('mousedown', closeOnOutside);
    return () => document.removeEventListener('mousedown', closeOnOutside);
  }, []);
  const [detailedIncident, setDetailedIncident] = useState(incident);
  const [actionLoading, setActionLoading] = useState(false);
  const [actionToast, setActionToast] = useState(null);

  // Close with AI Label modal states
  const [isCloseModalOpen, setIsCloseModalOpen] = useState(false);
  const [closeLabel, setCloseLabel] = useState('');
  const [closeReason, setCloseReason] = useState('');
  const [isSubmittingClose, setIsSubmittingClose] = useState(false);

  const { agents, refreshAgents } = useAgents();

  // HTTP incidents are answered by evidence-scoped proposals in AI Response Assist; the host
  // containment and legacy suggestion paths refuse them (RESPONSE_ROOT_CAUSE.md).
  const behavior = detailedIncident?.detection_evidence?.behavior;
  const isChain =
    detailedIncident?.detection_evidence?.rule_id === 'web_compromise_chain' ||
    Boolean(detailedIncident?.detection_evidence?.chain);
  const httpIncident = behavior?.evidence_type === 'http' || (behavior?.source === 'auth_events' && behavior?.service === 'flask_web');
  useEffect(() => {
    if ((httpIncident || isChain) && !tabTouched.current) setTab('assist');
  }, [httpIncident, isChain]);

  const refreshIncident = async () => {
    if (!detailedIncident?.id) return;
    try {
      setDetailedIncident(await getIncident(detailedIncident.id));
    } catch {
      // Keep the current view when the refresh fails.
    }
    if (onRefresh) onRefresh();
  };

  // Find agent to check isolation state
  const targetAgent = agents.find((a) => a.id === detailedIncident?.agentId);
  const isIsolated = targetAgent ? (targetAgent.is_isolated || targetAgent.status === 'ISOLATED' || targetAgent.status === 'isolated') : (detailedIncident?.status === 'contained');

  // Additional process and socket evidence may arrive while the modal is open.
  const incidentId = incident?.id;
  useEffect(() => {
    if (!incidentId) return;
    let current = true;
    getIncident(incidentId)
      .then((data) => { if (current) setDetailedIncident(data); })
      .catch((error) => console.warn('Could not refresh incident evidence', error));
    return () => { current = false; };
  }, [incidentId, incident?.detection_evidence?.chain_digest]);

  const showToast = (message, type = 'success') => {
    setActionToast({ message, type });
    setTimeout(() => setActionToast(null), 5000);
  };

  const handleAction = async (actionType, params = {}) => {
    if (!detailedIncident?.id || actionLoading) return;
    if (['kill_process_tree', 'isolate', 'block_ip'].includes(actionType)) {
      const target = params.pid ? `PID ${params.pid}` : detailedIncident.agentId;
      if (!window.confirm(`Xác nhận ${actionType} cho ${target}?`)) return;
      params = { ...params, confirmed: true };
    }
    setActionLoading(true);
    try {
      const res = await executeIncidentAction(detailedIncident.id, actionType, params);
      const msg = res.message || `Đã gửi yêu cầu ${actionType}`;
      toast.success(msg);
      showToast(msg);

      // Refresh incident & agents
      if (refreshAgents) refreshAgents();
      if (onRefresh) onRefresh();

      // Refresh local incident details
      const updated = await getIncident(detailedIncident.id);
      setDetailedIncident(updated);
    } catch (err) {
      console.error(`Action error ${actionType}:`, err);
      const errMsg = `${err.outcome ? `[${err.outcome}] ` : ''}${err.message || `Lỗi khi thực hiện ${actionType}`}`;
      toast.error(errMsg);
      showToast(errMsg, 'error');
      if (err.use === 'response_assist') selectTab('assist');
    } finally {
      setActionLoading(false);
    }
  };

  const handleStatusChange = async (newStatus) => {
    if (!detailedIncident?.id || actionLoading) return;
    setActionLoading(true);
    try {
      await updateIncidentStatus(detailedIncident.id, newStatus);
      const msg = `Đã chuyển trạng thái sự cố sang: ${newStatus.toUpperCase()}`;
      toast.success(msg);
      showToast(msg);
      if (onRefresh) onRefresh();
      const updated = await getIncident(detailedIncident.id);
      setDetailedIncident(updated);
    } catch (err) {
      const errMsg = `Không thể cập nhật trạng thái: ${err.message}`;
      toast.error(errMsg);
      showToast(errMsg, 'error');
    } finally {
      setActionLoading(false);
    }
  };

  const handleOpenCloseModal = () => {
    setCloseLabel(detailedIncident?.label || '');
    setCloseReason(detailedIncident?.labelReason || detailedIncident?.label_reason || '');
    setIsCloseModalOpen(true);
  };

  const isCloseValid = Boolean(closeLabel && closeReason.trim().length >= 10);

  const handleConfirmClose = async () => {
    if (!isCloseValid || isSubmittingClose) return;
    setIsSubmittingClose(true);
    try {
      await closeIncident(detailedIncident.id, {
        label: closeLabel,
        label_reason: closeReason.trim(),
        labeled_by: 'current_user',
      });
      toast.success('Incident closed. Label saved for AI feedback.');
      showToast('Incident closed. Label saved for AI feedback.');
      setIsCloseModalOpen(false);
      if (onRefresh) onRefresh();
      const updated = await getIncident(detailedIncident.id);
      setDetailedIncident(updated);
    } catch (err) {
      const errMsg = `Lỗi khi đóng incident: ${err.message}`;
      toast.error(errMsg);
      showToast(errMsg, 'error');
    } finally {
      setIsSubmittingClose(false);
    }
  };

  if (!isOpen || !detailedIncident) return null;

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={`Hồ sơ điều tra sự cố — ${detailedIncident.id}`}
      maxWidth="1040px"
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', minHeight: '620px' }}>
        {/* Toast Notification */}
        {actionToast && (
          <div
            style={{
              padding: '0.65rem 1rem',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.85rem',
              background: actionToast.type === 'error' ? 'rgba(239, 68, 68, 0.15)' : 'rgba(34, 197, 94, 0.15)',
              border: `1px solid ${actionToast.type === 'error' ? 'var(--error)' : 'var(--success)'}`,
              color: actionToast.type === 'error' ? 'var(--error)' : 'var(--success)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
            }}
          >
            <span>{actionToast.message}</span>
            <button
              onClick={() => setActionToast(null)}
              style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', fontSize: '1rem' }}
            >
              ×
            </button>
          </div>
        )}

        {/* 1. HERO NARRATIVE BANNER */}
        <HeroBanner
          incident={detailedIncident}
          httpIncident={httpIncident}
          onOpenAssist={() => selectTab('assist')}
          onAction={handleAction}
          actionLoading={actionLoading}
          isIsolated={isIsolated}
        />

        {/* 2. NAVIGATION BAR WITH PRIMARY WORKFLOW TABS + DROPDOWNS */}
        <div
          ref={menuWrapRef}
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '0.45rem',
            borderBottom: '1px solid var(--border)',
            paddingBottom: '0.65rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
            {PRIMARY_TABS.map((item) => {
              const active = tab === item.value;
              return (
                <button
                  key={item.value}
                  type="button"
                  title={item.hint}
                  className={`filter-tab ${active ? 'active' : ''}`}
                  onClick={() => selectTab(item.value)}
                >
                  {item.label}
                </button>
              );
            })}

            {/* Dropdown 1: Bằng chứng kỹ thuật */}
            {(() => {
              const activeItem = TECHNICAL_DROPDOWN.find((d) => d.value === tab);
              const isOpenMenu = openMenu === 'tech';
              return (
                <div style={{ position: 'relative' }}>
                  <button
                    type="button"
                    className={`filter-tab ${activeItem ? 'active' : ''}`}
                    onClick={() => setOpenMenu(isOpenMenu ? null : 'tech')}
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                  >
                    <span>{activeItem ? activeItem.label : '🔎 Bằng chứng kỹ thuật'}</span>
                    <FiChevronDown size={13} style={{ transform: isOpenMenu ? 'rotate(180deg)' : 'none', transition: 'transform 0.15s' }} />
                  </button>
                  {isOpenMenu && (
                    <div
                      style={{
                        position: 'absolute',
                        top: 'calc(100% + 6px)',
                        left: 0,
                        zIndex: 50,
                        minWidth: '250px',
                        background: 'var(--bg-elevated, #1e293b)',
                        border: '1px solid var(--border-strong, #475569)',
                        borderRadius: '10px',
                        padding: '0.35rem',
                        boxShadow: '0 14px 32px rgba(2, 6, 23, 0.65)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '0.2rem',
                      }}
                    >
                      {TECHNICAL_DROPDOWN.map((opt) => (
                        <button
                          key={opt.value}
                          type="button"
                          onClick={() => selectTab(opt.value)}
                          style={{
                            textAlign: 'left',
                            padding: '0.5rem 0.65rem',
                            borderRadius: '7px',
                            border: 'none',
                            cursor: 'pointer',
                            background: tab === opt.value ? 'rgba(56, 189, 248, 0.16)' : 'transparent',
                            color: tab === opt.value ? '#7dd3fc' : 'var(--text-primary)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '0.15rem',
                          }}
                        >
                          <strong style={{ fontSize: '0.8rem' }}>{opt.label}</strong>
                          <span style={{ fontSize: '0.7rem', color: 'var(--text-tertiary)' }}>{opt.desc}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              );
            })()}

            {/* Dropdown 2: Hành động & Ghi chú */}
            {(() => {
              const activeItem = OPS_DROPDOWN.find((d) => d.value === tab);
              const isOpenMenu = openMenu === 'ops';
              return (
                <div style={{ position: 'relative' }}>
                  <button
                    type="button"
                    className={`filter-tab ${activeItem ? 'active' : ''}`}
                    onClick={() => setOpenMenu(isOpenMenu ? null : 'ops')}
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                  >
                    <span>{activeItem ? activeItem.label : '⚙️ Quản lý & Ghi chú'}</span>
                    <FiChevronDown size={13} style={{ transform: isOpenMenu ? 'rotate(180deg)' : 'none', transition: 'transform 0.15s' }} />
                  </button>
                  {isOpenMenu && (
                    <div
                      style={{
                        position: 'absolute',
                        top: 'calc(100% + 6px)',
                        right: 0,
                        zIndex: 50,
                        minWidth: '240px',
                        background: 'var(--bg-elevated, #1e293b)',
                        border: '1px solid var(--border-strong, #475569)',
                        borderRadius: '10px',
                        padding: '0.35rem',
                        boxShadow: '0 14px 32px rgba(2, 6, 23, 0.65)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '0.2rem',
                      }}
                    >
                      {OPS_DROPDOWN.map((opt) => (
                        <button
                          key={opt.value}
                          type="button"
                          onClick={() => selectTab(opt.value)}
                          style={{
                            textAlign: 'left',
                            padding: '0.5rem 0.65rem',
                            borderRadius: '7px',
                            border: 'none',
                            cursor: 'pointer',
                            background: tab === opt.value ? 'rgba(56, 189, 248, 0.16)' : 'transparent',
                            color: tab === opt.value ? '#7dd3fc' : 'var(--text-primary)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '0.15rem',
                          }}
                        >
                          <strong style={{ fontSize: '0.8rem' }}>{opt.label}</strong>
                          <span style={{ fontSize: '0.7rem', color: 'var(--text-tertiary)' }}>{opt.desc}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              );
            })()}
          </div>

          <div style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)', paddingLeft: '0.15rem' }}>
            {ALL_TAB_HINTS[tab] || 'Chọn tab theo quy trình: Diễn biến → Phân tích AI → Trợ lý ứng phó.'}
          </div>
        </div>

        {/* 3. TAB CONTENT VIEWS */}
        <div style={{ flex: 1, padding: '0.25rem 0' }}>
          {tab === 'story' && (
            <StoryTimeline
              incidentId={detailedIncident.id}
              onAction={handleAction}
              actionLoading={actionLoading}
            />
          )}

          {tab === 'process' && (
            <ProcessAncestry
              incident={detailedIncident}
              onAction={handleAction}
              actionLoading={actionLoading}
            />
          )}

          {tab === 'network' && (
            <NetworkCorrelation
              incident={detailedIncident}
              onAction={handleAction}
              actionLoading={actionLoading}
            />
          )}

          {tab === 'assist' && (
            <>
              <ContainmentPanel key={`ct-${incident.id}`} incidentId={incident.id} />
              <AccessControlPanel key={`ac-${incident.id}`} incident={detailedIncident || incident} />
              {(httpIncident || !isChain) && (
                <ResponseAssist key={incident.id} incidentId={incident.id} incident={detailedIncident} />
              )}
            </>
          )}
          {tab === 'actions' && (
            <ActionSuggestions
              incident={detailedIncident}
              httpIncident={httpIncident}
              onOpenAssist={() => selectTab('assist')}
              onRefresh={refreshIncident}
              onAction={handleAction}
              actionLoading={actionLoading}
              isIsolated={isIsolated}
            />
          )}

          {tab === 'notes' && (
            <IncidentNotes
              incidentId={detailedIncident.id}
            />
          )}

          {tab === 'ai' && (
            <AIAnalysisTab
              incidentId={detailedIncident.id}
              incident={detailedIncident}
              httpIncident={httpIncident}
              onOpenAssist={() => selectTab('assist')}
              onNavigate={onClose}
            />
          )}

          {tab === 'rules' && (
            <RelatedRulesPanel incident={detailedIncident} onNavigate={onClose} />
          )}
        </div>

        {/* 4. FOOTER LIFECYCLE BAR */}
        <div
          style={{
            marginTop: '1rem',
            paddingTop: '0.85rem',
            borderTop: '1px solid var(--border)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '0.75rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <span style={{ fontSize: '0.78rem', color: 'var(--text-tertiary)', textTransform: 'uppercase', fontWeight: 700 }}>
              Trạng thái xử lý:
            </span>
            <Button
              variant={detailedIncident.status === 'contained' ? 'primary' : 'outline'}
              size="sm"
              disabled={actionLoading}
              onClick={() => handleStatusChange('contained')}
            >
              Đánh dấu đã cô lập
            </Button>
            <Button
              variant={detailedIncident.status === 'resolved' ? 'primary' : 'outline'}
              size="sm"
              disabled={actionLoading}
              onClick={() => handleStatusChange('resolved')}
            >
              Đánh dấu đã khắc phục
            </Button>
            <Button
              variant={detailedIncident.status === 'false_positive' ? 'primary' : 'outline'}
              size="sm"
              disabled={actionLoading}
              onClick={() => handleStatusChange('false_positive')}
            >
              Báo động giả
            </Button>
            <Button
              variant={detailedIncident.status === 'closed' ? 'primary' : 'outline'}
              size="sm"
              disabled={actionLoading || isSubmittingClose}
              onClick={handleOpenCloseModal}
              title="Đóng sự cố và lưu nhãn ground truth cho AI"
            >
              Đóng hồ sơ sự cố
            </Button>

            {detailedIncident.label && LABEL_BADGE_CONFIG[detailedIncident.label] && (
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '4px',
                  padding: '3px 8px',
                  borderRadius: '4px',
                  fontSize: '0.78rem',
                  fontWeight: 600,
                  background: LABEL_BADGE_CONFIG[detailedIncident.label].bg,
                  border: `1px solid ${LABEL_BADGE_CONFIG[detailedIncident.label].border}`,
                  color: LABEL_BADGE_CONFIG[detailedIncident.label].color,
                }}
                title={`Gán nhãn bởi: ${detailedIncident.labeledBy || 'N/A'}${detailedIncident.labelReason ? `\nLý do: ${detailedIncident.labelReason}` : ''}`}
              >
                AI Label: {LABEL_BADGE_CONFIG[detailedIncident.label].label}
              </span>
            )}
          </div>

          <Button variant="outline" size="sm" onClick={onClose}>
            Đóng cửa sổ
          </Button>
        </div>
      </div>

      {/* Sub-modal: Close Incident with AI Ground Truth */}
      <Modal
        isOpen={isCloseModalOpen}
        onClose={() => !isSubmittingClose && setIsCloseModalOpen(false)}
        title={`Đóng Incident ${detailedIncident.id}`}
        maxWidth={520}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 700, color: 'var(--text-primary)', marginBottom: '0.5rem' }}>
              Kết luận: <span style={{ color: 'var(--error)' }}>*</span>
            </label>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
              {LABEL_OPTIONS.map((opt) => {
                const selected = closeLabel === opt.value;
                return (
                  <label
                    key={opt.value}
                    style={{
                      display: 'flex',
                      alignItems: 'flex-start',
                      gap: '0.65rem',
                      padding: '0.6rem 0.8rem',
                      borderRadius: 'var(--radius-sm)',
                      border: selected ? '1px solid var(--primary)' : '1px solid var(--border)',
                      background: selected ? 'rgba(59, 130, 246, 0.1)' : 'var(--bg-secondary)',
                      cursor: 'pointer',
                      transition: 'all 0.15s ease',
                    }}
                  >
                    <input
                      type="radio"
                      name="incident_label"
                      value={opt.value}
                      checked={selected}
                      onChange={() => setCloseLabel(opt.value)}
                      style={{ marginTop: '0.2rem' }}
                    />
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.15rem' }}>
                      <span style={{ fontSize: '0.85rem', fontWeight: 600, color: opt.color }}>
                        {opt.label}
                      </span>
                      <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                        {opt.desc}
                      </span>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.4rem' }}>
              <label style={{ fontSize: '0.85rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                Lý do: <span style={{ color: 'var(--error)' }}>*</span>
              </label>
              <span
                style={{
                  fontSize: '0.75rem',
                  color: closeReason.trim().length >= 10 ? 'var(--success)' : 'var(--text-tertiary)',
                  fontWeight: 600,
                }}
              >
                {closeReason.trim().length}/10 ký tự tối thiểu
              </span>
            </div>
            <textarea
              rows={3}
              value={closeReason}
              onChange={(e) => setCloseReason(e.target.value)}
              placeholder="Nhập chi tiết nhận định / bằng chứng để lưu ground truth cho AI..."
              style={{
                width: '100%',
                padding: '0.6rem 0.75rem',
                fontSize: '0.85rem',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border)',
                background: 'var(--bg-secondary)',
                color: 'var(--text-primary)',
                outline: 'none',
                resize: 'vertical',
                fontFamily: 'inherit',
                boxSizing: 'border-box',
              }}
            />
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.6rem', marginTop: '0.5rem' }}>
            <Button
              variant="outline"
              size="sm"
              disabled={isSubmittingClose}
              onClick={() => setIsCloseModalOpen(false)}
            >
              Hủy
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={!isCloseValid || isSubmittingClose}
              onClick={handleConfirmClose}
            >
              {isSubmittingClose ? 'Đang lưu...' : 'Đóng Incident'}
            </Button>
          </div>
        </div>
      </Modal>
    </Modal>
  );
}
