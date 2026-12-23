import React from 'react';
import { Link } from 'react-router-dom';
import Button from '../ui/Button';
import Badge from '../ui/Badge';
import EmptyState from '../ui/EmptyState';
import { formatTime } from '../access/format';
import { RESPONSE_MODE, RESPONSE_MODE_OPTIONS } from '../../constants/socEnums';
import {
  FiEdit2,
  FiTrash2,
  FiPlay,
  FiServer,
  FiUsers,
  FiClock,
  FiExternalLink,
} from 'react-icons/fi';

export default function PolicyTable({
  policies = [],
  loading = false,
  groupsMap = {},
  onEdit,
  onDelete,
  onToggleActive,
  onChangeMode,
  onTest,
}) {
  const getActionBadge = (actionType) => {
    switch (actionType) {
      case 'isolate':
        return <Badge status="danger" label="Isolate" showDot={true} />;
      case 'block_ip':
        return <Badge status="warning" label="Block IP" showDot={true} />;
      case 'quarantine':
        return <Badge status="info" label="Quarantine" showDot={true} />;
      case 'alert':
        return <Badge status="neutral" label="Alert Only" showDot={false} />;
      default:
        return <Badge status="neutral" label={actionType} showDot={false} />;
    }
  };

  const getRangeColor = (minScore) => {
    if (minScore >= 85) return 'var(--error, #ef4444)';
    if (minScore >= 70) return '#f97316'; // orange-red
    if (minScore >= 50) return 'var(--warning, #f59e0b)';
    return 'var(--primary, #3b82f6)';
  };

  if (loading && policies.length === 0) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="card skeleton" style={{ height: '64px', borderRadius: 'var(--radius-sm)' }} />
        ))}
      </div>
    );
  }

  if (policies.length === 0) {
    return (
      <div className="card" style={{ padding: '2rem 1rem' }}>
        <EmptyState
          icon="📋"
          title="Chưa có chính sách"
          description="Tạo policy để tự động phản ứng theo mức rủi ro."
        />
      </div>
    );
  }

  return (
    <div
      style={{
        border: '1px solid var(--border-primary)',
        borderRadius: 'var(--radius-md)',
        overflow: 'hidden',
        background: 'var(--bg-surface)',
        boxShadow: 'var(--shadow-sm)',
      }}
    >
      <div style={{ overflowX: 'auto' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.825rem' }}>
          <thead>
            <tr
              style={{
                background: 'var(--bg-subtle)',
                borderBottom: '1px solid var(--border-primary)',
                color: 'var(--text-secondary)',
                fontWeight: 600,
                fontSize: '0.75rem',
                textTransform: 'uppercase',
                letterSpacing: '0.04em',
              }}
            >
              <th style={{ padding: '0.75rem 0.9rem', width: '68px' }}>Ưu tiên</th>
              <th style={{ padding: '0.75rem 0.9rem', minWidth: '185px' }}>Tên chính sách</th>
              <th style={{ padding: '0.75rem 0.9rem', minWidth: '130px' }}>Dải điểm</th>
              <th style={{ padding: '0.75rem 0.9rem', width: '105px' }}>Hành động</th>
              <th style={{ padding: '0.75rem 0.9rem', minWidth: '210px' }}>Chế độ phản ứng</th>
              <th style={{ padding: '0.75rem 0.9rem', width: '95px' }}>Phạm vi</th>
              <th style={{ padding: '0.75rem 0.9rem', minWidth: '195px' }}>Kích hoạt &amp; Kết quả</th>
              <th style={{ padding: '0.75rem 0.9rem', minWidth: '135px' }}>Gần nhất</th>
              <th style={{ padding: '0.75rem 0.9rem', width: '74px', textAlign: 'center' }}>Bật</th>
              <th style={{ padding: '0.75rem 0.9rem', width: '120px', textAlign: 'right' }}>Thao tác</th>
            </tr>
          </thead>
          <tbody>
            {policies.map((p, idx) => {
              const isGroup = p.scope === 'group';
              const targetName = p.target_group_name || groupsMap[p.target_group_id] || (isGroup ? p.target_group_id : null);
              const rangeColor = getRangeColor(p.min_score);

              // Calculate range bar width & offset
              const leftPct = Math.max(0, Math.min(100, p.min_score));
              const widthPct = Math.max(2, Math.min(100 - leftPct, (p.max_score || 100) - leftPct));

              const triggeredCount = Number(p.triggered_count || 0);
              const successCount = Number(p.success_count || 0);
              const failedCount = Number(p.failed_count || 0);
              const pendingCount = Number(p.pending_count || 0);

              return (
                <tr
                  key={p.id}
                  style={{
                    borderBottom: idx < policies.length - 1 ? '1px solid var(--border-subtle)' : 'none',
                    opacity: p.is_active ? 1 : 0.72,
                    transition: 'background 0.15s, opacity 0.15s',
                  }}
                  onMouseEnter={(e) => {
                    e.currentTarget.style.background = 'var(--bg-subtle)';
                  }}
                  onMouseLeave={(e) => {
                    e.currentTarget.style.background = 'transparent';
                  }}
                >
                  {/* Priority Badge */}
                  <td style={{ padding: '0.75rem 1rem' }}>
                    <span
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        minWidth: '28px',
                        height: '24px',
                        padding: '0 0.4rem',
                        borderRadius: 'var(--radius-xs, 4px)',
                        background:
                          p.priority >= 30
                            ? 'rgba(239, 68, 68, 0.12)'
                            : p.priority >= 20
                            ? 'rgba(245, 158, 11, 0.12)'
                            : 'rgba(59, 130, 246, 0.12)',
                        color:
                          p.priority >= 30
                            ? 'var(--error, #ef4444)'
                            : p.priority >= 20
                            ? 'var(--warning, #f59e0b)'
                            : 'var(--primary, #3b82f6)',
                        fontWeight: 700,
                        fontSize: '0.8rem',
                        fontFamily: 'monospace',
                      }}
                      title={`Độ ưu tiên: ${p.priority}`}
                    >
                      #{p.priority}
                    </span>
                  </td>

                  {/* Name & Description */}
                  <td style={{ padding: '0.75rem 1rem' }}>
                    <div style={{ fontWeight: 600, color: 'var(--text-primary)', fontSize: '0.85rem' }}>
                      {p.name}
                    </div>
                    {p.description && (
                      <div
                        style={{
                          fontSize: '0.75rem',
                          color: 'var(--text-tertiary)',
                          marginTop: '0.15rem',
                          lineHeight: 1.3,
                          maxWidth: '280px',
                          whiteSpace: 'nowrap',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                        }}
                        title={p.description}
                      >
                        {p.description}
                      </div>
                    )}
                  </td>

                  {/* Risk Range with Visual Bar */}
                  <td style={{ padding: '0.75rem 1rem' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ fontFamily: 'monospace', fontWeight: 700, fontSize: '0.8rem', color: rangeColor }}>
                          {p.min_score} – {p.max_score}
                        </span>
                        <span style={{ fontSize: '0.7rem', color: 'var(--text-tertiary)' }}>score</span>
                      </div>

                      {/* Visual Range Bar (0 - 100 scale) */}
                      <div
                        style={{
                          width: '100%',
                          height: '6px',
                          background: 'var(--border, #e2e8f0)',
                          borderRadius: '3px',
                          position: 'relative',
                          overflow: 'hidden',
                        }}
                        title={`Ngưỡng kích hoạt: ${p.min_score} đến ${p.max_score}`}
                      >
                        <div
                          style={{
                            position: 'absolute',
                            left: `${leftPct}%`,
                            width: `${widthPct}%`,
                            height: '100%',
                            background: rangeColor,
                            borderRadius: '3px',
                          }}
                        />
                      </div>
                    </div>
                  </td>

                  {/* Action Type */}
                  <td style={{ padding: '0.75rem 1rem' }}>
                    {getActionBadge(p.action_type)}
                  </td>

                  {/* Per-policy Response Mode Toggle (Task 8: Monitor / Semi / Full-Auto) */}
                  <td style={{ padding: '0.75rem 1rem' }}>
                    {(() => {
                      const currentMode = p.action_params?.response_mode || (p.is_active ? RESPONSE_MODE.SEMI : RESPONSE_MODE.MONITOR);
                      return (
                        <div className="soc-mode-group" role="group" aria-label={`Chế độ phản ứng cho ${p.name}`}>
                          {RESPONSE_MODE_OPTIONS.map((opt) => (
                            <button
                              key={opt.value}
                              type="button"
                              title={opt.desc}
                              className={`soc-mode-btn mode-${opt.value} ${currentMode === opt.value ? 'is-active' : ''}`}
                              onClick={() => onChangeMode && onChangeMode(p, opt.value)}
                            >
                              {opt.short}
                            </button>
                          ))}
                        </div>
                      );
                    })()}
                  </td>

                  {/* Scope & Target Group */}
                  <td style={{ padding: '0.75rem 1rem' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', alignItems: 'flex-start' }}>
                      <span
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.3rem',
                          fontSize: '0.72rem',
                          fontWeight: 600,
                          padding: '0.18rem 0.5rem',
                          borderRadius: '4px',
                          background: isGroup ? 'var(--sev-ai-bg)' : 'var(--sev-info-bg)',
                          color: isGroup ? 'var(--sev-ai-fg)' : 'var(--sev-info-fg)',
                          border: `1px solid ${isGroup ? 'var(--sev-ai-border)' : 'var(--sev-info-border)'}`,
                        }}
                      >
                        {isGroup ? <FiUsers size={12} /> : <FiServer size={12} />}
                        {p.scope ? p.scope.toUpperCase() : 'AGENT'}
                      </span>
                      {isGroup && targetName && (
                        <span style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', fontWeight: 500 }}>
                          {targetName}
                        </span>
                      )}
                    </div>
                  </td>

                  {/* Trigger & Outcome Counts */}
                  <td style={{ padding: '0.75rem 1rem' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                      <div style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                        {triggeredCount} <span style={{ fontWeight: 400, color: 'var(--text-muted)' }}>lần kích hoạt</span>
                      </div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', alignItems: 'center' }}>
                        <span
                          title="Thành công / đã xác minh"
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            padding: '0.12rem 0.45rem',
                            borderRadius: 999,
                            fontSize: '0.72rem',
                            fontWeight: 600,
                            background: 'var(--sev-success-bg)',
                            color: 'var(--sev-success-fg)',
                            border: '1px solid var(--sev-success-border)',
                          }}
                        >
                          ✓ {successCount}
                        </span>
                        <span
                          title="Thất bại / bị từ chối"
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            padding: '0.12rem 0.45rem',
                            borderRadius: 999,
                            fontSize: '0.72rem',
                            fontWeight: 600,
                            background: 'var(--sev-critical-bg)',
                            color: 'var(--sev-critical-fg)',
                            border: '1px solid var(--sev-critical-border)',
                          }}
                        >
                          ✕ {failedCount}
                        </span>
                        {pendingCount > 0 ? (
                          <Link
                            to="/access-control"
                            title="Xem các mục đang chờ duyệt/thực thi tại Chặn đang hiệu lực"
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '0.25rem',
                              padding: '0.12rem 0.5rem',
                              borderRadius: 999,
                              fontSize: '0.72rem',
                              fontWeight: 600,
                              textDecoration: 'none',
                              background: 'var(--sev-medium-bg)',
                              color: 'var(--sev-medium-fg)',
                              border: '1px solid var(--sev-medium-border)',
                            }}
                          >
                            ⏳ {pendingCount} <FiExternalLink size={10} />
                          </Link>
                        ) : (
                          <span
                            title="Đang chờ duyệt / thực thi"
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              padding: '0.12rem 0.45rem',
                              borderRadius: 999,
                              fontSize: '0.72rem',
                              fontWeight: 600,
                              background: 'var(--sev-medium-bg)',
                              color: 'var(--sev-medium-fg)',
                              border: '1px solid var(--sev-medium-border)',
                              opacity: 0.7,
                            }}
                          >
                            ⏳ 0
                          </span>
                        )}
                      </div>
                    </div>
                  </td>

                  {/* Last Triggered Time */}
                  <td style={{ padding: '0.75rem 1rem' }}>
                    {p.last_triggered_at ? (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                        <span style={{ fontSize: '0.76rem', color: 'var(--text-primary)', display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
                          <FiClock size={12} color="var(--text-muted)" />
                          {formatTime(p.last_triggered_at)}
                        </span>
                        {p.last_status && (
                          <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                            Trạng thái cuối: <strong style={{ color: 'var(--text-secondary)' }}>{p.last_status}</strong>
                          </span>
                        )}
                      </div>
                    ) : (
                      <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Chưa kích hoạt</span>
                    )}
                  </td>

                  {/* Active Toggle */}
                  <td style={{ padding: '0.75rem 1rem', textAlign: 'center' }}>
                    <button
                      type="button"
                      onClick={() => onToggleActive && onToggleActive(p.id, p.is_active)}
                      style={{
                        width: '36px',
                        height: '20px',
                        borderRadius: '10px',
                        background: p.is_active ? 'var(--toggle-active-bg, var(--success, #10b981))' : 'var(--border, #cbd5e1)',
                        border: 'none',
                        cursor: 'pointer',
                        position: 'relative',
                        transition: 'background 0.2s',
                        padding: 0,
                        display: 'inline-block',
                      }}
                      title={p.is_active ? 'Bấm để tạm dừng policy' : 'Bấm để kích hoạt policy'}
                    >
                      <span
                        style={{
                          position: 'absolute',
                          top: '2px',
                          left: p.is_active ? '18px' : '2px',
                          width: '16px',
                          height: '16px',
                          borderRadius: '50%',
                          background: '#ffffff',
                          transition: 'left 0.2s',
                          boxShadow: '0 1px 2px rgba(0,0,0,0.2)',
                        }}
                      />
                    </button>
                  </td>

                  {/* Actions (Test, Edit, Delete) */}
                  <td style={{ padding: '0.75rem 1rem', textAlign: 'right' }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: '0.35rem' }}>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => onTest && onTest(p)}
                        title="Chạy thử nghiệm (Dry-Run Test)"
                        style={{ padding: '0.3rem 0.45rem', color: 'var(--primary)' }}
                      >
                        <FiPlay size={13} />
                      </Button>

                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => onEdit && onEdit(p)}
                        title="Chỉnh sửa chính sách"
                        style={{ padding: '0.3rem 0.45rem' }}
                      >
                        <FiEdit2 size={13} />
                      </Button>

                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => onDelete && onDelete(p)}
                        title="Xóa chính sách"
                        style={{ padding: '0.3rem 0.45rem', color: 'var(--error, #ef4444)' }}
                      >
                        <FiTrash2 size={13} />
                      </Button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
