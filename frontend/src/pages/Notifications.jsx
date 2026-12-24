// src/pages/Notifications.jsx
import React, { useState } from 'react';
import toast from 'react-hot-toast';
import useNotifications from '../hooks/useNotifications';
import Badge from '../components/ui/Badge';
import Modal from '../components/ui/Modal';
import Button from '../components/ui/Button';
import Dropdown from '../components/ui/Dropdown';
import FilterTabs from '../components/ui/FilterTabs';
import { FiSend, FiPlus, FiRotateCw, FiCheckCircle } from 'react-icons/fi';

const CHANNEL_OPTIONS = [
  { value: 'telegram', label: 'Telegram Bot API' },
  { value: 'discord', label: 'Discord Webhook Bot' },
  { value: 'slack', label: 'Slack Webhook Bot' },
  { value: 'webhook', label: 'HTTP Webhook Endpoint' },
  { value: 'email', label: 'Email SMTP Dispatch' },
];

export default function Notifications({ embedded = false }) {
  const { configs, logs, loading, refreshNotifications, createConfig } = useNotifications();

  const [activeTab, setActiveTab] = useState('configs');
  const [modalOpen, setModalOpen] = useState(false);

  // Modal Form State (matches manager/app/schemas/notification.py NotificationConfigCreate)
  const [channel, setChannel] = useState('telegram');
  const [webhookUrl, setWebhookUrl] = useState('');

  // Quick Telegram Bot Config State (Task 10)
  const [tgWebhookUrl, setTgWebhookUrl] = useState('');
  const [savingTg, setSavingTg] = useState(false);

  const telegramConfigs = configs.filter((c) => String(c.channel || '').toLowerCase() === 'telegram');

  const tabs = [
    { value: 'configs', label: 'Notification Channels', count: configs.length },
    { value: 'logs', label: 'Dispatch Audit Logs', count: logs.length },
  ];

  const handleCreateSubmit = async (e) => {
    e.preventDefault();
    if (!webhookUrl.trim()) return;
    try {
      await createConfig({
        channel,
        webhook_url: webhookUrl.trim(),
        enabled: true,
      });
      toast.success(`Đã thêm kênh thông báo ${channel.toUpperCase()}`);
      setModalOpen(false);
      setWebhookUrl('');
    } catch (err) {
      toast.error(err?.message || 'Không thể lưu kênh thông báo');
    }
  };

  const handleSaveTelegram = async (e) => {
    e.preventDefault();
    if (!tgWebhookUrl.trim()) {
      toast.error('Vui lòng nhập Telegram Bot API URL hoặc Chat target');
      return;
    }
    setSavingTg(true);
    try {
      await createConfig({
        channel: 'telegram',
        webhook_url: tgWebhookUrl.trim(),
        enabled: true,
      });
      toast.success('Đã lưu cấu hình Telegram Bot thành công');
      setTgWebhookUrl('');
    } catch (err) {
      toast.error(err?.message || 'Lưu cấu hình Telegram thất bại');
    } finally {
      setSavingTg(false);
    }
  };

  if (loading) {
    return (
      <div>
        <div className="page-header">
          <h1 className="page-title">SOC Notifications &amp; Dispatch</h1>
        </div>
        <div className="card skeleton" style={{ height: '350px' }} />
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      {!embedded ? (
        <div className="page-header">
          <div>
            <h1 className="page-title">SOC Notifications &amp; Dispatch</h1>
            <p className="page-subtitle">Configure real-time alerting notification channels, Telegram Bot, webhooks, and review dispatch logs</p>
          </div>
          <div style={{ display: 'flex', gap: '0.75rem' }}>
            <Button variant="outline" iconLeft={<FiRotateCw size={15} />} onClick={refreshNotifications}>
              Refresh
            </Button>
            <Button variant="primary" iconLeft={<FiPlus size={15} />} onClick={() => setModalOpen(true)}>
              Add Notification Channel
            </Button>
          </div>
        </div>
      ) : (
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-secondary)' }}>
            Outbound Alert Channels, Telegram Bot &amp; Audit Logs ({configs.length} configured)
          </span>
          <div style={{ display: 'flex', gap: '0.75rem' }}>
            <Button variant="outline" size="sm" iconLeft={<FiRotateCw size={14} />} onClick={refreshNotifications}>
              Refresh
            </Button>
            <Button variant="primary" size="sm" iconLeft={<FiPlus size={14} />} onClick={() => setModalOpen(true)}>
              Add Channel
            </Button>
          </div>
        </div>
      )}

      {/* Task 10: Dedicated Telegram Bot Quick Configuration Card */}
      <div className="card" style={{ padding: '1rem 1.25rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: '0.92rem', fontWeight: 700, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
              <FiSend size={15} color="var(--primary)" /> Cấu hình cảnh báo Telegram Bot
            </h3>
            <p style={{ margin: '0.2rem 0 0', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              Nhận cảnh báo sự cố mức Nghiêm trọng/Cao trên điện thoại. Trên Telegram, bấm «Chặn IP» rồi «Xác nhận» là chặn
              ngay (không cần duyệt thêm trên web); nhật ký ghi người duyệt là «Telegram (admin)».
            </p>
          </div>
          <Badge
            status={telegramConfigs.some((c) => c.enabled !== false) ? 'online' : 'neutral'}
            label={telegramConfigs.length > 0 ? `${telegramConfigs.length} Telegram Channel Active` : 'Chưa cấu hình Telegram'}
          />
        </div>

        <form onSubmit={handleSaveTelegram} style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <input
            type="text"
            value={tgWebhookUrl}
            onChange={(e) => setTgWebhookUrl(e.target.value)}
            placeholder="https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>"
            style={{
              flex: 1,
              minWidth: 280,
              background: 'var(--bg-input)',
              color: 'var(--text-primary)',
              border: '1px solid var(--border-strong)',
              borderRadius: '10px',
              padding: '0.55rem 0.85rem',
              fontSize: '0.82rem',
              fontFamily: 'var(--font-mono)',
            }}
          />
          <Button type="submit" variant="primary" size="sm" disabled={savingTg} iconLeft={<FiCheckCircle size={13} />}>
            {savingTg ? 'Đang lưu...' : 'Lưu kênh Telegram'}
          </Button>
        </form>
      </div>

      {/* Tabs */}
      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        <div style={{ padding: '1rem 1.25rem', borderBottom: '1px solid var(--border)' }}>
          <FilterTabs tabs={tabs} active={activeTab} onChange={setActiveTab} />
        </div>

        {activeTab === 'configs' ? (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
              <thead>
                <tr style={{ background: 'var(--bg-subtle)', borderBottom: '1px solid var(--border)', color: 'var(--text-secondary)' }}>
                  <th style={{ padding: '0.8rem 1.25rem' }}>Config ID</th>
                  <th style={{ padding: '0.8rem 1.25rem' }}>Channel Type</th>
                  <th style={{ padding: '0.8rem 1.25rem' }}>Webhook / Destination</th>
                  <th style={{ padding: '0.8rem 1.25rem' }}>Status</th>
                </tr>
              </thead>
              <tbody>
                {configs.length === 0 ? (
                  <tr>
                    <td colSpan={4} style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                      Chưa có kênh thông báo nào được cấu hình.
                    </td>
                  </tr>
                ) : (
                  configs.map((cfg) => (
                    <tr key={cfg.config_id || cfg.id} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                      <td style={{ padding: '0.8rem 1.25rem', fontWeight: 700, color: 'var(--primary)', fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
                        {cfg.config_id || cfg.id}
                      </td>
                      <td style={{ padding: '0.8rem 1.25rem' }}>
                        <Badge status="info" label={(cfg.channel || 'webhook').toUpperCase()} showDot={false} />
                      </td>
                      <td style={{ padding: '0.8rem 1.25rem', fontWeight: 500, fontFamily: 'var(--font-mono)', fontSize: '0.78rem', maxWidth: 420, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {cfg.webhook_url || cfg.recipient || '—'}
                      </td>
                      <td style={{ padding: '0.8rem 1.25rem' }}>
                        <Badge status={cfg.enabled !== false ? 'online' : 'offline'} label={cfg.enabled !== false ? 'ACTIVE' : 'DISABLED'} />
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
              <thead>
                <tr style={{ background: 'var(--bg-subtle)', borderBottom: '1px solid var(--border)', color: 'var(--text-secondary)' }}>
                  <th style={{ padding: '0.8rem 1.25rem' }}>Log ID</th>
                  <th style={{ padding: '0.8rem 1.25rem' }}>Channel</th>
                  <th style={{ padding: '0.8rem 1.25rem' }}>Destination</th>
                  <th style={{ padding: '0.8rem 1.25rem' }}>Status</th>
                  <th style={{ padding: '0.8rem 1.25rem' }}>Sent Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {logs.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                      Chưa có nhật ký gửi cảnh báo nào.
                    </td>
                  </tr>
                ) : (
                  logs.map((log) => (
                    <tr key={log.log_id || log.id} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                      <td style={{ padding: '0.8rem 1.25rem', fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
                        {log.log_id || log.id}
                      </td>
                      <td style={{ padding: '0.8rem 1.25rem' }}>
                        <Badge status="info" label={(log.channel || 'system').toUpperCase()} showDot={false} />
                      </td>
                      <td style={{ padding: '0.8rem 1.25rem', fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
                        {log.recipient || '—'}
                      </td>
                      <td style={{ padding: '0.8rem 1.25rem' }}>
                        <Badge status={log.status === 'sent' || log.status === 'success' ? 'online' : 'offline'} label={(log.status || 'unknown').toUpperCase()} />
                      </td>
                      <td style={{ padding: '0.8rem 1.25rem', color: 'var(--text-muted)', fontSize: '0.78rem' }}>
                        {log.sent_at || log.created_at ? new Date(log.sent_at || log.created_at).toLocaleString('vi-VN') : '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add Notification Channel Modal */}
      <Modal
        isOpen={modalOpen}
        onClose={() => setModalOpen(false)}
        title="Thêm kênh thông báo SOC"
      >
        <form onSubmit={handleCreateSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
              Loại kênh (Channel)
            </label>
            <Dropdown options={CHANNEL_OPTIONS} value={channel} onChange={setChannel} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
              Webhook URL / Đích nhận
            </label>
            <input
              type="text"
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              placeholder={channel === 'telegram' ? 'https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>' : 'https://...'}
              required
              style={{
                width: '100%',
                background: 'var(--bg-input)',
                color: 'var(--text-primary)',
                border: '1px solid var(--border-strong)',
                borderRadius: '10px',
                padding: '0.55rem 0.85rem',
                fontSize: '0.84rem',
              }}
            />
          </div>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
            <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>Hủy</Button>
            <Button type="submit" variant="primary">Lưu kênh</Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
