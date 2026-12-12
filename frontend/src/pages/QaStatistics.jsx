import { useEffect, useState } from 'react';
import { FiCopy, FiDownload, FiRefreshCw } from 'react-icons/fi';
import { qaStats, qaStatsCsv } from '../api/threatMemory';

// Cài đặt → Thống kê hỏi–đáp (Admin). How the three-tier AI Risk Analyst Q&A answered: share and latency of each
// tier, model timeouts and verifier rejections, and the questions no tree branch answered. People read that list
// and decide which branches to add; nothing here creates a branch or changes code.

const TIER_LABELS = {
  1: 'Tầng 1 — cây ý định (dữ liệu)',
  2: 'Tầng 2 — câu trả lời AI đã lưu',
  3: 'Tầng 3 — AI có kiểm chứng',
  fallback: 'Dự phòng — dữ liệu khi AI không trả lời được',
};

const card = {
  background: 'var(--bg-secondary)', border: '1px solid var(--border-color)', borderRadius: 'var(--radius-md)',
  padding: '0.8rem 1rem', display: 'flex', flexDirection: 'column', gap: '0.25rem', minWidth: '12rem',
};
const pct = (v) => `${(100 * (v || 0)).toFixed(1)}%`;
const ms = (v) => (v == null ? '—' : v >= 1000 ? `${(v / 1000).toFixed(1)} giây` : `${v} ms`);

export default function QaStatistics() {
  const [days, setDays] = useState(7);
  const [stats, setStats] = useState(null);
  const [error, setError] = useState(null);
  const [copied, setCopied] = useState(null);

  const [reload, setReload] = useState(0);
  const load = () => setReload((n) => n + 1);
  useEffect(() => {
    let alive = true;
    qaStats(days).then((data) => {
      if (alive) { setStats(data); setError(null); }
    }).catch((err) => {
      if (!alive) return;
      setStats(null);
      setError(err?.status === 403 ? 'Chỉ Admin được xem thống kê hỏi–đáp.' : (err?.message || 'Không tải được thống kê'));
    });
    return () => { alive = false; };
  }, [days, reload]);

  const exportCsv = async () => {
    try {
      const blob = await qaStatsCsv(days);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `thong-ke-hoi-dap-${days}-ngay.csv`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err?.message || 'Không xuất được CSV');
    }
  };
  const copy = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(text);
    } catch {
      setError('Trình duyệt không cho sao chép; hãy chọn và sao chép thủ công.');
    }
  };

  const button = {
    display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.78rem', padding: '0.3rem 0.7rem',
    borderRadius: '6px', cursor: 'pointer', border: '1px solid var(--border-color)', background: 'transparent',
    color: 'var(--text-secondary)',
  };
  return (
    <div data-testid="qa-statistics" style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
        <strong style={{ color: 'var(--text-primary)' }}>Thống kê hỏi–đáp AI Risk Analyst</strong>
        {[7, 30].map((d) => (
          <button key={d} type="button" onClick={() => setDays(d)}
                  style={{ ...button, ...(days === d ? { borderColor: '#a78bfa', color: '#c4b5fd' } : {}) }}>
            {d} ngày
          </button>
        ))}
        <button type="button" onClick={load} style={button}><FiRefreshCw size={13} /> Tải lại</button>
        <button type="button" onClick={exportCsv} style={button} disabled={!stats}><FiDownload size={13} /> Xuất CSV</button>
      </div>
      {error && <div style={{ color: '#fca5a5', fontSize: '0.8rem' }}>{error}</div>}
      {stats && (
        <>
          <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
            <div style={card}>
              <span style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)' }}>Tổng câu hỏi ({stats.window_days} ngày)</span>
              <strong style={{ fontSize: '1.4rem', color: 'var(--text-primary)' }}>{stats.total}</strong>
            </div>
            <div style={card}>
              <span style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)' }}>Tỉ lệ AI hết giờ</span>
              <strong style={{ fontSize: '1.4rem', color: 'var(--text-primary)' }}>{pct(stats.timeout_rate)}</strong>
              <span style={{ fontSize: '0.7rem', color: 'var(--text-tertiary)' }}>trên {stats.model_attempts} lần gọi AI</span>
            </div>
            <div style={card}>
              <span style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)' }}>Câu AI bị bộ kiểm tra loại</span>
              <strong style={{ fontSize: '1.4rem', color: 'var(--text-primary)' }}>{pct(stats.verifier_reject_rate)}</strong>
            </div>
          </div>
          <table data-testid="qa-tier-table" style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
            <thead>
              <tr style={{ color: 'var(--text-tertiary)', textAlign: 'left' }}>
                <th style={{ padding: '0.35rem' }}>Tầng trả lời</th>
                <th style={{ padding: '0.35rem', textAlign: 'right' }}>Số câu</th>
                <th style={{ padding: '0.35rem', textAlign: 'right' }}>Tỉ lệ</th>
                <th style={{ padding: '0.35rem', textAlign: 'right' }}>Thời gian trung bình</th>
                <th style={{ padding: '0.35rem', textAlign: 'right' }}>p95</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(stats.tiers).map(([tier, item]) => (
                <tr key={tier} style={{ borderTop: '1px solid var(--border-color)', color: 'var(--text-secondary)' }}>
                  <td style={{ padding: '0.35rem' }}>{TIER_LABELS[tier] || tier}</td>
                  <td style={{ padding: '0.35rem', textAlign: 'right' }}>{item.count}</td>
                  <td style={{ padding: '0.35rem', textAlign: 'right' }}>{pct(item.share)}</td>
                  <td style={{ padding: '0.35rem', textAlign: 'right' }}>{ms(item.avg_ms)}</td>
                  <td style={{ padding: '0.35rem', textAlign: 'right' }}>{ms(item.p95_ms)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
            <strong style={{ fontSize: '0.85rem', color: 'var(--text-primary)' }}>Câu hỏi chưa có nhánh</strong>
            <span style={{ fontSize: '0.72rem', color: 'var(--text-tertiary)' }}>
              Các câu cây ý định chưa trả lời được (phải dùng AI hoặc dự phòng), gộp theo câu đã chuẩn hóa. Sao chép để đưa
              vào danh sách nhánh cần thêm; hệ thống không tự tạo nhánh.
            </span>
            {stats.unmatched_questions.length === 0 && (
              <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>Không có câu hỏi nào trong khoảng này.</span>
            )}
            {stats.unmatched_questions.map((item) => (
              <div key={item.question} style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', fontSize: '0.8rem',
                                                 color: 'var(--text-secondary)', borderTop: '1px solid var(--border-color)', paddingTop: '0.3rem' }}>
                <strong style={{ minWidth: '2.5rem', textAlign: 'right', color: 'var(--text-primary)' }}>{item.count}×</strong>
                <span style={{ flex: 1 }}>{item.question}</span>
                <button type="button" onClick={() => copy(item.question)} style={button} title="Sao chép câu hỏi">
                  <FiCopy size={12} /> {copied === item.question ? 'Đã sao chép' : 'Sao chép'}
                </button>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
