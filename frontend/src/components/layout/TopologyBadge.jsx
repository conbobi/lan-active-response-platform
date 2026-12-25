// Nhãn nhỏ cạnh LIVE: máy nào đang là máy chính và bản sao trễ bao nhiêu. Bấm để mở trang "Máy chủ và dự phòng".
// Không hỏi được thì nhãn màu vàng; không giữ số của lượt hỏi trước.
import React from 'react';
import { useNavigate } from 'react-router-dom';
import { useTopology, clock } from '../../hooks/useTopology';
import '../../pages/SystemTopology.css';

export default function TopologyBadge() {
  const navigate = useNavigate();
  const { data, failed, forbidden, attemptedAt } = useTopology(15000);
  if (forbidden || (!data && !failed)) return null;      // chưa có câu trả lời đầu tiên, hoặc không phải Quản trị viên

  let cls = 'unk';
  let text = `Máy chính: không hỏi được (${clock(attemptedAt)})`;
  if (data) {
    const { primary = {}, replication = {} } = data;
    if (primary.state === 'error') {
      cls = 'err';
      text = 'Cả hai máy đều tự nhận là máy chính';
    } else if (primary.label) {
      const lag = replication.state === 'running' && replication.replay_lag_ms != null ? `bản sao trễ ${replication.replay_lag_ms} ms`
        : replication.state === 'running' ? 'bản sao đang streaming'
          : replication.state === 'off_ready' ? 'chưa có bản sao'
            : replication.state === 'error' ? 'bản sao mất kết nối' : 'bản sao: không hỏi được';
      cls = replication.state === 'running' ? 'ok' : replication.state === 'error' ? 'err' : replication.state === 'off_ready' ? 'off' : 'unk';
      text = `Máy chính: ${primary.label} · ${lag}`;
    }
  }
  return (
    <button type="button" className={`topo-badge topo-${cls}`} data-testid="topology-badge" title="Mở trang Máy chủ và dự phòng"
      onClick={(event) => { event.stopPropagation(); navigate('/system'); }}>
      <i />{text}
    </button>
  );
}
