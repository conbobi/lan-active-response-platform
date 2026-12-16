import React from 'react';
import ProcessGraph from './ProcessGraph';

export default function IncidentProcessGraph({ chain }) {
  const nodes = chain.process_tree.filter((node) => node?.pid != null);
  const cited = new Set();
  for (const stage of chain.conditions || []) {
    if (['web_spawned_shell', 'uploaded_file_execution'].includes(stage.id) && stage.contribution > 0) {
      for (const id of stage.evidence_ids || []) cited.add(id);
    }
  }
  for (const socket of chain.network || []) {
    if (socket.process_id) cited.add(socket.process_id);
  }
  const processes = nodes.map((node) => ({
    ...node,
    _role: node.id && node.id === chain.anchor?.id ? 'parent' : 'child',
    is_suspicious: cited.has(node.id) || node.is_suspicious === true,
  }));
  return (
    <section>
      <h4 style={{ margin: '0 0 0.5rem' }}>Cây tiến trình tại thời điểm sự cố · {nodes.length} tiến trình</h4>
      <p style={{ color: 'var(--text-secondary)', margin: '0 0 0.75rem' }}>
        {chain.network?.length
          ? 'Đã ghi nhận kết nối mạng gắn với tiến trình trong cây.'
          : 'Chưa có bằng chứng socket gắn với tiến trình trong cây.'}
      </p>
      <ProcessGraph flatNodes={processes} compact height={440} />
    </section>
  );
}
