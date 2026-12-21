import api from './api';

// Hàm map trạng thái từ backend (ACTIVE, DEAD, ISOLATED, QUARANTINE) về frontend ('online', 'offline', 'isolated')
const mapStatus = (status, isIsolated = false) => {
  if (isIsolated) return 'isolated';
  const s = String(status || '').toLowerCase();
  if (s === 'active' || s === 'online') return 'online';
  if (s === 'isolated' || s === 'quarantine') return 'isolated';
  if (s === 'dead' || s === 'offline' || s === 'inactive') return 'offline';
  return 'offline';
};

export const getAgents = async () => {
  const response = await api.get('/agents/');
  // Backend trả về list các agent, map sang định dạng frontend cần
  const list = Array.isArray(response) ? response : [];
  return list.map(mapAgent);
};

export const mapAgent = (agent) => {
  const health = agent.health || mapStatus(agent.status, false);
  return {
    id: agent.id,
    hostname: agent.hostname || agent.id,
    ip: agent.ip_address || agent.ip,
    health,
    status: health === 'online' ? mapStatus(agent.status, agent.is_isolated) : health,
    cpu: agent.cpu || 0,
    ram: agent.ram || 0,
    disk: agent.disk || 0,
    isProbe: agent.is_probe,
    is_isolated: agent.is_isolated,
    last_seen: agent.last_seen,
    decommissioned_at: agent.decommissioned_at,
    criticality_override: agent.criticality_override ?? null,
    effective_criticality: agent.effective_criticality || 'normal',
    criticality_source: agent.criticality_source || 'default',
  };
};

export const isolateAgent = async (agentId, confirmed = false, reason = undefined) => {
  return await api.post(`/agents/${agentId}/isolate`, reason ? { confirmed, reason } : { confirmed });
};

/**
 * Đặt hoặc xóa (null) mức quan trọng ghi đè riêng cho một máy. Chỉ Admin được phép gọi.
 */
export const updateAgentCriticality = async (agentId, override) => {
  return await api.patch(`/agents/${agentId}/criticality`, { override });
};

export const getAgentHistory = async (agentId) => {
  try {
    const data = await api.get(`/agents/${agentId}/history`);
    return data; // backend trả về mảng {id, agent_id, cpu, ram, disk, timestamp}
  } catch (err) {
    console.error('Failed to fetch agent history', err);
    return [];
  }
};
export const unisolateAgent = async (agentId) => {
  return await api.post(`/agents/${agentId}/unisolate`);
};

export const deleteAgent = async (agentId) => {
  return await api.delete(`/agents/${agentId}`);
};

export const cleanupOfflineAgents = async () => {
  return await api.post('/agents/cleanup-offline');
};
