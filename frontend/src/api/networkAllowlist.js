// src/api/networkAllowlist.js
import api from './api';

const BASE = '/allowlist/network';

export const getNetworkAllowlist = async () => {
  const data = await api.get(`${BASE}/`);
  return Array.isArray(data) ? data : [];
};

export const createNetworkAllowlistEntry = (payload) => api.post(`${BASE}/`, payload);

export const updateNetworkAllowlistEntry = (entryId, payload) => api.patch(`${BASE}/${entryId}`, payload);

export const deleteNetworkAllowlistEntry = (entryId) => api.delete(`${BASE}/${entryId}`);

export const getNetworkAllowlistHits = async (entryId) => {
  const data = await api.get(`${BASE}/${entryId}/hits`);
  return Array.isArray(data) ? data : [];
};

export const listAllowlistEligibleRules = async () => {
  const data = await api.get(`${BASE}/rules`);
  return Array.isArray(data) ? data : [];
};

export const testNetworkAllowlistMatch = (payload) => api.post(`${BASE}/test`, payload);
