// src/hooks/useNetworkAllowlist.js
import { useState, useEffect, useCallback } from 'react';
import {
  getNetworkAllowlist,
  createNetworkAllowlistEntry,
  updateNetworkAllowlistEntry,
  deleteNetworkAllowlistEntry,
  listAllowlistEligibleRules,
} from '../api/networkAllowlist';

export default function useNetworkAllowlist() {
  const [entries, setEntries] = useState([]);
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const [entryList, ruleList] = await Promise.all([
        getNetworkAllowlist(),
        listAllowlistEligibleRules(),
      ]);
      setEntries(entryList);
      setRules(ruleList);
      setError(null);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  // Create/update/delete propagate errors (403, 422...) to the caller instead of swallowing
  // them, since a denied admin-only action must surface to the user, not fail silently.
  const createEntry = async (payload) => {
    const created = await createNetworkAllowlistEntry(payload);
    await refresh();
    return created;
  };

  const updateEntry = async (entryId, payload) => {
    const updated = await updateNetworkAllowlistEntry(entryId, payload);
    await refresh();
    return updated;
  };

  const removeEntry = async (entryId) => {
    await deleteNetworkAllowlistEntry(entryId);
    await refresh();
  };

  return { entries, rules, loading, error, refresh, createEntry, updateEntry, removeEntry };
}
