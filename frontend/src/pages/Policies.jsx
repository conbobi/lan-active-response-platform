import React, { useState, useEffect, useMemo, useCallback } from 'react';
import { useLocation } from 'react-router-dom';
import toast from 'react-hot-toast';
import usePolicies from '../hooks/usePolicies';
import useDashboardSocket from '../hooks/useDashboardSocket';
import { listGroups } from '../api/groups';
import PolicyTable from '../components/policies/PolicyTable';
import PolicyFormModal from '../components/policies/PolicyFormModal';
import PolicyDryRunPanel from '../components/policies/PolicyDryRunPanel';
import Button from '../components/ui/Button';
import SearchBar from '../components/ui/SearchBar';
import FilterTabs from '../components/ui/FilterTabs';
import KpiCard from '../components/ui/KpiCard';
import ErrorState from '../components/ui/ErrorState';
import {
  FiShield,
  FiPlus,
  FiCheckCircle,
  FiActivity,
  FiLock,
  FiRefreshCw,
  FiAlertCircle,
} from 'react-icons/fi';

const TABS = [
  { value: 'all', label: 'Tất cả chính sách' },
  { value: 'active', label: 'Đang bật' },
  { value: 'inactive', label: 'Đang tắt' },
  { value: 'agent', label: 'Theo máy trạm' },
  { value: 'group', label: 'Theo nhóm' },
];

export default function Policies() {
  const {
    policies,
    loading,
    error,
    fetchPolicies,
    createPolicy,
    updatePolicy,
    deletePolicy,
    toggleActive,
  } = usePolicies();

  const location = useLocation();
  const [groups, setGroups] = useState([]);
  const [searchTerm, setSearchTerm] = useState('');
  const [activeTab, setActiveTab] = useState('all');

  // Modals
  const [formModalOpen, setFormModalOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState(null);
  const [testingPolicy, setTestingPolicy] = useState(null);
  const [dryRunModalOpen, setDryRunModalOpen] = useState(false);

  // Task 7: Pre-open create modal when synced from AI Rule Harvest
  useEffect(() => {
    if (location.state?.fromRule) {
      const fr = location.state.fromRule;
      setEditingPolicy({
        name: fr.name || '',
        description: fr.description || '',
        min_score: fr.min_score ?? 70,
        max_score: fr.max_score ?? 100,
        action_type: fr.action_type || 'block_ip',
        scope: 'agent',
        priority: 100,
        is_active: false,
        action_params: { response_mode: 'semi', source_rule_id: fr.rule_id || undefined },
      });
      setFormModalOpen(true);
    }
  }, [location.state]);

  // Fetch groups to map target_group_id to group name
  useEffect(() => {
    listGroups()
      .then((data) => setGroups(Array.isArray(data) ? data : []))
      .catch((err) => console.error('Failed to load groups in Policies page', err));
  }, []);

  const groupsMap = useMemo(() => {
    const map = {};
    groups.forEach((g) => {
      map[g.id] = g.name;
    });
    return map;
  }, [groups]);

  // Filter and Search
  const filteredPolicies = useMemo(() => {
    return policies.filter((p) => {
      const matchSearch =
        p.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
        (p.description && p.description.toLowerCase().includes(searchTerm.toLowerCase())) ||
        p.action_type.toLowerCase().includes(searchTerm.toLowerCase()) ||
        (p.target_group_name && p.target_group_name.toLowerCase().includes(searchTerm.toLowerCase()));

      let matchTab = true;
      if (activeTab === 'active') {
        matchTab = p.is_active === true;
      } else if (activeTab === 'inactive') {
        matchTab = p.is_active === false;
      } else if (activeTab === 'agent') {
        matchTab = p.scope === 'agent';
      } else if (activeTab === 'group') {
        matchTab = p.scope === 'group';
      }

      return matchSearch && matchTab;
    });
  }, [policies, searchTerm, activeTab]);

  // Live refresh when a policy triggers or access control block updates
  const handleWsMessage = useCallback(
    (msg) => {
      if (msg?.type === 'POLICY_TRIGGERED' || msg?.type === 'ACCESS_CONTROL_UPDATED') {
        fetchPolicies();
      }
    },
    [fetchPolicies]
  );
  useDashboardSocket(handleWsMessage);

  // KPI Calculations
  const totalPolicies = policies.length;
  const activePolicies = policies.filter((p) => p.is_active).length;
  const groupScopePolicies = policies.filter((p) => p.scope === 'group').length;
  const agentScopePolicies = policies.filter((p) => p.scope === 'agent').length;
  const totalTriggered = policies.reduce((sum, p) => sum + Number(p.triggered_count || 0), 0);
  const totalSuccess = policies.reduce((sum, p) => sum + Number(p.success_count || 0), 0);
  const totalPending = policies.reduce((sum, p) => sum + Number(p.pending_count || 0), 0);
  const totalFailed = policies.reduce((sum, p) => sum + Number(p.failed_count || 0), 0);

  const handleOpenCreate = () => {
    setEditingPolicy(null);
    setFormModalOpen(true);
  };

  const handleOpenEdit = (p) => {
    setEditingPolicy(p);
    setFormModalOpen(true);
  };

  const handleOpenTest = (p) => {
    setTestingPolicy(p);
    setDryRunModalOpen(true);
  };

  const handleSavePolicy = async (payload, editId) => {
    try {
      if (editId) {
        await updatePolicy(editId, payload);
        toast.success(`Đã cập nhật chính sách ${payload.name || ''}`);
      } else {
        await createPolicy(payload);
        toast.success(`Đã tạo chính sách ${payload.name || ''}`);
      }
    } catch (err) {
      toast.error(`Lỗi lưu chính sách: ${err.response?.data?.detail || err.message}`);
      throw err;
    }
  };

  const handleDelete = async (p) => {
    if (!confirm(`Bạn có chắc muốn xóa chính sách phản ứng "${p.name}"? Hành động này không thể hoàn tác.`)) {
      return;
    }
    try {
      await deletePolicy(p.id);
      toast.success(`Đã xóa chính sách ${p.name}`);
    } catch (err) {
      toast.error(err.response?.data?.detail || err.message || 'Không thể xóa chính sách');
    }
  };

  const handleToggle = async (id, isCurrentActive) => {
    try {
      const updated = await toggleActive(id, isCurrentActive);
      toast.success(`${updated?.is_active ? 'Kích hoạt' : 'Tắt'} chính sách thành công`);
    } catch (err) {
      toast.error(err.response?.data?.detail || err.message || 'Không thể đổi trạng thái chính sách');
    }
  };

  // Task 8: Per-policy mode switcher (monitor | semi | auto) persisted via PUT /policies/{id}
  const handleChangeMode = async (policy, nextMode) => {
    try {
      const nextParams = { ...(policy.action_params || {}), response_mode: nextMode };
      const shouldEnable = nextMode !== 'monitor';
      await updatePolicy(policy.id, {
        action_params: nextParams,
        is_active: shouldEnable,
      });
      const label = nextMode === 'monitor' ? 'Monitor' : nextMode === 'semi' ? 'Semi-Auto' : 'Full-Auto';
      toast.success(`Đã chuyển "${policy.name}" sang chế độ ${label}`);
    } catch (err) {
      toast.error(err.response?.data?.detail || err.message || 'Không thể cập nhật chế độ chính sách');
    }
  };

  if (error && policies.length === 0) {
    return (
      <ErrorState
        title="Không thể tải chính sách"
        message={`${error}. Vui lòng kiểm tra backend tại http://localhost:8005`}
        onRetry={fetchPolicies}
      />
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', paddingBottom: '2.5rem' }}>
      {/* Page Header */}
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h1 className="page-title" style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <FiShield className="text-primary" /> Chính sách phản ứng (Response Policies)
          </h1>
          <p className="page-subtitle">
            Kiểm soát phản ứng theo dải điểm rủi ro với 3 mức an toàn: Monitor (chỉ cảnh báo) · Semi-Auto (chờ duyệt) · Full-Auto (tự động).
          </p>
        </div>

        <div style={{ display: 'flex', gap: '0.6rem' }}>
          <Button
            variant="outline"
            size="sm"
            onClick={fetchPolicies}
            disabled={loading}
            iconLeft={<FiRefreshCw size={13} className={loading ? 'animate-spin' : ''} />}
          >
            Làm mới
          </Button>

          <Button
            variant="primary"
            size="sm"
            onClick={handleOpenCreate}
            iconLeft={<FiPlus size={14} />}
          >
            Tạo chính sách mới
          </Button>
        </div>
      </div>

      {/* KPI Cards Row (4 Cards) */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem' }}>
        <KpiCard
          title="Tổng Policy"
          value={totalPolicies}
          subtitle={`${agentScopePolicies} agent · ${groupScopePolicies} group`}
          icon={<FiShield />}
          color="primary"
        />
        <KpiCard
          title="Đang bật"
          value={activePolicies}
          subtitle={`${Math.round((activePolicies / (totalPolicies || 1)) * 100)}% đang kích hoạt`}
          icon={<FiCheckCircle />}
          color="success"
        />
        <KpiCard
          title="Tổng lần kích hoạt"
          value={totalTriggered}
          subtitle={totalPending > 0 ? `${totalPending} đang chờ duyệt/thực thi` : 'Từ policy engine & tự động chặn'}
          icon={<FiActivity />}
          color="warning"
        />
        <KpiCard
          title="Chặn thành công"
          value={totalSuccess}
          subtitle={totalFailed > 0 ? `${totalFailed} lần thất bại` : 'Đã xác minh trên Agent'}
          icon={<FiLock />}
          color="info"
        />
      </div>

      {/* Filter Tabs & Search Bar */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <FilterTabs
          tabs={TABS.map((t) => {
            let count = totalPolicies;
            if (t.value === 'active') count = activePolicies;
            if (t.value === 'inactive') count = totalPolicies - activePolicies;
            if (t.value === 'agent') count = agentScopePolicies;
            if (t.value === 'group') count = groupScopePolicies;
            return { ...t, count };
          })}
          active={activeTab}
          onChange={setActiveTab}
        />

        <div style={{ width: '300px' }}>
          <SearchBar
            value={searchTerm}
            onChange={setSearchTerm}
            placeholder="Search policy name, action, group..."
          />
        </div>
      </div>

      {/* Error Banner */}
      {error && (
        <div
          style={{
            padding: '0.75rem 1rem',
            borderRadius: 'var(--radius-sm)',
            background: 'rgba(239, 68, 68, 0.1)',
            border: '1px solid var(--error)',
            color: 'var(--error)',
            fontSize: '0.85rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
          }}
        >
          <FiAlertCircle size={16} />
          <span>{error}</span>
        </div>
      )}

      {/* Policies Table */}
      <PolicyTable
        policies={filteredPolicies}
        loading={loading}
        groupsMap={groupsMap}
        onEdit={handleOpenEdit}
        onDelete={handleDelete}
        onToggleActive={handleToggle}
        onChangeMode={handleChangeMode}
        onTest={handleOpenTest}
      />

      {/* Modal 1: Create / Edit Policy */}
      <PolicyFormModal
        isOpen={formModalOpen}
        onClose={() => setFormModalOpen(false)}
        onSaved={handleSavePolicy}
        editPolicy={editingPolicy}
        existingPolicies={policies}
      />

      {/* Modal 2: Dry Run Test Simulation */}
      <PolicyDryRunPanel
        isOpen={dryRunModalOpen}
        initialPolicy={testingPolicy}
        onClose={() => setDryRunModalOpen(false)}
        onApplied={() => fetchPolicies()}
      />
    </div>
  );
}
