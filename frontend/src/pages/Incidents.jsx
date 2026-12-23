import React, { useState, useMemo, useEffect } from 'react';
import { useSearchParams, useParams, useNavigate } from 'react-router-dom';
import toast from 'react-hot-toast';
import useIncidents from '../hooks/useIncidents';
import { getIncident, bulkResolveIncidents, bulkDeleteIncidents, deleteIncident } from '../api/incidents';
import { useAgents } from '../hooks/useAgents';
import { useEvents } from '../hooks/useEvents';
import IncidentDetailModal from '../components/incidents/IncidentDetailModal';
import Button from '../components/ui/Button';
import Badge from '../components/ui/Badge';
import Modal from '../components/ui/Modal';
import ConfirmDeleteModal from '../components/ui/ConfirmDeleteModal';
import FilterTabs from '../components/ui/FilterTabs';
import Dropdown from '../components/ui/Dropdown';
import ErrorState from '../components/ui/ErrorState';
import EmptyState from '../components/ui/EmptyState';
import InfoTooltip from '../components/ui/InfoTooltip';
import { SkeletonTable } from '../components/ui/Skeleton';
import { TOOLTIPS } from '../constants/tooltips';
import { CriticalityBadge } from '../components/common/Criticality';
import {
  FiAlertTriangle,
  FiCheckCircle,
  FiShield,
  FiClock,
  FiUser,
  FiSearch,
  FiFilter,
  FiEye,
  FiUserPlus,
  FiLayers,
  FiRotateCw,
  FiLock,
  FiUnlock,
  FiSlash,
  FiFileText,
  FiActivity,
  FiBarChart2,
  FiPieChart,
  FiXCircle,
  FiCornerDownRight,
  FiSend,
  FiGlobe,
  FiTrendingUp,
  FiTrash2,
  FiCalendar,
  FiCheckSquare,
  FiSquare,
  FiCheck
} from 'react-icons/fi';

import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Legend,
  Filler,
} from 'chart.js';
import { Line } from 'react-chartjs-2';
import { useTheme } from '../hooks/useTheme';
import { buildChartTooltipOptions, getChartThemeTokens } from '../utils/chartTheme';

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Legend,
  Filler
);

function formatTime(timestamp) {
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? 'N/A' : date.toLocaleString();
}

export default function Incidents() {
  const [searchParams] = useSearchParams();
  const {
    incidents,
    loading,
    error,
    actionLoading,
    refreshIncidents,
    handleAssign,
    handleUpdateStatus,
    handleAddNote,
    handleExecuteAction,
  } = useIncidents(searchParams.get('finding'));

  const navigate = useNavigate();
  const { events, loading: eventsLoading } = useEvents();
  const { agents, handleIsolate } = useAgents();

  // Filter States
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState(searchParams.get('status') === 'open' ? 'open' : 'all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [agentFilter, setAgentFilter] = useState('all');
  const [timeFilter, setTimeFilter] = useState('all');
  const [customDate, setCustomDate] = useState('');
  const [criticalityFilter, setCriticalityFilter] = useState('all');
  const [sortByCriticality, setSortByCriticality] = useState(false);
  const [showAdvancedFilters, setShowAdvancedFilters] = useState(false);
  const activeAdvancedCount =
    (agentFilter !== 'all' ? 1 : 0) +
    (criticalityFilter !== 'all' ? 1 : 0) +
    (timeFilter !== 'all' ? 1 : 0) +
    (sortByCriticality ? 1 : 0);
  const [selectedIds, setSelectedIds] = useState([]);
  const [isBulkActing, setIsBulkActing] = useState(false);
  const [deleteModal, setDeleteModal] = useState({
    isOpen: false,
    ids: [],
    title: '',
    message: '',
    itemDescription: '',
    count: 0,
  });
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 8;

  // Alerts queue states
  const [activeQueue, setActiveQueue] = useState(searchParams.get('tab') === 'alerts' ? 'alerts' : 'incidents');
  const [showChart, setShowChart] = useState(false);
  const { resolvedTheme } = useTheme();
  const chartTokens = useMemo(() => getChartThemeTokens(), [resolvedTheme]);
  const [alertSearch, setAlertSearch] = useState('');
  const [alertSeverity, setAlertSeverity] = useState('all');
  const [alertPage, setAlertPage] = useState(1);
  const [selectedAlert, setSelectedAlert] = useState(null);

  // Modals
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [assignModalInc, setAssignModalInc] = useState(null);
  const [assigneeInput, setAssigneeInput] = useState('');

  const { id: paramId } = useParams();
  const targetId = paramId || searchParams.get('id');

  useEffect(() => {
    if (!targetId) return;
    if (incidents.length > 0) {
      const found = incidents.find((i) => String(i.id) === String(targetId));
      if (found) {
        setSelectedIncident(found);
        return;
      }
    }
    // Fallback: fetch directly from API by ID
    getIncident(targetId)
      .then((inc) => {
        if (inc) setSelectedIncident(inc);
      })
      .catch((err) => console.warn('Could not load target incident by ID:', err));
  }, [targetId, incidents]);

  // Filtered raw telemetry events for Alerts tab
  const filteredEvents = useMemo(() => {
    return (events || []).filter((e) => {
      const matchSev = alertSeverity === 'all' || (e.severity && e.severity.toLowerCase() === alertSeverity.toLowerCase());
      const s = alertSearch.toLowerCase();
      const matchSearch =
        !s ||
        (e.type && e.type.toLowerCase().includes(s)) ||
        (e.agentId && e.agentId.toLowerCase().includes(s)) ||
        (e.sourceIp && e.sourceIp.includes(s)) ||
        (e.description && e.description.toLowerCase().includes(s));
      return matchSev && matchSearch;
    });
  }, [events, alertSeverity, alertSearch]);



  // KPI Calculations
  const kpis = useMemo(() => {
    const total = incidents.length;
    const openCount = incidents.filter((i) => i.status === 'open' || i.status === 'investigating').length;
    const containedCount = incidents.filter((i) => i.status === 'contained').length;
    const resolvedCount = incidents.filter((i) => i.status === 'resolved').length;
    const falsePositiveCount = incidents.filter((i) => i.disposition === 'false_positive' || i.status === 'false_positive').length;
    const closedCount = incidents.filter((i) => i.status === 'closed').length;

    return { total, openCount, containedCount, resolvedCount, falsePositiveCount, closedCount };
  }, [incidents]);

  // LineChart Data & Aggregation
  const chartData = useMemo(() => {
    const dates = [];
    const dateMap = {};

    // Generate last 7 days window
    for (let i = 6; i >= 0; i--) {
      const d = new Date(Date.now() - i * 86400000);
      const dateStr = d.toISOString().split('T')[0];
      dates.push(dateStr);
      dateMap[dateStr] = {
        open: 0,
        contained: 0,
        resolved: 0,
        false_positive: 0,
        closed: 0,
      };
    }

    incidents.forEach((inc) => {
      if (!inc.createdAt) return;
      const dStr = new Date(inc.createdAt).toISOString().split('T')[0];
      if (!dateMap[dStr]) {
        dateMap[dStr] = { open: 0, contained: 0, resolved: 0, false_positive: 0, closed: 0 };
        if (!dates.includes(dStr)) dates.push(dStr);
      }
      let st = inc.status;
      if (st === 'investigating') st = 'open';
      if (dateMap[dStr] && dateMap[dStr][st] !== undefined) {
        dateMap[dStr][st] += 1;
      }
    });

    dates.sort();

    const labels = dates.map((d) => {
      const parts = d.split('-');
      return `${parts[1]}/${parts[2]}`;
    });

    const colorConfig = {
      open: { label: 'Open / Active', color: '#ef4444', bg: 'rgba(239, 68, 68, 0.15)' },
      contained: { label: 'Contained', color: '#f97316', bg: 'rgba(249, 115, 22, 0.15)' },
      resolved: { label: 'Resolved', color: '#22c55e', bg: 'rgba(34, 197, 94, 0.15)' },
      false_positive: { label: 'False Positive', color: '#a855f7', bg: 'rgba(168, 85, 247, 0.15)' },
      closed: { label: 'Closed', color: '#a8b3bf', bg: 'rgba(168, 179, 191, 0.15)' },
    };

    const datasets = [];

    if (statusFilter === 'all') {
      Object.keys(colorConfig).forEach((key) => {
        datasets.push({
          label: colorConfig[key].label,
          data: dates.map((d) => dateMap[d][key] || 0),
          borderColor: colorConfig[key].color,
          backgroundColor: colorConfig[key].bg,
          borderWidth: 2,
          pointRadius: 4,
          pointHoverRadius: 6,
          tension: 0.3,
          fill: true,
        });
      });
    } else {
      const key = statusFilter === 'investigating' ? 'open' : statusFilter;
      const cfg = colorConfig[key] || { label: statusFilter, color: '#3b82f6', bg: 'rgba(59, 130, 246, 0.15)' };
      datasets.push({
        label: cfg.label,
        data: dates.map((d) => dateMap[d][key] || 0),
        borderColor: cfg.color,
        backgroundColor: cfg.bg,
        borderWidth: 2.5,
        pointRadius: 5,
        pointHoverRadius: 7,
        tension: 0.35,
        fill: true,
      });
    }

    return { labels, datasets };
  }, [incidents, statusFilter]);

  const chartOptions = useMemo(() => ({
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        position: 'top',
        labels: {
          color: chartTokens.textSecondary,
          font: { size: 12, weight: '500' },
          usePointStyle: true,
          padding: 15,
        },
      },
      tooltip: {
        mode: 'index',
        intersect: false,
        ...buildChartTooltipOptions(chartTokens),
      },
    },
    scales: {
      x: {
        grid: { color: chartTokens.grid },
        ticks: { color: chartTokens.textMuted },
      },
      y: {
        grid: { color: chartTokens.grid },
        ticks: { color: chartTokens.textMuted, precision: 0 },
        beginAtZero: true,
      },
    },
  }), [chartTokens]);

  // Filter Tab Definitions
  const statusTabs = [
    { id: 'all', label: `All (${incidents.length})` },
    { id: 'open', label: `Open / Active (${kpis.openCount})` },
    { id: 'contained', label: `Contained (${kpis.containedCount})` },
    { id: 'resolved', label: `Resolved (${kpis.resolvedCount})` },
    { id: 'false_positive', label: `False Positive (${kpis.falsePositiveCount})` },
    { id: 'closed', label: `Closed (${kpis.closedCount})` },
  ];

  // Agent Dropdown Options
  const agentOptions = useMemo(() => {
    const opts = [{ value: 'all', label: 'All Agents' }];
    agents.forEach((a) => {
      opts.push({ value: a.id, label: `${a.name || a.hostname} (${a.id})` });
    });
    return opts;
  }, [agents]);

  const severityOptions = [
    { value: 'all', label: 'All Severities' },
    { value: 'critical', label: 'Critical Severity' },
    { value: 'high', label: 'High Severity' },
    { value: 'medium', label: 'Medium Severity' },
    { value: 'low', label: 'Low Severity' },
  ];

  const criticalityOptions = [
    { value: 'all', label: 'Mọi mức quan trọng' },
    { value: 'critical', label: 'Rất quan trọng' },
    { value: 'high', label: 'Cao' },
    { value: 'normal', label: 'Bình thường' },
    { value: 'low', label: 'Thấp' },
  ];

  const timeOptions = [
    { value: 'all', label: 'Tất cả thời gian' },
    { value: 'today', label: 'Hôm nay' },
    { value: 'yesterday', label: 'Hôm qua' },
    { value: '7days', label: '7 ngày qua' },
    { value: '30days', label: '30 ngày qua' },
    { value: 'custom', label: 'Chọn ngày cụ thể' },
  ];

  // Filtering Logic
  const filteredIncidents = useMemo(() => {
    return incidents.filter((inc) => {
      // Search
      const search = searchTerm.toLowerCase();
      const matchSearch =
        !search ||
        (inc.id && inc.id.toLowerCase().includes(search)) ||
        (inc.title && inc.title.toLowerCase().includes(search)) ||
        (inc.agentId && inc.agentId.toLowerCase().includes(search)) ||
        (inc.description && inc.description.toLowerCase().includes(search));

      // Status
      let matchStatus = true;
      if (statusFilter === 'open') {
        matchStatus = ['open', 'investigating', 'contained'].includes(inc.incident_status || inc.status) && inc.disposition !== 'false_positive';
      } else if (statusFilter !== 'all') {
        matchStatus = statusFilter === 'false_positive' ? inc.disposition === 'false_positive' || inc.status === statusFilter : inc.status === statusFilter;
      }

      // Severity
      const matchSeverity = severityFilter === 'all' || inc.severity === severityFilter;

      // Agent
      const matchAgent = agentFilter === 'all' || inc.agentId === agentFilter;

      // Criticality (Feature A — mức quan trọng của máy)
      const matchCriticality = criticalityFilter === 'all' || (inc.criticality_level || 'normal') === criticalityFilter;

      // Time Range / Date Filter
      let matchTime = true;
      if (timeFilter !== 'all') {
        const createdDate = new Date(inc.createdAt);
        const createdMs = createdDate.getTime();
        const nowMs = Date.now();
        const createdDateStr = createdDate.toISOString().slice(0, 10);
        const todayDateStr = new Date().toISOString().slice(0, 10);

        if (timeFilter === 'today') {
          matchTime = createdDateStr === todayDateStr || nowMs - createdMs <= 86400000;
        } else if (timeFilter === 'yesterday') {
          const yesterdayStr = new Date(nowMs - 86400000).toISOString().slice(0, 10);
          matchTime = createdDateStr === yesterdayStr;
        } else if (timeFilter === '7days') {
          matchTime = nowMs - createdMs <= 7 * 86400000;
        } else if (timeFilter === '30days') {
          matchTime = nowMs - createdMs <= 30 * 86400000;
        } else if (timeFilter === 'custom' && customDate) {
          matchTime = createdDateStr === customDate;
        }
      }

      return matchSearch && matchStatus && matchSeverity && matchAgent && matchTime && matchCriticality;
    });
  }, [incidents, searchTerm, statusFilter, severityFilter, agentFilter, timeFilter, customDate, criticalityFilter]);

  const CRITICALITY_RANK = { critical: 3, high: 2, normal: 1, low: 0 };
  const sortedIncidents = useMemo(() => {
    if (!sortByCriticality) return filteredIncidents;
    return [...filteredIncidents].sort((a, b) => {
      const rankA = CRITICALITY_RANK[a.criticality_level || 'normal'] ?? 1;
      const rankB = CRITICALITY_RANK[b.criticality_level || 'normal'] ?? 1;
      return rankB - rankA;
    });
  }, [filteredIncidents, sortByCriticality]);

  // Pagination
  const totalPages = Math.ceil(sortedIncidents.length / itemsPerPage) || 1;
  const paginatedIncidents = useMemo(() => {
    const start = (currentPage - 1) * itemsPerPage;
    return sortedIncidents.slice(start, start + itemsPerPage);
  }, [sortedIncidents, currentPage]);

  // Multi-selection helpers
  const isAllPageSelected = paginatedIncidents.length > 0 && paginatedIncidents.every(i => selectedIds.includes(i.id));
  const isSomePageSelected = paginatedIncidents.some(i => selectedIds.includes(i.id)) && !isAllPageSelected;

  const toggleSelectPage = () => {
    if (isAllPageSelected) {
      const pageIds = new Set(paginatedIncidents.map(i => i.id));
      setSelectedIds(prev => prev.filter(id => !pageIds.has(id)));
    } else {
      const pageIds = paginatedIncidents.map(i => i.id);
      setSelectedIds(prev => Array.from(new Set([...prev, ...pageIds])));
    }
  };

  const toggleSelectId = (id, e) => {
    if (e) e.stopPropagation();
    setSelectedIds(prev =>
      prev.includes(id) ? prev.filter(item => item !== id) : [...prev, id]
    );
  };

  const selectAllFiltered = () => {
    setSelectedIds(filteredIncidents.map(i => i.id));
    toast.success(`Đã chọn tất cả ${filteredIncidents.length} sự cố đang lọc`);
  };

  const clearSelection = () => {
    setSelectedIds([]);
  };

  const handleBulkResolve = async () => {
    if (selectedIds.length === 0) return;
    setIsBulkActing(true);
    try {
      await bulkResolveIncidents(selectedIds);
      toast.success(`Đã đánh dấu giải quyết ${selectedIds.length} sự cố thành công!`);
      setSelectedIds([]);
      await refreshIncidents();
    } catch (err) {
      toast.error(`Giải quyết hàng loạt thất bại: ${err.message}`);
    } finally {
      setIsBulkActing(false);
    }
  };

  const promptBulkDelete = () => {
    if (selectedIds.length === 0) return;
    setDeleteModal({
      isOpen: true,
      ids: selectedIds,
      title: `Xác nhận xóa ${selectedIds.length} sự cố khỏi Database`,
      message: `Bạn đang yêu cầu xóa vĩnh viễn ${selectedIds.length} sự cố đã chọn khỏi cơ sở dữ liệu PostgreSQL. Hành động này không thể hoàn tác!`,
      itemDescription: `${selectedIds.length} sự cố đã chọn`,
      count: selectedIds.length,
    });
  };

  const promptDeleteSingle = (inc, e) => {
    if (e) e.stopPropagation();
    setDeleteModal({
      isOpen: true,
      ids: [inc.id],
      title: `Xác nhận xóa sự cố ${inc.id}`,
      message: `Bạn đang yêu cầu xóa vĩnh viễn sự cố "${inc.title}" (ID: ${inc.id}) khỏi cơ sở dữ liệu PostgreSQL. Dữ liệu sau khi xóa sẽ không thể phục hồi!`,
      itemDescription: `${inc.title} [${inc.id}]`,
      count: 1,
    });
  };

  const handleExecuteDelete = async () => {
    setIsBulkActing(true);
    try {
      await bulkDeleteIncidents(deleteModal.ids);
      toast.success(`Đã xóa ${deleteModal.ids.length} sự cố khỏi cơ sở dữ liệu!`);
      setSelectedIds(prev => prev.filter(id => !deleteModal.ids.includes(id)));
      setDeleteModal(prev => ({ ...prev, isOpen: false }));
      if (selectedIncident && deleteModal.ids.includes(selectedIncident.id)) {
        setSelectedIncident(null);
      }
      await refreshIncidents();
    } catch (err) {
      toast.error(`Xóa thất bại: ${err.message}`);
    } finally {
      setIsBulkActing(false);
    }
  };


  // Handlers
  const openAssignModal = (inc, e) => {
    if (e) e.stopPropagation();
    setAssignModalInc(inc);
    setAssigneeInput(inc.assignedTo !== 'Unassigned' ? inc.assignedTo : '');
  };

  const submitAssign = async (e) => {
    e.preventDefault();
    if (!assignModalInc || !assigneeInput.trim()) return;
    try {
      await handleAssign(assignModalInc.id, assigneeInput.trim());
      toast.success(`Đã phân công incident cho ${assigneeInput.trim()}`);
      setAssignModalInc(null);
    } catch (err) {
      toast.error(`Phân công thất bại: ${err.message}`);
    }
  };

  const onQuickStatusChange = async (incId, newStatus, e) => {
    if (e) e.stopPropagation();
    try {
      await handleUpdateStatus(incId, newStatus);
      toast.success(`Đã cập nhật trạng thái thành ${newStatus}`);
      if (selectedIncident && selectedIncident.id === incId) {
        setSelectedIncident((prev) => (prev ? { ...prev, status: newStatus } : null));
      }
    } catch (err) {
      toast.error(`Cập nhật trạng thái thất bại: ${err.message}`);
    }
  };

  const renderStatusBadge = (status) => {
    switch (status) {
      case 'open':
        return <InfoTooltip {...TOOLTIPS.StatusOpen}><Badge status="danger" label="Open" /></InfoTooltip>;
      case 'investigating':
        return <InfoTooltip {...TOOLTIPS.StatusInvestigating}><Badge status="warning" label="Investigating" /></InfoTooltip>;
      case 'contained':
        return <InfoTooltip {...TOOLTIPS.StatusContained}><Badge status="info" label="Contained" /></InfoTooltip>;
      case 'resolved':
        return <InfoTooltip {...TOOLTIPS.StatusResolved}><Badge status="success" label="Resolved" /></InfoTooltip>;
      case 'false_positive':
        return <InfoTooltip {...TOOLTIPS.StatusFalsePositive}><Badge status="neutral" label="False Positive" /></InfoTooltip>;
      case 'closed':
        return <InfoTooltip {...TOOLTIPS.StatusClosed}><Badge status="neutral" label="Closed" /></InfoTooltip>;
      default:
        return <Badge status="neutral" label={status} />;
    }
  };

  const renderSeverityBadge = (sev) => {
    const s = sev ? sev.toLowerCase() : 'medium';
    if (s === 'critical') return <Badge status="critical" label="CRITICAL" />;
    if (s === 'high') return <Badge status="danger" label="HIGH" />;
    if (s === 'medium') return <Badge status="warning" label="MEDIUM" />;
    return <Badge status="info" label="LOW" />;
  };

  if (error && incidents.length === 0) {
    return (
      <ErrorState
        title="Không thể tải danh sách sự cố"
        message={`${error}. Vui lòng kiểm tra kết nối với Manager backend tại http://localhost:8005`}
        onRetry={refreshIncidents}
      />
    );
  }

  return (
    <div>
      {/* Header */}
      <div className="page-header">
        <div>
          <h1 className="page-title">Quản lý Sự cố &amp; Phản ứng SOC</h1>
          <p className="page-subtitle">Theo dõi, ưu tiên theo điểm rủi ro, điều tra nguyên nhân và kích hoạt ứng phó trên máy trạm</p>
        </div>
        <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
          <Button variant="outline" iconLeft={<FiRotateCw size={15} />} onClick={refreshIncidents} disabled={loading}>
            Làm mới
          </Button>
        </div>
      </div>

      {/* Queue Switcher */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem', gap: '1rem', flexWrap: 'wrap' }}>
        <div style={{ display: 'inline-flex', padding: '0.25rem', background: 'var(--bg-secondary)', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', gap: '0.25rem' }}>
          <button
            type="button"
            onClick={() => setActiveQueue('incidents')}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.5rem',
              padding: '0.5rem 1rem',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.875rem',
              fontWeight: 600,
              border: 'none',
              cursor: 'pointer',
              background: activeQueue === 'incidents' ? 'var(--tab-primary-active-bg, var(--primary))' : 'transparent',
              color: activeQueue === 'incidents' ? '#fff' : 'var(--text-secondary)',
              transition: 'all 0.15s ease',
            }}
          >
            <FiShield size={15} />
            Sự cố bảo mật
            <span style={{
              padding: '0.1rem 0.45rem',
              borderRadius: '999px',
              fontSize: '0.75rem',
              background: activeQueue === 'incidents' ? 'rgba(255,255,255,0.2)' : 'var(--bg-tertiary)',
              color: activeQueue === 'incidents' ? '#fff' : 'var(--text-tertiary)',
            }}>
              {incidents.length}
            </span>
          </button>
          <button
            type="button"
            onClick={() => setActiveQueue('alerts')}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.5rem',
              padding: '0.5rem 1rem',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.875rem',
              fontWeight: 600,
              border: 'none',
              cursor: 'pointer',
              background: activeQueue === 'alerts' ? 'var(--tab-primary-active-bg, var(--primary))' : 'transparent',
              color: activeQueue === 'alerts' ? '#fff' : 'var(--text-secondary)',
              transition: 'all 0.15s ease',
            }}
          >
            <FiActivity size={15} />
            Cảnh báo telemetry thô
            <span style={{
              padding: '0.1rem 0.45rem',
              borderRadius: '999px',
              fontSize: '0.75rem',
              background: activeQueue === 'alerts' ? 'rgba(255,255,255,0.2)' : 'var(--bg-tertiary)',
              color: activeQueue === 'alerts' ? '#fff' : 'var(--text-tertiary)',
            }}>
              {events?.length || 0}
            </span>
          </button>
        </div>

        {activeQueue === 'incidents' && (
          <Button
            variant="ghost"
            size="sm"
            iconLeft={<FiTrendingUp size={14} />}
            onClick={() => setShowChart(!showChart)}
          >
            {showChart ? 'Ẩn biểu đồ xu hướng' : 'Xem biểu đồ 7 ngày'}
          </Button>
        )}
      </div>

      {activeQueue === 'incidents' ? (
        <>
          {/* KPI Cards — Horizontal Responsive 6-Card Grid */}
          <div
            className="stats-grid"
            style={{
              marginBottom: '1.5rem',
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
              gap: '0.85rem',
            }}
          >
            <div className="stat-card" style={{ borderLeft: '4px solid var(--sev-ai-solid, #6D28D9)' }}>
              <div className="stat-label">Total Incidents</div>
              <div className="stat-value">{kpis.total}</div>
            </div>
            <div className="stat-card" style={{ borderLeft: '4px solid var(--sev-critical-solid, #E11D48)' }}>
              <div className="stat-label" style={{ color: 'var(--sev-critical-fg)' }}>Active / Open</div>
              <div className="stat-value" style={{ color: 'var(--sev-critical-fg)' }}>{kpis.openCount}</div>
            </div>
            <div className="stat-card" style={{ borderLeft: '4px solid var(--sev-info-solid, #0284C7)' }}>
              <div className="stat-label" style={{ color: 'var(--sev-info-fg)' }}>Contained</div>
              <div className="stat-value" style={{ color: 'var(--sev-info-fg)' }}>{kpis.containedCount}</div>
            </div>
            <div className="stat-card" style={{ borderLeft: '4px solid var(--sev-success-solid, #047857)' }}>
              <div className="stat-label" style={{ color: 'var(--sev-success-fg)' }}>Resolved</div>
              <div className="stat-value" style={{ color: 'var(--sev-success-fg)' }}>{kpis.resolvedCount}</div>
            </div>
            <div className="stat-card" style={{ borderLeft: '4px solid var(--sev-high-solid, #EA580C)' }}>
              <div className="stat-label" style={{ color: 'var(--sev-high-fg)' }}>False Positive</div>
              <div className="stat-value" style={{ color: 'var(--sev-high-fg)' }}>{kpis.falsePositiveCount}</div>
            </div>
            <div className="stat-card" style={{ borderLeft: '4px solid var(--sev-neutral-solid, #5B648E)' }}>
              <div className="stat-label">Closed</div>
              <div className="stat-value">{kpis.closedCount}</div>
            </div>
          </div>

          {/* Incident Analytics Line Chart */}
          {showChart && (
            <div className="card" style={{ marginBottom: '1.5rem', padding: '1.25rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <FiTrendingUp size={18} color="var(--primary)" />
                  <h3 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                    Incident Timeline & Trends ({statusFilter.toUpperCase()})
                  </h3>
                </div>
                <span style={{ fontSize: '0.8rem', color: 'var(--text-tertiary)' }}>Updated in real-time</span>
              </div>
              <div style={{ height: 220, position: 'relative' }}>
                <Line data={chartData} options={chartOptions} />
              </div>
            </div>
          )}

      {/* Compact Primary Filter Bar + Collapsible Advanced Filters */}
      <div className="card" style={{ marginBottom: '1.15rem', padding: '0.9rem 1rem' }}>
        <div style={{ marginBottom: '0.75rem' }}>
          <FilterTabs tabs={statusTabs} activeTab={statusFilter} onChange={(tab) => { setStatusFilter(tab); setCurrentPage(1); }} />
        </div>

        <div style={{ display: 'flex', gap: '0.65rem', alignItems: 'center', flexWrap: 'wrap' }}>
          {/* Search Input */}
          <div style={{ position: 'relative', flex: '1 1 260px', minWidth: '220px' }}>
            <FiSearch style={{ position: 'absolute', left: '0.75rem', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-tertiary)' }} />
            <input
              type="text"
              placeholder="Tìm theo mã sự cố, tiêu đề, máy trạm…"
              value={searchTerm}
              onChange={(e) => { setSearchTerm(e.target.value); setCurrentPage(1); }}
              style={{
                width: '100%',
                paddingLeft: '2.35rem',
                paddingRight: '0.75rem',
                paddingTop: '0.52rem',
                paddingBottom: '0.52rem',
                background: 'var(--bg-input)',
                border: '1px solid var(--border-strong)',
                borderRadius: 'var(--radius-sm)',
                color: 'var(--text-primary)',
                fontSize: '0.85rem',
              }}
            />
          </div>

          {/* Severity Dropdown */}
          <div style={{ minWidth: '155px' }}>
            <Dropdown
              options={severityOptions}
              value={severityFilter}
              onChange={(val) => { setSeverityFilter(val); setCurrentPage(1); }}
            />
          </div>

          {/* Toggle Advanced Filters */}
          <button
            type="button"
            onClick={() => setShowAdvancedFilters((prev) => !prev)}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.45rem',
              fontSize: '0.8rem',
              fontWeight: 600,
              padding: '0.5rem 0.85rem',
              background: showAdvancedFilters || activeAdvancedCount > 0 ? 'var(--primary-light)' : 'var(--bg-subtle)',
              border: `1px solid ${showAdvancedFilters || activeAdvancedCount > 0 ? 'var(--primary)' : 'var(--border-strong)'}`,
              borderRadius: 'var(--radius-sm)',
              color: showAdvancedFilters || activeAdvancedCount > 0 ? 'var(--primary)' : 'var(--text-secondary)',
              cursor: 'pointer',
              whiteSpace: 'nowrap',
            }}
          >
            <FiFilter size={13} />
            Bộ lọc nâng cao
            {activeAdvancedCount > 0 && (
              <span
                style={{
                  background: 'var(--primary)',
                  color: '#fff',
                  fontSize: '0.68rem',
                  fontWeight: 800,
                  padding: '0 6px',
                  borderRadius: '999px',
                  lineHeight: 1.5,
                }}
              >
                {activeAdvancedCount}
              </span>
            )}
          </button>

          {filteredIncidents.length > 0 && (
            <button
              type="button"
              onClick={selectAllFiltered}
              style={{
                fontSize: '0.8rem',
                padding: '0.5rem 0.78rem',
                background: 'var(--bg-subtle)',
                border: '1px solid var(--border-strong)',
                borderRadius: 'var(--radius-sm)',
                color: 'var(--text-secondary)',
                cursor: 'pointer',
                fontWeight: 600,
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.35rem',
                whiteSpace: 'nowrap',
              }}
              title="Chọn tất cả các sự cố thỏa mãn bộ lọc hiện tại"
            >
              <FiCheckSquare size={13} /> Chọn tất cả ({filteredIncidents.length})
            </button>
          )}
        </div>

        {/* Collapsible Secondary Filters */}
        {showAdvancedFilters && (
          <div
            style={{
              marginTop: '0.75rem',
              paddingTop: '0.75rem',
              borderTop: '1px dashed var(--border-subtle)',
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
              gap: '0.65rem',
              alignItems: 'center',
            }}
          >
            <Dropdown
              options={agentOptions}
              value={agentFilter}
              onChange={(val) => { setAgentFilter(val); setCurrentPage(1); }}
            />
            <Dropdown
              options={criticalityOptions}
              value={criticalityFilter}
              onChange={(val) => { setCriticalityFilter(val); setCurrentPage(1); }}
            />
            <Dropdown
              options={timeOptions}
              value={timeFilter}
              onChange={(val) => { setTimeFilter(val); setCurrentPage(1); }}
            />
            {timeFilter === 'custom' && (
              <input
                type="date"
                value={customDate}
                onChange={(e) => { setCustomDate(e.target.value); setCurrentPage(1); }}
                style={{
                  padding: '0.45rem 0.65rem',
                  background: 'var(--bg-input)',
                  border: '1px solid var(--border-strong)',
                  borderRadius: 'var(--radius-sm)',
                  color: 'var(--text-primary)',
                  fontSize: '0.84rem',
                }}
              />
            )}
            <button
              type="button"
              onClick={() => setSortByCriticality((prev) => !prev)}
              style={{
                fontSize: '0.79rem',
                fontWeight: 600,
                padding: '0.5rem 0.75rem',
                background: sortByCriticality ? 'var(--primary-light)' : 'var(--bg-subtle)',
                border: `1px solid ${sortByCriticality ? 'var(--primary)' : 'var(--border-strong)'}`,
                borderRadius: 'var(--radius-sm)',
                color: sortByCriticality ? 'var(--primary)' : 'var(--text-secondary)',
                cursor: 'pointer',
                whiteSpace: 'nowrap',
              }}
            >
              {sortByCriticality ? '✓ Ưu tiên theo độ quan trọng' : 'Sắp xếp theo độ quan trọng'}
            </button>
          </div>
        )}
      </div>

      {/* Bulk Actions Bar */}
      {selectedIds.length > 0 && (
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '0.75rem 1.25rem',
          background: 'rgba(56, 189, 248, 0.08)',
          border: '1px solid rgba(56, 189, 248, 0.3)',
          borderRadius: '8px',
          marginBottom: '1rem',
          flexWrap: 'wrap',
          gap: '0.75rem',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.35rem',
              fontWeight: 700,
              fontSize: '0.85rem',
              color: 'var(--primary)',
            }}>
              <FiCheckSquare size={16} /> Đã chọn {selectedIds.length} sự cố
            </span>
            {selectedIds.length < filteredIncidents.length && (
              <button
                type="button"
                onClick={selectAllFiltered}
                style={{
                  fontSize: '0.78rem',
                  color: 'var(--text-secondary)',
                  background: 'none',
                  border: 'none',
                  textDecoration: 'underline',
                  cursor: 'pointer',
                }}
              >
                (Chọn toàn bộ {filteredIncidents.length} sự cố đang lọc)
              </button>
            )}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
            <Button
              variant="outline"
              size="sm"
              iconLeft={<FiCheck size={13} color="var(--success)" />}
              onClick={handleBulkResolve}
              disabled={isBulkActing}
            >
              Đã giải quyết ({selectedIds.length})
            </Button>
            <Button
              variant="danger"
              size="sm"
              iconLeft={<FiTrash2 size={13} />}
              onClick={promptBulkDelete}
              disabled={isBulkActing}
            >
              Xóa khỏi Database ({selectedIds.length})
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={clearSelection}
              disabled={isBulkActing}
            >
              Bỏ chọn
            </Button>
          </div>
        </div>
      )}

      {/* Incidents Table */}
      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: '40px', textAlign: 'center' }}>
                <input
                  type="checkbox"
                  checked={isAllPageSelected}
                  ref={el => { if (el) el.indeterminate = isSomePageSelected; }}
                  onChange={toggleSelectPage}
                  style={{ cursor: 'pointer', width: '16px', height: '16px' }}
                  title="Chọn tất cả sự cố trên trang này"
                />
              </th>
              <th>Điểm rủi ro</th>
              <th>Sự cố &amp; Ngữ cảnh</th>
              <th>Mức độ</th>
              <th>Độ quan trọng</th>
              <th>Trạng thái</th>
              <th>Phụ trách</th>
              <th>Mã sự cố</th>
              <th>Thời gian</th>
              <th style={{ textAlign: 'right' }}>Thao tác</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan="10" style={{ padding: '1rem' }}>
                  <SkeletonTable rows={5} />
                </td>
              </tr>
            ) : paginatedIncidents.length === 0 ? (
              <tr>
                <td colSpan="10" style={{ textAlign: 'center', padding: '1rem' }}>
                  <EmptyState
                    icon="📭"
                    title="Chưa có sự cố"
                    description="Hệ thống đang an toàn. Sự cố sẽ xuất hiện khi có mối đe dọa."
                  />
                </td>
              </tr>
            ) : (
              paginatedIncidents.map((inc) => (
                <tr
                  key={inc.id}
                  onClick={() => setSelectedIncident(inc)}
                  style={{ cursor: 'pointer', transition: 'background 0.2s', background: selectedIds.includes(inc.id) ? 'rgba(56, 189, 248, 0.05)' : undefined }}
                >
                  <td style={{ textAlign: 'center' }} onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      checked={selectedIds.includes(inc.id)}
                      onChange={(e) => toggleSelectId(inc.id, e)}
                      style={{ cursor: 'pointer', width: '16px', height: '16px' }}
                    />
                  </td>
                  <td>
                    <InfoTooltip {...TOOLTIPS.RiskScore}>
                      <span
                        className={`soc-score-pill ${
                          inc.riskScore >= 85
                            ? 'score-critical'
                            : inc.riskScore >= 70
                            ? 'score-high'
                            : inc.riskScore >= 50
                            ? 'score-medium'
                            : 'score-low'
                        }`}
                      >
                        {inc.riskScore}
                      </span>
                    </InfoTooltip>
                  </td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                      <span style={{ fontWeight: 700, color: 'var(--text-primary)', fontSize: '0.9rem' }}>
                        {inc.title}
                      </span>
                      {inc.detection_evidence?.behavior?.compromise_suspected === true && (
                        <span
                          title="Có đăng nhập thành công sau chuỗi thất bại từ cùng nguồn"
                          style={{ fontSize: '0.72rem', fontWeight: 800, color: 'var(--error, #ef4444)', background: 'rgba(239, 68, 68, 0.12)', border: '1px solid var(--error, #ef4444)', padding: '1px 6px', borderRadius: '4px' }}
                        >
                          🔓 Brute force thành công
                        </span>
                      )}
                      {(inc.title?.includes('MSBuild') || inc.id?.includes('1127')) && (
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '2px', fontSize: '0.72rem', background: 'rgba(59, 130, 246, 0.1)', padding: '1px 6px', borderRadius: '4px' }}>
                          🎯 <InfoTooltip {...TOOLTIPS["T1127.001"]}>T1127.001</InfoTooltip>
                        </span>
                      )}
                      {(inc.title?.toLowerCase().includes('c2') || inc.title?.toLowerCase().includes('beacon')) && (
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '2px', fontSize: '0.72rem', background: 'rgba(59, 130, 246, 0.1)', padding: '1px 6px', borderRadius: '4px' }}>
                          🎯 <InfoTooltip {...TOOLTIPS["T1071"]}>T1071</InfoTooltip>
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', display: 'flex', gap: '0.7rem', alignItems: 'center', marginTop: '0.2rem' }}>
                      <span>Máy trạm: <strong style={{ color: 'var(--text-secondary)' }}>{inc.agentId}</strong></span>
                      <span style={{ color: 'var(--error, #ef4444)' }}>
                        <InfoTooltip term="Detection Rules" definition="Có các rule phát hiện hành vi bất thường kích hoạt trên agent.">
                          ⚡ {inc.rules_count || inc.rules?.length || 3} rules
                        </InfoTooltip>
                      </span>
                    </div>
                  </td>
                  <td>{renderSeverityBadge(inc.severity)}</td>
                  <td><CriticalityBadge level={inc.criticality_level || 'normal'} /></td>
                  <td>{renderStatusBadge(inc.status)}</td>
                  <td style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                    {inc.assignedTo !== 'Unassigned' ? (
                      <span style={{ display: 'flex', alignItems: 'center', gap: '0.3rem', color: 'var(--primary)', fontWeight: 600 }}>
                        <FiUser size={13} /> {inc.assignedTo}
                      </span>
                    ) : (
                      <span style={{ color: 'var(--text-muted)', fontSize: '0.76rem' }}>Chưa giao</span>
                    )}
                  </td>
                  <td style={{ fontFamily: 'monospace', fontSize: '0.74rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                    {inc.id}
                  </td>
                  <td style={{ fontSize: '0.76rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                    {new Date(inc.createdAt).toLocaleString('vi-VN')}
                  </td>
                  <td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.4rem' }}>
                      <Button
                        variant="ghost"
                        size="sm"
                        iconLeft={<FiEye size={13} />}
                        onClick={() => setSelectedIncident(inc)}
                        title="View Details"
                      />
                      <Button
                        variant="outline"
                        size="sm"
                        iconLeft={<FiUserPlus size={13} />}
                        onClick={(e) => openAssignModal(inc, e)}
                        title="Assign Analyst"
                      >
                        Assign
                      </Button>
                      {inc.status !== 'contained' && inc.status !== 'resolved' && (
                        <Button
                          variant="danger"
                          size="sm"
                          iconLeft={<FiLock size={13} />}
                          onClick={(e) => onQuickStatusChange(inc.id, 'contained', e)}
                          title="Quick Contain"
                        >
                          Contain
                        </Button>
                      )}
                      {inc.status !== 'resolved' && (
                        <Button
                          variant="ghost"
                          size="sm"
                          iconLeft={<FiCheckCircle size={13} color="var(--success)" />}
                          onClick={(e) => onQuickStatusChange(inc.id, 'resolved', e)}
                          title="Quick Resolve"
                        >
                          Resolve
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="sm"
                        iconLeft={<FiTrash2 size={13} color="var(--error)" />}
                        onClick={(e) => promptDeleteSingle(inc, e)}
                        title="Xóa sự cố này khỏi Database"
                      />
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>

        {/* Pagination Footer */}
        {totalPages > 1 && (
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.75rem 1rem', borderTop: '1px solid var(--border)' }}>
            <span style={{ fontSize: '0.85rem', color: 'var(--text-tertiary)' }}>
              Showing {paginatedIncidents.length} of {filteredIncidents.length} incidents (Page {currentPage} of {totalPages})
            </span>
            <div style={{ display: 'flex', gap: '0.5rem' }}>
              <Button variant="ghost" size="sm" disabled={currentPage === 1} onClick={() => setCurrentPage((p) => Math.max(p - 1, 1))}>
                Previous
              </Button>
              <Button variant="ghost" size="sm" disabled={currentPage === totalPages} onClick={() => setCurrentPage((p) => Math.min(p + 1, totalPages))}>
                Next
              </Button>
            </div>
          </div>
        )}
      </div>
      </>
      ) : (
        /* Raw Telemetry Alerts Queue */
        <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
          <div style={{ padding: '1rem', borderBottom: '1px solid var(--border)', display: 'flex', gap: '1rem', alignItems: 'center', flexWrap: 'wrap' }}>
            <div style={{ position: 'relative', flex: 1, minWidth: '220px' }}>
              <FiSearch style={{ position: 'absolute', left: '0.75rem', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-tertiary)' }} />
              <input
                type="text"
                placeholder="Filter alerts by type, agent, IP, rule, description..."
                value={alertSearch}
                onChange={(e) => { setAlertSearch(e.target.value); setAlertPage(1); }}
                style={{
                  width: '100%',
                  paddingLeft: '2.4rem',
                  paddingRight: '0.75rem',
                  paddingTop: '0.55rem',
                  paddingBottom: '0.55rem',
                  background: 'var(--bg-secondary)',
                  border: '1px solid var(--border)',
                  borderRadius: 'var(--radius-sm)',
                  color: 'var(--text-primary)',
                  fontSize: '0.875rem',
                }}
              />
            </div>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
              <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>Severity:</span>
              {['all', 'critical', 'high', 'medium', 'low'].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => { setAlertSeverity(sev); setAlertPage(1); }}
                  style={{
                    padding: '0.35rem 0.65rem',
                    borderRadius: 'var(--radius-sm)',
                    fontSize: '0.78rem',
                    fontWeight: 600,
                    textTransform: 'uppercase',
                    cursor: 'pointer',
                    border: '1px solid ' + (alertSeverity === sev ? 'var(--primary)' : 'var(--border)'),
                    background: alertSeverity === sev ? 'var(--primary)' : 'var(--bg-secondary)',
                    color: alertSeverity === sev ? '#fff' : 'var(--text-secondary)',
                  }}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>

          <table className="data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Severity</th>
                <th>Alert / Rule Name</th>
                <th>Agent</th>
                <th>Process / Target IP</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {eventsLoading ? (
                <tr>
                  <td colSpan="6" style={{ padding: '1rem' }}>
                    <SkeletonTable rows={6} />
                  </td>
                </tr>
              ) : filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan="6" style={{ textAlign: 'center', padding: '2rem' }}>
                    <EmptyState
                      icon="🔔"
                      title="Không có telemetry alerts"
                      description="Chưa có alert thô nào được ghi nhận phù hợp với bộ lọc hiện tại."
                    />
                  </td>
                </tr>
              ) : (
                filteredEvents.slice((alertPage - 1) * 10, alertPage * 10).map((ev, idx) => (
                  <tr key={ev.id || idx} style={{ cursor: 'pointer' }} onClick={() => setSelectedAlert(ev)}>
                    <td style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      {ev.timestamp ? formatTime(ev.timestamp) : 'Just now'}
                    </td>
                    <td>
                      <Badge variant={getSeverityVariant(ev.severity)}>
                        {(ev.severity || 'INFO').toUpperCase()}
                      </Badge>
                    </td>
                    <td>
                      <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                        {ev.type || ev.rule_name || ev.title || 'Security Event'}
                      </div>
                      {ev.description && (
                        <div style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)', maxWidth: '400px', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                          {ev.description}
                        </div>
                      )}
                    </td>
                    <td>
                      <span style={{ fontFamily: 'monospace', fontWeight: 600, color: 'var(--text-primary)' }}>
                        {ev.agentId || ev.agent_id || ev.hostname || 'Unknown'}
                      </span>
                    </td>
                    <td>
                      <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                        {ev.process_name || ev.processName || (ev.pid ? `PID: ${ev.pid}` : '') || ev.sourceIp || ev.destinationIp || '—'}
                      </div>
                    </td>
                    <td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.4rem' }}>
                        <Button
                          variant="ghost"
                          size="sm"
                          iconLeft={<FiEye size={13} />}
                          onClick={() => setSelectedAlert(ev)}
                          title="View Alert Details"
                        >
                          Details
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => {
                            const targetAgent = ev.agentId || ev.agent_id || ev.hostname || '';
                            const targetPid = ev.pid || ev.process_id || '';
                            navigate(`/investigate?tab=process${targetAgent ? `&agent=${encodeURIComponent(targetAgent)}` : ''}${targetPid ? `&pid=${targetPid}` : ''}`);
                          }}
                          title="Investigate Process in Tree"
                        >
                          🌳 Tree
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          iconLeft={<FiShield size={13} color="var(--error)" />}
                          onClick={async () => {
                            const agentId = ev.agentId || ev.agent_id;
                            if (!agentId) {
                              toast.error('No agent ID associated with this alert');
                              return;
                            }
                            if (window.confirm(`Isolate endpoint ${agentId} immediately?`)) {
                              await handleIsolate(agentId);
                            }
                          }}
                          title="Quick Isolate Host"
                        >
                          Isolate
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>

          {filteredEvents.length > 10 && (
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.75rem 1rem', borderTop: '1px solid var(--border)' }}>
              <span style={{ fontSize: '0.85rem', color: 'var(--text-tertiary)' }}>
                Showing {Math.min(filteredEvents.length, 10)} of {filteredEvents.length} telemetry alerts
              </span>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <Button variant="ghost" size="sm" disabled={alertPage === 1} onClick={() => setAlertPage((p) => Math.max(p - 1, 1))}>
                  Previous
                </Button>
                <Button variant="ghost" size="sm" disabled={alertPage * 10 >= filteredEvents.length} onClick={() => setAlertPage((p) => p + 1)}>
                  Next
                </Button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Raw Telemetry Alert Detail Modal */}
      <Modal
        isOpen={!!selectedAlert}
        onClose={() => setSelectedAlert(null)}
        title={selectedAlert ? `Alert: ${selectedAlert.type || selectedAlert.rule_name || 'Telemetry Event'}` : 'Alert Details'}
      >
        {selectedAlert && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
              <Badge variant={getSeverityVariant(selectedAlert.severity)}>
                {(selectedAlert.severity || 'INFO').toUpperCase()}
              </Badge>
              <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                {selectedAlert.timestamp ? formatTime(selectedAlert.timestamp) : 'N/A'}
              </span>
            </div>

            <div style={{ padding: '0.85rem', background: 'var(--bg-secondary)', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
              <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.25rem' }}>Agent / Endpoint</div>
              <div style={{ fontFamily: 'monospace', fontWeight: 600, color: 'var(--text-primary)' }}>
                {selectedAlert.agentId || selectedAlert.agent_id || selectedAlert.hostname || 'Unknown Host'}
              </div>
            </div>

            {selectedAlert.description && (
              <div>
                <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.25rem' }}>Description</div>
                <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--text-primary)', lineHeight: 1.5 }}>
                  {selectedAlert.description}
                </p>
              </div>
            )}

            <div>
              <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.25rem' }}>Raw Event Payload</div>
              <pre style={{
                background: 'var(--bg-primary)',
                padding: '0.75rem',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border)',
                fontSize: '0.8rem',
                color: 'var(--text-secondary)',
                overflowX: 'auto',
                maxHeight: '220px',
              }}>
                {JSON.stringify(selectedAlert, null, 2)}
              </pre>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '0.5rem', paddingTop: '0.75rem', borderTop: '1px solid var(--border)' }}>
              <Button
                variant="outline"
                onClick={() => {
                  const targetAgent = selectedAlert.agentId || selectedAlert.agent_id || selectedAlert.hostname || '';
                  const targetPid = selectedAlert.pid || selectedAlert.process_id || '';
                  setSelectedAlert(null);
                  navigate(`/investigate?tab=process${targetAgent ? `&agent=${encodeURIComponent(targetAgent)}` : ''}${targetPid ? `&pid=${targetPid}` : ''}`);
                }}
              >
                🌳 Investigate in Process Tree
              </Button>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <Button variant="ghost" onClick={() => setSelectedAlert(null)}>
                  Close
                </Button>
                <Button
                  variant="primary"
                  onClick={async () => {
                    const agentId = selectedAlert.agentId || selectedAlert.agent_id;
                    if (agentId && window.confirm(`Isolate endpoint ${agentId} immediately?`)) {
                      await handleIsolate(agentId);
                      setSelectedAlert(null);
                    }
                  }}
                >
                  🛡️ Isolate Endpoint
                </Button>
              </div>
            </div>
          </div>
        )}
      </Modal>

      {/* 5-Tab Storyboard Incident Detail Modal */}
      {selectedIncident && (
        <IncidentDetailModal
          incident={selectedIncident}
          isOpen={!!selectedIncident}
          onClose={() => setSelectedIncident(null)}
          onRefresh={refreshIncidents}
        />
      )}

      {/* Assign Analyst Modal */}
      <Modal
        isOpen={!!assignModalInc}
        onClose={() => setAssignModalInc(null)}
        title="Assign Incident Analyst"
      >
        {assignModalInc && (
          <form onSubmit={submitAssign} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)' }}>
              Assign incident <strong>{assignModalInc.id}</strong> ({assignModalInc.title}) to an operator or SOC analyst:
            </p>
            <input
              type="text"
              placeholder="Analyst Name or Operator ID (e.g. Analyst 1, SOC Lead)..."
              value={assigneeInput}
              onChange={(e) => setAssigneeInput(e.target.value)}
              style={{
                width: '100%',
                padding: '0.65rem 0.8rem',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border)',
                background: 'var(--bg-secondary)',
                color: 'var(--text-primary)',
                fontSize: '0.9rem',
              }}
              required
            />
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <Button variant="ghost" onClick={() => setAssignModalInc(null)}>
                Cancel
              </Button>
              <Button variant="primary" type="submit" disabled={actionLoading}>
                Confirm Assign
              </Button>
            </div>
          </form>
        )}
      </Modal>

      {/* Safety Confirmation Modal for Deletion */}
      <ConfirmDeleteModal
        isOpen={deleteModal.isOpen}
        onClose={() => setDeleteModal(prev => ({ ...prev, isOpen: false }))}
        onConfirm={handleExecuteDelete}
        title={deleteModal.title}
        message={deleteModal.message}
        itemDescription={deleteModal.itemDescription}
        itemCount={deleteModal.count}
        loading={isBulkActing}
      />
    </div>
  );
}
