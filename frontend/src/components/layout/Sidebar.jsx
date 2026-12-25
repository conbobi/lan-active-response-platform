// src/components/layout/Sidebar.jsx
import React, { useEffect, useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  FiGrid,
  FiAlertTriangle,
  FiSearch,
  FiClock,
  FiShield,
  FiCpu,
  FiSliders,
  FiSettings,
  FiDatabase,
  FiMonitor,
  FiServer,
} from 'react-icons/fi';
import api from '../../api/api';

const NAV_GROUPS = [
  {
    label: 'Giám sát',
    items: [
      { to: '/', icon: <FiGrid size={16} />, label: 'Tổng quan', end: true },
      { to: '/incidents', icon: <FiAlertTriangle size={16} />, label: 'Sự cố', showCount: true },
      { to: '/investigate', icon: <FiSearch size={16} />, label: 'Điều tra' },
    ],
  },
  {
    label: 'Phát hiện & AI',
    items: [
      { to: '/cve-monitoring', icon: <FiDatabase size={16} />, label: 'Lỗ hổng & CVE' },
      { to: '/ai-dashboard', icon: <FiCpu size={16} />, label: 'AI SOC & Rule Studio', end: true },
      { to: '/ai-dashboard/harvest', icon: <FiSliders size={16} />, label: 'Soạn Rule AI' },
    ],
  },
  {
    label: 'Ứng phó',
    items: [
      { to: '/policies', icon: <FiShield size={16} />, label: 'Chính sách phản ứng' },
      { to: '/actions', icon: <FiClock size={16} />, label: 'Lịch sử & Chặn IP' },
    ],
  },
  {
    label: 'Hệ thống',
    items: [
      { to: '/agents', icon: <FiMonitor size={16} />, label: 'Máy trạm' },
      { to: '/system', icon: <FiServer size={16} />, label: 'Máy chủ và dự phòng' },
      { to: '/settings', icon: <FiSettings size={16} />, label: 'Cài đặt' },
    ],
  },
];

export default function Sidebar({ userRole = 'admin' }) {
  const [openIncidentsCount, setOpenIncidentsCount] = useState(0);

  useEffect(() => {
    let alive = true;
    const loadCount = () => {
      api
        .get('/dashboard/summary', { params: { limit: 1 } })
        .then((res) => {
          if (alive && typeof res?.incident_queue === 'number') {
            setOpenIncidentsCount(res.incident_queue);
          }
        })
        .catch(() => {});
    };
    loadCount();
    const timer = setInterval(loadCount, 30000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  return (
    <nav className="sidebar" aria-label="Điều hướng chính SOC">
      {NAV_GROUPS.map((group, gIdx) => (
        <React.Fragment key={group.label}>
          <div className="sidebar-section-label" style={gIdx > 0 ? { marginTop: '0.7rem' } : undefined}>
            {group.label}
          </div>
          {group.items.map(({ to, icon, label, end, showCount }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}
            >
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.65rem' }}>
                {icon}
                <span>{label}</span>
              </span>
              {showCount && openIncidentsCount > 0 && (
                <span
                  style={{
                    background: '#E11D48',
                    color: '#FFFFFF',
                    fontSize: '0.7rem',
                    fontWeight: 800,
                    padding: '1px 7px',
                    borderRadius: '9999px',
                    lineHeight: 1.4,
                    fontVariantNumeric: 'tabular-nums',
                    boxShadow: '0 2px 6px rgba(225, 29, 72, 0.35)',
                  }}
                  aria-label={`${openIncidentsCount} sự cố đang mở`}
                >
                  {openIncidentsCount}
                </span>
              )}
            </NavLink>
          ))}
        </React.Fragment>
      ))}

      {/* Sidebar Footer */}
      <div className="sidebar-footer" style={{ marginTop: 'auto', paddingTop: '0.85rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <FiShield size={14} />
          <span style={{ fontSize: '0.74rem', opacity: 0.85 }}>
            LARP SOC v2.4 · {userRole || 'Analyst'}
          </span>
        </div>
      </div>
    </nav>
  );
}
