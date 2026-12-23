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
  FiLock,
  FiLayers,
} from 'react-icons/fi';
import api from '../../api/api';

const PRIMARY_NAV = [
  { to: '/', icon: <FiGrid size={16} />, label: 'Dashboard', end: true },
  { to: '/ai-dashboard', icon: <FiCpu size={16} />, label: 'AI SOC Studio', end: true },
  { to: '/ai-dashboard/harvest', icon: <FiSliders size={16} />, label: 'AI Rule Harvest' },
  { to: '/incidents', icon: <FiAlertTriangle size={16} />, label: 'Incidents', showCount: true },
  { to: '/investigate', icon: <FiSearch size={16} />, label: 'Investigation' },
  { to: '/cve-monitoring', icon: <FiDatabase size={16} />, label: 'Threat Intel / CVE' },
  { to: '/policies', icon: <FiShield size={16} />, label: 'Response Policies' },
  { to: '/actions', icon: <FiClock size={16} />, label: 'Action History' },
  { to: '/agents', icon: <FiMonitor size={16} />, label: 'Endpoints' },
  { to: '/settings', icon: <FiSettings size={16} />, label: 'Settings' },
];

const SECONDARY_NAV = [
  { to: '/access-control', icon: <FiLock size={15} />, label: 'Chặn đang hiệu lực' },
  { to: '/detection', icon: <FiLayers size={15} />, label: 'Detection Studio' },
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
    <nav className="sidebar" aria-label="Primary SOC Navigation">
      <div className="sidebar-section-label">SOC Navigation</div>
      {PRIMARY_NAV.map(({ to, icon, label, end, showCount }) => (
        <NavLink key={to} to={to} end={end} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.65rem' }}>
            {icon}
            <span>{label}</span>
          </span>
          {showCount && openIncidentsCount > 0 && (
            <span
              style={{
                background: '#DC2626',
                color: '#FFFFFF',
                fontSize: '0.7rem',
                fontWeight: 700,
                padding: '1px 7px',
                borderRadius: '9999px',
                lineHeight: 1.4,
                fontVariantNumeric: 'tabular-nums',
              }}
              aria-label={`${openIncidentsCount} active incidents`}
            >
              {openIncidentsCount}
            </span>
          )}
        </NavLink>
      ))}

      <div className="sidebar-section-label" style={{ marginTop: '0.85rem' }}>Controls</div>
      {SECONDARY_NAV.map(({ to, icon, label }) => (
        <NavLink key={to} to={to}>
          {icon}
          <span>{label}</span>
        </NavLink>
      ))}

      {/* Sidebar Footer */}
      <div className="sidebar-footer" style={{ marginTop: 'auto', paddingTop: '0.9rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <FiShield size={14} />
          <span style={{ fontSize: '0.74rem', opacity: 0.85 }}>
            LARP SOC v2.4.0 · {userRole || 'Analyst'}
          </span>
        </div>
      </div>
    </nav>
  );
}
