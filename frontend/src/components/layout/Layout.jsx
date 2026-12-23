import { useEffect, useState, useSyncExternalStore } from 'react';
import { Navigate, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { bootstrapAuth, logoutSession } from '../../api/api';
import { readSession, readUser, subscribeSession } from '../../api/operatorSession';
import Header from './Header';
import Sidebar from './Sidebar';

export default function Layout() {
  const location = useLocation();
  const navigate = useNavigate();
  const { pathname, search } = location;
  const token = useSyncExternalStore(subscribeSession, readSession);
  const user = useSyncExternalStore(subscribeSession, readUser);
  const [reason, setReason] = useState('');
  const [authReady, setAuthReady] = useState(() => Boolean(readSession()));

  useEffect(() => {
    let mounted = true;
    if (readSession()) {
      setAuthReady(true);
      return undefined;
    }
    bootstrapAuth().finally(() => {
      if (mounted) setAuthReady(true);
    });
    return () => {
      mounted = false;
    };
  }, []);

  useEffect(() => {
    const show = (event) => {
      const detail = event?.detail || 'Phiên đã hết hạn. Vui lòng đăng nhập lại.';
      setReason(detail);
      navigate('/login', {
        replace: true,
        state: { from: `${pathname}${search}`, reason: detail },
      });
    };
    window.addEventListener('larp-sign-in', show);
    return () => window.removeEventListener('larp-sign-in', show);
  }, [navigate, pathname, search]);

  if (!authReady) {
    return (
      <div
        style={{
          minHeight: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          background: 'var(--bg-canvas, #0f172a)',
          color: 'var(--text-muted, #94a3b8)',
          fontSize: '0.9rem',
          letterSpacing: '0.02em',
        }}
      >
        Đang kiểm tra phiên đăng nhập SOC…
      </div>
    );
  }

  if (!token) {
    return (
      <Navigate
        to="/login"
        replace
        state={{ from: `${pathname}${search}`, reason }}
      />
    );
  }

  const initials = (user?.username || 'SA').slice(0, 2).toUpperCase();
  const sessionControl = (
    <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
      {user?.username && (
        <div
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '0.45rem',
            padding: '0.2rem 0.6rem 0.2rem 0.25rem',
            borderRadius: '999px',
            background: 'var(--bg-subtle)',
            border: '1px solid var(--border-subtle)',
          }}
        >
          <span
            className="header-avatar"
            style={{ width: 26, height: 26, fontSize: '0.7rem' }}
            title={`${user.username} (${user.role})`}
          >
            {initials}
          </span>
          <span style={{ fontSize: '0.78rem', color: 'var(--text-primary)', fontWeight: 600 }}>
            {user.username}
          </span>
          <span
            style={{
              fontSize: '0.66rem',
              fontWeight: 700,
              textTransform: 'uppercase',
              padding: '1px 6px',
              borderRadius: '999px',
              background: 'var(--ai-surface)',
              color: 'var(--ai-fg)',
              border: '1px solid var(--ai-border)',
            }}
          >
            {user.role}
          </span>
        </div>
      )}
      <button
        className="btn btn-secondary"
        style={{ padding: '0.35rem 0.7rem', fontSize: '0.76rem', fontWeight: 600 }}
        onClick={async () => {
          await logoutSession();
          setReason('');
          navigate('/login', { replace: true });
        }}
      >
        Đăng xuất
      </button>
    </div>
  );

  return (
    <div className="app">
      <Header sessionControl={sessionControl} />
      <div className="main-container">
        <Sidebar userRole={user?.role} />
        <main className="content" key={pathname}>
          <div className="page-motion">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
