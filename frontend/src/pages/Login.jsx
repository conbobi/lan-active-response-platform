import { useEffect, useState, useSyncExternalStore } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { FaShieldAlt } from 'react-icons/fa';
import { FiArrowRight, FiEye, FiEyeOff, FiLock, FiMoon, FiSun, FiTerminal, FiUser } from 'react-icons/fi';
import { bootstrapAuth, loginWithPassword } from '../api/api';
import { readSession, subscribeSession } from '../api/operatorSession';
import { useTheme } from '../hooks/useTheme';
import '../styles/login-cyber.css';

export default function Login() {
  const location = useLocation();
  const navigate = useNavigate();
  const token = useSyncExternalStore(subscribeSession, readSession);
  const { resolvedTheme, setTheme } = useTheme();
  const isLight = resolvedTheme === 'light';

  const [checkingSession, setCheckingSession] = useState(() => !readSession());
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const redirectTarget = location.state?.from || '/';
  const reason = location.state?.reason || '';

  useEffect(() => {
    let active = true;
    if (readSession()) {
      setCheckingSession(false);
      return undefined;
    }
    bootstrapAuth().finally(() => {
      if (active) setCheckingSession(false);
    });
    return () => {
      active = false;
    };
  }, []);

  if (token) {
    return <Navigate to={redirectTarget} replace />;
  }

  const handleSubmit = async (event) => {
    event.preventDefault();
    const cleanUser = username.trim();
    if (!cleanUser || !password) return;
    setBusy(true);
    setError('');
    try {
      await loginWithPassword(cleanUser, password);
      navigate(redirectTarget, { replace: true });
    } catch (err) {
      setError(err?.message || 'Tên đăng nhập hoặc mật khẩu không chính xác');
    } finally {
      setBusy(false);
      setPassword('');
    }
  };

  return (
    <div className="cyber-login-root">
      <div className="cyber-theme-switch" role="group" aria-label="Chế độ hiển thị">
        <button
          type="button"
          className={`cyber-theme-btn${isLight ? ' is-active' : ''}`}
          onClick={() => setTheme('light')}
          aria-pressed={isLight}
        >
          <FiSun size={14} /> Light
        </button>
        <button
          type="button"
          className={`cyber-theme-btn${!isLight ? ' is-active' : ''}`}
          onClick={() => setTheme('dark')}
          aria-pressed={!isLight}
        >
          <FiMoon size={14} /> Dark
        </button>
      </div>
      <div className="cyber-grid-layer" aria-hidden="true" />
      <div className="cyber-scanline" aria-hidden="true" />
      <div className="cyber-orb cyber-orb--cyan" aria-hidden="true" />
      <div className="cyber-orb cyber-orb--emerald" aria-hidden="true" />

      <div className="cyber-shell">
        {/* Left: Cyber Security Operations Visual */}
        <section className="cyber-brief" aria-label="Thông tin hệ thống LARP EDR">
          <div className="cyber-status-pill">
            <span className="cyber-pulse-dot" />
            EDR COMMAND PORTAL · ONLINE
          </div>

          <div className="cyber-radar-stage" aria-hidden="true">
            <div className="cyber-radar-ring" />
            <div className="cyber-radar-ring cyber-radar-ring--inner" />
            <div className="cyber-radar-sweep" />
            <div className="cyber-shield-core">
              <FaShieldAlt size={36} color={isLight ? '#2563eb' : '#38bdf8'} />
            </div>
          </div>

          <h1 className="cyber-headline">LARP SOC Defense &amp; Response</h1>
          <p className="cyber-subcopy">
            Trung tâm giám sát điểm cuối, tương quan chuỗi tấn công thời gian thực và điều phối phản ứng an toàn dựa trên bằng chứng xác thực.
          </p>

          <div className="cyber-metrics-strip">
            <div className="cyber-metric-chip">
              <span className="cyber-metric-label">Phiên xác thực</span>
              <span className="cyber-metric-val">JWT + Cookie</span>
            </div>
            <div className="cyber-metric-chip">
              <span className="cyber-metric-label">Phân quyền</span>
              <span className="cyber-metric-val">RBAC Scope</span>
            </div>
            <div className="cyber-metric-chip">
              <span className="cyber-metric-label">AI Analyst</span>
              <span className="cyber-metric-val">Trace Live</span>
            </div>
          </div>
        </section>

        {/* Right: Glassmorphism Cyber Login Card */}
        <section
          className="cyber-card"
          role="dialog"
          aria-modal="false"
          aria-label="Đăng nhập Dashboard"
        >
          <div className="cyber-card-header">
            <span className="cyber-card-kicker">
              <FiTerminal size={13} /> ZERO-TRUST ACCESS GATE
            </span>
            <h2 className="cyber-card-title">Đăng nhập LARP SOC Dashboard</h2>
            <p className="cyber-card-desc">
              Xác thực bằng tài khoản điều hành SOC để truy cập telemetry, phân tích AI và phê duyệt ngăn chặn.
            </p>
          </div>

          {checkingSession ? (
            <div className="cyber-alert cyber-alert--info">
              Đang kiểm tra phiên làm việc an toàn…
            </div>
          ) : (
            <form className="cyber-form" onSubmit={handleSubmit}>
              {reason && !error && (
                <div className="cyber-alert cyber-alert--info">{reason}</div>
              )}

              {error && (
                <div role="alert" className="cyber-alert cyber-alert--error">
                  {error}
                </div>
              )}

              <label className="cyber-field">
                <span className="cyber-field-label">Tên đăng nhập</span>
                <div className="cyber-input-wrap">
                  <FiUser size={16} className="cyber-input-icon" />
                  <input
                    className="cyber-input"
                    type="text"
                    name="username"
                    autoComplete="username"
                    autoFocus
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="soc-admin"
                    aria-label="Tên đăng nhập"
                  />
                </div>
              </label>

              <label className="cyber-field">
                <span className="cyber-field-label">Mật khẩu</span>
                <div className="cyber-input-wrap">
                  <FiLock size={16} className="cyber-input-icon" />
                  <input
                    className="cyber-input"
                    type={showPassword ? 'text' : 'password'}
                    name="password"
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    aria-label="Mật khẩu"
                  />
                  <button
                    type="button"
                    className="cyber-eye-btn"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Ẩn ký tự' : 'Hiện ký tự'}
                    title={showPassword ? 'Ẩn ký tự' : 'Hiện ký tự'}
                    tabIndex={-1}
                  >
                    {showPassword ? <FiEyeOff size={16} /> : <FiEye size={16} />}
                  </button>
                </div>
              </label>

              <button
                type="submit"
                className="cyber-submit-btn"
                disabled={busy || !username.trim() || !password}
              >
                {busy ? 'Đang xác thực…' : 'Đăng nhập'}
                {!busy && <FiArrowRight size={16} />}
              </button>
            </form>
          )}

          <div className="cyber-footer-note">
            <span>Phiên gia hạn tự động qua HttpOnly Cookie</span>
            <span>TLS · No LocalStorage JWT</span>
          </div>
        </section>
      </div>
    </div>
  );
}
