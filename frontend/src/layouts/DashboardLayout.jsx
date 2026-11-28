import React, { useState, useEffect } from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  ShieldCheck, LayoutDashboard, Globe, Activity, GitCompare, QrCode, Mail, Image as ImageIcon,
  History, User, ShieldAlert, Users, LogOut, Menu, X, Bell, ChevronLeft, ChevronRight
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { checkHealth } from '../services/api';
import { fetchDashboardMetrics } from '../services/scanService';

export default function DashboardLayout() {
  const { user, isAuthenticated, isAdmin, logout } = useAuth();
  const navigate = useNavigate();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [healthOk, setHealthOk] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [showAlerts, setShowAlerts] = useState(false);

  useEffect(() => {
    checkHealth().then(() => setHealthOk(true)).catch(() => setHealthOk(false));
  }, []);

  useEffect(() => {
    if (!isAuthenticated) {
      setAlerts([]);
      return;
    }
    fetchDashboardMetrics()
      .then((res) => {
        if (res.success && res.data?.mutationAlerts) {
          setAlerts(res.data.mutationAlerts);
        }
      })
      .catch(() => {});
  }, [isAuthenticated]);

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  const navItems = [
    { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard, auth: true },
    { to: '/scanner/url', label: 'URL Scanner', icon: Globe },
    { to: '/scanner/website', label: 'Website Analyzer', icon: Activity },
    { to: '/websites/compare', label: 'Mutation Compare', icon: GitCompare, auth: true },
    { to: '/scanner/qr', label: 'QR Scanner', icon: QrCode },
    { to: '/scanner/email', label: 'Email Analyzer', icon: Mail },
    { to: '/scanner/image', label: 'Brand Image', icon: ImageIcon },
    { to: '/history', label: 'Scan History', icon: History, auth: true },
    { to: '/profile', label: 'Profile', icon: User, auth: true },
  ];

  const adminItems = [
    { to: '/admin', label: 'Admin Overview', icon: ShieldAlert },
    { to: '/admin/users', label: 'User Management', icon: Users },
  ];

  const linkStyle = ({ isActive }) => ({
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    padding: '9px 12px',
    borderRadius: '8px',
    textDecoration: 'none',
    fontSize: '13px',
    fontWeight: isActive ? '600' : '500',
    color: isActive ? '#06b6d4' : '#94a3b8',
    background: isActive ? 'rgba(6, 182, 212, 0.12)' : 'transparent',
    border: isActive ? '1px solid rgba(6, 182, 212, 0.25)' : '1px solid transparent',
    whiteSpace: 'nowrap'
  });

  return (
    <div style={{ minHeight: '100vh', display: 'flex', background: 'var(--bg-primary)' }}>
      {/* Sidebar */}
      <aside style={{
        width: collapsed ? '72px' : '244px',
        background: 'var(--bg-secondary)',
        borderRight: '1px solid var(--border-subtle)',
        display: 'flex',
        flexDirection: 'column',
        transition: 'width 0.2s ease',
        flexShrink: 0
      }} className={mobileOpen ? 'pg-sidebar-open' : ''}>
        <div style={{
          padding: '16px',
          borderBottom: '1px solid var(--border-subtle)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: collapsed ? 'center' : 'space-between'
        }}>
          <Link to="/" style={{ display: 'flex', alignItems: 'center', gap: '10px', textDecoration: 'none', color: 'inherit' }}>
            <div style={{
              background: 'linear-gradient(135deg, #06b6d4, #3b82f6)',
              borderRadius: '8px',
              padding: '7px',
              display: 'flex'
            }}>
              <ShieldCheck size={18} color="#fff" />
            </div>
            {!collapsed && (
              <span style={{ fontWeight: '800', fontSize: '15px' }}>
                PhishGuard <span style={{ color: 'var(--accent-cyan)' }}>AI</span>
              </span>
            )}
          </Link>
          <button
            onClick={() => setCollapsed(!collapsed)}
            aria-label="Toggle sidebar"
            style={{ background: 'transparent', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', display: 'flex' }}
          >
            {collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}
          </button>
        </div>

        <div style={{ flex: 1, padding: '12px 10px', display: 'flex', flexDirection: 'column', gap: '4px', overflowY: 'auto' }}>
          {navItems.filter(i => !i.auth || isAuthenticated).map((item) => {
            const Icon = item.icon;
            return (
              <NavLink key={item.to} to={item.to} style={linkStyle} title={item.label}>
                <Icon size={16} />
                {!collapsed && <span>{item.label}</span>}
              </NavLink>
            );
          })}

          {isAdmin && (
            <>
              {!collapsed && (
                <div style={{ fontSize: '10px', fontWeight: '700', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.8px', padding: '14px 12px 4px' }}>
                  Administration
                </div>
              )}
              {adminItems.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink key={item.to} to={item.to} style={linkStyle} title={item.label}>
                    <Icon size={16} />
                    {!collapsed && <span>{item.label}</span>}
                  </NavLink>
                );
              })}
            </>
          )}
        </div>

        <div style={{ padding: '12px', borderTop: '1px solid var(--border-subtle)' }}>
          {isAuthenticated ? (
            <button
              onClick={handleLogout}
              className="btn-cyber-secondary"
              style={{ width: '100%', justifyContent: collapsed ? 'center' : 'flex-start', padding: '8px 10px', fontSize: '12px' }}
            >
              <LogOut size={15} />
              {!collapsed && <span>Sign Out</span>}
            </button>
          ) : (
            <Link to="/login" className="btn-cyber-primary" style={{ width: '100%', justifyContent: 'center', textDecoration: 'none', padding: '8px 10px', fontSize: '12px' }}>
              {collapsed ? <User size={15} /> : 'Sign In'}
            </Link>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', minWidth: 0 }}>
        <header style={{
          background: 'rgba(13, 21, 39, 0.85)',
          backdropFilter: 'blur(10px)',
          borderBottom: '1px solid var(--border-subtle)',
          padding: '12px 24px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '12px',
          position: 'sticky',
          top: 0,
          zIndex: 40
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <button
              onClick={() => setMobileOpen(!mobileOpen)}
              style={{ display: 'none', background: 'transparent', border: 'none', color: 'var(--text-main)', cursor: 'pointer' }}
              className="pg-mobile-menu-btn"
            >
              {mobileOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
            <span style={{ fontSize: '13px', color: 'var(--text-muted)', fontWeight: '600' }}>
              Threat Intelligence Console
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '12px', position: 'relative' }}>
            <div className={`status-badge ${healthOk ? 'badge-up' : 'badge-down'}`}>
              <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: healthOk ? '#10b981' : '#ef4444' }} />
              {healthOk === null ? 'Checking' : healthOk ? 'Engine Live' : 'Offline'}
            </div>

            {isAuthenticated && (
              <div style={{ position: 'relative' }}>
                <button
                  onClick={() => setShowAlerts(!showAlerts)}
                  className="btn-cyber-secondary"
                  style={{ padding: '6px 10px', fontSize: '12px', position: 'relative' }}
                  title="Website Mutation Alerts"
                >
                  <Bell size={14} />
                  {alerts.length > 0 && (
                    <span style={{
                      background: '#ef4444',
                      color: '#fff',
                      fontSize: '10px',
                      fontWeight: '700',
                      borderRadius: '999px',
                      padding: '0 5px'
                    }}>
                      {alerts.length}
                    </span>
                  )}
                </button>
                {showAlerts && (
                  <div style={{
                    position: 'absolute',
                    right: 0,
                    top: '40px',
                    width: '320px',
                    background: 'var(--bg-card)',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: '10px',
                    padding: '12px',
                    zIndex: 100,
                    boxShadow: '0 12px 30px rgba(0,0,0,0.45)'
                  }}>
                    <div style={{ fontSize: '12px', fontWeight: '700', marginBottom: '8px' }}>
                      Website Mutation Alerts
                    </div>
                    {alerts.length === 0 ? (
                      <p style={{ fontSize: '12px', color: 'var(--text-dim)' }}>No website mutation alerts recorded.</p>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                        {alerts.map((al) => (
                          <div key={al.id} style={{ padding: '8px', background: 'var(--bg-secondary)', borderRadius: '6px', fontSize: '11px' }}>
                            <div style={{ fontWeight: '700', color: al.mutationSeverity === 'CRITICAL' ? '#ef4444' : '#f59e0b' }}>
                              {al.mutationSeverity} — {al.canonicalUrl}
                            </div>
                            <div style={{ color: 'var(--text-muted)', marginTop: '2px' }}>{al.changeSummary}</div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {isAuthenticated && (
              <Link to="/profile" style={{
                display: 'flex', alignItems: 'center', gap: '8px', textDecoration: 'none', color: 'inherit',
                background: 'var(--bg-card)', border: '1px solid var(--border-subtle)', borderRadius: '8px', padding: '5px 10px'
              }}>
                <User size={14} color="var(--accent-cyan)" />
                <span style={{ fontSize: '12px', fontWeight: '600' }}>{user?.username}</span>
              </Link>
            )}
          </div>
        </header>

        <main style={{ flex: 1, padding: '24px', maxWidth: '1320px', width: '100%', margin: '0 auto' }}>
          <Outlet />
        </main>
      </div>
    </div>
  );
}
