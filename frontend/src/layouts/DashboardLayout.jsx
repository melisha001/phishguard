import React, { useState, useEffect } from 'react';
import { Link, NavLink, Outlet } from 'react-router-dom';
import {
  ShieldCheck, LayoutDashboard, Globe, Activity, GitCompare, GitMerge, QrCode, Mail, Image as ImageIcon,
  History, Menu, X, Bell, ChevronLeft, ChevronRight
} from 'lucide-react';
import { checkHealth } from '../services/api';
import { fetchDashboardMetrics } from '../services/scanService';

export default function DashboardLayout() {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [healthOk, setHealthOk] = useState(null);
  const [demoMode, setDemoMode] = useState(false);
  const [alerts, setAlerts] = useState([]);
  const [showAlerts, setShowAlerts] = useState(false);

  useEffect(() => {
    checkHealth()
      .then((res) => {
        setHealthOk(true);
        setDemoMode(res?.services?.demoMode === 'ACTIVE');
      })
      .catch(() => setHealthOk(false));
    fetchDashboardMetrics()
      .then((res) => {
        if (res.success && res.data?.mutationAlerts) {
          setAlerts(res.data.mutationAlerts);
        }
      })
      .catch(() => {});
  }, []);

  const navItems = [
    { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/scanner/url', label: 'URL Scanner', icon: Globe },
    { to: '/scanner/website', label: 'Website Analyzer', icon: Activity },
    { to: '/websites/compare', label: 'Mutation Monitor', icon: GitCompare },
    { to: '/scanner/qr', label: 'QR Scanner', icon: QrCode },
    { to: '/scanner/email', label: 'Email Analyzer', icon: Mail },
    { to: '/scanner/image', label: 'Brand Image', icon: ImageIcon },
    { to: '/correlate', label: 'Attack Correlation', icon: GitMerge },
    ...(demoMode ? [{ to: '/demo', label: 'Demo Scenarios', icon: Activity }] : []),
    { to: '/history', label: 'Scan History', icon: History },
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
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink key={item.to} to={item.to} style={linkStyle} title={item.label}>
                <Icon size={16} />
                {!collapsed && <span>{item.label}</span>}
              </NavLink>
            );
          })}
        </div>

        <div style={{ padding: '12px', borderTop: '1px solid var(--border-subtle)', fontSize: '11px', color: 'var(--text-dim)', textAlign: 'center' }}>
          {!collapsed ? 'Public Open Access' : 'Open'}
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
          </div>
        </header>

        <main style={{ flex: 1, padding: '24px', maxWidth: '1320px', width: '100%', margin: '0 auto' }}>
          <Outlet />
        </main>
      </div>
    </div>
  );
}
