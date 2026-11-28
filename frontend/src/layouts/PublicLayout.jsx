import React from 'react';
import { Link, Outlet } from 'react-router-dom';
import { ShieldCheck, ArrowRight, LogIn, UserPlus } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function PublicLayout() {
  const { isAuthenticated } = useAuth();

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column', background: 'var(--bg-primary)' }}>
      <header style={{
        background: 'rgba(7, 13, 25, 0.88)',
        backdropFilter: 'blur(12px)',
        borderBottom: '1px solid var(--border-subtle)',
        position: 'sticky',
        top: 0,
        zIndex: 50,
        padding: '14px 32px',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: '16px'
      }}>
        <Link to="/" style={{ display: 'flex', alignItems: 'center', gap: '12px', textDecoration: 'none', color: 'inherit' }}>
          <div style={{
            background: 'linear-gradient(135deg, #06b6d4, #3b82f6)',
            borderRadius: '10px',
            padding: '8px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            <ShieldCheck size={20} color="#ffffff" />
          </div>
          <div>
            <div style={{ fontSize: '18px', fontWeight: '800', letterSpacing: '-0.4px' }}>
              PhishGuard <span style={{ color: 'var(--accent-cyan)' }}>AI</span>
            </div>
            <div style={{ fontSize: '11px', color: 'var(--text-dim)', marginTop: '-2px' }}>
              Intelligent Threat Protection
            </div>
          </div>
        </Link>

        <nav style={{ display: 'flex', alignItems: 'center', gap: '20px', flexWrap: 'wrap' }}>
          <Link to="/scanner/url" style={{ color: 'var(--text-muted)', textDecoration: 'none', fontSize: '13px', fontWeight: '600' }}>URL Scanner</Link>
          <Link to="/scanner/website" style={{ color: 'var(--text-muted)', textDecoration: 'none', fontSize: '13px', fontWeight: '600' }}>Website Analyzer</Link>
          <Link to="/scanner/email" style={{ color: 'var(--text-muted)', textDecoration: 'none', fontSize: '13px', fontWeight: '600' }}>Email</Link>
          <Link to="/scanner/qr" style={{ color: 'var(--text-muted)', textDecoration: 'none', fontSize: '13px', fontWeight: '600' }}>QR & Brand</Link>
        </nav>

        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          {isAuthenticated ? (
            <Link to="/dashboard" className="btn-cyber-primary" style={{ textDecoration: 'none', padding: '8px 16px', fontSize: '13px' }}>
              Open Console <ArrowRight size={14} />
            </Link>
          ) : (
            <>
              <Link to="/login" className="btn-cyber-secondary" style={{ textDecoration: 'none', padding: '7px 14px', fontSize: '13px' }}>
                <LogIn size={14} /> Sign In
              </Link>
              <Link to="/register" className="btn-cyber-primary" style={{ textDecoration: 'none', padding: '7px 14px', fontSize: '13px' }}>
                <UserPlus size={14} /> Register
              </Link>
            </>
          )}
        </div>
      </header>

      <main style={{ flex: 1 }}>
        <Outlet />
      </main>

      <footer style={{
        borderTop: '1px solid var(--border-subtle)',
        padding: '24px 32px',
        background: 'var(--bg-secondary)',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: '12px',
        fontSize: '12px',
        color: 'var(--text-dim)'
      }}>
        <span>PhishGuard AI — Intelligent Phishing Detection, Dynamic Behaviour & Mutation Platform</span>
        <span>Java 17 · Spring Boot · Weka ML · Playwright Java · React</span>
      </footer>
    </div>
  );
}
