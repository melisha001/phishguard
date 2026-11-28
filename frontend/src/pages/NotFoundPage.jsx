import React from 'react';
import { Link } from 'react-router-dom';
import { ShieldAlert, ArrowLeft } from 'lucide-react';

export default function NotFoundPage() {
  return (
    <div style={{ textAlign: 'center', padding: '96px 24px', maxWidth: '520px', margin: '0 auto' }}>
      <ShieldAlert size={48} color="var(--accent-cyan)" style={{ marginBottom: '16px' }} />
      <h1 style={{ fontSize: '42px', fontWeight: '800', marginBottom: '8px' }}>404</h1>
      <p style={{ fontSize: '16px', color: 'var(--text-muted)', marginBottom: '24px' }}>
        The requested security resource or route does not exist.
      </p>
      <Link to="/" className="btn-cyber-primary" style={{ textDecoration: 'none' }}>
        <ArrowLeft size={16} /> Return Home
      </Link>
    </div>
  );
}
