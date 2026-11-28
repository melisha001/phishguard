import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  ShieldCheck, AlertTriangle, ShieldAlert, Activity, GitCompare, Globe, Mail, QrCode
} from 'lucide-react';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, PieChart, Pie, Cell } from 'recharts';
import { fetchDashboardMetrics } from '../services/scanService';

const COLORS = ['#10b981', '#f59e0b', '#ef4444'];

export default function UserDashboardPage() {
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchDashboardMetrics()
      .then((res) => {
        if (res.success) setMetrics(res.data);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="cyber-card">Loading personal threat dashboard...</div>;

  const pieData = [
    { name: 'Low Risk', value: metrics?.safeScans || 0 },
    { name: 'Suspicious', value: metrics?.suspiciousScans || 0 },
    { name: 'High / Critical', value: metrics?.criticalPhishingDetections || 0 }
  ];

  const typeDist = Object.entries(metrics?.scanTypeDistribution || {}).map(([name, count]) => ({ name, count }));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
        <div>
          <h2 style={{ fontSize: '22px', fontWeight: '800' }}>Security Operations Dashboard</h2>
          <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>Live threat telemetry, risk distribution, and website mutation alerts.</p>
        </div>
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          <Link to="/scanner/url" className="btn-cyber-primary" style={{ textDecoration: 'none', padding: '8px 14px', fontSize: '12px' }}><Globe size={14} /> Scan URL</Link>
          <Link to="/scanner/website" className="btn-cyber-secondary" style={{ textDecoration: 'none', padding: '8px 14px', fontSize: '12px' }}><Activity size={14} /> Website Scan</Link>
          <Link to="/scanner/email" className="btn-cyber-secondary" style={{ textDecoration: 'none', padding: '8px 14px', fontSize: '12px' }}><Mail size={14} /> Email</Link>
          <Link to="/scanner/qr" className="btn-cyber-secondary" style={{ textDecoration: 'none', padding: '8px 14px', fontSize: '12px' }}><QrCode size={14} /> QR</Link>
        </div>
      </div>

      {/* KPI Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '14px' }}>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)', display: 'flex', justifyContent: 'space-between' }}>Total Scans <Activity size={15} color="var(--accent-cyan)" /></div>
          <div style={{ fontSize: '30px', fontWeight: '800', marginTop: '6px' }}>{metrics?.totalScans ?? 0}</div>
        </div>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)', display: 'flex', justifyContent: 'space-between' }}>Low Risk <ShieldCheck size={15} color="#10b981" /></div>
          <div style={{ fontSize: '30px', fontWeight: '800', marginTop: '6px', color: '#10b981' }}>{metrics?.safeScans ?? 0}</div>
        </div>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)', display: 'flex', justifyContent: 'space-between' }}>Suspicious <AlertTriangle size={15} color="#f59e0b" /></div>
          <div style={{ fontSize: '30px', fontWeight: '800', marginTop: '6px', color: '#f59e0b' }}>{metrics?.suspiciousScans ?? 0}</div>
        </div>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)', display: 'flex', justifyContent: 'space-between' }}>High / Critical <ShieldAlert size={15} color="#ef4444" /></div>
          <div style={{ fontSize: '30px', fontWeight: '800', marginTop: '6px', color: '#ef4444' }}>{metrics?.criticalPhishingDetections ?? 0}</div>
        </div>
      </div>

      {/* Charts */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '16px' }}>
        <div className="cyber-card">
          <h3 style={{ fontSize: '14px', fontWeight: '700', marginBottom: '12px' }}>Risk Distribution</h3>
          <div style={{ height: '220px' }}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={pieData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={75} label>
                  {pieData.map((_, i) => <Cell key={i} fill={COLORS[i % COLORS.length]} />)}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card">
          <h3 style={{ fontSize: '14px', fontWeight: '700', marginBottom: '12px' }}>Scan Activity by Module</h3>
          <div style={{ height: '220px' }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={typeDist}>
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip />
                <Bar dataKey="count" fill="#06b6d4" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Website Change Alerts */}
      <div className="cyber-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
          <h3 style={{ fontSize: '15px', fontWeight: '700', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <GitCompare size={16} color="var(--accent-cyan)" /> Website Change Alerts
          </h3>
          <Link to="/websites/compare" style={{ color: 'var(--accent-cyan)', fontSize: '12px', textDecoration: 'none', fontWeight: '600' }}>
            Open Comparison Console
          </Link>
        </div>
        {(metrics?.mutationAlerts || []).length === 0 ? (
          <p style={{ fontSize: '13px', color: 'var(--text-dim)' }}>No suspicious website mutations recorded yet.</p>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {metrics.mutationAlerts.map((al) => (
              <div key={al.id} style={{ padding: '10px 12px', background: 'var(--bg-secondary)', borderRadius: '8px', fontSize: '12px' }}>
                <strong style={{ color: al.mutationSeverity === 'CRITICAL' ? '#ef4444' : '#f59e0b' }}>[{al.mutationSeverity}]</strong> {al.canonicalUrl} — {al.changeSummary}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
