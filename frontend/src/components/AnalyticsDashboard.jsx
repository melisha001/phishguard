import React, { useState, useEffect } from 'react';
import { fetchDashboardMetrics } from '../services/scanService';
import { 
  ShieldCheck, 
  AlertTriangle, 
  ShieldAlert, 
  Activity, 
  BarChart3, 
  PieChart as PieIcon,
  Clock,
  ArrowUpRight
} from 'lucide-react';
import { 
  ResponsiveContainer, 
  BarChart, 
  Bar, 
  XAxis, 
  YAxis, 
  Tooltip, 
  PieChart, 
  Pie, 
  Cell 
} from 'recharts';

export default function AnalyticsDashboard() {
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadStats() {
      try {
        const res = await fetchDashboardMetrics();
        if (res.success && res.data) {
          setMetrics(res.data);
        }
      } catch (err) {
        console.error('Failed to load dashboard metrics', err);
      } finally {
        setLoading(false);
      }
    }
    loadStats();
  }, []);

  if (loading) {
    return <div style={{ color: 'var(--text-dim)', padding: '20px' }}>Loading analytics dashboard...</div>;
  }

  const total = metrics?.totalScans || 0;
  const safe = metrics?.safeScans || 0;
  const suspicious = metrics?.suspiciousScans || 0;
  const critical = metrics?.criticalPhishingDetections || 0;

  const pieData = [
    { name: 'Low Risk (Safe)', value: safe > 0 ? safe : 1, color: '#10b981' },
    { name: 'Moderate/Suspicious', value: suspicious > 0 ? suspicious : 0, color: '#f59e0b' },
    { name: 'Critical Phishing', value: critical > 0 ? critical : 0, color: '#ef4444' }
  ].filter(d => d.value > 0);

  const barData = [
    { name: 'Safe', count: safe },
    { name: 'Suspicious', count: suspicious },
    { name: 'Phishing', count: critical }
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      {/* 4 Stat Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px' }}>
        <div className="cyber-card">
          <span style={{ fontSize: '11px', textTransform: 'uppercase', color: 'var(--text-dim)', fontWeight: '700' }}>
            Total Threat Audits
          </span>
          <div style={{ fontSize: '32px', fontWeight: '800', marginTop: '6px', color: 'var(--text-main)' }}>
            {total}
          </div>
          <span style={{ fontSize: '11px', color: 'var(--accent-cyan)' }}>Aggregated System Scans</span>
        </div>

        <div className="cyber-card">
          <span style={{ fontSize: '11px', textTransform: 'uppercase', color: 'var(--text-dim)', fontWeight: '700' }}>
            Safe Verified Sites
          </span>
          <div style={{ fontSize: '32px', fontWeight: '800', marginTop: '6px', color: '#10b981' }}>
            {safe}
          </div>
          <span style={{ fontSize: '11px', color: '#34d399' }}>Low Risk (&le;20)</span>
        </div>

        <div className="cyber-card">
          <span style={{ fontSize: '11px', textTransform: 'uppercase', color: 'var(--text-dim)', fontWeight: '700' }}>
            Suspicious Targets
          </span>
          <div style={{ fontSize: '32px', fontWeight: '800', marginTop: '6px', color: '#f59e0b' }}>
            {suspicious}
          </div>
          <span style={{ fontSize: '11px', color: '#fbbf24' }}>Moderate Risk (21-60)</span>
        </div>

        <div className="cyber-card">
          <span style={{ fontSize: '11px', textTransform: 'uppercase', color: 'var(--text-dim)', fontWeight: '700' }}>
            Critical Phishing Flags
          </span>
          <div style={{ fontSize: '32px', fontWeight: '800', marginTop: '6px', color: '#ef4444' }}>
            {critical}
          </div>
          <span style={{ fontSize: '11px', color: '#f87171' }}>Confirmed Malicious (&gt;60)</span>
        </div>
      </div>

      {/* 2 Recharts Visualizations */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: '20px' }}>
        <div className="cyber-card">
          <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <PieIcon size={16} color="var(--accent-cyan)" />
            Risk Distribution
          </h3>
          <div style={{ height: '240px' }}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={pieData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={80} label>
                  {pieData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card">
          <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <BarChart3 size={16} color="var(--accent-blue)" />
            Categorized Threat Breakdown
          </h3>
          <div style={{ height: '240px' }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={barData}>
                <XAxis dataKey="name" stroke="#64748b" />
                <YAxis stroke="#64748b" />
                <Tooltip />
                <Bar dataKey="count" fill="#06b6d4" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}
