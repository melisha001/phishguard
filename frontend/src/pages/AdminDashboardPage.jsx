import React, { useState, useEffect } from 'react';
import { ShieldAlert, Users, Activity, GitCompare } from 'lucide-react';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip } from 'recharts';
import { fetchAdminDashboardApi } from '../services/scanService';

export default function AdminDashboardPage() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    fetchAdminDashboardApi()
      .then((res) => {
        if (res.success) setStats(res.data);
      })
      .catch((err) => setError(err.response?.data?.message || err.message || 'Admin access required'))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="cyber-card">Loading system-wide admin telemetry...</div>;
  if (error) return <div className="cyber-card" style={{ color: '#f87171' }}>{error}</div>;

  const typeDist = Object.entries(stats?.scanTypeDistribution || {}).map(([name, count]) => ({ name, count }));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div>
        <h2 style={{ fontSize: '22px', fontWeight: '800', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <ShieldAlert size={22} color="#f59e0b" /> Admin Security Operations Overview
        </h2>
        <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>Platform-wide scan volume, user activity, and website mutation detections.</p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: '14px' }}>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)', display: 'flex', justifyContent: 'space-between' }}>Registered Users <Users size={15} color="var(--accent-cyan)" /></div>
          <div style={{ fontSize: '28px', fontWeight: '800', marginTop: '6px' }}>{stats?.totalUsers ?? 0}</div>
          <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>Active: {stats?.activeUsers ?? 0}</div>
        </div>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)', display: 'flex', justifyContent: 'space-between' }}>Total Scans <Activity size={15} color="var(--accent-blue)" /></div>
          <div style={{ fontSize: '28px', fontWeight: '800', marginTop: '6px' }}>{stats?.totalScans ?? 0}</div>
        </div>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)' }}>High / Critical Detections</div>
          <div style={{ fontSize: '28px', fontWeight: '800', marginTop: '6px', color: '#ef4444' }}>{stats?.criticalPhishingDetections ?? 0}</div>
        </div>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)', display: 'flex', justifyContent: 'space-between' }}>Mutation Alerts <GitCompare size={15} color="#f59e0b" /></div>
          <div style={{ fontSize: '28px', fontWeight: '800', marginTop: '6px', color: '#f59e0b' }}>{stats?.suspiciousMutationAlerts ?? 0}</div>
          <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>Total diffs: {stats?.totalMutationEvents ?? 0}</div>
        </div>
      </div>

      <div className="cyber-card">
        <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '12px' }}>Platform Scan Distribution</h3>
        <div style={{ height: '240px' }}>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={typeDist}>
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
              <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
              <Tooltip />
              <Bar dataKey="count" fill="#3b82f6" radius={[6, 6, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="cyber-card">
        <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '12px' }}>Recent Website Mutation Events</h3>
        {(stats?.recentMutationEvents || []).length === 0 ? (
          <p style={{ fontSize: '13px', color: 'var(--text-dim)' }}>No website mutation events logged yet.</p>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {stats.recentMutationEvents.map((ev) => (
              <div key={ev.id} style={{ padding: '10px', background: 'var(--bg-secondary)', borderRadius: '8px', fontSize: '12px' }}>
                <strong>[{ev.mutationSeverity}]</strong> {ev.canonicalUrl} — {ev.changeSummary}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
