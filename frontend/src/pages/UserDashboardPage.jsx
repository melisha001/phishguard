import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  ShieldCheck, AlertTriangle, ShieldAlert, Activity, GitCompare, Globe, Mail, QrCode
} from 'lucide-react';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, PieChart, Pie, Cell, Legend } from 'recharts';
import { fetchDashboardMetrics, fetchMlEvaluationApi } from '../services/scanService';

const COLORS = ['#10b981', '#f59e0b', '#ef4444'];

export default function UserDashboardPage() {
  const [metrics, setMetrics] = useState(null);
  const [mlEval, setMlEval] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.allSettled([fetchDashboardMetrics(), fetchMlEvaluationApi()])
      .then(([dashRes, mlRes]) => {
        if (dashRes.status === 'fulfilled' && dashRes.value?.success) setMetrics(dashRes.value.data);
        if (mlRes.status === 'fulfilled' && mlRes.value?.success) setMlEval(mlRes.value.data);
      })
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

      {/* Phase 5: Static-Only vs Hybrid ML Model Comparison */}
      {(mlEval?.hybridComparison?.staticOnly || mlEval?.staticOnly) && (() => {
        const cmp = mlEval.hybridComparison || mlEval;
        const rows = [
          { name: 'Static (Full URL)', data: cmp.staticOnly },
          { name: 'Static (Host-Only)', data: cmp.staticHostOnly },
          { name: 'Hybrid (Static+Dyn)', data: cmp.hybrid },
          { name: 'Hybrid (No Domain Age)', data: cmp.hybridNoDomainAge }
        ].filter((r) => r.data);
        const val = (v) => (v && typeof v === 'object' ? v.estimate : v);
        const ciStr = (v) => (v && typeof v === 'object' ? `${v.estimate}% [${v.ciLow95}-${v.ciHigh95}]` : `${v}%`);
        const chartData = rows.map((r) => ({
          name: r.name,
          Accuracy: val(r.data.cvAccuracy),
          F1: r.data.cvF1,
          FPR: val(r.data.cvFalsePositiveRate)
        }));
        return (
          <div className="cyber-card" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div>
              <h3 style={{ fontSize: '15px', fontWeight: '700', margin: 0 }}>
                Phase 5 ML Comparison: Static-Only vs Hybrid (10-Fold Stratified CV &amp; Grouped Hold-Out)
              </h3>
              <p style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '4px' }}>
                Dataset: {cmp.datasetCounts?.validTotal ?? 0} live-scanned URLs ({cmp.datasetCounts?.validBenign ?? 0} benign, {cmp.datasetCounts?.validPhishing ?? 0} phishing; {cmp.datasetCounts?.droppedTotal ?? 0} dead/unreachable dropped).
              </p>
            </div>
            <div style={{ height: '220px' }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} domain={[0, 100]} />
                  <Tooltip />
                  <Legend />
                  <Bar dataKey="Accuracy" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="F1" fill="#10b981" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="FPR" fill="#ef4444" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid var(--border-subtle)', textAlign: 'left', color: 'var(--text-dim)' }}>
                    <th style={{ padding: '6px' }}>Model</th>
                    <th style={{ padding: '6px' }}>CV Acc</th>
                    <th style={{ padding: '6px' }}>CV Prec</th>
                    <th style={{ padding: '6px' }}>CV Rec</th>
                    <th style={{ padding: '6px' }}>CV F1</th>
                    <th style={{ padding: '6px' }}>CV FPR</th>
                    <th style={{ padding: '6px' }}>ROC-AUC</th>
                    <th style={{ padding: '6px' }}>Hold-Out Acc</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.name} style={{ borderBottom: '1px solid rgba(148,163,184,0.12)' }}>
                      <td style={{ padding: '6px', fontWeight: '600' }}>{r.name}</td>
                      <td style={{ padding: '6px' }}>{ciStr(r.data.cvAccuracy)}</td>
                      <td style={{ padding: '6px' }}>{ciStr(r.data.cvPrecision)}</td>
                      <td style={{ padding: '6px' }}>{ciStr(r.data.cvRecall)}</td>
                      <td style={{ padding: '6px' }}>{r.data.cvF1}%</td>
                      <td style={{ padding: '6px' }}>{ciStr(r.data.cvFalsePositiveRate)}</td>
                      <td style={{ padding: '6px' }}>{r.data.cvRocAuc}</td>
                      <td style={{ padding: '6px' }}>{ciStr(r.data.holdoutAccuracy)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {cmp.mcnemarHybridVsStatic && (
                <p style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '8px' }}>
                  Paired McNemar&apos;s Test (Hybrid vs Static): {cmp.mcnemarHybridVsStatic.conclusion} (b={cmp.mcnemarHybridVsStatic.hybridRightStaticWrong_b}, c={cmp.mcnemarHybridVsStatic.staticRightHybridWrong_c})
                </p>
              )}
            </div>
          </div>
        );
      })()}
    </div>
  );
}
