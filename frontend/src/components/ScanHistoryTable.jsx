import React, { useState, useEffect } from 'react';
import { fetchScanHistory, deleteScanApi, downloadPdfReportUrl } from '../services/scanService';
import { History, Download, Trash2, ExternalLink, AlertTriangle, ShieldCheck, Filter } from 'lucide-react';

export default function ScanHistoryTable() {
  const [scans, setScans] = useState([]);
  const [filterType, setFilterType] = useState('ALL');
  const [loading, setLoading] = useState(true);

  const loadHistory = async () => {
    setLoading(true);
    try {
      const res = await fetchScanHistory();
      if (res.success && res.data) {
        setScans(res.data);
      }
    } catch (err) {
      console.error('Failed to load history', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleDelete = async (id) => {
    if (!window.confirm('Are you sure you want to delete this scan record?')) return;
    try {
      const res = await deleteScanApi(id);
      if (res.success) {
        setScans(scans.filter(s => s.id !== id));
      }
    } catch (err) {
      alert('Failed to delete scan: ' + err.message);
    }
  };

  const filteredScans = scans.filter(s => {
    if (filterType === 'ALL') return true;
    return s.scanType === filterType;
  });

  const getScoreBadge = (score) => {
    if (score <= 20) return { bg: 'rgba(16, 185, 129, 0.15)', color: '#34d399', label: 'LOW' };
    if (score <= 40) return { bg: 'rgba(59, 130, 246, 0.15)', color: '#60a5fa', label: 'MODERATE' };
    if (score <= 60) return { bg: 'rgba(245, 158, 11, 0.15)', color: '#fbbf24', label: 'MEDIUM' };
    if (score <= 80) return { bg: 'rgba(249, 115, 22, 0.15)', color: '#fb923c', label: 'HIGH' };
    return { bg: 'rgba(239, 68, 68, 0.15)', color: '#f87171', label: 'CRITICAL' };
  };

  return (
    <div className="cyber-card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '18px', flexWrap: 'wrap', gap: '12px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <History size={18} color="var(--accent-cyan)" />
          <h3 style={{ fontSize: '16px', fontWeight: '700' }}>Scan Audit Trail & Forensic History</h3>
        </div>

        <div style={{ display: 'flex', gap: '8px' }}>
          {['ALL', 'URL', 'QR', 'EMAIL'].map(type => (
            <button
              key={type}
              onClick={() => setFilterType(type)}
              style={{
                background: filterType === type ? 'var(--accent-cyan)' : 'var(--bg-secondary)',
                color: filterType === type ? '#070d19' : 'var(--text-muted)',
                fontWeight: '600',
                fontSize: '11px',
                padding: '4px 10px',
                borderRadius: '6px',
                border: '1px solid var(--border-subtle)',
                cursor: 'pointer'
              }}
            >
              {type}
            </button>
          ))}
        </div>
      </div>

      {loading ? (
        <div style={{ color: 'var(--text-dim)', padding: '16px 0', fontSize: '13px' }}>Loading historical scan records...</div>
      ) : filteredScans.length === 0 ? (
        <div style={{ color: 'var(--text-dim)', padding: '20px 0', textAlign: 'center', fontSize: '13px' }}>
          No scans found for the selected filter. Perform an audit in the scanners above to generate records.
        </div>
      ) : (
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
            <thead>
              <tr style={{ borderBottom: '1px solid var(--border-subtle)', color: 'var(--text-dim)', textAlign: 'left' }}>
                <th style={{ padding: '10px 8px' }}>ID</th>
                <th style={{ padding: '10px 8px' }}>Type</th>
                <th style={{ padding: '10px 8px' }}>Target Input</th>
                <th style={{ padding: '10px 8px' }}>Risk Score</th>
                <th style={{ padding: '10px 8px' }}>Category</th>
                <th style={{ padding: '10px 8px' }}>Timestamp</th>
                <th style={{ padding: '10px 8px', textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredScans.map(scan => {
                const badge = getScoreBadge(scan.riskScore);
                return (
                  <tr key={scan.id} style={{ borderBottom: '1px solid rgba(30, 48, 82, 0.4)' }}>
                    <td style={{ padding: '10px 8px', fontFamily: 'var(--font-mono)', color: 'var(--text-dim)' }}>
                      #{scan.id}
                    </td>
                    <td style={{ padding: '10px 8px', fontWeight: '600', color: 'var(--accent-cyan)' }}>
                      {scan.scanType}
                    </td>
                    <td style={{ padding: '10px 8px', maxWidth: '280px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontFamily: 'var(--font-mono)' }}>
                      {scan.targetInput}
                    </td>
                    <td style={{ padding: '10px 8px', fontWeight: '700', color: badge.color }}>
                      {scan.riskScore}/100
                    </td>
                    <td style={{ padding: '10px 8px' }}>
                      <span style={{ background: badge.bg, color: badge.color, padding: '2px 8px', borderRadius: '4px', fontSize: '10px', fontWeight: '700' }}>
                        {badge.label}
                      </span>
                    </td>
                    <td style={{ padding: '10px 8px', color: 'var(--text-dim)', fontSize: '12px' }}>
                      {new Date(scan.createdAt).toLocaleString()}
                    </td>
                    <td style={{ padding: '10px 8px', textAlign: 'right' }}>
                      <div style={{ display: 'inline-flex', gap: '6px' }}>
                        <a
                          href={downloadPdfReportUrl(scan.id)}
                          target="_blank"
                          rel="noreferrer"
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '4px',
                            background: 'rgba(6, 182, 212, 0.1)',
                            border: '1px solid rgba(6, 182, 212, 0.3)',
                            color: 'var(--accent-cyan)',
                            padding: '4px 8px',
                            borderRadius: '4px',
                            fontSize: '11px',
                            textDecoration: 'none'
                          }}
                          title="Download PDF Forensic Audit Report"
                        >
                          <Download size={12} />
                          PDF
                        </a>
                        <button
                          onClick={() => handleDelete(scan.id)}
                          style={{
                            background: 'transparent',
                            border: '1px solid rgba(239, 68, 68, 0.3)',
                            color: '#f87171',
                            padding: '4px 6px',
                            borderRadius: '4px',
                            cursor: 'pointer'
                          }}
                          title="Delete Record"
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
