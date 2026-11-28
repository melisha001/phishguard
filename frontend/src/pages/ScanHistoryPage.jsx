import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { History, Download, Trash2, Search, Eye } from 'lucide-react';
import { fetchScanHistory, deleteScanApi, downloadPdfReportBlobApi } from '../services/scanService';

export default function ScanHistoryPage() {
  const [scans, setScans] = useState([]);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchScanHistory()
      .then((res) => { if (res.success && res.data) setScans(res.data); })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const handleDelete = async (id) => {
    if (!window.confirm('Delete this scan record permanently?')) return;
    try {
      const res = await deleteScanApi(id);
      if (res.success) setScans(scans.filter((s) => s.id !== id));
    } catch (err) {
      alert('Delete failed: ' + (err.response?.data?.message || err.message));
    }
  };

  const filtered = scans.filter((s) => {
    if (typeFilter !== 'ALL' && s.scanType !== typeFilter) return false;
    if (riskFilter !== 'ALL' && s.riskCategory !== riskFilter) return false;
    if (search.trim() && !s.targetInput?.toLowerCase().includes(search.trim().toLowerCase())) return false;
    return true;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
      <div>
        <h2 style={{ fontSize: '22px', fontWeight: '800', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <History size={22} color="var(--accent-cyan)" /> Scan Audit History
        </h2>
        <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>Search, filter, inspect detailed forensic reports, and export PDFs.</p>
      </div>

      <div className="cyber-card" style={{ display: 'flex', gap: '10px', flexWrap: 'wrap', alignItems: 'center' }}>
        <div style={{ flex: 1, minWidth: '220px', display: 'flex', alignItems: 'center', gap: '8px', background: 'var(--bg-secondary)', border: '1px solid var(--border-subtle)', borderRadius: '8px', padding: '0 10px' }}>
          <Search size={15} color="var(--text-dim)" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search target URL, email, or filename..."
            style={{ width: '100%', padding: '9px 0', background: 'transparent', border: 'none', outline: 'none', color: 'var(--text-main)', fontSize: '13px' }}
          />
        </div>

        <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} style={{ background: 'var(--bg-secondary)', color: 'var(--text-main)', border: '1px solid var(--border-subtle)', borderRadius: '8px', padding: '9px 12px', fontSize: '13px' }}>
          <option value="ALL">All Types</option>
          <option value="URL">URL</option>
          <option value="WEBSITE">WEBSITE</option>
          <option value="EMAIL">EMAIL</option>
          <option value="QR">QR</option>
          <option value="IMAGE">IMAGE</option>
        </select>

        <select value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)} style={{ background: 'var(--bg-secondary)', color: 'var(--text-main)', border: '1px solid var(--border-subtle)', borderRadius: '8px', padding: '9px 12px', fontSize: '13px' }}>
          <option value="ALL">All Risk Levels</option>
          <option value="LOW_RISK">Low Risk</option>
          <option value="MODERATE_RISK">Moderate Risk</option>
          <option value="MEDIUM_RISK">Medium Risk</option>
          <option value="HIGH_RISK">High Risk</option>
          <option value="CRITICAL_RISK">Critical Risk</option>
          <option value="INCONCLUSIVE">Inconclusive</option>
        </select>
      </div>

      <div className="cyber-card" style={{ overflowX: 'auto' }}>
        {loading ? (
          <p>Loading scan history...</p>
        ) : filtered.length === 0 ? (
          <p style={{ color: 'var(--text-dim)', fontSize: '13px' }}>No matching scan records found.</p>
        ) : (
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
            <thead>
              <tr style={{ borderBottom: '1px solid var(--border-subtle)', textAlign: 'left', color: 'var(--text-dim)' }}>
                <th style={{ padding: '10px' }}>ID</th>
                <th style={{ padding: '10px' }}>Type</th>
                <th style={{ padding: '10px' }}>Target</th>
                <th style={{ padding: '10px' }}>Score</th>
                <th style={{ padding: '10px' }}>Category</th>
                <th style={{ padding: '10px' }}>Date</th>
                <th style={{ padding: '10px' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((s) => (
                <tr key={s.id} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                  <td style={{ padding: '10px' }}>#{s.id}</td>
                  <td style={{ padding: '10px', fontWeight: '600' }}>{s.scanType}</td>
                  <td style={{ padding: '10px', maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{s.targetInput}</td>
                  <td style={{ padding: '10px', fontWeight: '700', color: s.riskScore > 60 ? '#ef4444' : s.riskScore > 20 ? '#f59e0b' : '#10b981' }}>{s.riskScore}</td>
                  <td style={{ padding: '10px', fontSize: '11px' }}>{s.riskCategory}</td>
                  <td style={{ padding: '10px', fontSize: '11px', color: 'var(--text-dim)' }}>{new Date(s.createdAt).toLocaleString()}</td>
                  <td style={{ padding: '10px', display: 'flex', gap: '6px' }}>
                    <Link to={`/scans/${s.id}`} className="btn-cyber-secondary" style={{ padding: '5px 8px', fontSize: '11px', textDecoration: 'none' }} title="View Report">
                      <Eye size={13} />
                    </Link>
                    <button onClick={() => downloadPdfReportBlobApi(s.id)} className="btn-cyber-secondary" style={{ padding: '5px 8px', fontSize: '11px' }} title="Download PDF">
                      <Download size={13} />
                    </button>
                    <button onClick={() => handleDelete(s.id)} className="btn-cyber-secondary" style={{ padding: '5px 8px', fontSize: '11px', color: '#f87171' }} title="Delete">
                      <Trash2 size={13} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
