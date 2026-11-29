import React, { useState, useEffect } from 'react';
import { useSearchParams, Link } from 'react-router-dom';
import { GitCompare, RefreshCw, ArrowUpRight, ArrowDownRight, Minus, Clock, AlertTriangle, CheckCircle2 } from 'lucide-react';
import {
  fetchTrackedWebsitesApi,
  compareWebsiteScansApi,
  rescanWebsiteApi
} from '../services/scanService';

export default function WebsiteComparisonPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedIdParam = searchParams.get('websiteId');

  const [websites, setWebsites] = useState([]);
  const [selectedId, setSelectedId] = useState(selectedIdParam ? Number(selectedIdParam) : null);
  const [comparison, setComparison] = useState(null);
  const [loading, setLoading] = useState(true);
  const [rescanning, setRescanning] = useState(false);

  const loadWebsites = async () => {
    try {
      const res = await fetchTrackedWebsitesApi();
      if (res.success && res.data) {
        setWebsites(res.data);
        if (!selectedId && res.data.length > 0) {
          setSelectedId(res.data[0].id);
        }
      }
    } catch (err) {
      console.error('Failed to load tracked websites', err);
    } finally {
      setLoading(false);
    }
  };

  const loadComparison = async (websiteId) => {
    if (!websiteId) return;
    try {
      const res = await compareWebsiteScansApi(websiteId);
      if (res.success && res.data) {
        setComparison(res.data);
      }
    } catch (err) {
      console.error('Failed to load comparison', err);
    }
  };

  useEffect(() => {
    loadWebsites();
  }, []);

  useEffect(() => {
    if (selectedId) {
      loadComparison(selectedId);
    }
  }, [selectedId]);

  const handleSelectWebsite = (id) => {
    setSelectedId(id);
    setSearchParams({ websiteId: String(id) });
  };

  const handleManualRescan = async () => {
    if (!selectedId) return;
    setRescanning(true);
    try {
      const res = await rescanWebsiteApi(selectedId);
      if (res.success && res.data?.websiteSnapshotId) {
        const newSnapId = res.data.websiteSnapshotId;
        await loadWebsites();
        setSelectedId(newSnapId);
        setSearchParams({ websiteId: String(newSnapId) });
        await loadComparison(newSnapId);
      }
    } catch (err) {
      alert('Rescan failed: ' + (err.response?.data?.message || err.message));
    } finally {
      setRescanning(false);
    }
  };

  const ev = comparison?.changeEvent;
  const prev = comparison?.previousSnapshot;
  const curr = comparison?.currentSnapshot;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
        <div>
          <h2 style={{ fontSize: '22px', fontWeight: '800', display: 'flex', alignItems: 'center', gap: '10px' }}>
            <GitCompare size={22} color="var(--accent-cyan)" /> Website Mutation Monitor
          </h2>
          <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
            Compare website snapshots across rescans to detect newly injected password fields, external form targets, visual shifts, and redirect mutations.
          </p>
        </div>

        {selectedId && (
          <button onClick={handleManualRescan} disabled={rescanning} className="btn-cyber-primary">
            <RefreshCw size={15} className={rescanning ? 'spin' : ''} />
            {rescanning ? 'Rescanning Website...' : 'Re-scan and Compare'}
          </button>
        )}
      </div>

      {loading ? (
        <div className="cyber-card">Loading tracked website snapshots...</div>
      ) : websites.length === 0 ? (
        <div className="cyber-card" style={{ textAlign: 'center', padding: '40px' }}>
          <p style={{ color: 'var(--text-muted)', marginBottom: '14px' }}>
            No tracked website snapshots yet. Run a URL or Hybrid Website scan first to create a baseline.
          </p>
          <Link to="/scanner/website" className="btn-cyber-primary" style={{ textDecoration: 'none' }}>
            Go to Website Analyzer
          </Link>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(240px, 300px) 1fr', gap: '20px', alignItems: 'start' }}>
          {/* Tracked Websites List */}
          <div className="cyber-card" style={{ padding: '14px' }}>
            <div style={{ fontSize: '12px', fontWeight: '700', color: 'var(--text-dim)', textTransform: 'uppercase', marginBottom: '10px' }}>
              Tracked Websites ({websites.length})
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              {websites.map((w) => (
                <button
                  key={w.id}
                  onClick={() => handleSelectWebsite(w.id)}
                  style={{
                    textAlign: 'left',
                    padding: '10px',
                    borderRadius: '8px',
                    border: selectedId === w.id ? '1px solid var(--accent-cyan)' : '1px solid var(--border-subtle)',
                    background: selectedId === w.id ? 'rgba(6, 182, 212, 0.1)' : 'var(--bg-secondary)',
                    color: 'var(--text-main)',
                    cursor: 'pointer'
                  }}
                >
                  <div style={{ fontSize: '12px', fontWeight: '600', wordBreak: 'break-all' }}>{w.canonicalUrl}</div>
                  <div style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '4px', display: 'flex', justifyContent: 'space-between' }}>
                    <span>v{w.versionNumber}</span>
                    <span>Score: {w.riskScore}</span>
                  </div>
                </button>
              ))}
            </div>
          </div>

          {/* Comparison Panel */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            {comparison?.baselineOnly ? (
              <div className="cyber-card">
                <h3 style={{ fontSize: '16px', fontWeight: '700', marginBottom: '8px' }}>Baseline Snapshot Recorded (v1)</h3>
                <p style={{ fontSize: '13px', color: 'var(--text-muted)', marginBottom: '12px' }}>{comparison.message}</p>
                <div style={{ fontSize: '13px', color: 'var(--text-main)' }}>
                  URL: <code>{curr?.canonicalUrl}</code> | Risk Score: <strong>{curr?.riskScore}</strong> | Forms: <strong>{curr?.formCount}</strong> | Password Fields: <strong>{curr?.passwordFieldCount}</strong>
                </div>
              </div>
            ) : ev && prev && curr ? (
              <>
                {/* Score Delta Header */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '14px' }}>
                  <div className="cyber-card">
                    <div style={{ fontSize: '11px', color: 'var(--text-dim)' }}>Previous Scan (v{prev.versionNumber})</div>
                    <div style={{ fontSize: '28px', fontWeight: '800' }}>{ev.previousRiskScore}</div>
                    <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>{prev.riskCategory}</div>
                  </div>

                  <div className="cyber-card">
                    <div style={{ fontSize: '11px', color: 'var(--text-dim)' }}>Current Scan (v{curr.versionNumber})</div>
                    <div style={{ fontSize: '28px', fontWeight: '800', color: ev.currentRiskScore > 60 ? '#ef4444' : '#10b981' }}>
                      {ev.currentRiskScore}
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>{curr.riskCategory}</div>
                  </div>

                  <div className="cyber-card">
                    <div style={{ fontSize: '11px', color: 'var(--text-dim)' }}>Risk Score Delta</div>
                    <div style={{
                      fontSize: '28px', fontWeight: '800', display: 'flex', alignItems: 'center', gap: '6px',
                      color: ev.riskScoreDelta > 0 ? '#ef4444' : ev.riskScoreDelta < 0 ? '#10b981' : 'var(--text-muted)'
                    }}>
                      {ev.riskScoreDelta > 0 ? <ArrowUpRight size={22} /> : ev.riskScoreDelta < 0 ? <ArrowDownRight size={22} /> : <Minus size={22} />}
                      {ev.riskScoreDelta > 0 ? `+${ev.riskScoreDelta}` : ev.riskScoreDelta}
                    </div>
                    <div style={{ fontSize: '11px', fontWeight: '700', color: ev.mutationSeverity === 'CRITICAL' ? '#ef4444' : '#f59e0b' }}>
                      Severity: {ev.mutationSeverity}
                    </div>
                  </div>
                </div>

                {/* Explanation Summary & Similarity Metrics */}
                <div className="cyber-card">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px', marginBottom: '8px' }}>
                    <h3 style={{ fontSize: '15px', fontWeight: '700', display: 'flex', alignItems: 'center', gap: '8px', margin: 0 }}>
                      {ev.mutationSeverity === 'NONE' || ev.mutationSeverity === 'BENIGN'
                        ? <CheckCircle2 size={16} color="#10b981" />
                        : <AlertTriangle size={16} color="#f59e0b" />}
                      Explainable Mutation Summary
                    </h3>
                    <div style={{ display: 'flex', gap: '12px', fontSize: '12px', color: 'var(--text-muted)' }}>
                      <span>Text Sim: <strong>{ev.textSimilarityPercent ?? 'N/A'}%</strong></span>
                      <span>DOM Sim: <strong>{ev.domSimilarityPercent ?? 'N/A'}%</strong></span>
                      <span>Visual Sim: <strong>{ev.visualSimilarityPercent ?? 'N/A'}%</strong></span>
                      {ev.limitedComparison && <span style={{ color: '#f59e0b', fontWeight: '700' }}>LIMITED</span>}
                    </div>
                  </div>
                  <p style={{ fontSize: '14px', color: 'var(--text-main)', lineHeight: 1.6 }}>{ev.changeSummary}</p>
                </div>

                {/* Side-by-Side Screenshots */}
                {(prev.screenshotPath || curr.screenshotPath) && (
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '14px' }}>
                    <div className="cyber-card">
                      <div style={{ fontSize: '12px', fontWeight: '700', marginBottom: '8px' }}>Previous Screenshot (v{prev.versionNumber})</div>
                      {prev.screenshotPath ? (
                        <img
                          src={`${import.meta.env.VITE_API_URL || 'http://localhost:8080/api'}/websites/screenshots/${prev.screenshotPath.split(/[\\/]/).pop()}`}
                          alt={`Previous v${prev.versionNumber}`}
                          style={{ width: '100%', borderRadius: '6px', border: '1px solid var(--border-subtle)' }}
                        />
                      ) : (
                        <div style={{ fontSize: '12px', color: 'var(--text-dim)' }}>No screenshot captured</div>
                      )}
                    </div>
                    <div className="cyber-card">
                      <div style={{ fontSize: '12px', fontWeight: '700', marginBottom: '8px' }}>Current Screenshot (v{curr.versionNumber})</div>
                      {curr.screenshotPath ? (
                        <img
                          src={`${import.meta.env.VITE_API_URL || 'http://localhost:8080/api'}/websites/screenshots/${curr.screenshotPath.split(/[\\/]/).pop()}`}
                          alt={`Current v${curr.versionNumber}`}
                          style={{ width: '100%', borderRadius: '6px', border: '1px solid var(--border-subtle)' }}
                        />
                      ) : (
                        <div style={{ fontSize: '12px', color: 'var(--text-dim)' }}>No screenshot captured</div>
                      )}
                    </div>
                  </div>
                )}

                {/* Diff Details */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '14px' }}>
                  <div className="cyber-card">
                    <div style={{ fontSize: '13px', fontWeight: '700', color: '#f87171', marginBottom: '8px' }}>Added Elements</div>
                    <p style={{ fontSize: '12px', color: 'var(--text-muted)' }}>{ev.addedElements || 'None'}</p>
                  </div>
                  <div className="cyber-card">
                    <div style={{ fontSize: '13px', fontWeight: '700', color: '#38bdf8', marginBottom: '8px' }}>Modified Elements</div>
                    <p style={{ fontSize: '12px', color: 'var(--text-muted)' }}>{ev.modifiedElements || 'None'}</p>
                  </div>
                  <div className="cyber-card">
                    <div style={{ fontSize: '13px', fontWeight: '700', color: '#94a3b8', marginBottom: '8px' }}>Removed Elements</div>
                    <p style={{ fontSize: '12px', color: 'var(--text-muted)' }}>{ev.removedElements || 'None'}</p>
                  </div>
                </div>

                {/* Version Timeline */}
                <div className="cyber-card">
                  <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '12px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <Clock size={16} color="var(--accent-cyan)" /> Scan Version Timeline
                  </h3>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {(comparison.versions || []).map((v) => (
                      <div key={v.id} style={{
                        display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px',
                        padding: '10px 12px', background: 'var(--bg-secondary)', borderRadius: '8px', fontSize: '12px'
                      }}>
                        <span><strong>v{v.versionNumber}</strong> — {v.pageTitle || 'Untitled'}</span>
                        <span>Forms: {v.formCount} | Pwd: {v.passwordFieldCount} | Score: <strong>{v.riskScore}</strong></span>
                        <span style={{ color: 'var(--text-dim)' }}>{new Date(v.createdAt).toLocaleString()}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
}
