import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, ShieldCheck, AlertTriangle, GitCompare, Cpu, Globe, Lock } from 'lucide-react';
import { scanWebsiteApi, downloadPdfReportBlobApi } from '../services/scanService';

export default function WebsiteAnalyzerPage() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!url.trim()) return;
    setLoading(true);
    setError('');
    try {
      const res = await scanWebsiteApi(url.trim());
      if (res.success && res.data) {
        setResult(res.data);
      } else {
        setError(res.message || 'Analysis failed');
      }
    } catch (err) {
      setError(err.response?.data?.message || err.message || 'Failed to analyze website');
    } finally {
      setLoading(false);
    }
  };

  const dyn = result?.dynamicBehaviorResult;
  const web = result?.webContentResult;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div>
        <h2 style={{ fontSize: '22px', fontWeight: '800', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Activity size={22} color="var(--accent-cyan)" /> Hybrid Static & Dynamic Website Analyzer
        </h2>
        <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
          Combines SSRF-safe Jsoup HTML inspection with an isolated Playwright Java browser sandbox and temporal snapshot tracking.
        </p>
      </div>

      <div className="cyber-card">
        <form onSubmit={handleAnalyze} style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
          <input
            type="text"
            required
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com/login"
            style={{
              flex: 1, minWidth: '240px', padding: '11px 14px', background: 'var(--bg-secondary)',
              border: '1px solid var(--border-subtle)', borderRadius: '8px', color: 'var(--text-main)', fontSize: '14px'
            }}
          />
          <button type="submit" disabled={loading} className="btn-cyber-primary">
            {loading ? 'Running Hybrid Inspection...' : 'Run Hybrid Website Scan'}
          </button>
        </form>
        {error && <p style={{ color: '#f87171', fontSize: '13px', marginTop: '10px' }}>{error}</p>}
      </div>

      {result && (
        <>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px' }}>
            <div className="cyber-card">
              <div style={{ fontSize: '12px', color: 'var(--text-dim)' }}>Composite Risk Score</div>
              <div style={{ fontSize: '34px', fontWeight: '800', color: result.riskScore > 60 ? '#ef4444' : result.riskScore > 20 ? '#f59e0b' : '#10b981' }}>
                {result.riskScore} / 100
              </div>
              <div style={{ fontSize: '12px', fontWeight: '700', marginTop: '4px' }}>{result.verdict}</div>
            </div>

            <div className="cyber-card">
              <div style={{ fontSize: '12px', color: 'var(--text-dim)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <Cpu size={14} /> Weka ML Prediction (Separate)
              </div>
              <div style={{ fontSize: '20px', fontWeight: '700', textTransform: 'uppercase', marginTop: '6px' }}>
                {result.machineLearningResult?.predictedClass || 'N/A'}
              </div>
              <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '4px' }}>
                Confidence: {result.machineLearningResult?.confidence ?? 0}% | Rule Score: {result.ruleScore ?? result.riskScore}
              </div>
            </div>

            <div className="cyber-card">
              <div style={{ fontSize: '12px', color: 'var(--text-dim)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <Lock size={14} /> Dynamic Sandbox Status
              </div>
              <div style={{ fontSize: '18px', fontWeight: '700', marginTop: '6px', color: dyn?.status === 'COMPLETED' ? '#10b981' : '#f59e0b' }}>
                {dyn?.status || 'UNAVAILABLE'}
              </div>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '4px' }}>
                {dyn?.statusReason || 'Static analysis only'}
              </div>
            </div>
          </div>

          {/* Static vs Dynamic Comparison */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '16px' }}>
            <div className="cyber-card">
              <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '12px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Globe size={16} color="var(--accent-cyan)" /> Static Analysis (Jsoup)
              </h3>
              <div style={{ fontSize: '13px', color: 'var(--text-muted)', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <div>Page Title: <strong style={{ color: 'var(--text-main)' }}>{web?.pageTitle || 'N/A'}</strong></div>
                <div>Forms: <strong>{web?.formCount ?? 0}</strong> | Password Fields: <strong>{web?.passwordFieldCount ?? 0}</strong></div>
                <div>Redirects: <strong>{web?.redirectCount ?? 0}</strong> | SSRF Blocked: <strong>{web?.ssrfBlocked ? 'Yes' : 'No'}</strong></div>
                <div>External Form Hosts: <strong>{(web?.externalFormDestinations || []).join(', ') || 'None'}</strong></div>
              </div>
            </div>

            <div className="cyber-card">
              <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '12px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Activity size={16} color="var(--accent-blue)" /> Dynamic Behaviour (Playwright)
              </h3>
              <div style={{ fontSize: '13px', color: 'var(--text-muted)', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <div>Observed Title: <strong style={{ color: 'var(--text-main)' }}>{dyn?.dynamicTitle || 'Unavailable'}</strong></div>
                <div>JS Forms: <strong>{dyn?.dynamicFormCount ?? 0}</strong> | JS Password Fields: <strong>{dyn?.dynamicPasswordFieldCount ?? 0}</strong></div>
                <div>DOM Nodes: <strong>{dyn?.domNodeCount ?? 0}</strong> | Client Redirect: <strong>{dyn?.clientSideRedirectDetected ? 'Yes' : 'No'}</strong></div>
                <div>External Requests: <strong>{(dyn?.observedExternalRequestDomains || []).slice(0, 5).join(', ') || 'None'}</strong></div>
              </div>
            </div>
          </div>

          {/* Temporal Mutation Alert if rescan */}
          {result.mutationSummary && (
            <div className="cyber-card" style={{ borderColor: 'rgba(245, 158, 11, 0.45)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
                <h3 style={{ fontSize: '15px', fontWeight: '700', color: '#f59e0b', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <GitCompare size={16} /> Temporal Mutation Detected ({result.mutationSummary.mutationSeverity})
                </h3>
                {result.websiteSnapshotId && (
                  <Link to={`/websites/compare?websiteId=${result.websiteSnapshotId}`} className="btn-cyber-secondary" style={{ textDecoration: 'none', padding: '6px 12px', fontSize: '12px' }}>
                    Open Full Comparison
                  </Link>
                )}
              </div>
              <p style={{ fontSize: '13px', color: 'var(--text-main)', marginTop: '8px' }}>{result.mutationSummary.changeSummary}</p>
            </div>
          )}

          {/* Explainable Indicators & Actions */}
          <div className="cyber-card">
            <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '10px' }}>Explainable Indicators & Actions</h3>
            <ul style={{ paddingLeft: '18px', fontSize: '13px', color: 'var(--text-muted)', marginBottom: '14px' }}>
              {(result.detectedIndicators || []).length === 0 ? (
                <li>No suspicious indicators detected.</li>
              ) : (
                result.detectedIndicators.map((ind, idx) => <li key={idx}>{ind}</li>)
              )}
            </ul>
            <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
              {result.websiteSnapshotId && (
                <Link to={`/websites/compare?websiteId=${result.websiteSnapshotId}`} className="btn-cyber-secondary" style={{ textDecoration: 'none' }}>
                  <GitCompare size={15} /> View Temporal Timeline
                </Link>
              )}
              {result.scanId && (
                <button onClick={() => downloadPdfReportBlobApi(result.scanId)} className="btn-cyber-primary">
                  <ShieldCheck size={15} /> Download PDF Report
                </button>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
