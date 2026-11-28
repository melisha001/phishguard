import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import { FileText, Download, ArrowLeft } from 'lucide-react';
import { fetchScanByIdApi, getUrlScanDetailsApi, downloadPdfReportBlobApi, downloadJsonReportApi } from '../services/scanService';

export default function DetailedScanReportPage() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [details, setDetails] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    async function load() {
      try {
        const base = await fetchScanByIdApi(id);
        if (base.success) setScan(base.data);
        const det = await getUrlScanDetailsApi(id);
        if (det.success) setDetails(det.data);
      } catch (err) {
        setError(err.response?.data?.message || err.message || 'Failed to load report');
      } finally {
        setLoading(false);
      }
    }
    load();
  }, [id]);

  if (loading) return <div className="cyber-card">Loading forensic scan report...</div>;
  if (error) return <div className="cyber-card" style={{ color: '#f87171' }}>{error}</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
        <div>
          <Link to="/history" style={{ color: 'var(--accent-cyan)', textDecoration: 'none', fontSize: '12px', display: 'inline-flex', alignItems: 'center', gap: '4px', marginBottom: '6px' }}>
            <ArrowLeft size={14} /> Back to Scan History
          </Link>
          <h2 style={{ fontSize: '22px', fontWeight: '800', display: 'flex', alignItems: 'center', gap: '10px' }}>
            <FileText size={22} color="var(--accent-cyan)" /> Forensic Scan Report #{id}
          </h2>
        </div>

        <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
          <button onClick={() => downloadPdfReportBlobApi(id)} className="btn-cyber-primary">
            <Download size={15} /> Download PDF Report
          </button>
          <button onClick={() => downloadJsonReportApi(id)} className="btn-cyber-secondary" style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <Download size={15} /> Export JSON
          </button>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px' }}>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)' }}>Risk Score</div>
          <div style={{ fontSize: '34px', fontWeight: '800', color: (scan?.riskScore || 0) > 60 ? '#ef4444' : '#10b981' }}>
            {scan?.riskScore ?? details?.riskScore} / 100
          </div>
          <div style={{ fontSize: '12px', fontWeight: '700' }}>{scan?.riskCategory}</div>
        </div>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)' }}>Scan Type & Verdict</div>
          <div style={{ fontSize: '18px', fontWeight: '700', marginTop: '6px' }}>{scan?.scanType}</div>
          <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '4px' }}>{details?.verdict}</div>
        </div>
        <div className="cyber-card">
          <div style={{ fontSize: '12px', color: 'var(--text-dim)' }}>ML & Rule Separation</div>
          <div style={{ fontSize: '14px', fontWeight: '600', marginTop: '6px' }}>
            ML: {details?.machineLearningResult?.predictedClass || 'N/A'} ({details?.machineLearningResult?.confidence ?? 0}%)
          </div>
          <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '4px' }}>
            Rule Score: {details?.ruleScore ?? scan?.riskScore} / 100
          </div>
        </div>
      </div>

      <div className="cyber-card">
        <div style={{ fontSize: '12px', color: 'var(--text-dim)', marginBottom: '4px' }}>Scanned Target</div>
        <div style={{ fontSize: '14px', fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>{scan?.targetInput}</div>
      </div>

      {details?.scoreBreakdown && (
        <div className="cyber-card">
          <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '10px' }}>Score Breakdown (Tiered Scoring)</h3>
          <div style={{ display: 'flex', gap: '16px', flexWrap: 'wrap', fontSize: '13px', marginBottom: '8px' }}>
            <span>INFO: <strong>{details.scoreBreakdown.infoPoints ?? 0}</strong> pts</span>
            <span>WEAK (capped at 15): <strong>{details.scoreBreakdown.weakPoints ?? 0}</strong> pts</span>
            <span>STRONG: <strong>{details.scoreBreakdown.strongPoints ?? 0}</strong> pts</span>
            <span>Total: <strong>{details.scoreBreakdown.totalScore ?? scan?.riskScore} / 100</strong></span>
          </div>
        </div>
      )}

      {(details?.evidenceItems || []).length > 0 && (
        <div className="cyber-card">
          <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '10px' }}>Evidence Timeline</h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {details.evidenceItems.map((ev, idx) => (
              <div key={idx} style={{ padding: '10px', borderRadius: '6px', background: 'rgba(15, 23, 42, 0.5)', border: '1px solid rgba(148, 163, 184, 0.2)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap', marginBottom: '4px' }}>
                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                    <span style={{ fontSize: '11px', fontWeight: '700', padding: '2px 6px', borderRadius: '4px', background: ev.tier === 'STRONG' ? 'rgba(239,68,68,0.2)' : ev.tier === 'WEAK' ? 'rgba(245,158,11,0.2)' : 'rgba(56,189,248,0.15)', color: ev.tier === 'STRONG' ? '#f87171' : ev.tier === 'WEAK' ? '#fbbf24' : '#38bdf8' }}>
                      {ev.tier}
                    </span>
                    <span style={{ fontSize: '11px', fontFamily: 'var(--font-mono)', color: 'var(--text-dim)' }}>{ev.trigger || 'STATIC'}</span>
                    <strong style={{ fontSize: '13px' }}>{ev.category}</strong>
                  </div>
                  <span style={{ fontSize: '12px', fontWeight: '700', color: ev.scoreContribution > 0 ? '#f87171' : 'var(--text-muted)' }}>
                    {ev.scoreContribution > 0 ? `+${ev.scoreContribution}` : ev.scoreContribution} pts
                  </span>
                </div>
                <div style={{ fontSize: '13px', color: 'var(--text-muted)' }}>{ev.description}</div>
                {(ev.clickedElement || ev.declaredHref || ev.actualDestination || ev.scriptSource) && (
                  <div style={{ fontSize: '11px', fontFamily: 'var(--font-mono)', color: 'var(--text-dim)', marginTop: '6px', display: 'flex', flexDirection: 'column', gap: '2px' }}>
                    {ev.clickedElement && <div>Element: {ev.clickedElement}</div>}
                    {(ev.declaredHref || ev.actualDestination) && (
                      <div>Href: {ev.declaredHref || 'N/A'} -&gt; Dest: {ev.actualDestination || 'N/A'}</div>
                    )}
                    {ev.scriptSource && <div>Script: {ev.scriptSource}</div>}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="cyber-card">
        <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '10px' }}>Detected Risk Indicators</h3>
        <ul style={{ paddingLeft: '18px', fontSize: '13px', color: 'var(--text-muted)' }}>
          {(details?.detectedIndicators || []).length === 0 ? (
            <li>No risk indicators recorded for this scan.</li>
          ) : (
            details.detectedIndicators.map((ind, i) => <li key={i}>{ind}</li>)
          )}
        </ul>
      </div>

      <div className="cyber-card">
        <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '10px' }}>Security Recommendations</h3>
        <ul style={{ paddingLeft: '18px', fontSize: '13px', color: 'var(--text-muted)' }}>
          {(details?.recommendations || []).map((rec, i) => <li key={i}>{rec}</li>)}
        </ul>
      </div>
    </div>
  );
}
