import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import { FileText, Download, ArrowLeft } from 'lucide-react';
import { fetchScanByIdApi, getUrlScanDetailsApi, downloadPdfReportBlobApi } from '../services/scanService';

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

        <button onClick={() => downloadPdfReportBlobApi(id)} className="btn-cyber-primary">
          <Download size={15} /> Download PDF Report
        </button>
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
