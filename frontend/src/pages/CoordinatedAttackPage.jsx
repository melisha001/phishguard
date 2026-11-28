import React, { useState } from 'react';
import { GitMerge, Mail, QrCode, Globe, AlertTriangle, ArrowRight, Download } from 'lucide-react';
import { correlateAttackApi, downloadCorrelationPdfApi, downloadCorrelationJsonApi } from '../services/scanService';

export default function CoordinatedAttackPage() {
  const [emailText, setEmailText] = useState('');
  const [emlFile, setEmlFile] = useState(null);
  const [qrFile, setQrFile] = useState(null);
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleRun = async (e) => {
    e.preventDefault();
    if (!emailText.trim() && !emlFile && !qrFile && !url.trim()) {
      setError('Provide at least one input (email text/.eml, QR image, or URL).');
      return;
    }
    setLoading(true);
    setError('');
    try {
      const res = await correlateAttackApi({
        emailText: emailText.trim() || null,
        emlFile,
        qrFile,
        url: url.trim() || null
      });
      if (res.success && res.data) {
        setResult(res.data);
      } else {
        setError(res.message || 'Correlation failed');
      }
    } catch (err) {
      setError(err.response?.data?.message || err.message || 'Correlation request failed');
    } finally {
      setLoading(false);
    }
  };

  const verdictColor = result?.verdict === 'COORDINATED_ATTACK' || result?.verdict === 'MALICIOUS'
    ? '#ef4444'
    : result?.verdict === 'SUSPICIOUS' ? '#f59e0b' : '#10b981';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div>
        <h2 style={{ fontSize: '22px', fontWeight: '800', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <GitMerge size={22} color="var(--accent-cyan)" /> Coordinated Attack Investigation
        </h2>
        <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
          Correlates claims across Email, QR Code, and rendered Website (Playwright sandbox) to detect coordinated brand impersonation and quishing chains.
        </p>
      </div>

      {result?.demoMode && (
        <div style={{
          padding: '10px 14px', borderRadius: '8px', background: 'rgba(245, 158, 11, 0.16)',
          border: '1px solid rgba(245, 158, 11, 0.5)', color: '#fbbf24', fontSize: '13px', fontWeight: '700'
        }}>
          DEMO MODE ACTIVE — Local /demo/** fixtures allowed for correlation demonstration.
        </div>
      )}

      <form onSubmit={handleRun} className="cyber-card" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
        <div>
          <label style={{ display: 'block', fontSize: '12px', color: 'var(--text-dim)', marginBottom: '6px' }}>
            Email Text or Headers (optional)
          </label>
          <textarea
            rows={4}
            value={emailText}
            onChange={(e) => setEmailText(e.target.value)}
            placeholder="Paste raw email headers/body or phishing text..."
            style={{
              width: '100%', padding: '10px 12px', background: 'var(--bg-secondary)',
              border: '1px solid var(--border-subtle)', borderRadius: '8px', color: 'var(--text-main)', fontSize: '13px'
            }}
          />
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '12px' }}>
          <div>
            <label style={{ display: 'block', fontSize: '12px', color: 'var(--text-dim)', marginBottom: '6px' }}>
              .eml File (optional)
            </label>
            <input type="file" accept=".eml,.txt" onChange={(e) => setEmlFile(e.target.files?.[0] || null)} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '12px', color: 'var(--text-dim)', marginBottom: '6px' }}>
              QR Image (optional)
            </label>
            <input type="file" accept="image/*" onChange={(e) => setQrFile(e.target.files?.[0] || null)} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '12px', color: 'var(--text-dim)', marginBottom: '6px' }}>
              Destination URL (optional)
            </label>
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com/login"
              style={{
                width: '100%', padding: '8px 10px', background: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)', borderRadius: '8px', color: 'var(--text-main)', fontSize: '13px'
              }}
            />
          </div>
        </div>

        <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
          <button type="submit" disabled={loading} className="btn-cyber-primary">
            {loading ? 'Correlating Sources...' : 'Run Cross-Source Correlation'}
          </button>
          {error && <span style={{ color: '#f87171', fontSize: '13px' }}>{error}</span>}
        </div>
      </form>

      {result && (
        <>
          {/* Verdict & Score Summary */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px' }}>
            <div className="cyber-card">
              <div style={{ fontSize: '12px', color: 'var(--text-dim)' }}>Correlation Verdict</div>
              <div style={{ fontSize: '22px', fontWeight: '800', color: verdictColor, marginTop: '4px' }}>
                {result.verdict}
              </div>
              <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '6px' }}>
                {result.coordinationReason}
              </div>
            </div>

            <div className="cyber-card">
              <div style={{ fontSize: '12px', color: 'var(--text-dim)' }}>Risk Score</div>
              <div style={{ fontSize: '30px', fontWeight: '800', color: verdictColor }}>
                {result.finalScore} / {result.cap}
              </div>
              <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                {result.evidenceSum > result.finalScore
                  ? `evidence sum ${result.evidenceSum}, capped to ${result.finalScore}`
                  : `evidence sum ${result.evidenceSum}`}
              </div>
            </div>

            <div className="cyber-card">
              <div style={{ fontSize: '12px', color: 'var(--text-dim)' }}>Matched Brand &amp; OCR</div>
              <div style={{ fontSize: '18px', fontWeight: '700', marginTop: '4px' }}>
                {result.matchedBrand || 'None identified'}
              </div>
              <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '4px' }}>
                Official: {(result.officialDomains || []).join(', ') || 'N/A'}
              </div>
              <div style={{ fontSize: '11px', color: result.ocrStatus === 'INCOMPLETE' ? '#f59e0b' : '#10b981', marginTop: '4px' }}>
                OCR Status: {result.ocrStatus}
              </div>
            </div>
          </div>

          {/* Email -> QR -> Website Chain Graph */}
          <div className="cyber-card">
            <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '12px' }}>
              Attack Chain: Email -&gt; QR -&gt; Website
            </h3>
            <div style={{ display: 'flex', alignItems: 'stretch', gap: '12px', flexWrap: 'wrap' }}>
              <div style={{ flex: 1, minWidth: '200px', padding: '12px', borderRadius: '8px', background: 'rgba(15,23,42,0.6)', border: '1px solid rgba(56,189,248,0.3)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: '700', fontSize: '13px' }}>
                  <Mail size={15} color="#38bdf8" /> EMAIL
                </div>
                <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '6px' }}>
                  Sender: {result.emailSummary?.senderAddress || 'none'}<br />
                  Claimed Brand: <strong style={{ color: '#fbbf24' }}>{result.emailSummary?.claimedBrand || 'none'}</strong><br />
                  URLs: {result.emailSummary?.urls?.length || 0}
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', color: 'var(--text-dim)' }}><ArrowRight size={18} /></div>

              <div style={{ flex: 1, minWidth: '200px', padding: '12px', borderRadius: '8px', background: 'rgba(15,23,42,0.6)', border: '1px solid rgba(251,191,36,0.3)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: '700', fontSize: '13px' }}>
                  <QrCode size={15} color="#fbbf24" /> QR CODE
                </div>
                <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '6px', wordBreak: 'break-all' }}>
                  Decoded: {result.qrSummary?.decoded ? 'Yes' : 'No'}<br />
                  Payload: {result.qrSummary?.payload || 'none'}<br />
                  Shortener: {result.qrSummary?.isShortener ? 'Yes' : 'No'}
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', color: 'var(--text-dim)' }}><ArrowRight size={18} /></div>

              <div style={{ flex: 1, minWidth: '200px', padding: '12px', borderRadius: '8px', background: 'rgba(15,23,42,0.6)', border: '1px solid rgba(248,113,113,0.4)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: '700', fontSize: '13px' }}>
                  <Globe size={15} color="#f87171" /> WEBSITE
                </div>
                <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '6px', wordBreak: 'break-all' }}>
                  Final Domain: <strong style={{ color: '#f87171' }}>{result.websiteSummary?.finalDomain || 'none'}</strong><br />
                  Site Brand: {result.websiteSummary?.claimedBrand || 'none'}<br />
                  Redirects/Popups: {result.websiteSummary?.redirectCount ?? 0} / {result.websiteSummary?.popupCount ?? 0}
                </div>
              </div>
            </div>
          </div>

          {/* Evidence List */}
          <div className="cyber-card">
            <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '10px' }}>
              Linked Evidence ({result.evidenceItems?.length || 0})
            </h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              {(result.evidenceItems || []).map((ev, i) => (
                <div key={i} style={{ padding: '8px 10px', borderRadius: '6px', background: 'rgba(15,23,42,0.5)', border: '1px solid rgba(148,163,184,0.2)', fontSize: '12px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: '8px' }}>
                    <span>
                      <strong style={{ color: ev.tier === 'STRONG' ? '#f87171' : '#fbbf24' }}>[{ev.source} | {ev.tier}]</strong>{' '}
                      <strong>{ev.category}</strong>
                    </span>
                    <span style={{ fontWeight: '700', color: '#f87171' }}>+{ev.scoreContribution} pts</span>
                  </div>
                  <div style={{ color: 'var(--text-muted)', marginTop: '3px' }}>{ev.description}</div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', color: 'var(--text-dim)', marginTop: '2px' }}>
                    Trigger: {ev.triggerTextOrUrl}
                  </div>
                </div>
              ))}
            </div>

            <div style={{ display: 'flex', gap: '10px', marginTop: '14px', flexWrap: 'wrap' }}>
              <button onClick={() => downloadCorrelationPdfApi(result.correlationId)} className="btn-cyber-primary">
                <Download size={15} /> Download PDF
              </button>
              <button onClick={() => downloadCorrelationJsonApi(result.correlationId)} className="btn-cyber-secondary">
                Export JSON
              </button>
            </div>
          </div>

          {/* Limitations */}
          <div className="cyber-card">
            <h3 style={{ fontSize: '14px', fontWeight: '700', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <AlertTriangle size={15} color="#f59e0b" /> Honest Limitations
            </h3>
            <ul style={{ paddingLeft: '18px', fontSize: '12px', color: 'var(--text-muted)', margin: 0 }}>
              {(result.limitations || []).map((l, idx) => <li key={idx}>{l}</li>)}
            </ul>
          </div>
        </>
      )}
    </div>
  );
}
