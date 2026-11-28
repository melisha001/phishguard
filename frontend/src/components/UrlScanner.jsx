import React, { useState, useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import { scanUrlApi } from '../services/scanService';
import { 
  Search, 
  ShieldAlert, 
  ShieldCheck, 
  AlertTriangle, 
  CheckCircle, 
  ExternalLink,
  ChevronRight,
  Info,
  Cpu,
  Lock,
  Globe,
  FileCode,
  ShieldX
} from 'lucide-react';

export default function UrlScanner() {
  const [searchParams] = useSearchParams();
  const [url, setUrl] = useState(() => searchParams.get('url') || '');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const paramUrl = searchParams.get('url');
    if (paramUrl) setUrl(paramUrl);
  }, [searchParams]);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    if (!url.trim()) return;

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const res = await scanUrlApi(url);
      if (res.success && res.data) {
        setResult(res.data);
      } else {
        setError(res.message || 'Scan failed');
      }
    } catch (err) {
      if (err.code === 'ECONNABORTED' || (err.message && err.message.toLowerCase().includes('timeout'))) {
        setError('URL scan timed out waiting for the target server. The destination may be slow or unreachable.');
      } else {
        setError(err.response?.data?.message || err.message || 'Failed to analyze URL');
      }
    } finally {
      setLoading(false);
    }
  };

  const sampleUrls = [
    { label: 'Legitimate HTTPS', url: 'https://www.google.com' },
    { label: 'SSRF Loopback Block', url: 'http://127.0.0.1:8080/admin' },
    { label: 'Typosquat Impersonator', url: 'http://paypa1-security-verify.com/account' },
    { label: 'Shortener Link', url: 'http://bit.ly/secure-banking-update' }
  ];

  const getScoreColor = (score, category) => {
    if (category === 'BLOCKED') return '#ef4444';
    if (category === 'INCONCLUSIVE') return '#f59e0b';
    if (score <= 20) return '#10b981';
    if (score <= 40) return '#3b82f6';
    if (score <= 60) return '#f59e0b';
    if (score <= 80) return '#f97316';
    return '#ef4444';
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      {/* Scanner Input Card */}
      <div className="cyber-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '16px' }}>
          <Search size={22} color="var(--accent-cyan)" />
          <h2 style={{ fontSize: '18px', fontWeight: '700' }}>Multi-Layer URL & Content Threat Scanner</h2>
        </div>
        <p style={{ fontSize: '14px', color: 'var(--text-muted)', marginBottom: '20px' }}>
          Full stack analysis combining lexical anomalies, Weka ML classification, SSL certificates, DNS resolution, and SSRF-safe content inspection.
        </p>

        <form onSubmit={handleScan} style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="e.g. https://www.google.com or http://login-paypal-verify.com"
            style={{
              flex: 1,
              minWidth: '280px',
              padding: '12px 16px',
              background: 'var(--bg-secondary)',
              border: '1px solid var(--border-subtle)',
              borderRadius: '8px',
              color: 'var(--text-main)',
              fontSize: '14px',
              outline: 'none'
            }}
          />
          <button
            type="submit"
            disabled={loading}
            className="btn-cyber-primary"
            style={{ padding: '12px 24px', fontSize: '14px' }}
          >
            {loading ? 'Analyzing Target...' : 'Scan URL'}
          </button>
        </form>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '16px', flexWrap: 'wrap' }}>
          <span style={{ fontSize: '12px', color: 'var(--text-dim)' }}>Try samples:</span>
          {sampleUrls.map((s, idx) => (
            <button
              key={idx}
              type="button"
              onClick={() => setUrl(s.url)}
              style={{
                background: 'rgba(30, 48, 82, 0.4)',
                border: '1px solid var(--border-subtle)',
                borderRadius: '6px',
                padding: '4px 10px',
                fontSize: '11px',
                color: 'var(--accent-cyan)',
                cursor: 'pointer'
              }}
            >
              {s.label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div style={{
          background: 'rgba(239, 68, 68, 0.1)',
          border: '1px solid rgba(239, 68, 68, 0.3)',
          borderRadius: '10px',
          padding: '16px',
          color: '#f87171',
          display: 'flex',
          gap: '12px',
          alignItems: 'center'
        }}>
          <AlertTriangle size={20} />
          <span>{error}</span>
        </div>
      )}

      {/* Analysis Results View */}
      {result && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '20px' }}>
          
          {/* Card 1: Score & Verdict */}
          <div className="cyber-card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
                <span style={{ fontSize: '12px', textTransform: 'uppercase', color: 'var(--text-dim)', fontWeight: '700' }}>
                  Risk Assessment
                </span>
                <span style={{
                  padding: '4px 10px',
                  borderRadius: '6px',
                  fontSize: '11px',
                  fontWeight: '700',
                  color: getScoreColor(result.riskScore, result.riskCategory),
                  background: `${getScoreColor(result.riskScore, result.riskCategory)}22`
                }}>
                  {result.riskCategory}
                </span>
              </div>

              <div style={{ display: 'flex', alignItems: 'baseline', gap: '10px', marginBottom: '8px' }}>
                <span style={{ fontSize: '56px', fontWeight: '800', color: getScoreColor(result.riskScore, result.riskCategory), lineHeight: 1 }}>
                  {result.riskScore ?? 'N/A'}
                </span>
                {result.riskScore !== null && result.riskScore !== undefined && (
                  <span style={{ fontSize: '18px', color: 'var(--text-dim)' }}>/ 100</span>
                )}
              </div>

              <h3 style={{ fontSize: '17px', fontWeight: '700', color: 'var(--text-main)', marginTop: '4px' }}>
                {result.verdict}
              </h3>
            </div>

            <div style={{ marginTop: '16px', paddingTop: '14px', borderTop: '1px solid var(--border-subtle)' }}>
              <span style={{ fontSize: '11px', color: 'var(--text-dim)', display: 'block', marginBottom: '4px' }}>
                Target Analyzed
              </span>
              <span style={{ fontSize: '12px', color: 'var(--text-muted)', wordBreak: 'break-all', fontFamily: 'var(--font-mono)' }}>
                {result.scannedUrl}
              </span>
            </div>
          </div>

          {/* Card 2: Weka Machine Learning Classifier */}
          <div className="cyber-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
              <h3 style={{ fontSize: '15px', fontWeight: '700', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Cpu size={18} color="var(--accent-purple)" />
                Weka ML Random Forest
              </h3>
              <span style={{ fontSize: '10px', color: 'var(--accent-cyan)', background: 'rgba(6, 182, 212, 0.1)', padding: '2px 8px', borderRadius: '4px' }}>
                AI Layer
              </span>
            </div>

            {result.machineLearningResult && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '13px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '6px' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Class (Lexical-Only)</span>
                  <span style={{
                    fontWeight: '700',
                    color: result.machineLearningResult.predictedClass === 'phishing' ? '#ef4444' : '#94a3b8',
                    textTransform: 'uppercase'
                  }}>
                    {result.machineLearningResult.predictedClass}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '6px' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Confidence</span>
                  <span style={{ fontWeight: '600' }}>{result.machineLearningResult.confidence}%</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '6px' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Phishing Prob.</span>
                  <span style={{ color: '#f87171', fontWeight: '600' }}>{result.machineLearningResult.phishingProbability}%</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Cross-Validation</span>
                  <span style={{ color: '#34d399', fontWeight: '600' }}>{result.machineLearningResult.crossValidationAccuracy}%</span>
                </div>
                {result.machineLearningResult.assessmentNote && (
                  <div style={{ fontSize: '11px', color: '#f59e0b', marginTop: '4px', paddingTop: '6px', borderTop: '1px solid var(--border-subtle)' }}>
                    {result.machineLearningResult.assessmentNote}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Card 3: SSL Certificate & Domain Analysis */}
          <div className="cyber-card">
            <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Lock size={18} color="var(--accent-cyan)" />
              SSL & Domain Verification
            </h3>

            {result.domainAndSslResult && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '13px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '6px' }}>
                  <span style={{ color: 'var(--text-muted)' }}>SSL Validity</span>
                  <span style={{ fontWeight: '600', color: result.domainAndSslResult.sslValid ? '#34d399' : '#f87171' }}>
                    {result.domainAndSslResult.sslValid ? 'Valid TLS Certificate' : 'Invalid / Inactive'}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '6px' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Resolved IP</span>
                  <span style={{ fontFamily: 'var(--font-mono)' }}>{result.domainAndSslResult.resolvedIp || 'Unresolved'}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '6px' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Certificate Issuer</span>
                  <span style={{ fontSize: '11px', maxWidth: '170px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {result.domainAndSslResult.sslIssuer || 'N/A'}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Days to Expiration</span>
                  <span style={{ fontWeight: '600' }}>
                    {result.domainAndSslResult.daysUntilExpiry > 0 ? `${result.domainAndSslResult.daysUntilExpiry} days` : 'Expired'}
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* Card 4: Safe Web Content Analysis (SSRF Safe) */}
          <div className="cyber-card">
            <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <FileCode size={18} color="var(--accent-blue)" />
              Safe Website Content
            </h3>

            {result.webContentResult && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '13px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '6px' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Page Title</span>
                  <span style={{ fontWeight: '600', maxWidth: '180px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {result.webContentResult.pageTitle || '(No Title)'}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '6px' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Redirect Count</span>
                  <span>
                    {result.webContentResult.redirectCount} hop(s)
                    {result.webContentResult.crossDomainRedirectCount > 0 ? ` (${result.webContentResult.crossDomainRedirectCount} cross-domain)` : ''}
                  </span>
                </div>
                {result.webContentResult.finalDestinationUrl && (
                  <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '6px', gap: '8px' }}>
                    <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>Final URL</span>
                    <span style={{ fontSize: '11px', fontFamily: 'var(--font-mono)', maxWidth: '190px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={result.webContentResult.finalDestinationUrl}>
                      {result.webContentResult.finalDestinationUrl}
                    </span>
                  </div>
                )}
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '6px' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Password Input</span>
                  <span style={{ color: result.webContentResult.hasPasswordFields ? '#f59e0b' : 'var(--text-dim)' }}>
                    {result.webContentResult.hasPasswordFields ? 'Detected' : 'None'}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>SSRF Protection</span>
                  <span style={{ color: result.webContentResult.ssrfBlocked ? '#ef4444' : '#34d399', fontWeight: '600' }}>
                    {result.webContentResult.ssrfBlocked ? 'BLOCKED PRIVATE IP' : 'Safe Destination'}
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* Card 5: Indicators & Security Recommendations */}
          <div className="cyber-card" style={{ gridColumn: '1 / -1' }}>
            <h3 style={{ fontSize: '16px', fontWeight: '700', marginBottom: '14px' }}>
              Detected Indicators & Defense Recommendations
            </h3>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '20px' }}>
              {result.evidenceItems?.length > 0 && (
                <div style={{ marginBottom: '14px' }}>
                  <span style={{ fontSize: '12px', fontWeight: '700', color: 'var(--accent-cyan)', textTransform: 'uppercase', display: 'block', marginBottom: '6px' }}>
                    Tiered Evidence ({result.evidenceItems.length})
                    {result.scoreBreakdown ? ` — INFO: ${result.scoreBreakdown.infoPoints ?? 0}, WEAK: ${result.scoreBreakdown.weakPoints ?? 0}, STRONG: ${result.scoreBreakdown.strongPoints ?? 0}` : ''}
                  </span>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    {result.evidenceItems.map((ev, i) => (
                      <div key={i} style={{ fontSize: '12px', padding: '6px 8px', borderRadius: '4px', background: 'rgba(15, 23, 42, 0.45)', border: '1px solid rgba(148,163,184,0.18)' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', gap: '8px' }}>
                          <span>
                            <strong style={{ color: ev.tier === 'STRONG' ? '#f87171' : ev.tier === 'WEAK' ? '#fbbf24' : '#38bdf8' }}>[{ev.tier}]</strong>{' '}
                            <span style={{ color: 'var(--text-dim)' }}>{ev.trigger || 'STATIC'}</span> {ev.category}
                          </span>
                          <span style={{ fontWeight: '700' }}>{ev.scoreContribution > 0 ? `+${ev.scoreContribution}` : ev.scoreContribution} pts</span>
                        </div>
                        <div style={{ color: 'var(--text-muted)', marginTop: '2px' }}>{ev.description}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div>
                <span style={{ fontSize: '12px', fontWeight: '700', color: 'var(--accent-cyan)', textTransform: 'uppercase', display: 'block', marginBottom: '8px' }}>
                  Threat Indicators ({result.detectedIndicators?.length || 0})
                </span>
                <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  {result.detectedIndicators?.length > 0 ? (
                    result.detectedIndicators.map((ind, i) => (
                      <li key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '13px', color: 'var(--text-muted)' }}>
                        <AlertTriangle size={15} color="#f59e0b" style={{ flexShrink: 0, marginTop: '2px' }} />
                        <span>{ind}</span>
                      </li>
                    ))
                  ) : (
                    <li style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px', color: '#34d399' }}>
                      <CheckCircle size={15} />
                      <span>No suspicious indicators detected across any analysis layer.</span>
                    </li>
                  )}
                </ul>
              </div>

              <div>
                <span style={{ fontSize: '12px', fontWeight: '700', color: '#34d399', textTransform: 'uppercase', display: 'block', marginBottom: '8px' }}>
                  Actionable Security Guidance
                </span>
                <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  {result.recommendations?.map((rec, i) => (
                    <li key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '13px', color: 'var(--text-muted)' }}>
                      <ChevronRight size={15} color="var(--accent-cyan)" style={{ flexShrink: 0, marginTop: '2px' }} />
                      <span>{rec}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>

        </div>
      )}
    </div>
  );
}
