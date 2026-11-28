import React, { useState } from 'react';
import { scanEmailApi } from '../services/scanService';
import { Mail, AlertTriangle, CheckCircle, ChevronRight, ShieldAlert, FileText, Send } from 'lucide-react';

export default function EmailScanner() {
  const [content, setContent] = useState('');
  const [sender, setSender] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    if (!content.trim()) return;

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const res = await scanEmailApi(content, sender);
      if (res.success && res.data) {
        setResult(res.data);
      } else {
        setError(res.message || 'Analysis failed');
      }
    } catch (err) {
      setError(err.response?.data?.message || err.message || 'Failed to analyze email');
    } finally {
      setLoading(false);
    }
  };

  const loadSample = (type) => {
    if (type === 'phish') {
      setSender('security-alert@paypal-update.gmail.com');
      setContent(
        'URGENT: Your account has been temporarily restricted due to unauthorized activity! ' +
        'Immediate action required: click the link below to verify your password and update billing details within 24 hours:\n' +
        'https://paypa1-security-verify.com/login.php\n' +
        'Failure to verify will lead to permanent account suspension.'
      );
    } else {
      setSender('support@github.com');
      setContent(
        'Hi Developer, your monthly build report is ready for viewing. ' +
        'You can check your active repositories and commit stats in your GitHub account dashboard.\n' +
        'Thank you for being part of the open source community.'
      );
    }
  };

  const getScoreColor = (score) => {
    if (score <= 25) return '#10b981';
    if (score <= 55) return '#f59e0b';
    if (score <= 80) return '#f97316';
    return '#ef4444';
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div className="cyber-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '14px' }}>
          <Mail size={22} color="var(--accent-cyan)" />
          <h2 style={{ fontSize: '18px', fontWeight: '700' }}>Email Phishing & Threat Analyzer</h2>
        </div>
        <p style={{ fontSize: '14px', color: 'var(--text-muted)', marginBottom: '18px' }}>
          Paste suspicious email bodies to detect credential harvesting solicitations, artificial urgency hooks, financial lures, and concealed hyperlinks.
        </p>

        <form onSubmit={handleScan} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div>
            <label style={{ display: 'block', fontSize: '13px', color: 'var(--text-muted)', marginBottom: '6px' }}>
              Sender Address (Optional)
            </label>
            <input
              type="text"
              value={sender}
              onChange={(e) => setSender(e.target.value)}
              placeholder="e.g. security-team@paypal-support.com"
              style={{
                width: '100%',
                padding: '10px 14px',
                background: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
                borderRadius: '8px',
                color: 'var(--text-main)',
                fontSize: '13px',
                outline: 'none'
              }}
            />
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '13px', color: 'var(--text-muted)', marginBottom: '6px' }}>
              Email Message Content
            </label>
            <textarea
              rows={6}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="Paste email headers and body text here..."
              required
              style={{
                width: '100%',
                padding: '12px 14px',
                background: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
                borderRadius: '8px',
                color: 'var(--text-main)',
                fontSize: '13px',
                outline: 'none',
                resize: 'vertical'
              }}
            />
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
            <div style={{ display: 'flex', gap: '8px' }}>
              <button
                type="button"
                onClick={() => loadSample('phish')}
                style={{
                  background: 'rgba(239, 68, 68, 0.1)',
                  border: '1px solid rgba(239, 68, 68, 0.3)',
                  borderRadius: '6px',
                  padding: '6px 12px',
                  fontSize: '12px',
                  color: '#f87171',
                  cursor: 'pointer'
                }}
              >
                Sample Phishing Attack
              </button>
              <button
                type="button"
                onClick={() => loadSample('legit')}
                style={{
                  background: 'rgba(16, 185, 129, 0.1)',
                  border: '1px solid rgba(16, 185, 129, 0.3)',
                  borderRadius: '6px',
                  padding: '6px 12px',
                  fontSize: '12px',
                  color: '#34d399',
                  cursor: 'pointer'
                }}
              >
                Sample Safe Notice
              </button>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="btn-cyber-primary"
              style={{ padding: '10px 20px', fontSize: '13px' }}
            >
              <Send size={14} />
              {loading ? 'Evaluating...' : 'Analyze Email'}
            </button>
          </div>
        </form>
      </div>

      {error && (
        <div style={{
          background: 'rgba(239, 68, 68, 0.1)',
          border: '1px solid rgba(239, 68, 68, 0.3)',
          borderRadius: '10px',
          padding: '14px',
          color: '#f87171',
          display: 'flex',
          gap: '10px',
          alignItems: 'center'
        }}>
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '20px' }}>
          
          <div className="cyber-card">
            <span style={{ fontSize: '11px', textTransform: 'uppercase', color: 'var(--text-dim)', fontWeight: '700' }}>
              Threat Assessment
            </span>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: '8px', margin: '12px 0 6px 0' }}>
              <span style={{ fontSize: '50px', fontWeight: '800', color: getScoreColor(result.computedScore), lineHeight: 1 }}>
                {result.computedScore}
              </span>
              <span style={{ fontSize: '16px', color: 'var(--text-dim)' }}>/ 100</span>
            </div>
            <h3 style={{ fontSize: '16px', fontWeight: '700', color: 'var(--text-main)' }}>
              {result.threatLevel}
            </h3>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px', marginTop: '16px' }}>
              <div style={{ background: 'var(--bg-secondary)', padding: '8px', borderRadius: '6px', fontSize: '12px' }}>
                <span style={{ color: 'var(--text-dim)', display: 'block' }}>Urgency Hook</span>
                <span style={{ fontWeight: '600', color: result.urgencyDetected ? '#ef4444' : '#34d399' }}>
                  {result.urgencyDetected ? 'Detected' : 'None'}
                </span>
              </div>
              <div style={{ background: 'var(--bg-secondary)', padding: '8px', borderRadius: '6px', fontSize: '12px' }}>
                <span style={{ color: 'var(--text-dim)', display: 'block' }}>Credential Request</span>
                <span style={{ fontWeight: '600', color: result.credentialRequestDetected ? '#ef4444' : '#34d399' }}>
                  {result.credentialRequestDetected ? 'Detected' : 'None'}
                </span>
              </div>
              <div style={{ background: 'var(--bg-secondary)', padding: '8px', borderRadius: '6px', fontSize: '12px' }}>
                <span style={{ color: 'var(--text-dim)', display: 'block' }}>Financial Lure</span>
                <span style={{ fontWeight: '600', color: result.financialLureDetected ? '#f59e0b' : '#34d399' }}>
                  {result.financialLureDetected ? 'Detected' : 'None'}
                </span>
              </div>
              <div style={{ background: 'var(--bg-secondary)', padding: '8px', borderRadius: '6px', fontSize: '12px' }}>
                <span style={{ color: 'var(--text-dim)', display: 'block' }}>Embedded URLs</span>
                <span style={{ fontWeight: '600', color: result.detectedUrls?.length > 0 ? '#f59e0b' : '#34d399' }}>
                  {result.detectedUrls?.length || 0} links
                </span>
              </div>
            </div>
          </div>

          <div className="cyber-card" style={{ gridColumn: '1 / -1' }}>
            <h3 style={{ fontSize: '15px', fontWeight: '700', marginBottom: '12px' }}>
              Phishing Indicators & Recommendations
            </h3>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '16px' }}>
              <div>
                <span style={{ fontSize: '11px', fontWeight: '700', color: 'var(--accent-cyan)', textTransform: 'uppercase', display: 'block', marginBottom: '6px' }}>
                  Identified Threats ({result.indicators?.length || 0})
                </span>
                <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  {result.indicators?.map((ind, idx) => (
                    <li key={idx} style={{ display: 'flex', gap: '8px', fontSize: '13px', color: 'var(--text-muted)' }}>
                      <AlertTriangle size={15} color="#f59e0b" style={{ flexShrink: 0, marginTop: '2px' }} />
                      <span>{ind}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <span style={{ fontSize: '11px', fontWeight: '700', color: '#34d399', textTransform: 'uppercase', display: 'block', marginBottom: '6px' }}>
                  Action Guidance
                </span>
                <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  {result.recommendations?.map((rec, idx) => (
                    <li key={idx} style={{ display: 'flex', gap: '8px', fontSize: '13px', color: 'var(--text-muted)' }}>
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
