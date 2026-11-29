import React, { useState, useEffect } from 'react';
import { Play, ShieldAlert, ShieldCheck, GitCompare, GitMerge, ArrowRightLeft, Ban } from 'lucide-react';
import { checkHealth } from '../services/api';
import { scanWebsiteApi, correlateAttackApi, downloadPdfReportBlobApi, downloadJsonReportApi } from '../services/scanService';
import axios from 'axios';

export default function DemoScenariosPage() {
  const [demoActive, setDemoActive] = useState(false);
  const [checking, setChecking] = useState(true);
  const [runningId, setRunningId] = useState(null);
  const [output, setOutput] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    checkHealth()
      .then((res) => {
        setDemoActive(res?.services?.demoMode === 'ACTIVE');
      })
      .catch(() => setDemoActive(false))
      .finally(() => setChecking(false));
  }, []);

  const originRoot = (import.meta.env.VITE_API_URL || 'http://localhost:8080/api').replace(/\/api\/?$/, '');

  const runScenario = async (id, fn) => {
    setRunningId(id);
    setError('');
    setOutput(null);
    try {
      const res = await fn();
      setOutput({ id, res });
    } catch (err) {
      setError(err.response?.data?.message || err.message || 'Scenario failed');
    } finally {
      setRunningId(null);
    }
  };

  const scenarios = [
    {
      id: 'safe-bank',
      title: '1. Clean Safe Site (/demo/safe-bank)',
      desc: 'Benign informational portal; should stay LOW_RISK / NO THREATS OBSERVED.',
      icon: ShieldCheck,
      run: () => scanWebsiteApi(`${originRoot}/demo/safe-bank`)
    },
    {
      id: 'phish-sbi',
      title: '2. Live Phishing Fixture (/demo/phish-sbi)',
      desc: 'External password form, SBI brand mismatch, 2s-delayed injected password input, click-triggered popup.',
      icon: ShieldAlert,
      run: () => scanWebsiteApi(`${originRoot}/demo/phish-sbi`)
    },
    {
      id: 'mutation',
      title: '3. Temporal Mutation (Day 1 -> Day 2)',
      desc: 'Scans /demo/mutating-site v1 (clean), switches server state to v2 (injected login form), and rescans.',
      icon: GitCompare,
      run: async () => {
        await axios.post(`${originRoot}/demo/mutating-site/state?version=1`);
        const d1 = await scanWebsiteApi(`${originRoot}/demo/mutating-site`);
        await axios.post(`${originRoot}/demo/mutating-site/state?version=2`);
        const d2 = await scanWebsiteApi(`${originRoot}/demo/mutating-site`);
        return { success: true, data: { day1: d1.data, day2: d2.data, scanId: d2.data?.scanId, riskScore: d2.data?.riskScore, riskCategory: d2.data?.riskCategory, verdict: d2.data?.verdict, mutationSummary: d2.data?.mutationSummary } };
      }
    },
    {
      id: 'correlation',
      title: '4. Cross-Source Correlation (Email + Site)',
      desc: 'Correlates an SBI phishing email against /demo/phish-sbi to trigger COORDINATED_ATTACK.',
      icon: GitMerge,
      run: () => correlateAttackApi({
        emailText: 'From: "SBI Alert" <alerts@sbi-kyc.example>\nReply-To: <drop@evil.example>\nSubject: Urgent SBI Net Banking KYC\nVerify at ' + originRoot + '/demo/phish-sbi',
        url: `${originRoot}/demo/phish-sbi`
      })
    },
    {
      id: 'related-redirect',
      title: '5. Related-Site Redirect (/demo/site-a -> Mirror)',
      desc: 'Click navigates to clean mirror on 127.0.0.1; depth-1 child scan verifies similarity + clean destination.',
      icon: ArrowRightLeft,
      run: () => scanWebsiteApi(`${originRoot}/demo/site-a`)
    },
    {
      id: 'ssrf-block',
      title: '6. SSRF Guard Block (127.0.0.1:8080/admin)',
      desc: 'Verifies non-demo internal endpoints remain strictly BLOCKED even in demo mode.',
      icon: Ban,
      run: () => scanWebsiteApi(`${originRoot.replace('localhost', '127.0.0.1')}/admin`)
    }
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div>
        <h2 style={{ fontSize: '22px', fontWeight: '800' }}>Demo Scenarios Console</h2>
        <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
          One-click live demonstrations against local sandbox fixtures (requires the <code>demo</code> Spring profile).
        </p>
      </div>

      {checking ? (
        <div className="cyber-card">Checking backend demo profile status...</div>
      ) : !demoActive ? (
        <div className="cyber-card" style={{ borderColor: 'rgba(245, 158, 11, 0.5)' }}>
          <strong style={{ color: '#fbbf24' }}>Demo Mode is currently OFF.</strong>
          <p style={{ fontSize: '13px', color: 'var(--text-muted)', marginTop: '6px' }}>
            Start the backend with <code>mvn spring-boot:run &quot;-Dspring-boot.run.profiles=dev,demo&quot;</code> to enable local <code>/demo/**</code> fixtures. Never enable the <code>demo</code> profile on a public server.
          </p>
        </div>
      ) : (
        <>
          <div style={{
            padding: '10px 14px', borderRadius: '8px', background: 'rgba(245, 158, 11, 0.16)',
            border: '1px solid rgba(245, 158, 11, 0.5)', color: '#fbbf24', fontSize: '13px', fontWeight: '700'
          }}>
            DEMO MODE ACTIVE — Only /demo/** fixtures are allowlisted; /admin, /api/**, and private IPs remain blocked.
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '14px' }}>
            {scenarios.map((sc) => {
              const Icon = sc.icon;
              const isRunning = runningId === sc.id;
              return (
                <div key={sc.id} className="cyber-card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '12px' }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: '700', fontSize: '14px' }}>
                      <Icon size={16} color="var(--accent-cyan)" /> {sc.title}
                    </div>
                    <p style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '6px' }}>{sc.desc}</p>
                  </div>
                  <button
                    onClick={() => runScenario(sc.id, sc.run)}
                    disabled={runningId !== null}
                    className="btn-cyber-primary"
                    style={{ width: '100%', justifyContent: 'center' }}
                  >
                    <Play size={14} /> {isRunning ? 'Running...' : 'Run Demo'}
                  </button>
                </div>
              );
            })}
          </div>
        </>
      )}

      {error && <div className="cyber-card" style={{ color: '#f87171', fontSize: '13px' }}>{error}</div>}

      {output && (
        <div className="cyber-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px', marginBottom: '10px' }}>
            <h3 style={{ fontSize: '15px', fontWeight: '700', margin: 0 }}>
              Result: {output.id} — {output.res?.data?.verdict || output.res?.data?.riskCategory} (Score: {output.res?.data?.riskScore ?? output.res?.data?.finalScore ?? 'N/A'})
            </h3>
            {output.res?.data?.scanId && (
              <div style={{ display: 'flex', gap: '8px' }}>
                <button onClick={() => downloadPdfReportBlobApi(output.res.data.scanId)} className="btn-cyber-primary" style={{ padding: '6px 12px', fontSize: '12px' }}>
                  Download PDF
                </button>
                <button onClick={() => downloadJsonReportApi(output.res.data.scanId)} className="btn-cyber-secondary" style={{ padding: '6px 12px', fontSize: '12px' }}>
                  Export JSON
                </button>
              </div>
            )}
          </div>
          <pre style={{ maxHeight: '320px', overflow: 'auto', fontSize: '11px', background: 'rgba(15,23,42,0.7)', padding: '10px', borderRadius: '6px' }}>
            {JSON.stringify(output.res?.data, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}
