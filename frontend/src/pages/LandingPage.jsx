import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ShieldCheck, Search, ArrowRight, Layers, GitCompare, Cpu,
  Lock, Activity, CheckCircle2, Globe
} from 'lucide-react';

export default function LandingPage() {
  const [urlInput, setUrlInput] = useState('');
  const navigate = useNavigate();

  const handleHeroScan = (e) => {
    e.preventDefault();
    const target = urlInput.trim();
    if (!target) {
      navigate('/scanner/url');
      return;
    }
    navigate(`/scanner/url?url=${encodeURIComponent(target)}`);
  };

  return (
    <div>
      {/* Hero Section */}
      <section style={{
        padding: '72px 32px 56px',
        background: 'radial-gradient(circle at 50% 0%, rgba(6, 182, 212, 0.14), transparent 65%)',
        textAlign: 'center',
        maxWidth: '1080px',
        margin: '0 auto'
      }}>
        <div style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: '8px',
          padding: '6px 14px',
          borderRadius: '999px',
          background: 'rgba(6, 182, 212, 0.1)',
          border: '1px solid rgba(6, 182, 212, 0.3)',
          color: 'var(--accent-cyan)',
          fontSize: '12px',
          fontWeight: '600',
          marginBottom: '20px'
        }}>
          <ShieldCheck size={14} /> Hybrid Static + Dynamic Threat Intelligence
        </div>

        <h1 style={{ fontSize: 'clamp(32px, 5vw, 52px)', fontWeight: '800', letterSpacing: '-1.2px', lineHeight: 1.12, marginBottom: '18px' }}>
          Stay Ahead of Phishing Threats
        </h1>

        <p style={{ fontSize: '17px', color: 'var(--text-muted)', maxWidth: '720px', margin: '0 auto 32px', lineHeight: 1.65 }}>
          PhishGuard AI combines lexical inspection, Weka Random Forest classification, SSL verification,
          isolated Playwright behaviour observation, and temporal mutation detection to uncover threats that evolve over time.
        </p>

        <form onSubmit={handleHeroScan} style={{
          display: 'flex',
          maxWidth: '680px',
          margin: '0 auto',
          gap: '10px',
          background: 'var(--bg-card)',
          padding: '8px',
          borderRadius: '12px',
          border: '1px solid var(--border-subtle)',
          flexWrap: 'wrap'
        }}>
          <div style={{ flex: 1, minWidth: '220px', display: 'flex', alignItems: 'center', gap: '10px', paddingLeft: '10px' }}>
            <Search size={18} color="var(--text-dim)" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Enter URL to inspect (e.g., https://portal.example.com)"
              style={{
                flex: 1,
                background: 'transparent',
                border: 'none',
                outline: 'none',
                color: 'var(--text-main)',
                fontSize: '14px'
              }}
            />
          </div>
          <button type="submit" className="btn-cyber-primary" style={{ padding: '11px 22px' }}>
            Start Scanning <ArrowRight size={16} />
          </button>
        </form>
      </section>

      {/* Core Capabilities */}
      <section style={{ maxWidth: '1180px', margin: '0 auto', padding: '24px 32px 56px' }}>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '20px' }}>
          <div className="cyber-card">
            <GitCompare size={24} color="var(--accent-cyan)" style={{ marginBottom: '12px' }} />
            <h3 style={{ fontSize: '17px', fontWeight: '700', marginBottom: '8px' }}>Temporal Website Mutation</h3>
            <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
              Track baseline website snapshots and detect when a previously clean page introduces password fields, external form destinations, or suspicious redirects.
            </p>
          </div>
          <div className="cyber-card">
            <Activity size={24} color="var(--accent-blue)" style={{ marginBottom: '12px' }} />
            <h3 style={{ fontSize: '17px', fontWeight: '700', marginBottom: '8px' }}>Static + Dynamic Analysis</h3>
            <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
              Pair SSRF-protected Jsoup HTML parsing with isolated headless Playwright Java observation to catch JavaScript-rendered credential traps.
            </p>
          </div>
          <div className="cyber-card">
            <Cpu size={24} color="#10b981" style={{ marginBottom: '12px' }} />
            <h3 style={{ fontSize: '17px', fontWeight: '700', marginBottom: '8px' }}>Explainable Risk Engine</h3>
            <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
              Every risk score (0–100) is backed by clear human-readable indicators, separate ML confidence, and actionable recommendations.
            </p>
          </div>
          <div className="cyber-card">
            <Layers size={24} color="#f59e0b" style={{ marginBottom: '12px' }} />
            <h3 style={{ fontSize: '17px', fontWeight: '700', marginBottom: '8px' }}>Multi-Modal Scanners</h3>
            <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
              Inspect suspicious emails, decode QR codes with ZXing, and detect brand impersonation in imagery using Tesseract OCR.
            </p>
          </div>
        </div>
      </section>

      {/* Static vs Dynamic + Mutation Highlight */}
      <section style={{ maxWidth: '1180px', margin: '0 auto', padding: '0 32px 64px', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '24px' }}>
        <div className="cyber-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '12px', color: 'var(--accent-cyan)', fontSize: '12px', fontWeight: '700', textTransform: 'uppercase' }}>
            <Globe size={15} /> How It Works: Static vs Dynamic
          </div>
          <h3 style={{ fontSize: '20px', fontWeight: '700', marginBottom: '12px' }}>Two Complementary Inspection Layers</h3>
          <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '13px', color: 'var(--text-muted)' }}>
            <li style={{ display: 'flex', gap: '8px' }}><CheckCircle2 size={16} color="#10b981" /> <span><strong>Static Layer:</strong> Evaluates URL structure, DNS/SSL certificates, redirect hops, and raw HTML without running untrusted JavaScript.</span></li>
            <li style={{ display: 'flex', gap: '8px' }}><CheckCircle2 size={16} color="#10b981" /> <span><strong>Dynamic Layer:</strong> Uses an isolated Playwright Java sandbox with private-IP blocking and zero downloads to observe JS-injected forms and redirects.</span></li>
          </ul>
        </div>

        <div className="cyber-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '12px', color: '#f59e0b', fontSize: '12px', fontWeight: '700', textTransform: 'uppercase' }}>
            <Lock size={15} /> Explainable Mutation Detection
          </div>
          <h3 style={{ fontSize: '20px', fontWeight: '700', marginBottom: '12px' }}>Catch Delayed Phishing Activation</h3>
          <p style={{ fontSize: '13px', color: 'var(--text-muted)', marginBottom: '12px' }}>
            Attackers often host benign pages during initial review and activate phishing forms later. PhishGuard AI versions each scan and explains exact structural deltas—distinguishing harmless text edits from new external credential harvesting forms.
          </p>
        </div>
      </section>
    </div>
  );
}
