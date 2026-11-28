import React, { useState } from 'react';
import { scanQrCodeApi, scanBrandImageApi } from '../services/scanService';
import { QrCode, Image, Upload, AlertTriangle, CheckCircle, ChevronRight, ShieldCheck, Cpu } from 'lucide-react';

export default function FileAndMediaScanner({ initialMode = 'qr' }) {
  const [activeSubTab, setActiveSubTab] = useState(initialMode === 'image' ? 'brand' : 'qr'); // 'qr' | 'brand'
  const [selectedFile, setSelectedFile] = useState(null);
  const [targetDomain, setTargetDomain] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files[0]) {
      setSelectedFile(e.target.files[0]);
      setError(null);
      setResult(null);
    }
  };

  const handleUploadScan = async (e) => {
    e.preventDefault();
    if (!selectedFile) {
      setError('Please select an image file to analyze');
      return;
    }

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      if (activeSubTab === 'qr') {
        const res = await scanQrCodeApi(selectedFile);
        if (res.success && res.data) {
          setResult({ type: 'qr', data: res.data });
        } else {
          setError(res.message || 'QR Scan failed');
        }
      } else {
        const res = await scanBrandImageApi(selectedFile, targetDomain);
        if (res.success && res.data) {
          setResult({ type: 'brand', data: res.data });
        } else {
          setError(res.message || 'Brand Image Scan failed');
        }
      }
    } catch (err) {
      setError(err.response?.data?.message || err.message || 'Failed to inspect media file');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div className="cyber-card">
        {/* Sub-tab selection */}
        <div style={{ display: 'flex', gap: '10px', marginBottom: '20px' }}>
          <button
            onClick={() => { setActiveSubTab('qr'); setResult(null); setError(null); }}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
              padding: '8px 16px',
              borderRadius: '8px',
              fontWeight: '600',
              fontSize: '13px',
              border: 'none',
              cursor: 'pointer',
              background: activeSubTab === 'qr' ? 'linear-gradient(135deg, #06b6d4, #3b82f6)' : 'var(--bg-secondary)',
              color: '#ffffff'
            }}
          >
            <QrCode size={16} />
            QR Code Decoder (ZXing)
          </button>
          <button
            onClick={() => { setActiveSubTab('brand'); setResult(null); setError(null); }}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
              padding: '8px 16px',
              borderRadius: '8px',
              fontWeight: '600',
              fontSize: '13px',
              border: 'none',
              cursor: 'pointer',
              background: activeSubTab === 'brand' ? 'linear-gradient(135deg, #06b6d4, #3b82f6)' : 'var(--bg-secondary)',
              color: '#ffffff'
            }}
          >
            <Image size={16} />
            Logo & OCR Impersonation
          </button>
        </div>

        <form onSubmit={handleUploadScan} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          {activeSubTab === 'brand' && (
            <div>
              <label style={{ display: 'block', fontSize: '13px', color: 'var(--text-muted)', marginBottom: '6px' }}>
                Suspected Host / Claimed Domain (for mismatch verification)
              </label>
              <input
                type="text"
                value={targetDomain}
                onChange={(e) => setTargetDomain(e.target.value)}
                placeholder="e.g. login-secure-paypal.xyz"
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
          )}

          <div>
            <label style={{ display: 'block', fontSize: '13px', color: 'var(--text-muted)', marginBottom: '6px' }}>
              Select Image File (PNG, JPEG, WebP - Max 10MB)
            </label>
            <input
              type="file"
              accept="image/*"
              onChange={handleFileChange}
              style={{
                width: '100%',
                padding: '10px 14px',
                background: 'var(--bg-secondary)',
                border: '1px dashed var(--border-subtle)',
                borderRadius: '8px',
                color: 'var(--text-muted)',
                fontSize: '13px',
                cursor: 'pointer'
              }}
            />
          </div>

          <button
            type="submit"
            disabled={loading || !selectedFile}
            className="btn-cyber-primary"
            style={{ width: 'fit-content', padding: '10px 20px', fontSize: '13px' }}
          >
            <Upload size={14} />
            {loading ? 'Inspecting Imagery...' : activeSubTab === 'qr' ? 'Decode & Scan QR Code' : 'Analyze Brand Logo'}
          </button>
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

      {/* Results View */}
      {result && result.type === 'qr' && (
        <div className="cyber-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
            <h3 style={{ fontSize: '16px', fontWeight: '700' }}>ZXing QR Code Decoding Results</h3>
            <span style={{ fontSize: '11px', color: '#34d399', background: 'rgba(16, 185, 129, 0.1)', padding: '2px 8px', borderRadius: '4px' }}>
              ZXing Engine
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', fontSize: '13px' }}>
            <div style={{ borderBottom: '1px solid var(--border-subtle)', paddingBottom: '8px' }}>
              <span style={{ color: 'var(--text-dim)', display: 'block', marginBottom: '2px' }}>Decoded Payload</span>
              <span style={{ color: 'var(--accent-cyan)', fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                {result.data.decodedPayload || 'No payload detected'}
              </span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '8px' }}>
              <span style={{ color: 'var(--text-muted)' }}>Payload Type</span>
              <span style={{ fontWeight: '600', color: result.data.isUrl ? '#f59e0b' : '#34d399' }}>
                {result.data.isUrl ? 'External Web URL (Quishing Threat Potential)' : 'Plain Text Payload'}
              </span>
            </div>

            {result.data.urlThreatAnalysis && (
              <div style={{ marginTop: '12px', padding: '14px', background: 'var(--bg-secondary)', borderRadius: '8px' }}>
                <span style={{ fontSize: '12px', fontWeight: '700', color: 'var(--accent-cyan)', display: 'block', marginBottom: '6px' }}>
                  Integrated URL Threat Evaluation
                </span>
                <div style={{ display: 'flex', alignItems: 'baseline', gap: '8px', marginBottom: '4px' }}>
                  <span style={{ fontSize: '24px', fontWeight: '800', color: '#f87171' }}>
                    {result.data.urlThreatAnalysis.riskScore}
                  </span>
                  <span style={{ fontSize: '12px', color: 'var(--text-dim)' }}>/ 100 ({result.data.urlThreatAnalysis.verdict})</span>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {result && result.type === 'brand' && (
        <div className="cyber-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
            <h3 style={{ fontSize: '16px', fontWeight: '700' }}>Brand Logo & OCR Inspection</h3>
            <span style={{ fontSize: '11px', color: 'var(--accent-purple)', background: 'rgba(139, 92, 246, 0.1)', padding: '2px 8px', borderRadius: '4px' }}>
              Tess4J / Vision
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', fontSize: '13px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '8px' }}>
              <span style={{ color: 'var(--text-muted)' }}>Identified Brand</span>
              <span style={{ fontWeight: '700', color: result.data.matchedBrand ? 'var(--accent-cyan)' : 'var(--text-dim)' }}>
                {result.data.matchedBrand || 'None Recognized'}
              </span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '8px' }}>
              <span style={{ color: 'var(--text-muted)' }}>Impersonation Warning</span>
              <span style={{ fontWeight: '700', color: result.data.potentialImpersonation ? '#ef4444' : '#34d399' }}>
                {result.data.potentialImpersonation ? 'IMPERSONATION DETECTED' : 'Safe / Matched Host'}
              </span>
            </div>
            <div style={{ borderBottom: '1px solid var(--border-subtle)', paddingBottom: '8px' }}>
              <span style={{ color: 'var(--text-dim)', display: 'block', marginBottom: '2px' }}>Extracted OCR Text</span>
              <span style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                {result.data.extractedOcrText || '(No text extracted)'}
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
