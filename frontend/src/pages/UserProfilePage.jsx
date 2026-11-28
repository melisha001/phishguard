import React, { useState } from 'react';
import { User, Save, CheckCircle2, AlertCircle } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { updateProfileApi } from '../services/scanService';

export default function UserProfilePage() {
  const { user } = useAuth();
  const [fullName, setFullName] = useState(user?.fullName || '');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [status, setStatus] = useState({ type: '', text: '' });
  const [saving, setSaving] = useState(false);

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    setStatus({ type: '', text: '' });
    try {
      const payload = { fullName };
      if (newPassword) {
        payload.currentPassword = currentPassword;
        payload.newPassword = newPassword;
      }
      const res = await updateProfileApi(payload);
      if (res.success) {
        setStatus({ type: 'success', text: 'Profile updated successfully.' });
        setCurrentPassword('');
        setNewPassword('');
      }
    } catch (err) {
      setStatus({ type: 'error', text: err.response?.data?.message || err.message || 'Update failed' });
    } finally {
      setSaving(false);
    }
  };

  const inputStyle = {
    width: '100%', padding: '10px 12px', background: 'var(--bg-secondary)',
    border: '1px solid var(--border-subtle)', borderRadius: '8px', color: 'var(--text-main)', fontSize: '14px'
  };

  return (
    <div style={{ maxWidth: '640px', display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div>
        <h2 style={{ fontSize: '22px', fontWeight: '800', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <User size={22} color="var(--accent-cyan)" /> Operator Profile
        </h2>
        <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>Manage your account details and security credentials.</p>
      </div>

      <div className="cyber-card">
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '18px', fontSize: '13px' }}>
          <div><span style={{ color: 'var(--text-dim)' }}>Username:</span> <strong>{user?.username}</strong></div>
          <div><span style={{ color: 'var(--text-dim)' }}>Email:</span> <strong>{user?.email}</strong></div>
          <div><span style={{ color: 'var(--text-dim)' }}>Roles:</span> <strong>{(user?.roles || []).join(', ')}</strong></div>
        </div>

        {status.text && (
          <div style={{
            padding: '10px 12px', borderRadius: '8px', marginBottom: '16px', fontSize: '13px',
            display: 'flex', alignItems: 'center', gap: '8px',
            background: status.type === 'success' ? 'rgba(16,185,129,0.12)' : 'rgba(239,68,68,0.12)',
            color: status.type === 'success' ? '#34d399' : '#fca5a5'
          }}>
            {status.type === 'success' ? <CheckCircle2 size={15} /> : <AlertCircle size={15} />}
            {status.text}
          </div>
        )}

        <form onSubmit={handleSave} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div>
            <label style={{ display: 'block', fontSize: '12px', color: 'var(--text-muted)', marginBottom: '4px' }}>Full Name</label>
            <input type="text" value={fullName} onChange={(e) => setFullName(e.target.value)} style={inputStyle} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '12px', color: 'var(--text-muted)', marginBottom: '4px' }}>Current Password (only required when changing password)</label>
            <input type="password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} style={inputStyle} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '12px', color: 'var(--text-muted)', marginBottom: '4px' }}>New Password (optional, min 8 chars)</label>
            <input type="password" minLength={8} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} style={inputStyle} />
          </div>
          <button type="submit" disabled={saving} className="btn-cyber-primary" style={{ alignSelf: 'flex-start' }}>
            <Save size={15} /> {saving ? 'Saving...' : 'Save Changes'}
          </button>
        </form>
      </div>
    </div>
  );
}
