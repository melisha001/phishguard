import React, { useState, useEffect } from 'react';
import { Users, Shield, UserCheck, UserX } from 'lucide-react';
import { fetchAdminUsersApi, toggleAdminUserStatusApi, updateAdminUserRoleApi } from '../services/scanService';

export default function UserManagementPage() {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadUsers = () => {
    setLoading(true);
    fetchAdminUsersApi()
      .then((res) => { if (res.success) setUsers(res.data || []); })
      .catch((err) => setError(err.response?.data?.message || err.message || 'Failed to load users'))
      .finally(() => setLoading(false));
  };

  useEffect(() => { loadUsers(); }, []);

  const handleToggleStatus = async (u) => {
    try {
      const res = await toggleAdminUserStatusApi(u.id, !u.active);
      if (res.success) {
        setUsers(users.map((item) => item.id === u.id ? res.data : item));
      }
    } catch (err) {
      alert(err.response?.data?.message || err.message);
    }
  };

  const handleRoleChange = async (u, nextRole) => {
    try {
      const res = await updateAdminUserRoleApi(u.id, nextRole);
      if (res.success) {
        setUsers(users.map((item) => item.id === u.id ? res.data : item));
      }
    } catch (err) {
      alert(err.response?.data?.message || err.message);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div>
        <h2 style={{ fontSize: '22px', fontWeight: '800', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Users size={22} color="var(--accent-cyan)" /> User & Role Management
        </h2>
        <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>Manage operator accounts, active status, and RBAC role assignments.</p>
      </div>

      {error && <div className="cyber-card" style={{ color: '#f87171' }}>{error}</div>}

      <div className="cyber-card" style={{ overflowX: 'auto' }}>
        {loading ? (
          <p>Loading users...</p>
        ) : (
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
            <thead>
              <tr style={{ borderBottom: '1px solid var(--border-subtle)', textAlign: 'left', color: 'var(--text-dim)' }}>
                <th style={{ padding: '10px' }}>Username</th>
                <th style={{ padding: '10px' }}>Email</th>
                <th style={{ padding: '10px' }}>Role</th>
                <th style={{ padding: '10px' }}>Status</th>
                <th style={{ padding: '10px' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => {
                const currentRole = (u.roles && u.roles[0]) || 'ROLE_USER';
                return (
                  <tr key={u.id} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                    <td style={{ padding: '10px', fontWeight: '600' }}>{u.username}</td>
                    <td style={{ padding: '10px', color: 'var(--text-muted)' }}>{u.email}</td>
                    <td style={{ padding: '10px' }}>
                      <select
                        value={currentRole}
                        onChange={(e) => handleRoleChange(u, e.target.value)}
                        style={{ background: 'var(--bg-secondary)', color: 'var(--text-main)', border: '1px solid var(--border-subtle)', borderRadius: '6px', padding: '4px 8px', fontSize: '12px' }}
                      >
                        <option value="ROLE_USER">ROLE_USER</option>
                        <option value="ROLE_ADMIN">ROLE_ADMIN</option>
                      </select>
                    </td>
                    <td style={{ padding: '10px' }}>
                      <span style={{ color: u.active ? '#10b981' : '#ef4444', fontWeight: '700', fontSize: '12px' }}>
                        {u.active ? 'Active' : 'Disabled'}
                      </span>
                    </td>
                    <td style={{ padding: '10px' }}>
                      <button
                        onClick={() => handleToggleStatus(u)}
                        className="btn-cyber-secondary"
                        style={{ padding: '5px 10px', fontSize: '12px' }}
                      >
                        {u.active ? <><UserX size={13} /> Disable</> : <><UserCheck size={13} /> Enable</>}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
