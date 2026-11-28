import React, { createContext, useContext, useState, useEffect } from 'react';
import { loginUser, registerUser, fetchCurrentUser, logoutUser } from '../services/api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem('phishguard_user');
    return saved ? JSON.parse(saved) : null;
  });
  const [token, setToken] = useState(() => localStorage.getItem('phishguard_token'));
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function verifyAuth() {
      if (token) {
        try {
          const res = await fetchCurrentUser();
          if (res.success && res.data) {
            setUser(res.data);
            localStorage.setItem('phishguard_user', JSON.stringify(res.data));
          }
        } catch (err) {
          console.warn('Session verification failed:', err);
          logout();
        }
      }
      setLoading(false);
    }
    verifyAuth();
  }, [token]);

  const login = async (credentials) => {
    const res = await loginUser(credentials);
    if (res.success && res.data) {
      const authData = res.data;
      setToken(authData.token);
      localStorage.setItem('phishguard_token', authData.token);

      const userProfile = {
        id: authData.id,
        username: authData.username,
        email: authData.email,
        fullName: authData.fullName,
        roles: authData.roles,
      };
      setUser(userProfile);
      localStorage.setItem('phishguard_user', JSON.stringify(userProfile));
      return { success: true };
    }
    return { success: false, message: res.message || 'Login failed' };
  };

  const register = async (userData) => {
    const res = await registerUser(userData);
    if (res.success && res.data) {
      const authData = res.data;
      setToken(authData.token);
      localStorage.setItem('phishguard_token', authData.token);

      const userProfile = {
        id: authData.id,
        username: authData.username,
        email: authData.email,
        fullName: authData.fullName,
        roles: authData.roles,
      };
      setUser(userProfile);
      localStorage.setItem('phishguard_user', JSON.stringify(userProfile));
      return { success: true };
    }
    return { success: false, message: res.message || 'Registration failed' };
  };

  const logout = async () => {
    try {
      await logoutUser();
    } catch (e) {
      // Ignored
    }
    setUser(null);
    setToken(null);
  };

  const isAdmin = user?.roles?.includes('ROLE_ADMIN') || false;

  return (
    <AuthContext.Provider value={{ user, token, isAuthenticated: !!user, isAdmin, loading, login, register, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
