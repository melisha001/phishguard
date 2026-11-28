import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import PublicLayout from './layouts/PublicLayout';
import DashboardLayout from './layouts/DashboardLayout';
import LandingPage from './pages/LandingPage';
import LoginPage from './pages/LoginPage';
import RegisterPage from './pages/RegisterPage';
import UserDashboardPage from './pages/UserDashboardPage';
import UrlScannerPage from './pages/UrlScannerPage';
import WebsiteAnalyzerPage from './pages/WebsiteAnalyzerPage';
import WebsiteComparisonPage from './pages/WebsiteComparisonPage';
import QrScannerPage from './pages/QrScannerPage';
import EmailScannerPage from './pages/EmailScannerPage';
import ImageScannerPage from './pages/ImageScannerPage';
import ScanHistoryPage from './pages/ScanHistoryPage';
import DetailedScanReportPage from './pages/DetailedScanReportPage';
import UserProfilePage from './pages/UserProfilePage';
import AdminDashboardPage from './pages/AdminDashboardPage';
import UserManagementPage from './pages/UserManagementPage';
import NotFoundPage from './pages/NotFoundPage';

function RequireAuth({ children, adminOnly = false }) {
  const { isAuthenticated, isAdmin, loading } = useAuth();
  if (loading) return <div style={{ padding: '48px', textAlign: 'center' }}>Verifying session...</div>;
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  if (adminOnly && !isAdmin) return <Navigate to="/dashboard" replace />;
  return children;
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          {/* Public SaaS Routes */}
          <Route element={<PublicLayout />}>
            <Route path="/" element={<LandingPage />} />
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
          </Route>

          {/* Threat Console Routes */}
          <Route element={<DashboardLayout />}>
            <Route path="/scanner/url" element={<UrlScannerPage />} />
            <Route path="/scanner/website" element={<WebsiteAnalyzerPage />} />
            <Route path="/scanner/qr" element={<QrScannerPage />} />
            <Route path="/scanner/email" element={<EmailScannerPage />} />
            <Route path="/scanner/image" element={<ImageScannerPage />} />

            <Route path="/dashboard" element={<RequireAuth><UserDashboardPage /></RequireAuth>} />
            <Route path="/websites/compare" element={<RequireAuth><WebsiteComparisonPage /></RequireAuth>} />
            <Route path="/history" element={<RequireAuth><ScanHistoryPage /></RequireAuth>} />
            <Route path="/scans/:id" element={<RequireAuth><DetailedScanReportPage /></RequireAuth>} />
            <Route path="/profile" element={<RequireAuth><UserProfilePage /></RequireAuth>} />

            <Route path="/admin" element={<RequireAuth adminOnly><AdminDashboardPage /></RequireAuth>} />
            <Route path="/admin/users" element={<RequireAuth adminOnly><UserManagementPage /></RequireAuth>} />
          </Route>

          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
