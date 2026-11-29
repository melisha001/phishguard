import React from 'react';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import PublicLayout from './layouts/PublicLayout';
import DashboardLayout from './layouts/DashboardLayout';
import LandingPage from './pages/LandingPage';
import UserDashboardPage from './pages/UserDashboardPage';
import UrlScannerPage from './pages/UrlScannerPage';
import WebsiteAnalyzerPage from './pages/WebsiteAnalyzerPage';
import WebsiteComparisonPage from './pages/WebsiteComparisonPage';
import QrScannerPage from './pages/QrScannerPage';
import EmailScannerPage from './pages/EmailScannerPage';
import ImageScannerPage from './pages/ImageScannerPage';
import CoordinatedAttackPage from './pages/CoordinatedAttackPage';
import DemoScenariosPage from './pages/DemoScenariosPage';
import ScanHistoryPage from './pages/ScanHistoryPage';
import DetailedScanReportPage from './pages/DetailedScanReportPage';
import NotFoundPage from './pages/NotFoundPage';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        {/* Public Landing */}
        <Route element={<PublicLayout />}>
          <Route path="/" element={<LandingPage />} />
        </Route>

        {/* Open Public Threat Console Routes */}
        <Route element={<DashboardLayout />}>
          <Route path="/scanner/url" element={<UrlScannerPage />} />
          <Route path="/scanner/website" element={<WebsiteAnalyzerPage />} />
          <Route path="/scanner/qr" element={<QrScannerPage />} />
          <Route path="/scanner/email" element={<EmailScannerPage />} />
          <Route path="/scanner/image" element={<ImageScannerPage />} />
          <Route path="/correlate" element={<CoordinatedAttackPage />} />
          <Route path="/demo" element={<DemoScenariosPage />} />
          <Route path="/dashboard" element={<UserDashboardPage />} />
          <Route path="/websites/compare" element={<WebsiteComparisonPage />} />
          <Route path="/history" element={<ScanHistoryPage />} />
          <Route path="/scans/:id" element={<DetailedScanReportPage />} />
        </Route>

        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </BrowserRouter>
  );
}
