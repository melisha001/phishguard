import api from './api';

export const scanUrlApi = async (url) => {
  const response = await api.post('/scan/url', { url }, { timeout: 25000 });
  return response.data;
};

export const scanWebsiteApi = async (url) => {
  const response = await api.post('/scan/website', { url }, { timeout: 35000 });
  return response.data;
};

export const getUrlScanDetailsApi = async (id) => {
  const response = await api.get(`/scan/url/${id}`);
  return response.data;
};

export const getWebsiteScanDetailsApi = async (id) => {
  const response = await api.get(`/scan/website/${id}`);
  return response.data;
};

export const scanEmailApi = async (emailContent, senderAddress) => {
  const response = await api.post('/scan/email', { emailContent, senderAddress });
  return response.data;
};

export const scanQrCodeApi = async (file) => {
  const formData = new FormData();
  formData.append('file', file);
  const response = await api.post('/scan/qr', formData, {
    headers: { 'Content-Type': 'multipart/form-data' }
  });
  return response.data;
};

export const scanBrandImageApi = async (file, targetDomain) => {
  const formData = new FormData();
  formData.append('file', file);
  if (targetDomain) {
    formData.append('targetDomain', targetDomain);
  }
  const response = await api.post('/scan/image', formData, {
    headers: { 'Content-Type': 'multipart/form-data' }
  });
  return response.data;
};

export const fetchTrackedWebsitesApi = async () => {
  const response = await api.get('/websites');
  return response.data;
};

export const fetchWebsiteTimelineApi = async (websiteId) => {
  const response = await api.get(`/websites/${websiteId}/scans`);
  return response.data;
};

export const compareWebsiteScansApi = async (websiteId, fromId, toId) => {
  const params = {};
  if (fromId) params.fromId = fromId;
  if (toId) params.toId = toId;
  const response = await api.get(`/websites/${websiteId}/compare`, { params });
  return response.data;
};

export const rescanWebsiteApi = async (websiteId) => {
  const response = await api.post(`/websites/${websiteId}/rescan`);
  return response.data;
};

export const fetchDashboardMetrics = async () => {
  const response = await api.get('/dashboard/public');
  return response.data;
};

export const fetchScanHistory = async () => {
  const response = await api.get('/scans');
  return response.data;
};

export const fetchScanByIdApi = async (id) => {
  const response = await api.get(`/scans/${id}`);
  return response.data;
};

export const deleteScanApi = async (scanId) => {
  const response = await api.delete(`/scans/${scanId}`);
  return response.data;
};

export const fetchMlEvaluationApi = async () => {
  const response = await api.get('/ml/evaluation');
  return response.data;
};

export const downloadPdfReportUrl = (scanId) => {
  const baseUrl = import.meta.env.VITE_API_URL || 'http://localhost:8080/api';
  return `${baseUrl}/reports/${scanId}/pdf`;
};

export const downloadPdfReportBlobApi = async (scanId) => {
  const response = await api.get(`/reports/${scanId}/pdf`, { responseType: 'blob' });
  const blobUrl = window.URL.createObjectURL(new Blob([response.data], { type: 'application/pdf' }));
  const link = document.createElement('a');
  link.href = blobUrl;
  link.setAttribute('download', `PhishGuard_Report_${scanId}.pdf`);
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(blobUrl);
};

export const downloadJsonReportApi = async (scanId) => {
  const response = await api.get(`/reports/${scanId}/json`, { responseType: 'blob' });
  const blobUrl = window.URL.createObjectURL(new Blob([response.data], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = blobUrl;
  link.setAttribute('download', `PhishGuard_Report_${scanId}.json`);
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(blobUrl);
};

export const correlateAttackApi = async ({ emailText, emlFile, qrFile, url }) => {
  const formData = new FormData();
  if (emailText) formData.append('emailText', emailText);
  if (emlFile) formData.append('emlFile', emlFile);
  if (qrFile) formData.append('qrFile', qrFile);
  if (url) formData.append('url', url);
  const response = await api.post('/correlate', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 90000
  });
  return response.data;
};

export const downloadCorrelationPdfApi = async (correlationId) => {
  const response = await api.get(`/correlate/${correlationId}/pdf`, { responseType: 'blob' });
  const blobUrl = window.URL.createObjectURL(new Blob([response.data], { type: 'application/pdf' }));
  const link = document.createElement('a');
  link.href = blobUrl;
  link.setAttribute('download', `PhishGuard_Correlation_${correlationId}.pdf`);
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(blobUrl);
};

export const downloadCorrelationJsonApi = async (correlationId) => {
  const response = await api.get(`/correlate/${correlationId}/json`, { responseType: 'blob' });
  const blobUrl = window.URL.createObjectURL(new Blob([response.data], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = blobUrl;
  link.setAttribute('download', `PhishGuard_Correlation_${correlationId}.json`);
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(blobUrl);
};
