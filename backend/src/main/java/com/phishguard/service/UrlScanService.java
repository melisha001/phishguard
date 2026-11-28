package com.phishguard.service;

import com.phishguard.dto.UrlScanRequest;
import com.phishguard.dto.UrlScanResponse;

public interface UrlScanService {
    UrlScanResponse scanUrl(UrlScanRequest request, Long currentUserId);
    UrlScanResponse scanWebsite(UrlScanRequest request, Long currentUserId);
    UrlScanResponse getUrlScanDetails(Long scanId, Long currentUserId, boolean isAdmin);
}
