package com.phishguard.service;

import com.phishguard.dto.UrlScanRequest;
import com.phishguard.dto.UrlScanResponse;

public interface UrlScanService {
    UrlScanResponse scanUrl(UrlScanRequest request);
    UrlScanResponse scanWebsite(UrlScanRequest request);
    UrlScanResponse getUrlScanDetails(Long scanId);
    UrlScanResponse getUrlScanDetailsByIdOrPublicId(String idOrUuid);
}
