package com.phishguard.service.impl;

import com.phishguard.analyzer.BrandImageAndLogoAnalyzer;
import com.phishguard.analyzer.EmailThreatAnalyzer;
import com.phishguard.analyzer.QrCodePhishingAnalyzer;
import com.phishguard.dto.UrlScanRequest;
import com.phishguard.dto.UrlScanResponse;
import com.phishguard.entity.*;
import com.phishguard.repository.*;
import com.phishguard.service.RiskScoringEngine;
import com.phishguard.service.UrlScanService;
import java.io.InputStream;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class MultiModalScanService {

    private final EmailThreatAnalyzer emailAnalyzer;
    private final QrCodePhishingAnalyzer qrAnalyzer;
    private final BrandImageAndLogoAnalyzer brandAnalyzer;
    private final UrlScanService urlScanService;
    private final ScanRepository scanRepository;
    private final EmailScanRepository emailScanRepository;
    private final QrScanRepository qrScanRepository;
    private final ImageScanRepository imageScanRepository;
    private final DetectedIndicatorRepository indicatorRepository;
    private final UserRepository userRepository;

    public MultiModalScanService(
        EmailThreatAnalyzer emailAnalyzer,
        QrCodePhishingAnalyzer qrAnalyzer,
        BrandImageAndLogoAnalyzer brandAnalyzer,
        UrlScanService urlScanService,
        ScanRepository scanRepository,
        EmailScanRepository emailScanRepository,
        QrScanRepository qrScanRepository,
        ImageScanRepository imageScanRepository,
        DetectedIndicatorRepository indicatorRepository,
        UserRepository userRepository
    ) {
        this.emailAnalyzer = emailAnalyzer;
        this.qrAnalyzer = qrAnalyzer;
        this.brandAnalyzer = brandAnalyzer;
        this.urlScanService = urlScanService;
        this.scanRepository = scanRepository;
        this.emailScanRepository = emailScanRepository;
        this.qrScanRepository = qrScanRepository;
        this.imageScanRepository = imageScanRepository;
        this.indicatorRepository = indicatorRepository;
        this.userRepository = userRepository;
    }

    @Transactional
    public Map<String, Object> processEmailScan(String content, String sender, Long currentUserId) {
        EmailThreatAnalyzer.EmailAnalysisResult result = emailAnalyzer.analyzeEmail(content, sender);
        User operator = currentUserId != null ? userRepository.findById(currentUserId).orElse(null) : null;

        String category = mapCategory(result.computedScore());
        String summaryInput = (sender != null && !sender.isBlank() ? "[" + sender.trim() + "] " : "")
            + (content.length() > 140 ? content.substring(0, 140) + "..." : content);

        Scan scan = scanRepository.save(new Scan(operator, "EMAIL", summaryInput, result.computedScore(), category));

        EmailScan emailEntity = new EmailScan();
        emailEntity.setScan(scan);
        emailEntity.setSenderInput(sender);
        List<String> phrases = new ArrayList<>();
        phrases.addAll(result.matchedUrgentPhrases());
        phrases.addAll(result.matchedFinancialPhrases());
        phrases.addAll(result.matchedCredentialPhrases());
        emailEntity.setDetectedPhrases(String.join(", ", phrases));
        emailEntity.setExtractedUrls(String.join(", ", result.detectedUrls()));
        emailEntity.setUrgencyDetected(result.urgencyDetected());
        emailEntity.setCredentialRequestDetected(result.credentialRequestDetected());
        emailEntity.setFinancialRequestDetected(result.financialLureDetected());
        emailScanRepository.save(emailEntity);

        saveIndicators(scan, "EMAIL_ANALYSIS", result.indicators());

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("scanId", scan.getId());
        payload.put("computedScore", result.computedScore());
        payload.put("threatLevel", result.threatLevel());
        payload.put("detectedUrls", result.detectedUrls());
        payload.put("matchedUrgentPhrases", result.matchedUrgentPhrases());
        payload.put("matchedFinancialPhrases", result.matchedFinancialPhrases());
        payload.put("matchedCredentialPhrases", result.matchedCredentialPhrases());
        payload.put("urgencyDetected", result.urgencyDetected());
        payload.put("credentialRequestDetected", result.credentialRequestDetected());
        payload.put("financialLureDetected", result.financialLureDetected());
        payload.put("indicators", result.indicators());
        payload.put("recommendations", result.recommendations());
        return payload;
    }

    @Transactional
    public Map<String, Object> processQrScan(InputStream stream, String filename, long sizeBytes, Long currentUserId) {
        QrCodePhishingAnalyzer.QrScanResult qrResult = qrAnalyzer.decodeAndAnalyze(stream, filename, sizeBytes);
        User operator = currentUserId != null ? userRepository.findById(currentUserId).orElse(null) : null;

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("decodedPayload", qrResult.decodedPayload());
        response.put("isUrl", qrResult.isUrl());
        response.put("successfullyDecoded", qrResult.successfullyDecoded());
        response.put("errorMessage", qrResult.errorMessage());
        response.put("warnings", qrResult.warnings());

        if (!qrResult.successfullyDecoded()) {
            return response;
        }

        int score = 15;
        String category = RiskScoringEngine.RiskCategory.LOW_RISK.name();
        if (qrResult.isUrl()) {
            UrlScanResponse urlAnalysis = urlScanService.scanUrl(new UrlScanRequest(qrResult.decodedPayload()), currentUserId);
            response.put("urlThreatAnalysis", urlAnalysis);
            score = urlAnalysis.getRiskScore();
            category = urlAnalysis.getRiskCategory();
        }

        Scan qrMasterScan = scanRepository.save(new Scan(
            operator,
            "QR",
            qrResult.decodedPayload() != null ? qrResult.decodedPayload() : filename,
            score,
            category
        ));
        QrScan qrEntity = new QrScan();
        qrEntity.setScan(qrMasterScan);
        qrEntity.setOriginalFileName(filename);
        qrEntity.setFileSizeBytes(sizeBytes);
        qrEntity.setDecodedPayload(qrResult.decodedPayload());
        qrEntity.setValidUrl(qrResult.isUrl());
        qrScanRepository.save(qrEntity);
        saveIndicators(qrMasterScan, "QR_ANALYSIS", qrResult.warnings());

        response.put("scanId", qrMasterScan.getId());
        return response;
    }

    @Transactional
    public Map<String, Object> processImageScan(InputStream stream, String filename, String targetDomain, Long currentUserId) {
        BrandImageAndLogoAnalyzer.BrandInspectionResult result = brandAnalyzer.inspectBrandImage(stream, targetDomain);
        User operator = currentUserId != null ? userRepository.findById(currentUserId).orElse(null) : null;

        int score = result.potentialImpersonation() ? 75 : (result.matchedBrand() != null ? 25 : 10);
        String category = mapCategory(score);
        String target = targetDomain != null && !targetDomain.isBlank() ? targetDomain : filename;

        Scan scan = scanRepository.save(new Scan(operator, "IMAGE", target, score, category));
        ImageScan imageEntity = new ImageScan();
        imageEntity.setScan(scan);
        imageEntity.setOriginalFileName(filename);
        imageEntity.setMatchedBrandName(result.matchedBrand());
        imageEntity.setSimilarityScore(result.similarityConfidence());
        imageEntity.setExtractedOcrText(result.extractedOcrText());
        imageEntity.setImpersonationFlag(result.potentialImpersonation());
        imageScanRepository.save(imageEntity);
        saveIndicators(scan, "IMAGE_ANALYSIS", result.detectedIndicators());

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("scanId", scan.getId());
        payload.put("matchedBrand", result.matchedBrand());
        payload.put("similarityConfidence", result.similarityConfidence());
        payload.put("extractedOcrText", result.extractedOcrText());
        payload.put("potentialImpersonation", result.potentialImpersonation());
        payload.put("detectedIndicators", result.detectedIndicators());
        payload.put("recommendations", result.recommendations());
        return payload;
    }

    private void saveIndicators(Scan scan, String category, List<String> messages) {
        if (messages == null) return;
        for (String msg : messages) {
            if (msg == null || msg.isBlank()) continue;
            String severity = msg.contains("BRAND MISMATCH") || msg.contains("Direct password") ? "HIGH" : "MEDIUM";
            indicatorRepository.save(new DetectedIndicator(
                scan,
                category,
                msg.length() > 195 ? msg.substring(0, 195) : msg,
                severity,
                10,
                msg
            ));
        }
    }

    private String mapCategory(int score) {
        if (score <= 20) return RiskScoringEngine.RiskCategory.LOW_RISK.name();
        if (score <= 40) return RiskScoringEngine.RiskCategory.MODERATE_RISK.name();
        if (score <= 60) return RiskScoringEngine.RiskCategory.MEDIUM_RISK.name();
        if (score <= 80) return RiskScoringEngine.RiskCategory.HIGH_RISK.name();
        return RiskScoringEngine.RiskCategory.CRITICAL_RISK.name();
    }
}
