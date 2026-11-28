package com.phishguard.service.impl;

import com.phishguard.analyzer.PlaywrightBehaviorAnalyzer;
import com.phishguard.analyzer.SafeWebContentAnalyzer;
import com.phishguard.analyzer.SslAndDomainAnalyzer;
import com.phishguard.analyzer.TyposquattingDetector;
import com.phishguard.analyzer.UrlLexicalAnalyzer;
import com.phishguard.comparison.WebsiteComparisonService;
import com.phishguard.dto.UrlScanRequest;
import com.phishguard.dto.UrlScanResponse;
import com.phishguard.entity.DetectedIndicator;
import com.phishguard.entity.DomainAnalysis;
import com.phishguard.entity.Scan;
import com.phishguard.entity.ScanResult;
import com.phishguard.entity.User;
import com.phishguard.entity.WebsiteChangeEvent;
import com.phishguard.entity.WebsiteSnapshot;
import com.phishguard.exception.ResourceNotFoundException;
import com.phishguard.ml.WekaUrlClassifier;
import com.phishguard.repository.DetectedIndicatorRepository;
import com.phishguard.repository.DomainAnalysisRepository;
import com.phishguard.repository.ScanRepository;
import com.phishguard.repository.ScanResultRepository;
import com.phishguard.repository.UserRepository;
import com.phishguard.repository.WebsiteSnapshotRepository;
import com.phishguard.service.RiskScoringEngine;
import com.phishguard.service.UrlScanService;
import com.phishguard.util.UrlNormalizer;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class UrlScanServiceImpl implements UrlScanService {

    private final UrlLexicalAnalyzer lexicalAnalyzer;
    private final TyposquattingDetector typosquattingDetector;
    private final SslAndDomainAnalyzer sslAnalyzer;
    private final SafeWebContentAnalyzer webContentAnalyzer;
    private final PlaywrightBehaviorAnalyzer playwrightAnalyzer;
    private final WekaUrlClassifier mlClassifier;
    private final RiskScoringEngine riskEngine;
    private final ScanRepository scanRepository;
    private final ScanResultRepository scanResultRepository;
    private final DetectedIndicatorRepository indicatorRepository;
    private final DomainAnalysisRepository domainAnalysisRepository;
    private final WebsiteSnapshotRepository snapshotRepository;
    private final WebsiteComparisonService comparisonService;
    private final UserRepository userRepository;

    public UrlScanServiceImpl(
        UrlLexicalAnalyzer lexicalAnalyzer,
        TyposquattingDetector typosquattingDetector,
        SslAndDomainAnalyzer sslAnalyzer,
        SafeWebContentAnalyzer webContentAnalyzer,
        PlaywrightBehaviorAnalyzer playwrightAnalyzer,
        WekaUrlClassifier mlClassifier,
        RiskScoringEngine riskEngine,
        ScanRepository scanRepository,
        ScanResultRepository scanResultRepository,
        DetectedIndicatorRepository indicatorRepository,
        DomainAnalysisRepository domainAnalysisRepository,
        WebsiteSnapshotRepository snapshotRepository,
        WebsiteComparisonService comparisonService,
        UserRepository userRepository
    ) {
        this.lexicalAnalyzer = lexicalAnalyzer;
        this.typosquattingDetector = typosquattingDetector;
        this.sslAnalyzer = sslAnalyzer;
        this.webContentAnalyzer = webContentAnalyzer;
        this.playwrightAnalyzer = playwrightAnalyzer;
        this.mlClassifier = mlClassifier;
        this.riskEngine = riskEngine;
        this.scanRepository = scanRepository;
        this.scanResultRepository = scanResultRepository;
        this.indicatorRepository = indicatorRepository;
        this.domainAnalysisRepository = domainAnalysisRepository;
        this.snapshotRepository = snapshotRepository;
        this.comparisonService = comparisonService;
        this.userRepository = userRepository;
    }

    @Override
    @Transactional
    public UrlScanResponse scanUrl(UrlScanRequest request, Long currentUserId) {
        return executeScan(request, currentUserId, false, "URL");
    }

    @Override
    @Transactional
    public UrlScanResponse scanWebsite(UrlScanRequest request, Long currentUserId) {
        return executeScan(request, currentUserId, true, "WEBSITE");
    }

    private UrlScanResponse executeScan(UrlScanRequest request, Long currentUserId, boolean includeDynamic, String scanType) {
        String url = request.getUrl().trim();

        // 1. Lexical inspection
        UrlLexicalAnalyzer.LexicalAnalysisResult lexical = lexicalAnalyzer.analyze(url);

        // 2. Host extraction
        String host = "";
        int port = 443;
        try {
            URI uri = URI.create(url.contains("://") ? url : "https://" + url);
            host = uri.getHost() != null ? uri.getHost() : "";
            port = uri.getPort() > 0 ? uri.getPort() : 443;
        } catch (Exception ignored) {}

        // 3. Typosquat check
        TyposquattingDetector.TyposquatResult typosquat = typosquattingDetector.evaluate(host);

        // 4. Domain & SSL Handshake
        SslAndDomainAnalyzer.DomainNetworkResult domainNet = sslAnalyzer.checkDomainAndIp(host);
        SslAndDomainAnalyzer.SslAnalysisResult sslRes = sslAnalyzer.analyzeSsl(host, port);

        // 5. Safe Web Content Inspection (SSRF-protected)
        SafeWebContentAnalyzer.WebContentResult webContent = webContentAnalyzer.analyzeSafe(url);

        // 5b. Isolated Dynamic Behaviour Analysis (when requested via /scan/website)
        PlaywrightBehaviorAnalyzer.DynamicBehaviorResult dynamicResult = includeDynamic
            ? playwrightAnalyzer.analyzeDynamic(url)
            : null;

        // 6. Weka Machine Learning Inference
        WekaUrlClassifier.PredictionResult mlResult = mlClassifier.predict(lexical);
        Integer mlPhishingConfidence = mlResult.isModelAvailable() ? (int) Math.round(mlResult.phishingProbability()) : null;

        // 7. Track unavailable modules so incomplete checks aren't reported as safe
        List<String> unavailableModules = new ArrayList<>();
        if (domainNet.resolvedIp() == null || domainNet.resolvedIp().isBlank()) {
            unavailableModules.add("DNS_RESOLUTION");
        }
        if (!sslRes.sslValid() && sslRes.warnings().stream().anyMatch(w -> w.toLowerCase().contains("failed") || w.toLowerCase().contains("unavailable"))) {
            unavailableModules.add("SSL_HANDSHAKE");
        }
        if (webContent.pageTitle().isEmpty() && webContent.formCount() == 0 && !webContent.ssrfBlocked()
                && webContent.warnings().stream().anyMatch(w -> w.toLowerCase().contains("failed") || w.toLowerCase().contains("timed out"))) {
            unavailableModules.add("STATIC_WEB_CONTENT");
        }
        if (!mlResult.isModelAvailable()) {
            unavailableModules.add("ML_CLASSIFIER");
        }
        if (dynamicResult != null && dynamicResult.status() != PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED) {
            unavailableModules.add("DYNAMIC_BEHAVIOR");
        }

        boolean sufficientData = !(unavailableModules.contains("DNS_RESOLUTION") && unavailableModules.contains("STATIC_WEB_CONTENT"));

        // 8. Aggregate all warnings
        List<String> combinedWarnings = new ArrayList<>();
        combinedWarnings.addAll(lexical.warnings());
        combinedWarnings.addAll(domainNet.warnings());
        combinedWarnings.addAll(sslRes.warnings());
        combinedWarnings.addAll(webContent.warnings());
        if (dynamicResult != null) {
            combinedWarnings.addAll(dynamicResult.warnings());
        }
        if (typosquat.potentialImpersonation() && typosquat.targetedBrand() != null) {
            combinedWarnings.add("Potential brand impersonation / typosquatting targeting: " + typosquat.targetedBrand());
        }

        boolean hasExternalPwdForm = (webContent.hasPasswordFields() && webContent.hasExternalFormActions())
            || (dynamicResult != null && dynamicResult.dynamicPasswordFieldCount() > 0 && !dynamicResult.dynamicExternalFormDestinations().isEmpty());

        // 9. Multi-Layer Centralized Risk Scoring
        RiskScoringEngine.RiskScoreResult riskResult = riskEngine.evaluateRisk(
            lexical.computedSubScore(),
            mlPhishingConfidence,
            typosquat.potentialImpersonation(),
            sslRes.sslValid(),
            lexical.hasIpAddress() || domainNet.isPrivateOrLocalIp(),
            hasExternalPwdForm,
            combinedWarnings,
            sufficientData,
            unavailableModules
        );

        // 10. Persistence (Scan + ScanResult + DetectedIndicators)
        User operator = null;
        if (currentUserId != null) {
            operator = userRepository.findById(currentUserId).orElse(null);
        }

        Scan scan = new Scan(
            operator,
            scanType,
            url,
            riskResult.finalScore(),
            riskResult.category().name()
        );
        Scan savedScan = scanRepository.save(scan);

        ScanResult scanResult = new ScanResult(
            savedScan,
            mlResult.predictedClass(),
            mlResult.confidence(),
            riskResult.ruleScore(),
            riskResult.verdict(),
            String.join(" | ", riskResult.securityRecommendations())
        );
        scanResultRepository.save(scanResult);

        DomainAnalysis domainAnalysis = new DomainAnalysis();
        domainAnalysis.setScan(savedScan);
        domainAnalysis.setDomainName(domainNet.domainName() != null ? domainNet.domainName() : "");
        domainAnalysis.setIpAddress(domainNet.resolvedIp());
        domainAnalysis.setIpHost(lexical.hasIpAddress());
        domainAnalysis.setSslValid(sslRes.sslValid());
        domainAnalysis.setSslIssuer(sslRes.issuer());
        domainAnalysis.setSslExpiryDate(sslRes.expiryDate());
        domainAnalysis.setRedirectCount(webContent.redirectCount());
        domainAnalysis.setFinalDestinationUrl(webContent.finalUrl());
        domainAnalysis.setShortener(lexical.isShortener());
        domainAnalysis.setSubdomainCount(lexical.subdomainCount());
        domainAnalysisRepository.save(domainAnalysis);

        for (String indicatorText : riskResult.detectedIndicators()) {
            String severity = indicatorText.startsWith("CRITICAL") ? "CRITICAL"
                : (indicatorText.toLowerCase().contains("ssrf") || indicatorText.toLowerCase().contains("impersonation") ? "HIGH" : "MEDIUM");
            indicatorRepository.save(new DetectedIndicator(
                savedScan,
                "URL_ANALYSIS",
                indicatorText.length() > 195 ? indicatorText.substring(0, 195) : indicatorText,
                severity,
                10,
                indicatorText
            ));
        }

        // 10b. Temporal Website Snapshot & Mutation Comparison
        String canonicalUrl = UrlNormalizer.normalize(url);
        WebsiteSnapshot previousSnapshot = currentUserId != null
            ? snapshotRepository.findTopByUserIdAndCanonicalUrlOrderByVersionNumberDesc(currentUserId, canonicalUrl).orElse(null)
            : snapshotRepository.findTopByUserIsNullAndCanonicalUrlOrderByVersionNumberDesc(canonicalUrl).orElse(null);

        WebsiteSnapshot snapshot = new WebsiteSnapshot();
        snapshot.setScan(savedScan);
        snapshot.setUser(operator);
        snapshot.setCanonicalUrl(canonicalUrl);
        snapshot.setVersionNumber(previousSnapshot != null ? previousSnapshot.getVersionNumber() + 1 : 1);
        snapshot.setPageTitle(dynamicResult != null && !dynamicResult.dynamicTitle().isBlank()
            ? dynamicResult.dynamicTitle() : webContent.pageTitle());
        snapshot.setNormalizedTextHash(webContent.normalizedTextHash());
        snapshot.setDomStructureHash(webContent.domStructureHash());
        snapshot.setFormCount(Math.max(webContent.formCount(), dynamicResult != null ? dynamicResult.dynamicFormCount() : 0));
        snapshot.setPasswordFieldCount(Math.max(webContent.passwordFieldCount(), dynamicResult != null ? dynamicResult.dynamicPasswordFieldCount() : 0));

        Set<String> mergedExtForms = new LinkedHashSet<>(webContent.externalFormDestinations());
        if (dynamicResult != null) {
            mergedExtForms.addAll(dynamicResult.dynamicExternalFormDestinations());
        }
        snapshot.setExternalFormDestinations(String.join(",", mergedExtForms));

        Set<String> mergedRedirects = new LinkedHashSet<>(webContent.redirectDestinations());
        if (dynamicResult != null && dynamicResult.clientSideRedirectDetected() && dynamicResult.finalUrl() != null) {
            mergedRedirects.add(dynamicResult.finalUrl());
        }
        snapshot.setRedirectDestinations(String.join(",", mergedRedirects));
        snapshot.setSuspiciousKeywordCount(webContent.suspiciousContentKeywords().size());
        snapshot.setDomainName(domainNet.domainName());
        snapshot.setSslValid(sslRes.sslValid());
        snapshot.setDynamicAnalysisStatus(dynamicResult != null ? dynamicResult.status().name() : "UNAVAILABLE");
        snapshot.setRiskScore(riskResult.finalScore());
        snapshot.setRiskCategory(riskResult.category().name());
        WebsiteSnapshot savedSnapshot = snapshotRepository.save(snapshot);

        Map<String, Object> mutationPayload = null;
        if (previousSnapshot != null) {
            List<String> prevInds = indicatorRepository.findByScanId(previousSnapshot.getScanId()).stream()
                .map(DetectedIndicator::getDescription)
                .collect(Collectors.toList());
            WebsiteChangeEvent changeEvent = comparisonService.compareAndPersist(
                previousSnapshot,
                savedSnapshot,
                prevInds,
                riskResult.detectedIndicators()
            );
            mutationPayload = new LinkedHashMap<>();
            mutationPayload.put("previousVersion", previousSnapshot.getVersionNumber());
            mutationPayload.put("currentVersion", savedSnapshot.getVersionNumber());
            mutationPayload.put("previousRiskScore", changeEvent.getPreviousRiskScore());
            mutationPayload.put("currentRiskScore", changeEvent.getCurrentRiskScore());
            mutationPayload.put("riskScoreDelta", changeEvent.getRiskScoreDelta());
            mutationPayload.put("mutationSeverity", changeEvent.getMutationSeverity());
            mutationPayload.put("changeSummary", changeEvent.getChangeSummary());
            mutationPayload.put("addedElements", changeEvent.getAddedElements());
            mutationPayload.put("removedElements", changeEvent.getRemovedElements());
            mutationPayload.put("modifiedElements", changeEvent.getModifiedElements());
        }

        // 11. Map detailed response metadata
        Map<String, Object> lexicalAttributes = new LinkedHashMap<>();
        lexicalAttributes.put("length", lexical.urlLength());
        lexicalAttributes.put("dotCount", lexical.dotCount());
        lexicalAttributes.put("specialCharCount", lexical.specialCharCount());
        lexicalAttributes.put("isIpAddress", lexical.hasIpAddress());
        lexicalAttributes.put("isShortener", lexical.isShortener());
        lexicalAttributes.put("hasHttps", lexical.hasHttps());
        lexicalAttributes.put("subdomainCount", lexical.subdomainCount());
        lexicalAttributes.put("keywordsFound", lexical.matchedSuspiciousKeywords());
        lexicalAttributes.put("typosquatDetected", typosquat.potentialImpersonation());
        if (typosquat.targetedBrand() != null) {
            lexicalAttributes.put("targetedBrand", typosquat.targetedBrand());
        }

        Map<String, Object> mlPayload = new LinkedHashMap<>();
        mlPayload.put("algorithm", "Random Forest (Weka 3.8.6)");
        mlPayload.put("predictedClass", mlResult.predictedClass());
        mlPayload.put("confidence", mlResult.confidence());
        mlPayload.put("phishingProbability", mlResult.phishingProbability());
        mlPayload.put("legitimateProbability", mlResult.legitimateProbability());
        mlPayload.put("crossValidationAccuracy", mlResult.evaluationAccuracy());
        WekaUrlClassifier.EvaluationSummary evalSummary = mlClassifier.getEvaluationSummary();
        if (evalSummary != null) {
            mlPayload.put("precision", evalSummary.precision());
            mlPayload.put("recall", evalSummary.recall());
            mlPayload.put("f1Score", evalSummary.f1Score());
            mlPayload.put("confusionMatrix", evalSummary.confusionMatrix());
            mlPayload.put("datasetLimitations", evalSummary.datasetLimitations());
        }

        Map<String, Object> domainSslPayload = new LinkedHashMap<>();
        domainSslPayload.put("domainName", domainNet.domainName());
        domainSslPayload.put("resolvedIp", domainNet.resolvedIp());
        domainSslPayload.put("sslValid", sslRes.sslValid());
        domainSslPayload.put("sslIssuer", sslRes.issuer());
        domainSslPayload.put("daysUntilExpiry", sslRes.daysUntilExpiration());
        domainSslPayload.put("isSelfSigned", sslRes.selfSigned());

        Map<String, Object> webContentPayload = new LinkedHashMap<>();
        webContentPayload.put("pageTitle", webContent.pageTitle());
        webContentPayload.put("redirectCount", webContent.redirectCount());
        webContentPayload.put("finalDestinationUrl", webContent.finalUrl());
        webContentPayload.put("redirectDestinations", webContent.redirectDestinations());
        webContentPayload.put("formCount", webContent.formCount());
        webContentPayload.put("hasPasswordFields", webContent.hasPasswordFields());
        webContentPayload.put("passwordFieldCount", webContent.passwordFieldCount());
        webContentPayload.put("hasExternalFormActions", webContent.hasExternalFormActions());
        webContentPayload.put("externalFormDestinations", webContent.externalFormDestinations());
        webContentPayload.put("suspiciousKeywordsInText", webContent.suspiciousContentKeywords());
        webContentPayload.put("normalizedTextHash", webContent.normalizedTextHash());
        webContentPayload.put("domStructureHash", webContent.domStructureHash());
        webContentPayload.put("ssrfBlocked", webContent.ssrfBlocked());

        UrlScanResponse response = new UrlScanResponse(
            savedScan.getId(),
            url,
            riskResult.finalScore(),
            riskResult.category().name(),
            riskResult.verdict(),
            riskResult.detectedIndicators(),
            riskResult.securityRecommendations(),
            lexicalAttributes,
            mlPayload,
            domainSslPayload,
            webContentPayload
        );
        response.setRuleScore(riskResult.ruleScore());
        response.setAnalysisComplete(riskResult.analysisComplete());
        response.setUnavailableModules(riskResult.unavailableModules());
        response.setWebsiteSnapshotId(savedSnapshot.getId());
        response.setMutationSummary(mutationPayload);
        if (dynamicResult != null) {
            Map<String, Object> dynamicPayload = new LinkedHashMap<>();
            dynamicPayload.put("status", dynamicResult.status().name());
            dynamicPayload.put("statusReason", dynamicResult.statusReason());
            dynamicPayload.put("finalUrl", dynamicResult.finalUrl());
            dynamicPayload.put("dynamicTitle", dynamicResult.dynamicTitle());
            dynamicPayload.put("dynamicFormCount", dynamicResult.dynamicFormCount());
            dynamicPayload.put("dynamicPasswordFieldCount", dynamicResult.dynamicPasswordFieldCount());
            dynamicPayload.put("dynamicExternalFormDestinations", dynamicResult.dynamicExternalFormDestinations());
            dynamicPayload.put("observedExternalRequestDomains", dynamicResult.observedExternalRequestDomains());
            dynamicPayload.put("clientSideRedirectDetected", dynamicResult.clientSideRedirectDetected());
            dynamicPayload.put("domNodeCount", dynamicResult.domNodeCount());
            response.setDynamicBehaviorResult(dynamicPayload);
        }
        return response;
    }

    @Override
    @Transactional(readOnly = true)
    public UrlScanResponse getUrlScanDetails(Long scanId, Long currentUserId, boolean isAdmin) {
        Scan scan = scanRepository.findById(scanId)
            .orElseThrow(() -> new ResourceNotFoundException("Scan not found with ID: " + scanId));

        if (!isAdmin && scan.getUser() != null && (currentUserId == null || !scan.getUser().getId().equals(currentUserId))) {
            throw new AccessDeniedException("You do not have permission to view this scan report");
        }

        ScanResult result = scanResultRepository.findByScanId(scanId).orElse(null);
        List<String> indicators = indicatorRepository.findByScanId(scanId).stream()
            .map(DetectedIndicator::getDescription)
            .collect(Collectors.toList());

        Map<String, Object> mlPayload = new LinkedHashMap<>();
        if (result != null) {
            mlPayload.put("algorithm", "Random Forest (Weka 3.8.6)");
            mlPayload.put("predictedClass", result.getMlPredictedClass());
            mlPayload.put("confidence", result.getMlConfidence());
        }

        UrlScanResponse response = new UrlScanResponse(
            scan.getId(),
            scan.getTargetInput(),
            scan.getRiskScore(),
            scan.getRiskCategory(),
            result != null ? result.getFinalVerdict() : scan.getRiskCategory(),
            indicators,
            result != null && result.getSummaryNotes() != null ? List.of(result.getSummaryNotes().split(" \\| ")) : List.of(),
            Map.of(),
            mlPayload,
            Map.of(),
            Map.of()
        );
        response.setRuleScore(result != null ? result.getRuleScore() : scan.getRiskScore());
        response.setTimestamp(scan.getCreatedAt());
        return response;
    }
}
