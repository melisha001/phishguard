package com.phishguard.service.impl;

import com.phishguard.analyzer.PlaywrightBehaviorAnalyzer;
import com.phishguard.analyzer.SafeWebContentAnalyzer;
import com.phishguard.analyzer.SslAndDomainAnalyzer;
import com.phishguard.analyzer.TyposquattingDetector;
import com.phishguard.analyzer.UrlLexicalAnalyzer;
import com.phishguard.comparison.WebsiteComparisonService;
import com.phishguard.config.DemoModeProperties;
import com.phishguard.dto.UrlScanRequest;
import com.phishguard.dto.UrlScanResponse;
import com.phishguard.entity.DetectedIndicator;
import com.phishguard.entity.DomainAnalysis;
import com.phishguard.entity.Scan;
import com.phishguard.entity.ScanEvidence;
import com.phishguard.entity.ScanResult;
import com.phishguard.entity.WebsiteChangeEvent;
import com.phishguard.entity.WebsiteSnapshot;
import com.phishguard.exception.ResourceNotFoundException;
import com.phishguard.ml.HybridFeatureExtractor;
import com.phishguard.ml.RdapDomainAgeLookup;
import com.phishguard.ml.WekaUrlClassifier;
import com.phishguard.repository.DetectedIndicatorRepository;
import com.phishguard.repository.DomainAnalysisRepository;
import com.phishguard.repository.ScanEvidenceRepository;
import com.phishguard.repository.ScanRepository;
import com.phishguard.repository.ScanResultRepository;
import com.phishguard.repository.WebsiteSnapshotRepository;
import com.phishguard.service.RiskScoringEngine;
import com.phishguard.service.UrlScanService;
import com.phishguard.util.PerceptualHashUtil;
import com.phishguard.util.SsrfGuard;
import com.phishguard.util.UrlNormalizer;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class UrlScanServiceImpl implements UrlScanService {

    @Autowired(required = false)
    private DemoModeProperties demoModeProperties;

    @Autowired(required = false)
    private com.phishguard.service.RelatedSiteRedirectService relatedSiteRedirectService;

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
    private final ScanEvidenceRepository scanEvidenceRepository;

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
        ScanEvidenceRepository scanEvidenceRepository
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
        this.scanEvidenceRepository = scanEvidenceRepository;
    }

    @Override
    @Transactional
    public UrlScanResponse scanUrl(UrlScanRequest request) {
        return executeScan(request, false, "URL");
    }

    @Override
    @Transactional
    public UrlScanResponse scanWebsite(UrlScanRequest request) {
        return executeScan(request, true, "WEBSITE");
    }

    private UrlScanResponse executeScan(UrlScanRequest request, boolean includeDynamic, String scanType) {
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

        // 5c. Unified Redirect-Chain & Final Destination Analysis (Playwright is source of truth when COMPLETED; static is fallback)
        String normalizedStartUrl = url.contains("://") ? url : "https://" + url;
        boolean dynamicCompleted = dynamicResult != null
            && dynamicResult.status() == PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED;

        Set<String> redirectChainSet = new LinkedHashSet<>();
        redirectChainSet.add(normalizedStartUrl);
        if (dynamicCompleted && dynamicResult.redirectChain() != null) {
            redirectChainSet.addAll(dynamicResult.redirectChain());
        }
        if (webContent.redirectDestinations() != null) {
            redirectChainSet.addAll(webContent.redirectDestinations());
        }
        if (!dynamicCompleted && dynamicResult != null && dynamicResult.redirectChain() != null) {
            redirectChainSet.addAll(dynamicResult.redirectChain());
        }
        List<String> combinedRedirectChain = new ArrayList<>(redirectChainSet);

        int effectiveRedirectCount = dynamicCompleted
            ? Math.max(dynamicResult.redirectCount(), webContent.redirectCount())
            : Math.max(webContent.redirectCount(), dynamicResult != null ? dynamicResult.redirectCount() : 0);

        String finalDestinationUrl = (dynamicResult != null && dynamicResult.finalUrl() != null
                && !dynamicResult.finalUrl().isBlank() && !dynamicResult.finalUrl().equals(normalizedStartUrl))
            ? dynamicResult.finalUrl()
            : (webContent.finalUrl() != null && !webContent.finalUrl().isBlank() ? webContent.finalUrl() : normalizedStartUrl);

        int redirectEventsCount = 0; // handled in dynamicResult.redirectCount()
        // Only count cross-domain redirects from actual redirects/popups, not normal visible <a> link clicks
        Set<String> declaredOutboundGestures = new java.util.HashSet<>();
        if (dynamicCompleted && dynamicResult.evidenceEvents() != null) {
            for (var ev : dynamicResult.evidenceEvents()) {
                if ("OUTBOUND_LINK_CLICK".equals(ev.type()) && ev.gestureIndex() > 0) {
                    declaredOutboundGestures.add(ev.contextType() + ":" + ev.gestureIndex());
                }
            }
        }
        List<String> nonLinkClickChain = new ArrayList<>();
        nonLinkClickChain.add(normalizedStartUrl);
        if (dynamicCompleted && dynamicResult.evidenceEvents() != null) {
            for (var ev : dynamicResult.evidenceEvents()) {
                String gKey = ev.contextType() + ":" + ev.gestureIndex();
                if (declaredOutboundGestures.contains(gKey)
                        && ("HTTP_3XX".equals(ev.type()) || "JS_NAVIGATION".equals(ev.type()))) {
                    continue;
                }
                if ("HTTP_3XX".equals(ev.type()) || "META_REFRESH".equals(ev.type())
                        || "JS_NAVIGATION".equals(ev.type()) || "UNEXPECTED_REDIRECT".equals(ev.type())
                        || "UNEXPECTED_POPUP".equals(ev.type()) || "POPUP".equals(ev.type())) {
                    if (ev.toUrl() != null && (ev.toUrl().startsWith("http://") || ev.toUrl().startsWith("https://"))) {
                        nonLinkClickChain.add(ev.toUrl());
                    }
                }
            }
        }
        if (webContent.redirectDestinations() != null) {
            nonLinkClickChain.addAll(webContent.redirectDestinations());
        }
        int crossDomainRedirectCount = countCrossDomainRedirects(nonLinkClickChain);
        boolean protocolDowngrade = hasProtocolDowngrade(combinedRedirectChain);
        boolean redirectLoopDetected = webContent.redirectLoopDetected()
            || (dynamicResult != null && dynamicResult.redirectLoopDetected());

        // Check typosquatting on final destination host too if redirected
        String finalHost = extractHost(finalDestinationUrl);
        String initialRegistrableDomain = extractRegistrableDomain(host);
        TyposquattingDetector.TyposquatResult finalTyposquat = (!finalHost.isEmpty() && !finalHost.equalsIgnoreCase(host))
            ? typosquattingDetector.evaluate(finalHost)
            : typosquat;
        boolean anyTyposquat = typosquat.potentialImpersonation() || finalTyposquat.potentialImpersonation();
        String targetedBrand = typosquat.targetedBrand() != null ? typosquat.targetedBrand() : finalTyposquat.targetedBrand();

        // 6. Weka Machine Learning Inference (Hybrid static+dynamic when available, static-only fallback otherwise)
        WekaUrlClassifier.PredictionResult mlResult = mlClassifier.predict(lexical);
        String mlEvaluatedUrl = url;
        if (!finalDestinationUrl.equalsIgnoreCase(normalizedStartUrl)) {
            UrlLexicalAnalyzer.LexicalAnalysisResult finalLexical = lexicalAnalyzer.analyze(finalDestinationUrl);
            WekaUrlClassifier.PredictionResult finalMlResult = mlClassifier.predict(finalLexical);
            if (finalMlResult.isModelAvailable() && (!mlResult.isModelAvailable()
                    || finalMlResult.phishingProbability() > mlResult.phishingProbability())) {
                mlResult = finalMlResult;
                mlEvaluatedUrl = finalDestinationUrl;
            }
        }
        int domainAgeDays = (!"localhost".equalsIgnoreCase(host) && !domainNet.isPrivateOrLocalIp())
            ? RdapDomainAgeLookup.lookupDomainAgeDays(initialRegistrableDomain)
            : -1;
        HybridFeatureExtractor.HybridFeatures hybridFeatures = HybridFeatureExtractor.extract(
            url, lexical, webContent, dynamicResult, sslRes, domainAgeDays
        );
        WekaUrlClassifier.HybridPredictionResult hybridPred = mlClassifier.predictHybrid(
            hybridFeatures, lexical, includeDynamic && dynamicCompleted
        );
        Integer mlPhishingConfidence = hybridPred.isModelAvailable()
            ? (int) Math.round(hybridPred.phishingProbability())
            : (mlResult.isModelAvailable() ? (int) Math.round(mlResult.phishingProbability()) : null);

        // 7. Track unavailable modules so incomplete checks aren't reported as safe
        List<String> unavailableModules = new ArrayList<>();
        if (domainNet.resolvedIp() == null || domainNet.resolvedIp().isBlank()) {
            unavailableModules.add("DNS_RESOLUTION");
        }
        if (!sslRes.sslValid() && sslRes.warnings().stream().anyMatch(w -> w.toLowerCase().contains("failed") || w.toLowerCase().contains("unavailable") || w.toLowerCase().contains("unable"))) {
            unavailableModules.add("SSL_HANDSHAKE");
        }
        if (!webContent.contentFetched() && !webContent.ssrfBlocked()) {
            unavailableModules.add("STATIC_WEB_CONTENT");
        }
        if (!mlResult.isModelAvailable()) {
            unavailableModules.add("ML_CLASSIFIER");
        }
        if (dynamicResult != null && !dynamicCompleted) {
            unavailableModules.add("DYNAMIC_BEHAVIOR");
        }

        boolean contentAvailable = includeDynamic
            ? dynamicCompleted
            : webContent.contentFetched();
        boolean sufficientData = webContent.ssrfBlocked()
            || (!unavailableModules.contains("DNS_RESOLUTION") && contentAvailable);

        // 8. Aggregate all warnings & detect click-triggered cross-domain events
        List<String> combinedWarnings = new ArrayList<>();
        combinedWarnings.addAll(lexical.warnings());
        combinedWarnings.addAll(domainNet.warnings());
        combinedWarnings.addAll(sslRes.warnings());
        combinedWarnings.addAll(webContent.warnings());
        boolean clickTriggeredCrossDomainNav = false;
        boolean anyDynamicEvidence = false;
        boolean unexpectedRedirectOrPopup = false;
        boolean protocolHandlerTriggered = false;
        boolean globalClickHandlerDetected = false;
        int outboundLinkClickCount = 0;

        if (dynamicResult != null) {
            combinedWarnings.addAll(dynamicResult.warnings());
            List<PlaywrightBehaviorAnalyzer.DynamicEvidence> evs = dynamicResult.evidenceEvents();
            if (evs != null && !evs.isEmpty()) {
                for (PlaywrightBehaviorAnalyzer.DynamicEvidence ev : evs) {
                    String type = ev.type();
                    if ("OUTBOUND_LINK_CLICK".equals(type)) {
                        outboundLinkClickCount++;
                        continue;
                    }
                    if ("LINK_CLICK".equals(type) || "SAME_DOMAIN_NAVIGATION".equals(type) || "SPA_NAVIGATION".equals(type)) {
                        continue;
                    }
                    anyDynamicEvidence = true;

                    if ("GLOBAL_CLICK_HANDLER".equals(type)) {
                        globalClickHandlerDetected = true;
                    } else if ("EXTERNAL_PROTOCOL_HANDLER_TRIGGER".equals(type)) {
                        protocolHandlerTriggered = true;
                        combinedWarnings.add(ev.details());
                    } else if ("UNEXPECTED_REDIRECT".equals(type) || "UNEXPECTED_POPUP".equals(type)) {
                        unexpectedRedirectOrPopup = true;
                        clickTriggeredCrossDomainNav = true;
                        combinedWarnings.add(ev.details());
                    } else {
                        boolean isClickOrTap = "CLICK".equals(ev.trigger()) || "TAP".equals(ev.trigger());
                        boolean isNavOrPopup = "POPUP".equals(type) || "JS_NAVIGATION".equals(type) || "HTTP_3XX".equals(type);
                        String gKey = ev.contextType() + ":" + ev.gestureIndex();
                        if (isClickOrTap && isNavOrPopup && !declaredOutboundGestures.contains(gKey)) {
                            String toDomain = extractRegistrableDomain(extractHost(ev.toUrl()));
                            if (!toDomain.isEmpty() && !initialRegistrableDomain.isEmpty() && !toDomain.equals(initialRegistrableDomain)) {
                                clickTriggeredCrossDomainNav = true;
                                unexpectedRedirectOrPopup = true;
                                String label = "POPUP".equals(type) ? "Cross-domain popup opened" : "Cross-domain redirect triggered";
                                combinedWarnings.add(label + " after " + ev.trigger() + " #" + ev.gestureIndex()
                                    + " (" + ev.contextType().toLowerCase() + ") -> " + toDomain);
                            }
                        }
                    }
                }
            }
            if (dynamicResult.popupCount() > 0 || dynamicResult.hiddenIframeCount() > 0
                    || dynamicResult.downloadAttemptCount() > 0 || dynamicResult.jsInjectedFormDetected()
                    || dynamicResult.clickHijackOverlayDetected()) {
                anyDynamicEvidence = true;
            }
        }
        if (crossDomainRedirectCount > 0) {
            combinedWarnings.add("Redirect chain crossed " + crossDomainRedirectCount + " external domain boundary(ies) ending at: " + finalHost);
        }
        if (protocolDowngrade) {
            combinedWarnings.add("Redirect chain downgraded connection from HTTPS to unencrypted HTTP");
        }
        if (anyTyposquat && targetedBrand != null) {
            combinedWarnings.add("Potential brand impersonation / typosquatting targeting: " + targetedBrand);
        }

        boolean hasExternalPwdForm = webContent.warnings().stream()
                .anyMatch(w -> w.contains("Form submits credentials to external destination")
                    || w.contains("CRITICAL: Password input field submits to an external"))
            || (dynamicResult != null && !dynamicResult.dynamicExternalFormDestinations().isEmpty());
        boolean brandMismatchDetected = webContent.warnings().stream().anyMatch(w -> w.startsWith("Brand mismatch:"));
        boolean piracyHeuristicDetected = webContent.warnings().stream().anyMatch(w -> w.startsWith("Content category: piracy"))
            || (dynamicResult != null && hasPiracyTitle(dynamicResult.dynamicTitle()));

        boolean demoEnabled = demoModeProperties != null && demoModeProperties.isEnabled();
        boolean allowedDemo = false;
        try {
            if (demoModeProperties != null) {
                allowedDemo = SsrfGuard.isAllowedDemoFixture(
                    URI.create(url.contains("://") ? url : "https://" + url),
                    demoEnabled,
                    demoModeProperties.getAllowedFixtures()
                );
            }
        } catch (Exception ignored) {}
        boolean ssrfBlocked = webContent.ssrfBlocked() || (domainNet.isPrivateOrLocalIp() && !allowedDemo);

        RiskScoringEngine.RiskScoreResult riskResult;
        if (ssrfBlocked) {
            List<String> ssrfInds = combinedWarnings.stream()
                .filter(w -> w.toLowerCase().contains("ssrf") || w.toLowerCase().contains("private") || w.toLowerCase().contains("restricted"))
                .distinct()
                .collect(Collectors.toList());
            if (ssrfInds.isEmpty()) {
                ssrfInds = List.of("SSRF blocked: Target resolves to a private, loopback, or restricted destination.");
            }
            riskResult = new RiskScoringEngine.RiskScoreResult(
                null,
                null,
                RiskScoringEngine.RiskCategory.BLOCKED,
                "BLOCKED (SSRF PROTECTION)",
                ssrfInds,
                List.of("Request blocked by SSRF guard. Internal, loopback, and metadata addresses cannot be scanned."),
                false,
                List.of("SSRF_BLOCKED")
            );
        } else {
            RiskScoringEngine.RedirectAndContentSignals extraSignals = new RiskScoringEngine.RedirectAndContentSignals(
                effectiveRedirectCount,
                crossDomainRedirectCount,
                redirectLoopDetected,
                protocolDowngrade,
                webContent.suspiciousContentKeywords().size(),
                brandMismatchDetected,
                dynamicResult != null ? dynamicResult.popupCount() : 0,
                dynamicResult != null ? dynamicResult.hiddenIframeCount() : 0,
                dynamicResult != null ? dynamicResult.downloadAttemptCount() : 0,
                dynamicResult != null && dynamicResult.jsInjectedFormDetected(),
                dynamicResult != null && dynamicResult.clickHijackOverlayDetected(),
                clickTriggeredCrossDomainNav,
                dynamicResult != null ? dynamicResult.thirdPartyDomainCount() : 0,
                anyDynamicEvidence,
                piracyHeuristicDetected,
                unexpectedRedirectOrPopup,
                protocolHandlerTriggered,
                globalClickHandlerDetected,
                outboundLinkClickCount
            );

            // 9. Multi-Layer Centralized Risk Scoring
            riskResult = riskEngine.evaluateRisk(
                lexical.computedSubScore(),
                mlPhishingConfidence,
                anyTyposquat,
                sslRes.sslValid(),
                lexical.hasIpAddress() || (domainNet.isPrivateOrLocalIp() && !allowedDemo),
                hasExternalPwdForm,
                combinedWarnings,
                sufficientData,
                unavailableModules,
                extraSignals
            );
        }

        // 10. Persistence (Scan + ScanResult + DetectedIndicators) keyed by SHA-256 of canonical URL
        String canonicalUrl = UrlNormalizer.normalize(url);
        String urlHash = UrlNormalizer.sha256Hex(canonicalUrl);

        Scan scan = new Scan(
            scanType,
            url,
            riskResult.finalScore(),
            riskResult.category().name()
        );
        scan.setUrlHash(urlHash);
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
        domainAnalysis.setRedirectCount(effectiveRedirectCount);
        domainAnalysis.setFinalDestinationUrl(finalDestinationUrl);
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
        List<RiskScoringEngine.EvidenceRecord> enrichedEvidence = enrichEvidenceWithDynamicDetails(
            riskResult.evidenceItems(),
            dynamicResult != null ? dynamicResult.evidenceEvents() : List.of()
        );
        // Block D: Related-site redirect handling via depth-1 child scan
        if (relatedSiteRedirectService != null && !ssrfBlocked
                && (clickTriggeredCrossDomainNav || unexpectedRedirectOrPopup || crossDomainRedirectCount >= 1)
                && finalDestinationUrl != null && !extractRegistrableDomain(extractHost(url)).equals(extractRegistrableDomain(extractHost(finalDestinationUrl)))) {
            String originTitle = dynamicResult != null && !dynamicResult.dynamicTitle().isBlank()
                ? dynamicResult.dynamicTitle() : webContent.pageTitle();
            String originShot = dynamicResult != null ? dynamicResult.screenshotPath() : null;
            var relDecision = relatedSiteRedirectService.evaluateRedirect(url, webContent, originTitle, originShot, finalDestinationUrl);
            List<RiskScoringEngine.EvidenceRecord> updatedList = new ArrayList<>();
            boolean replaced = false;
            for (RiskScoringEngine.EvidenceRecord ev : enrichedEvidence) {
                if (!replaced && ("UNEXPECTED_REDIRECT_OR_POPUP".equals(ev.category())
                        || "CROSS_DOMAIN_REDIRECT".equals(ev.category())
                        || "CROSS_DOMAIN_REDIRECTS".equals(ev.category()))) {
                    replaced = true;
                    updatedList.add(new RiskScoringEngine.EvidenceRecord(
                        relDecision.relatedSite() ? "RELATED_SITE_REDIRECT" : ev.category(),
                        relDecision.relatedSite() ? "INFO" : ev.tier(),
                        relDecision.description(),
                        relDecision.relatedSite() ? "INFO" : ev.severity(),
                        ev.timestampMs(), ev.trigger(), ev.clickedElement(), ev.declaredHref(),
                        relDecision.destinationUrl(), ev.scriptSource(),
                        relDecision.relatedSite() ? 0 : ev.scoreContribution()
                    ));
                } else {
                    updatedList.add(ev);
                }
            }
            if (replaced) {
                enrichedEvidence = updatedList;
                int newSum = enrichedEvidence.stream().mapToInt(RiskScoringEngine.EvidenceRecord::scoreContribution).sum();
                int newScore = Math.min(100, newSum);
                savedScan.setRiskScore(newScore);
                if (newScore <= 20) savedScan.setRiskCategory("LOW_RISK");
                else if (newScore <= 40) savedScan.setRiskCategory("MODERATE_RISK");
                else if (newScore <= 60) savedScan.setRiskCategory("MEDIUM_RISK");
                else if (newScore <= 80) savedScan.setRiskCategory("HIGH_RISK");
                else savedScan.setRiskCategory("CRITICAL_RISK");
                scanRepository.save(savedScan);
                scanResult.setRuleScore(newScore);
                if (newScore <= 20) scanResult.setFinalVerdict("NO THREATS OBSERVED");
                scanResultRepository.save(scanResult);
            }
        }
        if (!enrichedEvidence.isEmpty()) {
            for (RiskScoringEngine.EvidenceRecord ev : enrichedEvidence) {
                scanEvidenceRepository.save(new ScanEvidence(
                    savedScan,
                    ev.category(),
                    ev.tier(),
                    ev.description(),
                    ev.severity(),
                    ev.timestampMs(),
                    ev.trigger(),
                    ev.clickedElement(),
                    ev.declaredHref(),
                    ev.actualDestination(),
                    ev.scriptSource(),
                    ev.scoreContribution()
                ));
            }
        }

        // 10b. Temporal Website Snapshot & Mutation Comparison (keyed by SHA-256 of canonical URL)
        WebsiteSnapshot previousSnapshot = snapshotRepository
            .findTopByUrlHashOrderByVersionNumberDesc(urlHash)
            .or(() -> snapshotRepository.findTopByCanonicalUrlOrderByVersionNumberDesc(canonicalUrl))
            .orElse(null);

        WebsiteSnapshot snapshot = new WebsiteSnapshot();
        snapshot.setScan(savedScan);
        snapshot.setUrlHash(urlHash);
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
        snapshot.setScreenshotPath(dynamicResult != null ? dynamicResult.screenshotPath() : null);
        snapshot.setNormalizedText(webContent.normalizedText());
        snapshot.setDomSkeleton(webContent.domSkeleton());
        snapshot.setVisualDhash(PerceptualHashUtil.computeDHashHex(snapshot.getScreenshotPath()));
        snapshot.setJsInjectedFormDetected(dynamicResult != null && dynamicResult.jsInjectedFormDetected());
        snapshot.setPopupCount(dynamicResult != null ? dynamicResult.popupCount() : 0);
        snapshot.setRiskScore(riskResult.finalScore() != null ? riskResult.finalScore() : 0);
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

            // Feed mutation severity into main score & evidenceItems while preserving finalScore == min(100, sum)
            int mutationPts = "CRITICAL".equals(changeEvent.getMutationSeverity()) ? 30
                : ("SUSPICIOUS".equals(changeEvent.getMutationSeverity()) ? 15 : 0);
            String mutationTier = "CRITICAL".equals(changeEvent.getMutationSeverity()) ? "STRONG"
                : ("SUSPICIOUS".equals(changeEvent.getMutationSeverity()) ? "WEAK" : "INFO");
            int provisionalTotal = enrichedEvidence.stream().mapToInt(RiskScoringEngine.EvidenceRecord::scoreContribution).sum();
            int finalScoreAfterMutation = mutationPts > 0 && savedScan.getRiskScore() != null
                ? Math.min(100, provisionalTotal + mutationPts)
                : savedSnapshot.getRiskScore();
            if (mutationPts > 0 && savedScan.getRiskScore() != null) {
                savedScan.setRiskScore(finalScoreAfterMutation);
                if (finalScoreAfterMutation > 80) savedScan.setRiskCategory("CRITICAL_RISK");
                else if (finalScoreAfterMutation > 60) savedScan.setRiskCategory("HIGH_RISK");
                else if (finalScoreAfterMutation > 40) savedScan.setRiskCategory("MEDIUM_RISK");
                else if (finalScoreAfterMutation > 20) savedScan.setRiskCategory("MODERATE_RISK");
                scanRepository.save(savedScan);
                savedSnapshot.setRiskScore(finalScoreAfterMutation);
                savedSnapshot.setRiskCategory(savedScan.getRiskCategory());
                snapshotRepository.save(savedSnapshot);
                scanResult.setRuleScore(finalScoreAfterMutation);
                if (finalScoreAfterMutation > 60) scanResult.setFinalVerdict("MALICIOUS");
                else if (finalScoreAfterMutation > 20 && "NO THREATS OBSERVED".equals(scanResult.getFinalVerdict())) scanResult.setFinalVerdict("SUSPICIOUS");
                scanResultRepository.save(scanResult);
                changeEvent = comparisonService.updateFinalScoreAndPersist(changeEvent, finalScoreAfterMutation);
            }
            RiskScoringEngine.EvidenceRecord mutEv = new RiskScoringEngine.EvidenceRecord(
                "MUTATION",
                mutationTier,
                "Temporal mutation (" + changeEvent.getMutationSeverity() + "): " + changeEvent.getChangeSummary(),
                "CRITICAL".equals(changeEvent.getMutationSeverity()) ? "CRITICAL"
                    : ("SUSPICIOUS".equals(changeEvent.getMutationSeverity()) ? "MEDIUM" : "INFO"),
                null, "MUTATION", "none", "none", "none", "none", mutationPts
            );
            enrichedEvidence = new ArrayList<>(enrichedEvidence);
            enrichedEvidence.add(mutEv);
            scanEvidenceRepository.save(new ScanEvidence(
                savedScan, mutEv.category(), mutEv.tier(), mutEv.description(), mutEv.severity(),
                null, mutEv.trigger(), mutEv.clickedElement(), mutEv.declaredHref(),
                mutEv.actualDestination(), mutEv.scriptSource(), mutEv.scoreContribution()
            ));

            mutationPayload = new LinkedHashMap<>();
            mutationPayload.put("previousVersion", previousSnapshot.getVersionNumber());
            mutationPayload.put("currentVersion", savedSnapshot.getVersionNumber());
            mutationPayload.put("previousRiskScore", changeEvent.getPreviousRiskScore());
            mutationPayload.put("currentRiskScore", savedSnapshot.getRiskScore());
            mutationPayload.put("riskScoreDelta", savedSnapshot.getRiskScore() - changeEvent.getPreviousRiskScore());
            mutationPayload.put("mutationSeverity", changeEvent.getMutationSeverity());
            mutationPayload.put("changeSummary", changeEvent.getChangeSummary());
            mutationPayload.put("addedElements", changeEvent.getAddedElements());
            mutationPayload.put("removedElements", changeEvent.getRemovedElements());
            mutationPayload.put("modifiedElements", changeEvent.getModifiedElements());
            mutationPayload.put("textSimilarityPercent", changeEvent.getTextSimilarityPercent());
            mutationPayload.put("domSimilarityPercent", changeEvent.getDomSimilarityPercent());
            mutationPayload.put("visualSimilarityPercent", changeEvent.getVisualSimilarityPercent());
            mutationPayload.put("limitedComparison", changeEvent.isLimitedComparison());
            mutationPayload.put("previousScreenshotPath", previousSnapshot.getScreenshotPath());
            mutationPayload.put("currentScreenshotPath", savedSnapshot.getScreenshotPath());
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
        mlPayload.put("modelVariant", hybridPred.modelVariant());
        mlPayload.put("datasetSampleCount", hybridPred.datasetSampleCount());
        mlPayload.put("reliabilityNote", hybridPred.reliabilityNote());
        mlPayload.put("experimentalLexicalOnly", !"HYBRID".equals(hybridPred.modelVariant()));
        if (ssrfBlocked) {
            mlPayload.put("predictedClass", "N/A");
            mlPayload.put("confidence", 0.0);
            mlPayload.put("phishingProbability", 0.0);
            mlPayload.put("legitimateProbability", 0.0);
            mlPayload.put("assessmentNote", "Skipped: target blocked by SSRF protection.");
        } else if (riskResult.category() == RiskScoringEngine.RiskCategory.INCONCLUSIVE) {
            mlPayload.put("predictedClass", "UNAVAILABLE");
            mlPayload.put("confidence", 0.0);
            mlPayload.put("phishingProbability", 0.0);
            mlPayload.put("legitimateProbability", 0.0);
            mlPayload.put("assessmentNote", "ML prediction withheld because target verification was incomplete.");
        } else {
            mlPayload.put("predictedClass", hybridPred.predictedClass());
            mlPayload.put("confidence", hybridPred.confidence());
            mlPayload.put("phishingProbability", hybridPred.phishingProbability());
            mlPayload.put("legitimateProbability", hybridPred.legitimateProbability());
            mlPayload.put("crossValidationAccuracy", mlResult.evaluationAccuracy());
            mlPayload.put("scope", "HYBRID".equals(hybridPred.modelVariant())
                ? "Hybrid Static + Dynamic Features (n=" + hybridPred.datasetSampleCount() + ")"
                : "static-only (dynamic unavailable)");
            mlPayload.put("evaluatedUrl", mlEvaluatedUrl);
            boolean mlSaysLegit = "legitimate".equalsIgnoreCase(hybridPred.predictedClass());
            boolean riskNotSafe = riskResult.category() != RiskScoringEngine.RiskCategory.LOW_RISK;
            if (mlSaysLegit && riskNotSafe) {
                mlPayload.put("assessmentNote",
                    "ML predicted legitimate; final risk reflects behavioral, redirect, or content verification signals.");
            } else if (mlSaysLegit) {
                mlPayload.put("assessmentNote", hybridPred.reliabilityNote());
            } else {
                mlPayload.put("assessmentNote",
                    "Hybrid fusion (" + hybridPred.modelVariant() + "): ML classifier flagged phishing signals alongside forensic rules.");
            }
        }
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
        webContentPayload.put("redirectCount", effectiveRedirectCount);
        webContentPayload.put("finalDestinationUrl", finalDestinationUrl);
        webContentPayload.put("redirectDestinations", combinedRedirectChain);
        webContentPayload.put("crossDomainRedirectCount", crossDomainRedirectCount);
        webContentPayload.put("redirectLoopDetected", redirectLoopDetected);
        webContentPayload.put("httpStatusCode", webContent.httpStatusCode());
        webContentPayload.put("contentFetched", webContent.contentFetched());
        webContentPayload.put("fetchErrorReason", webContent.fetchErrorReason());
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
            savedScan.getRiskScore(),
            savedScan.getRiskCategory(),
            scanResult.getFinalVerdict(),
            riskResult.detectedIndicators(),
            riskResult.securityRecommendations(),
            lexicalAttributes,
            mlPayload,
            domainSslPayload,
            webContentPayload
        );
        response.setScanPublicId(savedScan.getPublicId());
        response.setRuleScore(savedScan.getRiskScore());
        response.setAnalysisComplete(riskResult.analysisComplete());
        response.setUnavailableModules(riskResult.unavailableModules());
        response.setWebsiteSnapshotId(savedSnapshot.getId());
        response.setMutationSummary(mutationPayload);
        response.setEvidenceItems(toEvidenceMaps(enrichedEvidence));
        Map<String, Object> breakdownMap = new LinkedHashMap<>(riskResult.scoreBreakdown());
        int evSumTotal = enrichedEvidence.stream().mapToInt(RiskScoringEngine.EvidenceRecord::scoreContribution).sum();
        int finalScoreVal = savedScan.getRiskScore() != null ? savedScan.getRiskScore() : Math.min(100, evSumTotal);
        breakdownMap.put("evidenceSum", evSumTotal);
        breakdownMap.put("finalScore", finalScoreVal);
        breakdownMap.put("totalScore", finalScoreVal);
        response.setScoreBreakdown(breakdownMap);
        response.setDemoMode(demoEnabled);
        if (dynamicResult != null) {
            Map<String, Object> dynamicPayload = new LinkedHashMap<>();
            dynamicPayload.put("status", dynamicResult.status().name());
            dynamicPayload.put("statusReason", dynamicResult.statusReason());
            dynamicPayload.put("finalUrl", dynamicResult.finalUrl());
            dynamicPayload.put("finalDomain", dynamicResult.finalDomain());
            dynamicPayload.put("dynamicTitle", dynamicResult.dynamicTitle());
            dynamicPayload.put("dynamicFormCount", dynamicResult.dynamicFormCount());
            dynamicPayload.put("dynamicPasswordFieldCount", dynamicResult.dynamicPasswordFieldCount());
            dynamicPayload.put("dynamicExternalFormDestinations", dynamicResult.dynamicExternalFormDestinations());
            dynamicPayload.put("observedExternalRequestDomains", dynamicResult.observedExternalRequestDomains());
            dynamicPayload.put("clientSideRedirectDetected", dynamicResult.clientSideRedirectDetected());
            dynamicPayload.put("domNodeCount", dynamicResult.domNodeCount());
            dynamicPayload.put("redirectCount", dynamicResult.redirectCount());
            dynamicPayload.put("crossDomainRedirectCount", dynamicResult.crossDomainRedirectCount());
            dynamicPayload.put("redirectChain", dynamicResult.redirectChain());
            dynamicPayload.put("redirectLoopDetected", dynamicResult.redirectLoopDetected());
            dynamicPayload.put("popupCount", dynamicResult.popupCount());
            dynamicPayload.put("hiddenIframeCount", dynamicResult.hiddenIframeCount());
            dynamicPayload.put("thirdPartyDomainCount", dynamicResult.thirdPartyDomainCount());
            dynamicPayload.put("jsInjectedFormDetected", dynamicResult.jsInjectedFormDetected());
            dynamicPayload.put("clickHijackOverlayDetected", dynamicResult.clickHijackOverlayDetected());
            dynamicPayload.put("downloadAttemptCount", dynamicResult.downloadAttemptCount());
            dynamicPayload.put("screenshotPath", dynamicResult.screenshotPath());
            dynamicPayload.put("evidenceEvents", dynamicResult.evidenceEvents());
            response.setDynamicBehaviorResult(dynamicPayload);
        }
        return response;
    }

    @Override
    @Transactional(readOnly = true)
    public UrlScanResponse getUrlScanDetails(Long scanId) {
        Scan scan = scanRepository.findById(scanId)
            .orElseThrow(() -> new ResourceNotFoundException("Scan not found with ID: " + scanId));
        return buildDetailsResponse(scan);
    }

    @Override
    @Transactional(readOnly = true)
    public UrlScanResponse getUrlScanDetailsByIdOrPublicId(String idOrUuid) {
        Scan scan = resolveScan(idOrUuid);
        return buildDetailsResponse(scan);
    }

    private Scan resolveScan(String idOrUuid) {
        if (idOrUuid != null && idOrUuid.contains("-")) {
            return scanRepository.findByPublicId(idOrUuid)
                .orElseThrow(() -> new ResourceNotFoundException("Scan not found with UUID: " + idOrUuid));
        }
        try {
            Long id = Long.parseLong(idOrUuid);
            return scanRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Scan not found with ID: " + id));
        } catch (NumberFormatException e) {
            throw new ResourceNotFoundException("Scan not found: " + idOrUuid);
        }
    }

    private UrlScanResponse buildDetailsResponse(Scan scan) {
        Long scanId = scan.getId();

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
        response.setScanPublicId(scan.getPublicId());
        response.setRuleScore(result != null ? result.getRuleScore() : scan.getRiskScore());
        response.setTimestamp(scan.getCreatedAt());

        List<ScanEvidence> savedEvidence = scanEvidenceRepository.findByScanIdOrderByIdAsc(scanId);
        List<RiskScoringEngine.EvidenceRecord> evidenceDtos = savedEvidence.stream()
            .map(ev -> new RiskScoringEngine.EvidenceRecord(
                ev.getCategory(),
                ev.getTier(),
                ev.getDescription(),
                ev.getSeverity(),
                ev.getTimestampMs(),
                ev.getTrigger(),
                ev.getClickedElement(),
                ev.getDeclaredHref(),
                ev.getActualDestination(),
                ev.getScriptSource(),
                ev.getScoreContribution()
            ))
            .collect(Collectors.toList());
        response.setEvidenceItems(toEvidenceMaps(evidenceDtos));

        Map<String, Object> breakdown = new LinkedHashMap<>();
        int infoPts = 0;
        int weakPts = 0;
        int strongPts = 0;
        List<Map<String, Object>> items = new ArrayList<>();
        for (RiskScoringEngine.EvidenceRecord ev : evidenceDtos) {
            if ("INFO".equalsIgnoreCase(ev.tier())) infoPts += ev.scoreContribution();
            else if ("WEAK".equalsIgnoreCase(ev.tier())) weakPts += ev.scoreContribution();
            else if ("STRONG".equalsIgnoreCase(ev.tier())) strongPts += ev.scoreContribution();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("category", ev.category());
            row.put("tier", ev.tier());
            row.put("points", ev.scoreContribution());
            row.put("trigger", ev.trigger());
            items.add(row);
        }
        int evidenceSum = infoPts + weakPts + strongPts;
        int finalScore = scan.getRiskScore() != null ? scan.getRiskScore() : Math.min(100, evidenceSum);
        int cap = (evidenceSum > 60 && finalScore == 60) ? 60 : 100;
        breakdown.put("infoPoints", infoPts);
        breakdown.put("weakPoints", weakPts);
        breakdown.put("strongPoints", strongPts);
        breakdown.put("evidenceSum", evidenceSum);
        breakdown.put("cap", cap);
        breakdown.put("finalScore", finalScore);
        breakdown.put("totalScore", finalScore);
        breakdown.put("items", items);
        response.setScoreBreakdown(breakdown);
        response.setDemoMode(demoModeProperties != null && demoModeProperties.isEnabled());
        return response;
    }

    private List<RiskScoringEngine.EvidenceRecord> enrichEvidenceWithDynamicDetails(
        List<RiskScoringEngine.EvidenceRecord> items,
        List<PlaywrightBehaviorAnalyzer.DynamicEvidence> dynEvents
    ) {
        if (items == null || items.isEmpty()) return List.of();
        List<RiskScoringEngine.EvidenceRecord> out = new ArrayList<>();
        for (RiskScoringEngine.EvidenceRecord ev : items) {
            PlaywrightBehaviorAnalyzer.DynamicEvidence match = findMatchingDynamicEvent(ev.category(), dynEvents);
            Long ts = ev.timestampMs() != null ? ev.timestampMs() : (match != null ? match.timestampMs() : null);
            String clickedEl = normalizeOrNone(ev.clickedElement());
            String declaredHref = normalizeOrNone(ev.declaredHref());
            String actualDest = normalizeOrNone(ev.actualDestination());
            String scriptSrc = normalizeOrNone(ev.scriptSource());

            if (match != null) {
                String details = match.details() != null ? match.details() : "";
                if ("none".equals(clickedEl)) {
                    clickedEl = extractTagSnippet(details);
                }
                if ("none".equals(declaredHref)) {
                    declaredHref = extractDeclaredHref(details);
                }
                if ("none".equals(actualDest) && match.toUrl() != null && !match.toUrl().isBlank()) {
                    actualDest = match.toUrl();
                }
                if ("none".equals(scriptSrc) && match.scriptUrl() != null && !match.scriptUrl().isBlank()) {
                    scriptSrc = match.scriptUrl();
                }
            }

            out.add(new RiskScoringEngine.EvidenceRecord(
                ev.category(), ev.tier(), ev.description(), ev.severity(),
                ts, ev.trigger(), clickedEl, declaredHref, actualDest, scriptSrc, ev.scoreContribution()
            ));
        }
        return out;
    }

    private PlaywrightBehaviorAnalyzer.DynamicEvidence findMatchingDynamicEvent(
        String category,
        List<PlaywrightBehaviorAnalyzer.DynamicEvidence> dynEvents
    ) {
        if (dynEvents == null || dynEvents.isEmpty() || category == null) return null;
        for (PlaywrightBehaviorAnalyzer.DynamicEvidence de : dynEvents) {
            String t = de.type();
            if (t == null) continue;
            if (category.equals(t)) return de;
            if ("UNEXPECTED_REDIRECT_OR_POPUP".equals(category)
                    && ("POPUP".equals(t) || "UNEXPECTED_POPUP".equals(t) || "UNEXPECTED_REDIRECT".equals(t) || "JS_NAVIGATION".equals(t))) {
                return de;
            }
            if ("POPUP".equals(category) && ("POPUP".equals(t) || "UNEXPECTED_POPUP".equals(t))) {
                return de;
            }
        }
        return null;
    }

    private String normalizeOrNone(String val) {
        if (val == null || val.isBlank() || "-".equals(val.trim())) {
            return "none";
        }
        return val.trim();
    }

    private String extractTagSnippet(String details) {
        int lt = details.indexOf('<');
        int gt = details.indexOf('>', lt);
        if (lt >= 0 && gt > lt) {
            return details.substring(lt, gt + 1);
        }
        return "none";
    }

    private String extractDeclaredHref(String details) {
        int idx = details.indexOf("declared href=");
        if (idx >= 0) {
            String rest = details.substring(idx + "declared href=".length());
            int end = rest.indexOf(')');
            if (end < 0) end = rest.indexOf(' ');
            String href = (end > 0 ? rest.substring(0, end) : rest).trim();
            return href.isEmpty() ? "none" : href;
        }
        return "none";
    }

    private List<Map<String, Object>> toEvidenceMaps(List<RiskScoringEngine.EvidenceRecord> records) {
        if (records == null) return List.of();
        List<Map<String, Object>> list = new ArrayList<>();
        for (RiskScoringEngine.EvidenceRecord ev : records) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("category", ev.category());
            m.put("tier", ev.tier());
            m.put("description", ev.description());
            m.put("severity", ev.severity());
            m.put("timestampMs", ev.timestampMs());
            m.put("trigger", ev.trigger());
            m.put("clickedElement", ev.clickedElement());
            m.put("declaredHref", ev.declaredHref());
            m.put("actualDestination", ev.actualDestination());
            m.put("scriptSource", ev.scriptSource());
            m.put("scoreContribution", ev.scoreContribution());
            list.add(m);
        }
        return list;
    }

    private boolean hasPiracyTitle(String title) {
        if (title == null || title.isBlank()) return false;
        String lower = title.toLowerCase();
        return lower.contains("movies download") || lower.contains("tamil movies")
            || lower.contains("watch online free") || lower.contains("moviesda")
            || lower.contains("tamilrockers") || lower.contains("123movies")
            || lower.contains("filmyzilla") || lower.contains("mp4moviez");
    }

    private String extractHost(String url) {
        if (url == null || url.isBlank()) return "";
        try {
            URI uri = URI.create(url.contains("://") ? url : "https://" + url);
            return uri.getHost() != null ? uri.getHost().toLowerCase() : "";
        } catch (Exception e) {
            return "";
        }
    }

    private String extractRegistrableDomain(String host) {
        if (host == null || host.isBlank()) return "";
        String clean = host.toLowerCase();
        if (clean.startsWith("www.")) {
            clean = clean.substring(4);
        }
        String[] parts = clean.split("\\.");
        if (parts.length <= 2) return clean;
        return parts[parts.length - 2] + "." + parts[parts.length - 1];
    }

    private int countCrossDomainRedirects(List<String> chain) {
        if (chain == null || chain.size() < 2) return 0;
        int crossCount = 0;
        String prevDomain = extractRegistrableDomain(extractHost(chain.get(0)));
        for (int i = 1; i < chain.size(); i++) {
            String nextDomain = extractRegistrableDomain(extractHost(chain.get(i)));
            if (!nextDomain.isEmpty() && !prevDomain.isEmpty() && !nextDomain.equals(prevDomain)) {
                crossCount++;
            }
            if (!nextDomain.isEmpty()) {
                prevDomain = nextDomain;
            }
        }
        return crossCount;
    }

    private boolean hasProtocolDowngrade(List<String> chain) {
        if (chain == null || chain.size() < 2) return false;
        boolean sawHttps = false;
        for (String hop : chain) {
            if (hop == null) continue;
            String lower = hop.toLowerCase();
            if (lower.startsWith("https://")) {
                sawHttps = true;
            } else if (sawHttps && lower.startsWith("http://")) {
                return true;
            }
        }
        return false;
    }
}
