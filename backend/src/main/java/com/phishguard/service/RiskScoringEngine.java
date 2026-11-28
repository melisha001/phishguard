package com.phishguard.service;

import java.util.List;
import java.util.Map;

public interface RiskScoringEngine {

    enum RiskCategory {
        LOW_RISK,
        MODERATE_RISK,
        MEDIUM_RISK,
        HIGH_RISK,
        CRITICAL_RISK,
        INCONCLUSIVE,
        BLOCKED
    }

    record EvidenceRecord(
        String category,
        String tier,
        String description,
        String severity,
        Long timestampMs,
        String trigger,
        String clickedElement,
        String declaredHref,
        String actualDestination,
        String scriptSource,
        int scoreContribution
    ) {}

    record RiskScoreResult(
        Integer finalScore,
        Integer ruleScore,
        RiskCategory category,
        String verdict,
        List<String> detectedIndicators,
        List<String> securityRecommendations,
        boolean analysisComplete,
        List<String> unavailableModules,
        List<EvidenceRecord> evidenceItems,
        Map<String, Object> scoreBreakdown
    ) {
        public RiskScoreResult(
            Integer finalScore,
            Integer ruleScore,
            RiskCategory category,
            String verdict,
            List<String> detectedIndicators,
            List<String> securityRecommendations,
            boolean analysisComplete,
            List<String> unavailableModules
        ) {
            this(finalScore, ruleScore, category, verdict, detectedIndicators, securityRecommendations,
                analysisComplete, unavailableModules, List.of(), Map.of());
        }
    }

    RiskScoreResult evaluateRisk(
        int lexicalScore,
        Integer mlConfidencePhishing,
        boolean hasTyposquatting,
        boolean sslValid,
        boolean isIpHost,
        boolean hasExternalPasswordAction,
        List<String> warnings
    );

    record RedirectAndContentSignals(
        int redirectCount,
        int crossDomainRedirectCount,
        boolean redirectLoopDetected,
        boolean protocolDowngradeDetected,
        int suspiciousContentKeywordCount,
        boolean brandMismatchDetected,
        int popupCount,
        int hiddenIframeCount,
        int downloadAttemptCount,
        boolean jsInjectedFormDetected,
        boolean clickHijackOverlayDetected,
        boolean clickTriggeredCrossDomainNav,
        int thirdPartyDomainCount,
        boolean anyDynamicEvidence,
        boolean piracyHeuristicDetected,
        boolean unexpectedRedirectOrPopup,
        boolean protocolHandlerTriggered,
        boolean globalClickHandlerDetected,
        int outboundLinkClickCount
    ) {
        public RedirectAndContentSignals(
            int redirectCount,
            int crossDomainRedirectCount,
            boolean redirectLoopDetected,
            boolean protocolDowngradeDetected,
            int suspiciousContentKeywordCount,
            boolean brandMismatchDetected,
            int popupCount,
            int hiddenIframeCount,
            int downloadAttemptCount,
            boolean jsInjectedFormDetected,
            boolean clickHijackOverlayDetected,
            boolean clickTriggeredCrossDomainNav,
            int thirdPartyDomainCount,
            boolean anyDynamicEvidence,
            boolean piracyHeuristicDetected
        ) {
            this(redirectCount, crossDomainRedirectCount, redirectLoopDetected, protocolDowngradeDetected,
                suspiciousContentKeywordCount, brandMismatchDetected, popupCount, hiddenIframeCount,
                downloadAttemptCount, jsInjectedFormDetected, clickHijackOverlayDetected,
                clickTriggeredCrossDomainNav, thirdPartyDomainCount, anyDynamicEvidence, piracyHeuristicDetected,
                clickTriggeredCrossDomainNav || popupCount > 0, false, false, 0);
        }

        public RedirectAndContentSignals(
            int redirectCount,
            int crossDomainRedirectCount,
            boolean redirectLoopDetected,
            boolean protocolDowngradeDetected,
            int suspiciousContentKeywordCount,
            boolean brandMismatchDetected
        ) {
            this(redirectCount, crossDomainRedirectCount, redirectLoopDetected, protocolDowngradeDetected,
                suspiciousContentKeywordCount, brandMismatchDetected, 0, 0, 0, false, false, false, 0, false, false,
                false, false, false, 0);
        }

        public static RedirectAndContentSignals none() {
            return new RedirectAndContentSignals(0, 0, false, false, 0, false, 0, 0, 0, false, false, false, 0, false, false,
                false, false, false, 0);
        }
    }

    RiskScoreResult evaluateRisk(
        int lexicalScore,
        Integer mlConfidencePhishing,
        boolean hasTyposquatting,
        boolean sslValid,
        boolean isIpHost,
        boolean hasExternalPasswordAction,
        List<String> warnings,
        boolean sufficientData,
        List<String> unavailableModules
    );

    RiskScoreResult evaluateRisk(
        int lexicalScore,
        Integer mlConfidencePhishing,
        boolean hasTyposquatting,
        boolean sslValid,
        boolean isIpHost,
        boolean hasExternalPasswordAction,
        List<String> warnings,
        boolean sufficientData,
        List<String> unavailableModules,
        RedirectAndContentSignals signals
    );
}
