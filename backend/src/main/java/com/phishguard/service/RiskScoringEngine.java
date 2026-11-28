package com.phishguard.service;

import java.util.List;

public interface RiskScoringEngine {

    enum RiskCategory {
        LOW_RISK,
        MODERATE_RISK,
        MEDIUM_RISK,
        HIGH_RISK,
        CRITICAL_RISK,
        INCONCLUSIVE
    }

    record RiskScoreResult(
        int finalScore,
        int ruleScore,
        RiskCategory category,
        String verdict,
        List<String> detectedIndicators,
        List<String> securityRecommendations,
        boolean analysisComplete,
        List<String> unavailableModules
    ) {}

    RiskScoreResult evaluateRisk(
        int lexicalScore,
        Integer mlConfidencePhishing,
        boolean hasTyposquatting,
        boolean sslValid,
        boolean isIpHost,
        boolean hasExternalPasswordAction,
        List<String> warnings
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
        List<String> unavailableModules
    );
}
