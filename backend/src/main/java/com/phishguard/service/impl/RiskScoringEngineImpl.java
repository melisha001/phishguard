package com.phishguard.service.impl;

import com.phishguard.service.RiskScoringEngine;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class RiskScoringEngineImpl implements RiskScoringEngine {

    @Value("${app.risk.weights.lexical:0.40}")
    private double lexicalWeight = 0.40;

    @Value("${app.risk.weights.ml:0.30}")
    private double mlWeight = 0.30;

    @Value("${app.risk.weights.typosquat:20}")
    private int typosquatWeight = 20;

    @Value("${app.risk.weights.ip-host:15}")
    private int ipHostWeight = 15;

    @Value("${app.risk.weights.invalid-ssl:15}")
    private int invalidSslWeight = 15;

    @Value("${app.risk.weights.external-password-form:30}")
    private int externalPasswordFormWeight = 30;

    @Override
    public RiskScoreResult evaluateRisk(
        int lexicalScore,
        Integer mlConfidencePhishing,
        boolean hasTyposquatting,
        boolean sslValid,
        boolean isIpHost,
        boolean hasExternalPasswordAction,
        List<String> warnings
    ) {
        return evaluateRisk(
            lexicalScore,
            mlConfidencePhishing,
            hasTyposquatting,
            sslValid,
            isIpHost,
            hasExternalPasswordAction,
            warnings,
            true,
            List.of()
        );
    }

    @Override
    public RiskScoreResult evaluateRisk(
        int lexicalScore,
        Integer mlConfidencePhishing,
        boolean hasTyposquatting,
        boolean sslValid,
        boolean isIpHost,
        boolean hasExternalPasswordAction,
        List<String> warnings,
        boolean sufficientData,
        List<String> unavailableModules
    ) {
        Set<String> deduplicatedIndicators = new LinkedHashSet<>();
        Set<String> recommendations = new LinkedHashSet<>();

        if (warnings != null) {
            for (String w : warnings) {
                if (w != null && !w.isBlank()) {
                    deduplicatedIndicators.add(w.trim());
                }
            }
        }

        List<String> missing = unavailableModules != null ? unavailableModules : List.of();
        boolean analysisComplete = missing.isEmpty();

        // Compute deterministic rule-based score separately from ML
        double ruleAccumulator = lexicalScore * lexicalWeight;

        if (hasTyposquatting) {
            ruleAccumulator += typosquatWeight;
            recommendations.add("Verify official brand spelling in your address bar.");
        }

        if (isIpHost) {
            ruleAccumulator += ipHostWeight;
            recommendations.add("Do not enter credentials on numeric IP hosts.");
        }

        if (!sslValid && !missing.contains("SSL_HANDSHAKE")) {
            ruleAccumulator += invalidSslWeight;
            recommendations.add("Channel lacks valid SSL encryption.");
        }

        if (hasExternalPasswordAction) {
            ruleAccumulator += externalPasswordFormWeight;
            deduplicatedIndicators.add("CRITICAL: Password form submits to an external domain");
            recommendations.add("Credential harvesting risk: Never submit passwords to third-party endpoints.");
        }

        int ruleScore = (int) Math.round(Math.min(100, Math.max(0, ruleAccumulator)));

        double combinedAccumulator = ruleAccumulator;
        if (mlConfidencePhishing != null) {
            combinedAccumulator += (mlConfidencePhishing * mlWeight);
        } else {
            combinedAccumulator += (lexicalScore * 0.20);
        }

        int score = (int) Math.round(Math.min(100, Math.max(0, combinedAccumulator)));

        if (!sufficientData && score < 40) {
            recommendations.add("Analysis was incomplete (" + String.join(", ", missing) + "). Do not assume this site is safe without manual verification.");
            return new RiskScoreResult(
                score,
                ruleScore,
                RiskCategory.INCONCLUSIVE,
                "INCONCLUSIVE — INSUFFICIENT VERIFICATION DATA",
                new ArrayList<>(deduplicatedIndicators),
                new ArrayList<>(recommendations),
                false,
                missing
            );
        }

        RiskCategory category;
        String verdict;

        if (score <= 20) {
            category = RiskCategory.LOW_RISK;
            verdict = "SAFE / LEGITIMATE";
            recommendations.add("URL displays standard structure and legitimate cryptographic attributes.");
        } else if (score <= 40) {
            category = RiskCategory.MODERATE_RISK;
            verdict = "MODERATE RISK";
            recommendations.add("Exercise standard caution. Confirm link context before interacting.");
        } else if (score <= 60) {
            category = RiskCategory.MEDIUM_RISK;
            verdict = "SUSPICIOUS";
            recommendations.add("Suspicious characteristics detected. Do not provide passwords or sensitive inputs.");
        } else if (score <= 80) {
            category = RiskCategory.HIGH_RISK;
            verdict = "HIGH PHISHING PROBABILITY";
            recommendations.add("High risk of malicious intent or credential harvesting. Avoid navigation.");
        } else {
            category = RiskCategory.CRITICAL_RISK;
            verdict = "CONFIRMED PHISHING THREAT";
            recommendations.add("Block access immediately. Report this URL to your security administrator.");
        }

        return new RiskScoreResult(
            score,
            ruleScore,
            category,
            verdict,
            new ArrayList<>(deduplicatedIndicators),
            new ArrayList<>(recommendations),
            analysisComplete,
            missing
        );
    }
}
