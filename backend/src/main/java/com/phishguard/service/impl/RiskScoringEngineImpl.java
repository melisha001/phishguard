package com.phishguard.service.impl;

import com.phishguard.service.RiskScoringEngine;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class RiskScoringEngineImpl implements RiskScoringEngine {

    @Value("${app.risk.weights.weak-cap:15}")
    private int weakCap = 15;

    @Value("${app.risk.weights.uncommon-tld:8}")
    private int uncommonTldWeight = 8;

    @Value("${app.risk.weights.piracy-heuristic:10}")
    private int piracyHeuristicWeight = 10;

    @Value("${app.risk.weights.high-third-party-combined:5}")
    private int highThirdPartyCombinedWeight = 5;

    @Value("${app.risk.weights.typosquat:20}")
    private int typosquatWeight = 20;

    @Value("${app.risk.weights.ip-host:15}")
    private int ipHostWeight = 15;

    @Value("${app.risk.weights.invalid-ssl:15}")
    private int invalidSslWeight = 15;

    @Value("${app.risk.weights.external-password-form:30}")
    private int externalPasswordFormWeight = 30;

    @Value("${app.risk.weights.click-triggered-nav:25}")
    private int clickTriggeredNavWeight = 25;

    @Value("${app.risk.weights.extra-redirect-hop:5}")
    private int extraRedirectHopWeight = 5;

    @Value("${app.risk.weights.click-hijack-overlay:25}")
    private int clickHijackOverlayWeight = 25;

    @Value("${app.risk.weights.popup:25}")
    private int popupWeight = 25;

    @Value("${app.risk.weights.download-attempt:20}")
    private int downloadAttemptWeight = 20;

    @Value("${app.risk.weights.js-injected-form:20}")
    private int jsInjectedFormWeight = 20;

    @Value("${app.risk.weights.brand-mismatch:25}")
    private int brandMismatchWeight = 25;

    @Value("${app.risk.weights.protocol-handler-trigger:25}")
    private int protocolHandlerTriggerWeight = 25;

    @Value("${app.ml.fusion.enabled:true}")
    private boolean mlFusionEnabled = true;

    @Value("${app.ml.fusion.min-phishing-confidence:70}")
    private int mlMinConfidence = 70;

    @Value("${app.ml.fusion.weight-multiplier:0.20}")
    private double mlWeightMultiplier = 0.20;

    @Value("${app.ml.fusion.max-contribution:20}")
    private int mlMaxContribution = 20;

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
            lexicalScore, mlConfidencePhishing, hasTyposquatting, sslValid, isIpHost,
            hasExternalPasswordAction, warnings, true, List.of(), RedirectAndContentSignals.none()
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
        return evaluateRisk(
            lexicalScore, mlConfidencePhishing, hasTyposquatting, sslValid, isIpHost,
            hasExternalPasswordAction, warnings, sufficientData, unavailableModules, RedirectAndContentSignals.none()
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
        List<String> unavailableModules,
        RedirectAndContentSignals signals
    ) {
        Set<String> deduplicatedIndicators = new LinkedHashSet<>();
        Set<String> recommendations = new LinkedHashSet<>();
        RedirectAndContentSignals extra = signals != null ? signals : RedirectAndContentSignals.none();

        if (warnings != null) {
            for (String w : warnings) {
                if (w != null && !w.isBlank()) {
                    deduplicatedIndicators.add(w.trim());
                }
            }
        }

        List<String> missing = unavailableModules != null ? unavailableModules : List.of();
        boolean analysisComplete = missing.isEmpty();

        List<EvidenceRecord> weakItems = new ArrayList<>();
        List<EvidenceRecord> strongItems = new ArrayList<>();
        List<EvidenceRecord> infoItems = new ArrayList<>();

        // --- STRONG SIGNALS ---
        if (hasTyposquatting) {
            strongItems.add(new EvidenceRecord("TYPOSQUATTING", "STRONG",
                "Potential brand impersonation / typosquatting detected", "HIGH",
                null, "STATIC", null, null, null, null, typosquatWeight));
            recommendations.add("Verify official brand spelling in your address bar.");
        }
        if (isIpHost) {
            strongItems.add(new EvidenceRecord("IP_HOST", "STRONG",
                "URL host uses numeric IP address instead of domain", "HIGH",
                null, "STATIC", null, null, null, null, ipHostWeight));
            recommendations.add("Do not enter credentials on numeric IP hosts.");
        }
        if (!sslValid && !missing.contains("SSL_HANDSHAKE")) {
            strongItems.add(new EvidenceRecord("INVALID_SSL", "STRONG",
                "Target lacks a valid TLS/SSL certificate", "MEDIUM",
                null, "STATIC", null, null, null, null, invalidSslWeight));
            recommendations.add("Channel lacks valid SSL encryption.");
        }
        if (hasExternalPasswordAction) {
            strongItems.add(new EvidenceRecord("EXTERNAL_PASSWORD_FORM", "STRONG",
                "CRITICAL: Password form submits credentials to an external domain", "CRITICAL",
                null, "STATIC", "<form>", null, null, null, externalPasswordFormWeight));
            deduplicatedIndicators.add("CRITICAL: Password form submits to an external domain");
            recommendations.add("Credential harvesting risk: Never submit passwords to third-party endpoints.");
        }
        if (extra.brandMismatchDetected()) {
            strongItems.add(new EvidenceRecord("BRAND_MISMATCH", "STRONG",
                "Page content references a known brand on an unofficial domain", "HIGH",
                null, "STATIC", null, null, null, null, brandMismatchWeight));
            recommendations.add("Page content references a known brand on an unofficial domain.");
        }
        if (extra.clickTriggeredCrossDomainNav() || extra.unexpectedRedirectOrPopup()) {
            int extraHops = Math.max(0, extra.redirectCount() - 1);
            int pts = clickTriggeredNavWeight + Math.min(15, extraHops * extraRedirectHopWeight);
            strongItems.add(new EvidenceRecord("UNEXPECTED_REDIRECT_OR_POPUP", "STRONG",
                "Click/tap interaction triggered an unexpected redirect or popup (" + extra.crossDomainRedirectCount() + " cross-domain)", "HIGH",
                null, "CLICK", null, null, null, null, pts));
            recommendations.add("Click/tap interaction triggered an unexpected redirect or popup.");
        } else if (extra.crossDomainRedirectCount() >= 2) {
            strongItems.add(new EvidenceRecord("CROSS_DOMAIN_REDIRECTS", "STRONG",
                "Redirect chain crossed " + extra.crossDomainRedirectCount() + " external domain boundaries", "HIGH",
                null, "LOAD", null, null, null, null, 25));
            recommendations.add("Multiple cross-domain redirects detected. Verify the final destination.");
        } else if (extra.crossDomainRedirectCount() == 1) {
            strongItems.add(new EvidenceRecord("CROSS_DOMAIN_REDIRECT", "STRONG",
                "Target redirects to a different domain", "MEDIUM",
                null, "LOAD", null, null, null, null, 15));
            recommendations.add("Target redirects to a different domain. Confirm the destination is expected.");
        }
        if (extra.clickHijackOverlayDetected()) {
            strongItems.add(new EvidenceRecord("CLICK_HIJACK_OVERLAY", "STRONG",
                "Transparent click-hijack overlay detected over viewport", "CRITICAL",
                null, "CLICK", null, null, null, null, clickHijackOverlayWeight));
            recommendations.add("Transparent click-hijack overlay detected over viewport.");
        }
        if (extra.protocolHandlerTriggered()) {
            strongItems.add(new EvidenceRecord("EXTERNAL_PROTOCOL_HANDLER_TRIGGER", "STRONG",
                "Non-HTTP external protocol handler triggered (e.g., mailto:/tel:/intent:)", "HIGH",
                null, "CLICK", null, null, null, null, protocolHandlerTriggerWeight));
            recommendations.add("External protocol handler was triggered unexpectedly.");
        }
        if (extra.popupCount() > 0 && !extra.unexpectedRedirectOrPopup()) {
            strongItems.add(new EvidenceRecord("POPUP", "STRONG",
                extra.popupCount() + " popup/new-tab window(s) opened during inspection", "HIGH",
                null, "CLICK", null, null, null, null, popupWeight));
        }
        if (extra.downloadAttemptCount() > 0) {
            strongItems.add(new EvidenceRecord("DOWNLOAD_ATTEMPT", "STRONG",
                "Automatic file download attempt triggered and blocked", "HIGH",
                null, "LOAD", null, null, null, null, downloadAttemptWeight));
            recommendations.add("Automatic file download attempt was triggered and blocked.");
        }
        if (extra.jsInjectedFormDetected()) {
            strongItems.add(new EvidenceRecord("FORM_INJECTED", "STRONG",
                "JavaScript dynamically injected form or password input after page load", "HIGH",
                null, "LOAD", "<form>", null, null, null, jsInjectedFormWeight));
            recommendations.add("JavaScript dynamically injected form or password input after page load.");
        }
        if (extra.redirectLoopDetected()) {
            strongItems.add(new EvidenceRecord("REDIRECT_LOOP", "STRONG",
                "Redirect loop detected during navigation", "HIGH",
                null, "LOAD", null, null, null, null, 25));
            recommendations.add("Redirect loop detected; site exhibits unstable or evasive navigation behavior.");
        }
        if (extra.protocolDowngradeDetected()) {
            strongItems.add(new EvidenceRecord("PROTOCOL_DOWNGRADE", "STRONG",
                "Redirect downgraded connection from HTTPS to unencrypted HTTP", "HIGH",
                null, "LOAD", null, null, null, null, 20));
            recommendations.add("Redirect downgraded connection from HTTPS to unencrypted HTTP.");
        }
        if (extra.suspiciousContentKeywordCount() > 0) {
            int pts = Math.min(20, extra.suspiciousContentKeywordCount() * 10);
            strongItems.add(new EvidenceRecord("SUSPICIOUS_CONTENT_KEYWORDS", "STRONG",
                "Credential-lure phrases detected in page text (" + extra.suspiciousContentKeywordCount() + " match(es))", "MEDIUM",
                null, "STATIC", null, null, null, null, pts));
        }

        // --- WEAK SIGNALS (capped at weakCap) ---
        boolean hasUncommonTld = deduplicatedIndicators.stream().anyMatch(w -> w.startsWith("Domain uses uncommon or frequently abused TLD:"));
        if (hasUncommonTld) {
            weakItems.add(new EvidenceRecord("UNCOMMON_TLD", "WEAK",
                "Domain uses uncommon or frequently abused TLD", "LOW",
                null, "STATIC", null, null, null, null, uncommonTldWeight));
        }
        if (extra.piracyHeuristicDetected()) {
            weakItems.add(new EvidenceRecord("PIRACY_HEURISTIC", "WEAK",
                "Content category: piracy / ad-heavy site (heuristic — not proof of phishing)", "LOW",
                null, "STATIC", null, null, null, null, piracyHeuristicWeight));
            deduplicatedIndicators.add("Content category: piracy / ad-heavy site (heuristic — not proof of phishing)");
            recommendations.add("Site matches piracy/ad-heavy content heuristics (common vector for malvertising); not proof of credential phishing.");
        }
        if (lexicalScore > 0 && !isIpHost) {
            int lexPts = (int) Math.min(weakCap, Math.round(lexicalScore * 0.25));
            if (lexPts > 0 && !hasUncommonTld) {
                weakItems.add(new EvidenceRecord("LEXICAL_ANOMALY", "WEAK",
                    "URL lexical anomalies detected (score=" + lexicalScore + ")", "LOW",
                    null, "STATIC", null, null, null, null, lexPts));
            }
        }
        if (extra.thirdPartyDomainCount() >= 8 && (!weakItems.isEmpty() || !strongItems.isEmpty())) {
            weakItems.add(new EvidenceRecord("HIGH_THIRD_PARTY_DOMAINS", "WEAK",
                "High third-party domain count (" + extra.thirdPartyDomainCount() + ") combined with other signals", "LOW",
                null, "LOAD", null, null, null, null, highThirdPartyCombinedWeight));
        }

        // --- INFO SIGNALS (always 0 points) ---
        if (extra.globalClickHandlerDetected()) {
            infoItems.add(new EvidenceRecord("GLOBAL_CLICK_HANDLER", "INFO",
                "Page registers a global document/window click handler (informational unless paired with unexpected redirect)", "INFO",
                null, "LOAD", "document/window", null, null, null, 0));
        }
        if (extra.outboundLinkClickCount() > 0) {
            infoItems.add(new EvidenceRecord("OUTBOUND_LINK_CLICK", "INFO",
                extra.outboundLinkClickCount() + " visible outbound link click(s) matched declared href", "INFO",
                null, "CLICK", "<a>", null, null, null, 0));
        }
        if (extra.hiddenIframeCount() > 0) {
            infoItems.add(new EvidenceRecord("HIDDEN_IFRAME", "INFO",
                extra.hiddenIframeCount() + " hidden/zero-size iframe(s) observed in DOM (common for analytics/consent)", "INFO",
                null, "LOAD", "<iframe>", null, null, null, 0));
        }

        // Compute weak cap transparently so sum(scoreContribution) == finalScore
        int rawWeakSum = weakItems.stream().mapToInt(EvidenceRecord::scoreContribution).sum();
        int cappedWeakSum = Math.min(weakCap, rawWeakSum);
        List<EvidenceRecord> adjustedWeakItems = new ArrayList<>();
        int remainingWeak = cappedWeakSum;
        for (EvidenceRecord item : weakItems) {
            int applied = Math.min(item.scoreContribution(), remainingWeak);
            remainingWeak -= applied;
            adjustedWeakItems.add(new EvidenceRecord(
                item.category(), item.tier(),
                applied < item.scoreContribution()
                    ? item.description() + " (capped to +" + applied + " of +" + item.scoreContribution() + " by weak-signal cap=" + weakCap + ")"
                    : item.description(),
                item.severity(), item.timestampMs(), item.trigger(), item.clickedElement(),
                item.declaredHref(), item.actualDestination(), item.scriptSource(), applied
            ));
        }

        int strongSum = strongItems.stream().mapToInt(EvidenceRecord::scoreContribution).sum();

        // Include ML probability ONLY when strong evidence or significant ML phishing confidence (>= 70%) is present
        List<EvidenceRecord> allScored = new ArrayList<>();
        allScored.addAll(strongItems);
        allScored.addAll(adjustedWeakItems);
        allScored.addAll(infoItems);

        int mlContribution = 0;
        if (mlFusionEnabled && mlConfidencePhishing != null && mlConfidencePhishing >= mlMinConfidence
                && (!strongItems.isEmpty() || lexicalScore >= 30)) {
            mlContribution = Math.min(mlMaxContribution, (int) Math.round(mlConfidencePhishing * mlWeightMultiplier));
            String mlLabel = !missing.contains("DYNAMIC_BROWSER") ? "ML hybrid" : "ML static-only (dynamic unavailable)";
            allScored.add(new EvidenceRecord("ML_HYBRID_SIGNAL", "STRONG",
                mlLabel + ": " + mlConfidencePhishing + "% phishing, +" + mlContribution + " pts", "MEDIUM",
                null, "STATIC", "none", "none", "none", "none", mlContribution));
        }

        int evidenceSum = cappedWeakSum + strongSum + mlContribution;
        int cap = 100;
        int totalScore = Math.min(cap, evidenceSum);

        Map<String, Object> hybridFusion = new LinkedHashMap<>();
        hybridFusion.put("enabled", mlFusionEnabled);
        hybridFusion.put("mlPhishingConfidence", mlConfidencePhishing != null ? mlConfidencePhishing : 0);
        hybridFusion.put("mlContribution", mlContribution);
        hybridFusion.put("rulePoints", cappedWeakSum + strongSum);
        hybridFusion.put("evidenceSum", evidenceSum);
        hybridFusion.put("cap", cap);
        hybridFusion.put("finalScore", totalScore);
        hybridFusion.put("fusionRule", "Bounded ML lexical fusion (only when confidence >= " + mlMinConfidence + "% and corroborating strong/lexical signals exist)");

        Map<String, Object> breakdown = new LinkedHashMap<>();
        breakdown.put("infoPoints", 0);
        breakdown.put("weakRawPoints", rawWeakSum);
        breakdown.put("weakPoints", cappedWeakSum);
        breakdown.put("weakCappedPoints", cappedWeakSum);
        breakdown.put("weakCap", weakCap);
        breakdown.put("strongPoints", strongSum + mlContribution);
        breakdown.put("evidenceSum", evidenceSum);
        breakdown.put("cap", cap);
        breakdown.put("finalScore", totalScore);
        breakdown.put("totalScore", totalScore);
        breakdown.put("sumMatchesFinalScore", totalScore == evidenceSum);
        breakdown.put("hybridFusion", hybridFusion);

        if (!sufficientData && totalScore <= 60) {
            recommendations.add("Analysis was incomplete (" + String.join(", ", missing) + "). Do not assume this site is safe without manual verification.");
            return new RiskScoreResult(
                null,
                null,
                RiskCategory.INCONCLUSIVE,
                "INCONCLUSIVE",
                new ArrayList<>(deduplicatedIndicators),
                new ArrayList<>(recommendations),
                false,
                missing,
                allScored,
                breakdown
            );
        }

        boolean hasStrongMaliciousEvidence = hasExternalPasswordAction
            || hasTyposquatting
            || extra.brandMismatchDetected()
            || extra.downloadAttemptCount() > 0
            || (extra.unexpectedRedirectOrPopup() && (extra.clickHijackOverlayDetected() || extra.protocolHandlerTriggered() || extra.jsInjectedFormDetected() || extra.crossDomainRedirectCount() >= 2));

        if (!hasStrongMaliciousEvidence && totalScore > 60) {
            totalScore = 60;
            breakdown.put("cap", 60);
            breakdown.put("finalScore", totalScore);
            breakdown.put("totalScore", totalScore);
        }

        RiskCategory category;
        String verdict;
        if (totalScore <= 20) {
            category = RiskCategory.LOW_RISK;
            if (extra.piracyHeuristicDetected() && hasUncommonTld && strongItems.isEmpty()) {
                verdict = "LOW_RISK (limited analysis, heuristic flags present)";
            } else {
                verdict = "NO THREATS OBSERVED";
            }
            recommendations.add("No threats observed in this scan. Dynamic analysis is limited and sandbox evasion is possible.");
        } else if (totalScore <= 40) {
            category = RiskCategory.MODERATE_RISK;
            verdict = "SUSPICIOUS";
            recommendations.add("Exercise caution. Suspicious or anomalous signals detected; confirm link context before interacting.");
        } else if (totalScore <= 60) {
            category = RiskCategory.MEDIUM_RISK;
            verdict = "SUSPICIOUS";
            recommendations.add("Suspicious characteristics detected. Do not provide passwords or sensitive inputs.");
        } else if (totalScore <= 80) {
            category = RiskCategory.HIGH_RISK;
            verdict = "MALICIOUS";
            recommendations.add("High risk of malicious intent or credential harvesting. Avoid navigation.");
        } else {
            category = RiskCategory.CRITICAL_RISK;
            verdict = "MALICIOUS";
            recommendations.add("Block access immediately. Report this URL to your security administrator.");
        }

        return new RiskScoreResult(
            totalScore,
            totalScore,
            category,
            verdict,
            new ArrayList<>(deduplicatedIndicators),
            new ArrayList<>(recommendations),
            analysisComplete,
            missing,
            allScored,
            breakdown
        );
    }
}
