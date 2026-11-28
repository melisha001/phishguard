package com.phishguard.analyzer;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

@Component
public class EmailThreatAnalyzer {

    private static final Pattern URL_REGEX = Pattern.compile(
        "\\b(https?://[-a-zA-Z0-9+&@#/%?=~_|!:,.;]*[-a-zA-Z0-9+&@#/%=~_|])",
        Pattern.CASE_INSENSITIVE
    );

    private static final List<String> URGENT_PHRASES = Arrays.asList(
        "immediate action required", "urgent", "account suspended", "24 hours to verify",
        "unauthorized transaction", "security alert", "restricted access", "deadline"
    );

    private static final List<String> FINANCIAL_PHRASES = Arrays.asList(
        "payment failed", "wire transfer", "cryptocurrency", "bitcoin", "refund pending",
        "lottery", "claim your prize", "inheritance", "tax refund", "invoice attached"
    );

    private static final List<String> CREDENTIAL_PHRASES = Arrays.asList(
        "verify your password", "reset your login", "update billing", "confirm identity",
        "click the link below to login", "sign in to prevent deactivation"
    );

    public record EmailAnalysisResult(
        int computedScore,
        String threatLevel,
        List<String> detectedUrls,
        List<String> matchedUrgentPhrases,
        List<String> matchedFinancialPhrases,
        List<String> matchedCredentialPhrases,
        boolean urgencyDetected,
        boolean credentialRequestDetected,
        boolean financialLureDetected,
        List<String> indicators,
        List<String> recommendations
    ) {}

    public EmailAnalysisResult analyzeEmail(String content, String sender) {
        List<String> detectedUrls = new ArrayList<>();
        List<String> urgentMatches = new ArrayList<>();
        List<String> financialMatches = new ArrayList<>();
        List<String> credentialMatches = new ArrayList<>();
        List<String> indicators = new ArrayList<>();
        List<String> recommendations = new ArrayList<>();

        if (content == null || content.trim().isEmpty()) {
            return new EmailAnalysisResult(0, "INCONCLUSIVE", detectedUrls, urgentMatches, financialMatches, credentialMatches, false, false, false, indicators, recommendations);
        }

        String textLower = content.toLowerCase();

        // 1. Extract embedded URLs
        Matcher urlMatcher = URL_REGEX.matcher(content);
        while (urlMatcher.find()) {
            detectedUrls.add(urlMatcher.group());
        }

        // 2. Scan phrase patterns
        for (String phrase : URGENT_PHRASES) {
            if (textLower.contains(phrase)) urgentMatches.add(phrase);
        }
        for (String phrase : FINANCIAL_PHRASES) {
            if (textLower.contains(phrase)) financialMatches.add(phrase);
        }
        for (String phrase : CREDENTIAL_PHRASES) {
            if (textLower.contains(phrase)) credentialMatches.add(phrase);
        }

        int score = 10; // Baseline

        if (!detectedUrls.isEmpty()) {
            score += Math.min(30, detectedUrls.size() * 15);
            indicators.add("Email embeds " + detectedUrls.size() + " external hyperlinked destination(s)");
            recommendations.add("Inspect embedded link destinations before clicking; do not use links in unverified emails.");
        }

        if (!urgentMatches.isEmpty()) {
            score += 25;
            indicators.add("Urgency and fear-inducing psychological hooks: " + String.join(", ", urgentMatches));
            recommendations.add("Phishers create artificial urgency to prompt hasty credential submissions.");
        }

        if (!credentialMatches.isEmpty()) {
            score += 35;
            indicators.add("Direct password or identity verification solicitation: " + String.join(", ", credentialMatches));
            recommendations.add("Legitimate institutions do not request credential resets or password confirmations via email links.");
        }

        if (!financialMatches.isEmpty()) {
            score += 25;
            indicators.add("Financial or prize lure indicators: " + String.join(", ", financialMatches));
            recommendations.add("Verify invoices or transaction alerts directly through official authenticated customer portals.");
        }

        if (sender != null && !sender.trim().isEmpty()) {
            String senderLower = sender.toLowerCase();
            if (senderLower.contains("support") || senderLower.contains("security") || senderLower.contains("service")) {
                if (senderLower.endsWith("@gmail.com") || senderLower.endsWith("@yahoo.com") || senderLower.endsWith("@hotmail.com")) {
                    score += 25;
                    indicators.add("Official support/security persona sent from free webmail provider: " + sender);
                    recommendations.add("Organizations never communicate critical security notices from free public webmail accounts.");
                }
            }
        }

        int finalScore = Math.min(100, score);
        String threatLevel;
        if (finalScore <= 25) threatLevel = "LOW RISK";
        else if (finalScore <= 55) threatLevel = "MODERATE / SUSPICIOUS";
        else if (finalScore <= 80) threatLevel = "HIGH RISK PHISHING";
        else threatLevel = "CRITICAL PHISHING ATTACK";

        recommendations.add("Note: Sender identity cannot be verified from email text alone; inspect SPF, DKIM, and DMARC headers.");

        return new EmailAnalysisResult(
            finalScore,
            threatLevel,
            detectedUrls,
            urgentMatches,
            financialMatches,
            credentialMatches,
            !urgentMatches.isEmpty(),
            !credentialMatches.isEmpty(),
            !financialMatches.isEmpty(),
            indicators,
            recommendations
        );
    }
}
