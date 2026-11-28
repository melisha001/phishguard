package com.phishguard.dto;

import java.time.Instant;
import java.util.List;

public record CrossSourceCorrelationResult(
    String correlationId,
    String verdict,
    Integer riskScore,
    int evidenceSum,
    int cap,
    int finalScore,
    boolean coordinatedAttack,
    String coordinationReason,
    int independentSourcesMatched,
    String matchedBrand,
    List<String> officialDomains,
    EmailEntities emailSummary,
    QrEntities qrSummary,
    WebsiteEntities websiteSummary,
    List<CorrelationEvidence> evidenceItems,
    String ocrStatus,
    List<String> limitations,
    boolean demoMode,
    Instant timestamp
) {
    public record EmailEntities(
        boolean present,
        String senderDisplayName,
        String senderAddress,
        String senderDomain,
        String replyToAddress,
        String replyToDomain,
        boolean replyToMismatch,
        String subject,
        String claimedBrand,
        List<String> urls,
        int embeddedQrCount
    ) {}

    public record QrEntities(
        boolean present,
        boolean decoded,
        String payload,
        boolean isUrl,
        boolean isShortener,
        String errorMessage
    ) {}

    public record WebsiteEntities(
        boolean present,
        boolean ssrfBlocked,
        String targetUrl,
        String finalUrl,
        String finalDomain,
        String pageTitle,
        String claimedBrand,
        String impliedBrandFromDomain,
        List<String> formTargets,
        int redirectCount,
        int popupCount,
        String dynamicStatus,
        String screenshotPath
    ) {}

    public record CorrelationEvidence(
        String source,
        String category,
        String tier,
        String triggerTextOrUrl,
        String description,
        int scoreContribution
    ) {}
}
