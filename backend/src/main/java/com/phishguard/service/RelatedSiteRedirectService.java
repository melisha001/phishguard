package com.phishguard.service;

import com.phishguard.analyzer.PlaywrightBehaviorAnalyzer;
import com.phishguard.analyzer.SafeWebContentAnalyzer;
import com.phishguard.analyzer.SslAndDomainAnalyzer;
import com.phishguard.analyzer.TyposquattingDetector;
import com.phishguard.comparison.WebsiteComparisonServiceImpl;
import com.phishguard.config.DemoModeProperties;
import com.phishguard.util.PerceptualHashUtil;
import com.phishguard.util.SsrfGuard;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.security.MessageDigest;
import java.util.*;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Block D: Related-site redirect handling via bounded depth-1 child scan.
 * Never whitelists purely on content similarity; requires similarity + related-domain hint
 * + zero strong malicious evidence at the destination.
 */
@Service
public class RelatedSiteRedirectService {

    public record RelatedRedirectDecision(
        boolean relatedSite,
        String category,
        String tier,
        int scoreContribution,
        String originUrl,
        String destinationUrl,
        Double textSimilarityPercent,
        Double domSimilarityPercent,
        Double visualSimilarityPercent,
        List<String> relatedHints,
        String destinationVerdict,
        String description
    ) {}

    @Value("${app.related-redirect.similarity-threshold:65.0}")
    private double similarityThreshold = 65.0;

    private final SafeWebContentAnalyzer webContentAnalyzer;
    private final PlaywrightBehaviorAnalyzer playwrightAnalyzer;
    private final SslAndDomainAnalyzer sslAnalyzer;
    private final TyposquattingDetector typosquattingDetector;
    private final WebsiteComparisonServiceImpl comparisonService;

    @Autowired(required = false)
    private DemoModeProperties demoModeProperties;

    public RelatedSiteRedirectService(
        SafeWebContentAnalyzer webContentAnalyzer,
        PlaywrightBehaviorAnalyzer playwrightAnalyzer,
        SslAndDomainAnalyzer sslAnalyzer,
        TyposquattingDetector typosquattingDetector,
        WebsiteComparisonServiceImpl comparisonService
    ) {
        this.webContentAnalyzer = webContentAnalyzer;
        this.playwrightAnalyzer = playwrightAnalyzer;
        this.sslAnalyzer = sslAnalyzer;
        this.typosquattingDetector = typosquattingDetector;
        this.comparisonService = comparisonService;
    }

    public RelatedRedirectDecision evaluateRedirect(
        String originUrl,
        SafeWebContentAnalyzer.WebContentResult originWeb,
        String originTitle,
        String originScreenshotPath,
        String destinationUrl
    ) {
        if (destinationUrl == null || destinationUrl.isBlank()) {
            return unverified(originUrl, "none", "destination not verified (empty URL)");
        }

        String destNorm = destinationUrl.contains("://") ? destinationUrl.trim() : "https://" + destinationUrl.trim();
        String originHost = extractHost(originUrl);
        String destHost = extractHost(destNorm);

        boolean demoAllowed = false;
        try {
            demoAllowed = demoModeProperties != null && SsrfGuard.isAllowedDemoFixture(
                URI.create(destNorm), demoModeProperties.isEnabled(), demoModeProperties.getAllowedFixtures());
        } catch (Exception ignored) {}

        var destNet = sslAnalyzer.checkDomainAndIp(destHost);
        var destWeb = webContentAnalyzer.analyzeSafe(destNorm);

        if (destWeb.ssrfBlocked() || (destNet.isPrivateOrLocalIp() && !demoAllowed)) {
            return unverified(originUrl, destNorm, "destination not verified (SSRF blocked)");
        }
        if (!destNet.isResolvable() && !demoAllowed) {
            return unverified(originUrl, destNorm, "destination not verified (unreachable host)");
        }

        // Depth-1 child dynamic scan (no grandchild scans)
        var destDyn = playwrightAnalyzer.analyzeDynamic(destNorm);
        boolean dynOk = destDyn != null && destDyn.status() == PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED;
        if (!destWeb.contentFetched() && !dynOk) {
            return unverified(originUrl, destNorm, "destination not verified (" + (destWeb.fetchErrorReason() != null ? destWeb.fetchErrorReason() : "unreachable") + ")");
        }

        // Check strong evidence on destination (similarity NEVER overrides destination strong evidence)
        List<String> destStrongReasons = new ArrayList<>();
        if (destWeb.hasPasswordFields() || (destDyn != null && destDyn.dynamicPasswordFieldCount() > 0)) {
            destStrongReasons.add("password form");
        }
        if (destWeb.hasExternalFormActions() || (destDyn != null && !destDyn.dynamicExternalFormDestinations().isEmpty())) {
            destStrongReasons.add("external form action");
        }
        if (destWeb.warnings().stream().anyMatch(w -> w.startsWith("Brand mismatch:"))) {
            destStrongReasons.add("brand mismatch");
        }
        var typo = typosquattingDetector.evaluate(destHost);
        if (typo.potentialImpersonation()) {
            destStrongReasons.add("lookalike domain (" + typo.targetedBrand() + ")");
        }
        if (destDyn != null) {
            if (destDyn.downloadAttemptCount() > 0) destStrongReasons.add("download attempt");
            if (destDyn.jsInjectedFormDetected()) destStrongReasons.add("JS-injected form");
            if (destDyn.clickHijackOverlayDetected()) destStrongReasons.add("click-hijack overlay");
            if (destDyn.evidenceEvents().stream().anyMatch(e -> "EXTERNAL_PROTOCOL_HANDLER_TRIGGER".equals(e.type()))) {
                destStrongReasons.add("external protocol trigger");
            }
        }

        // Similarity metrics (origin vs destination)
        Double textSim = comparisonService.computeTextSimilarityPercent(
            originWeb.normalizedText(), destWeb.normalizedText(),
            originWeb.normalizedTextHash(), destWeb.normalizedTextHash()
        );
        Double domSim = comparisonService.computeDomSimilarityPercent(
            originWeb.domSkeleton(), destWeb.domSkeleton(),
            originWeb.domStructureHash(), destWeb.domStructureHash()
        );
        String originDhash = PerceptualHashUtil.computeDHashHex(originScreenshotPath);
        String destDhash = destDyn != null ? PerceptualHashUtil.computeDHashHex(destDyn.screenshotPath()) : null;
        Double visualSim = PerceptualHashUtil.computeSimilarityPercent(originDhash, destDhash);

        boolean similarityHigh = (textSim != null && textSim >= similarityThreshold)
            || (domSim != null && domSim >= similarityThreshold)
            || (visualSim != null && visualSim >= 75.0);

        // Related-domain hints
        List<String> hints = new ArrayList<>();
        if (hasSharedDomainStem(originHost, destHost)) {
            hints.add("shared_domain_stem");
        }
        if (originTitle != null && !originTitle.isBlank() && destWeb.pageTitle() != null && !destWeb.pageTitle().isBlank()
                && originTitle.trim().equalsIgnoreCase(destWeb.pageTitle().trim())) {
            hints.add("matching_title");
        }
        if ("https".equalsIgnoreCase(URI.create(originUrl).getScheme()) && "https".equalsIgnoreCase(URI.create(destNorm).getScheme())) {
            var originSsl = sslAnalyzer.analyzeSsl(originHost, 443);
            var destSsl = sslAnalyzer.analyzeSsl(destHost, 443);
            if (originSsl.sslValid() && destSsl.sslValid()
                    && originSsl.subject() != null && originSsl.subject().equalsIgnoreCase(destSsl.subject())) {
                hints.add("same_tls_cert_subject");
            }
        }
        String originFaviconHash = fetchFaviconHash(originUrl, demoAllowed);
        String destFaviconHash = fetchFaviconHash(destNorm, demoAllowed);
        if (originFaviconHash != null && originFaviconHash.equals(destFaviconHash)) {
            hints.add("same_favicon_hash");
        }

        if (destStrongReasons.isEmpty() && similarityHigh && !hints.isEmpty()) {
            String desc = String.format(
                "Related-site redirect verified (%s -> %s | textSim=%s%%, domSim=%s%%, visualSim=%s%% | hints=%s | destVerdict=CLEAN)",
                originUrl, destNorm, fmt(textSim), fmt(domSim), fmt(visualSim), String.join(",", hints));
            return new RelatedRedirectDecision(
                true, "RELATED_SITE_REDIRECT", "INFO", 0,
                originUrl, destNorm, textSim, domSim, visualSim, hints, "CLEAN", desc
            );
        }

        String destVerdict = !destStrongReasons.isEmpty()
            ? "STRONG_RISK (" + String.join(", ", destStrongReasons) + ")"
            : (!similarityHigh ? "UNRELATED_CONTENT" : "NO_DOMAIN_HINT");
        String desc = String.format(
            "Unexpected cross-domain redirect (%s -> %s | textSim=%s%%, domSim=%s%%, visualSim=%s%% | hints=%s | destVerdict=%s)",
            originUrl, destNorm, fmt(textSim), fmt(domSim), fmt(visualSim),
            hints.isEmpty() ? "none" : String.join(",", hints), destVerdict);
        return new RelatedRedirectDecision(
            false, "UNEXPECTED_REDIRECT", "STRONG", 25,
            originUrl, destNorm, textSim, domSim, visualSim, hints, destVerdict, desc
        );
    }

    private RelatedRedirectDecision unverified(String originUrl, String destUrl, String reason) {
        return new RelatedRedirectDecision(
            false, "UNEXPECTED_REDIRECT", "STRONG", 25,
            originUrl, destUrl, null, null, null, List.of(), reason,
            "Unexpected redirect (" + originUrl + " -> " + destUrl + "): " + reason
        );
    }

    private boolean hasSharedDomainStem(String h1, String h2) {
        if (h1 == null || h2 == null || h1.isBlank() || h2.isBlank()) return false;
        String c1 = h1.toLowerCase(Locale.ROOT).replaceAll("^www\\.", "");
        String c2 = h2.toLowerCase(Locale.ROOT).replaceAll("^www\\.", "");
        if (c1.equals(c2)) return true;
        // Localhost <-> 127.0.0.1 in demo fixtures
        if ((c1.equals("localhost") && c2.equals("127.0.0.1")) || (c1.equals("127.0.0.1") && c2.equals("localhost"))) {
            return true;
        }
        String stem1 = extractStem(c1);
        String stem2 = extractStem(c2);
        return stem1.length() >= 4 && stem1.equals(stem2);
    }

    private String extractStem(String cleanHost) {
        String[] parts = cleanHost.split("\\.");
        if (parts.length >= 3 && parts[parts.length - 2].length() <= 3) {
            return parts[parts.length - 3];
        }
        if (parts.length >= 2) {
            return parts[parts.length - 2];
        }
        return parts[0];
    }

    private String fetchFaviconHash(String pageUrl, boolean demoAllowed) {
        try {
            URI base = URI.create(pageUrl);
            if (!demoAllowed && SsrfGuard.isRestrictedHostOrIp(base.getHost())) return null;
            URI fav = base.resolve("/favicon.ico");
            HttpURLConnection conn = (HttpURLConnection) new URL(fav.toString()).openConnection();
            conn.setConnectTimeout(1500);
            conn.setReadTimeout(1500);
            conn.setInstanceFollowRedirects(false);
            if (conn.getResponseCode() != 200) return null;
            try (InputStream is = conn.getInputStream()) {
                byte[] bytes = is.readNBytes(65536);
                if (bytes.length == 0) return null;
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
                StringBuilder sb = new StringBuilder();
                for (byte b : digest) sb.append(String.format("%02x", b));
                return sb.toString();
            }
        } catch (Exception e) {
            return null;
        }
    }

    private String extractHost(String url) {
        if (url == null || url.isBlank()) return "";
        try {
            URI u = URI.create(url.contains("://") ? url.trim() : "https://" + url.trim());
            return u.getHost() != null ? u.getHost().toLowerCase(Locale.ROOT) : "";
        } catch (Exception e) {
            return "";
        }
    }

    private String fmt(Double v) {
        return v == null ? "N/A" : String.valueOf(v);
    }
}
