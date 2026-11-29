package com.phishguard.service;

import com.phishguard.analyzer.BrandImageAndLogoAnalyzer;
import com.phishguard.analyzer.PlaywrightBehaviorAnalyzer;
import com.phishguard.analyzer.QrCodePhishingAnalyzer;
import com.phishguard.analyzer.SafeWebContentAnalyzer;
import com.phishguard.analyzer.SslAndDomainAnalyzer;
import com.phishguard.analyzer.TyposquattingDetector;
import com.phishguard.config.DemoModeProperties;
import com.phishguard.dto.CrossSourceCorrelationResult;
import com.phishguard.dto.CrossSourceCorrelationResult.*;
import com.phishguard.util.SsrfGuard;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class CrossSourceCorrelationService {

    private static final Pattern URL_PATTERN = Pattern.compile(
        "\\b(https?://[-a-zA-Z0-9+&@#/%?=~_|!:,.;]*[-a-zA-Z0-9+&@#/%=~_|])",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EMAIL_ADDR_PATTERN = Pattern.compile(
        "([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,})"
    );
    private static final Set<String> SHORTENERS = Set.of(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at"
    );

    private final BrandRegistryService brandRegistry;
    private final QrCodePhishingAnalyzer qrAnalyzer;
    private final SafeWebContentAnalyzer webContentAnalyzer;
    private final PlaywrightBehaviorAnalyzer playwrightAnalyzer;
    private final SslAndDomainAnalyzer sslAndDomainAnalyzer;
    private final TyposquattingDetector typosquattingDetector;

    @Autowired(required = false)
    private DemoModeProperties demoModeProperties;

    @Autowired(required = false)
    private BrandImageAndLogoAnalyzer brandImageAnalyzer;

    private final Map<String, CrossSourceCorrelationResult> reportStore = new ConcurrentHashMap<>();

    public CrossSourceCorrelationService(
        BrandRegistryService brandRegistry,
        QrCodePhishingAnalyzer qrAnalyzer,
        SafeWebContentAnalyzer webContentAnalyzer,
        PlaywrightBehaviorAnalyzer playwrightAnalyzer,
        SslAndDomainAnalyzer sslAndDomainAnalyzer,
        TyposquattingDetector typosquattingDetector
    ) {
        this.brandRegistry = brandRegistry;
        this.qrAnalyzer = qrAnalyzer;
        this.webContentAnalyzer = webContentAnalyzer;
        this.playwrightAnalyzer = playwrightAnalyzer;
        this.sslAndDomainAnalyzer = sslAndDomainAnalyzer;
        this.typosquattingDetector = typosquattingDetector;
    }

    public CrossSourceCorrelationResult getStoredResult(String correlationId) {
        return reportStore.get(correlationId);
    }

    public CrossSourceCorrelationResult correlate(
        String emailText,
        byte[] emlBytes,
        byte[] qrBytes,
        String qrFilename,
        String explicitUrl
    ) {
        String combinedEmail = buildCombinedEmailText(emailText, emlBytes);
        EmailEntities email = extractEmailEntities(combinedEmail, emlBytes);

        // Decode QR from explicit upload or embedded .eml attachment
        byte[] effectiveQrBytes = qrBytes;
        String effectiveQrName = qrFilename;
        if ((effectiveQrBytes == null || effectiveQrBytes.length == 0) && emlBytes != null && emlBytes.length > 0) {
            byte[] embedded = extractFirstEmbeddedImageFromEml(new String(emlBytes, StandardCharsets.UTF_8));
            if (embedded != null) {
                effectiveQrBytes = embedded;
                effectiveQrName = "embedded-eml-qr.png";
            }
        }
        QrEntities qr = extractQrEntities(effectiveQrBytes, effectiveQrName);

        // Determine destination URL: explicit URL > QR URL > first email URL
        String targetUrl = firstNonBlank(
            explicitUrl,
            (qr.decoded() && qr.isUrl()) ? qr.payload() : null,
            !email.urls().isEmpty() ? email.urls().get(0) : null
        );
        WebsiteEntities website = inspectWebsite(targetUrl);

        List<CorrelationEvidence> evidence = new ArrayList<>();
        Set<String> sourcesFlaggingMismatch = new LinkedHashSet<>();

        String emailBrand = email.claimedBrand();
        String webBrand = website.claimedBrand();
        String domainBrand = website.impliedBrandFromDomain();

        String matchedBrand = firstNonBlank(emailBrand, webBrand, domainBrand);
        List<String> officialDomains = matchedBrand != null
            ? brandRegistry.getAllBrands().stream()
                .filter(b -> b.brand().equalsIgnoreCase(matchedBrand))
                .findFirst()
                .map(BrandRegistryService.BrandEntry::officialDomains)
                .orElse(List.of())
            : List.of();

        // 1. Reply-To mismatch
        if (email.present() && email.replyToMismatch()) {
            evidence.add(new CorrelationEvidence(
                "EMAIL", "REPLY_TO_MISMATCH", "WEAK",
                email.senderAddress() + " vs " + email.replyToAddress(),
                "Email From domain (" + email.senderDomain() + ") differs from Reply-To domain (" + email.replyToDomain() + ")",
                15
            ));
        }

        // 2. Email vs Website brand mismatch (e.g. Email claims Brand A, Website claims Brand B)
        if (emailBrand != null && webBrand != null && !emailBrand.equalsIgnoreCase(webBrand)) {
            evidence.add(new CorrelationEvidence(
                "CROSS_SOURCE", "EMAIL_SITE_BRAND_MISMATCH", "STRONG",
                emailBrand + " vs " + webBrand,
                "Email claims '" + emailBrand + "' while destination website presents '" + webBrand + "'",
                25
            ));
            sourcesFlaggingMismatch.add("EMAIL");
            sourcesFlaggingMismatch.add("WEBSITE");
        }

        // 3. Brand claim vs destination domain mismatch (Email and/or Website)
        String destDomain = website.present() ? website.finalDomain() : extractHost(targetUrl);
        if (website.present() && !website.ssrfBlocked() && destDomain != null && !destDomain.isBlank()) {
            if (emailBrand != null) {
                Optional<BrandRegistryService.BrandEntry> bEntry = findBrandEntry(emailBrand);
                if (bEntry.isPresent() && !brandRegistry.isOfficialDomainForBrand(destDomain, bEntry.get())) {
                    if (webBrand == null) {
                        // Email claims a brand that is absent on the destination website (modest score, single source)
                        evidence.add(new CorrelationEvidence(
                            "CROSS_SOURCE", "EMAIL_SITE_BRAND_MISMATCH", "WEAK",
                            emailBrand + " -> " + destDomain,
                            "Brand claimed by email ('" + emailBrand + "') is absent on the destination ('" + destDomain + "')",
                            25
                        ));
                        sourcesFlaggingMismatch.add("EMAIL");
                    } else {
                        evidence.add(new CorrelationEvidence(
                            "EMAIL", "BRAND_CLAIM_DOMAIN_MISMATCH", "STRONG",
                            emailBrand + " -> " + destDomain,
                            "Email claims '" + emailBrand + "' but links to non-official domain '" + destDomain + "'",
                            30
                        ));
                        sourcesFlaggingMismatch.add("EMAIL");
                    }
                }
            }
            if (webBrand != null) {
                Optional<BrandRegistryService.BrandEntry> bEntry = findBrandEntry(webBrand);
                if (bEntry.isPresent() && !brandRegistry.isOfficialDomainForBrand(destDomain, bEntry.get())) {
                    evidence.add(new CorrelationEvidence(
                        "WEBSITE", "BRAND_CLAIM_DOMAIN_MISMATCH", "STRONG",
                        webBrand + " @ " + destDomain,
                        "Website displays '" + webBrand + "' branding on non-official domain '" + destDomain + "'",
                        30
                    ));
                    sourcesFlaggingMismatch.add("WEBSITE");
                }
            }
        } else if (emailBrand != null && qr.decoded() && qr.isUrl()) {
            String qrHost = extractHost(qr.payload());
            Optional<BrandRegistryService.BrandEntry> bEntry = findBrandEntry(emailBrand);
            if (bEntry.isPresent() && qrHost != null && !brandRegistry.isOfficialDomainForBrand(qrHost, bEntry.get())) {
                evidence.add(new CorrelationEvidence(
                    "EMAIL", "BRAND_CLAIM_DOMAIN_MISMATCH", "STRONG",
                    emailBrand + " -> " + qrHost,
                    "Email claims '" + emailBrand + "' while QR payload points to non-official host '" + qrHost + "'",
                    30
                ));
                sourcesFlaggingMismatch.add("EMAIL");
            }
        }

        // 4. Sender domain vs link/QR destination domain mismatch
        if (email.present() && email.senderDomain() != null && !email.senderDomain().isBlank()
                && destDomain != null && !destDomain.isBlank()
                && !sameRegistrableDomain(email.senderDomain(), destDomain)) {
            evidence.add(new CorrelationEvidence(
                "CROSS_SOURCE", "SENDER_LINK_DOMAIN_MISMATCH", "WEAK",
                email.senderDomain() + " -> " + destDomain,
                "Email sender domain (" + email.senderDomain() + ") differs from destination domain (" + destDomain + ")",
                10
            ));
        }

        // 5. QR hidden destination (shortener or cross-domain redirect)
        if (qr.decoded() && qr.isUrl()) {
            String qrHost = extractHost(qr.payload());
            boolean crossDomain = destDomain != null && qrHost != null && !destDomain.isBlank() && !sameRegistrableDomain(qrHost, destDomain);
            if (qr.isShortener() || crossDomain) {
                evidence.add(new CorrelationEvidence(
                    "QR", "QR_HIDDEN_DESTINATION", "STRONG",
                    qr.payload() + (crossDomain ? " -> " + destDomain : ""),
                    qr.isShortener()
                        ? "QR code hides final destination behind URL shortener (" + qrHost + ")"
                        : "QR code redirects across domains from " + qrHost + " to " + destDomain,
                    20
                ));
            }
            if (website.redirectCount() > 0 || website.popupCount() > 0) {
                evidence.add(new CorrelationEvidence(
                    "QR", "QR_REDIRECT_CHAIN", "STRONG",
                    "redirects=" + website.redirectCount() + ", popups=" + website.popupCount(),
                    "QR destination triggered dynamic redirect/popup chain (" + website.redirectCount() + " redirects, " + website.popupCount() + " popups)",
                    20
                ));
                sourcesFlaggingMismatch.add("QR");
            }
        }

        // 6. Lookalike domain detection (TyposquattingDetector)
        if (destDomain != null && !destDomain.isBlank()) {
            var typo = typosquattingDetector.evaluate(destDomain);
            if (typo.potentialImpersonation()) {
                evidence.add(new CorrelationEvidence(
                    "WEBSITE", "LOOKALIKE_DOMAIN", "STRONG",
                    destDomain + " (~" + typo.targetedBrand() + ")",
                    typo.rationale(),
                    25
                ));
                sourcesFlaggingMismatch.add("WEBSITE");
            }
        }
        if (email.senderDomain() != null && !email.senderDomain().isBlank()) {
            var senderTypo = typosquattingDetector.evaluate(email.senderDomain());
            if (senderTypo.potentialImpersonation()) {
                evidence.add(new CorrelationEvidence(
                    "EMAIL", "LOOKALIKE_DOMAIN", "STRONG",
                    email.senderDomain() + " (~" + senderTypo.targetedBrand() + ")",
                    "Sender domain lookalike: " + senderTypo.rationale(),
                    25
                ));
                sourcesFlaggingMismatch.add("EMAIL");
            }
        }

        // 7. Website credential harvesting signals (external form / popup)
        if (website.present() && !website.ssrfBlocked() && website.formTargets() != null && !website.formTargets().isEmpty()) {
            evidence.add(new CorrelationEvidence(
                "WEBSITE", "EXTERNAL_PASSWORD_FORM", "STRONG",
                String.join(", ", website.formTargets()),
                "Destination page submits credentials to external host(s): " + String.join(", ", website.formTargets()),
                30
            ));
        }

        int evidenceSum = evidence.stream().mapToInt(CorrelationEvidence::scoreContribution).sum();
        int cap = 100;
        int finalScore = Math.min(cap, evidenceSum);

        // Verdict rule: COORDINATED_ATTACK ONLY when >= 2 independent sources agree on brand/domain mismatch
        boolean coordinated = sourcesFlaggingMismatch.size() >= 2;
        boolean hasEmailSiteMismatch = evidence.stream().anyMatch(e -> "EMAIL_SITE_BRAND_MISMATCH".equals(e.category()));
        String verdict;
        String reason;
        if (website.present() && website.ssrfBlocked() && evidence.isEmpty()) {
            verdict = "BLOCKED";
            reason = "Destination URL blocked by SSRF protection.";
        } else if (coordinated) {
            verdict = "COORDINATED_ATTACK";
            reason = "At least 2 independent sources (" + String.join(", ", sourcesFlaggingMismatch)
                + ") agree on brand/domain mismatch" + (matchedBrand != null ? " targeting " + matchedBrand : "") + ".";
        } else if (hasEmailSiteMismatch && finalScore <= 45) {
            verdict = "EMAIL_SITE_BRAND_MISMATCH";
            reason = "Brand claimed by email is absent on the destination; fewer than 2 independent sources confirmed a coordinated attack.";
        } else if (finalScore >= 40) {
            verdict = "MALICIOUS";
            reason = "High-risk individual indicators detected, but fewer than 2 independent sources confirmed a coordinated brand/domain mismatch.";
        } else if (finalScore > 20) {
            verdict = "SUSPICIOUS";
            reason = "Suspicious signals observed without multi-source coordination.";
        } else {
            verdict = "LOW_RISK";
            reason = "No coordinated phishing or brand/domain mismatch observed.";
        }

        String ocrStatus = checkTess4jAvailability();
        List<String> limitations = new ArrayList<>();
        limitations.add("Brand/logo recognition uses text, page title, meta tags, image alt-text, and OCR when available; deep visual logo similarity is not implemented.");
        if ("INCOMPLETE".equals(ocrStatus)) {
            limitations.add("OCR status is INCOMPLETE (Tess4J native library or tessdata unavailable on host); image text extraction was skipped.");
        }
        if (website.present() && website.ssrfBlocked()) {
            limitations.add("Destination website inspection was blocked by SSRF protection.");
        }

        String id = UUID.randomUUID().toString();
        boolean demoActive = demoModeProperties != null && demoModeProperties.isEnabled();

        CrossSourceCorrelationResult result = new CrossSourceCorrelationResult(
            id,
            verdict,
            finalScore,
            evidenceSum,
            cap,
            finalScore,
            coordinated,
            reason,
            sourcesFlaggingMismatch.size(),
            matchedBrand,
            officialDomains,
            email,
            qr,
            website,
            evidence,
            ocrStatus,
            limitations,
            demoActive,
            Instant.now()
        );
        if (reportStore.size() > 200) {
            reportStore.clear();
        }
        reportStore.put(id, result);
        return result;
    }

    private String buildCombinedEmailText(String emailText, byte[] emlBytes) {
        StringBuilder sb = new StringBuilder();
        if (emlBytes != null && emlBytes.length > 0) {
            sb.append(new String(emlBytes, StandardCharsets.UTF_8));
        }
        if (emailText != null && !emailText.isBlank()) {
            if (!sb.isEmpty()) sb.append("\n");
            sb.append(emailText);
        }
        return sb.toString();
    }

    EmailEntities extractEmailEntities(String raw, byte[] emlBytes) {
        if (raw == null || raw.isBlank()) {
            return new EmailEntities(false, null, null, null, null, null, false, null, null, List.of(), 0);
        }
        String fromHeader = extractHeader(raw, "From");
        String replyToHeader = extractHeader(raw, "Reply-To");
        String subject = extractHeader(raw, "Subject");

        String senderDisplay = extractDisplayName(fromHeader);
        String senderAddr = extractEmailAddress(fromHeader);
        String senderDomain = extractEmailDomain(senderAddr);

        String replyToAddr = extractEmailAddress(replyToHeader);
        String replyToDomain = extractEmailDomain(replyToAddr);
        boolean replyToMismatch = senderDomain != null && replyToDomain != null
            && !senderDomain.equalsIgnoreCase(replyToDomain);

        // Extract alt text from HTML emails if present
        StringBuilder altText = new StringBuilder();
        try {
            Document doc = Jsoup.parse(raw);
            for (Element img : doc.select("img[alt]")) {
                altText.append(" ").append(img.attr("alt"));
            }
        } catch (Exception ignored) {}

        String brandSearchCorpus = String.join(" ",
            subject != null ? subject : "",
            senderDisplay != null ? senderDisplay : "",
            raw,
            altText.toString()
        );
        String claimedBrand = brandRegistry.matchBrandInText(brandSearchCorpus)
            .map(m -> m.entry().brand())
            .orElse(null);

        Set<String> urls = new LinkedHashSet<>();
        Matcher m = URL_PATTERN.matcher(raw);
        while (m.find()) {
            urls.add(m.group());
        }
        try {
            Document doc = Jsoup.parse(raw);
            for (Element a : doc.select("a[href]")) {
                String href = a.attr("abs:href");
                if (href.isBlank()) href = a.attr("href");
                if (href.startsWith("http://") || href.startsWith("https://")) {
                    urls.add(href);
                }
            }
        } catch (Exception ignored) {}

        int embeddedCount = emlBytes != null && emlBytes.length > 0
            && extractFirstEmbeddedImageFromEml(new String(emlBytes, StandardCharsets.UTF_8)) != null ? 1 : 0;

        return new EmailEntities(
            true, senderDisplay, senderAddr, senderDomain, replyToAddr, replyToDomain,
            replyToMismatch, subject, claimedBrand, new ArrayList<>(urls), embeddedCount
        );
    }

    private QrEntities extractQrEntities(byte[] qrBytes, String filename) {
        if (qrBytes == null || qrBytes.length == 0) {
            return new QrEntities(false, false, null, false, false, null);
        }
        try (InputStream is = new ByteArrayInputStream(qrBytes)) {
            QrCodePhishingAnalyzer.QrScanResult res = qrAnalyzer.decodeAndAnalyze(
                is, filename != null ? filename : "qr.png", qrBytes.length);
            String host = res.isUrl() ? extractHost(res.decodedPayload()) : null;
            boolean isShortener = host != null && SHORTENERS.contains(host.toLowerCase(Locale.ROOT));
            return new QrEntities(true, res.successfullyDecoded(), res.decodedPayload(), res.isUrl(), isShortener, res.errorMessage());
        } catch (Exception e) {
            return new QrEntities(true, false, null, false, false, e.getMessage());
        }
    }

    private WebsiteEntities inspectWebsite(String targetUrl) {
        if (targetUrl == null || targetUrl.isBlank()) {
            return new WebsiteEntities(false, false, null, null, null, null, null, null, List.of(), 0, 0, "NOT_RUN", null);
        }
        String normalized = targetUrl.contains("://") ? targetUrl.trim() : "https://" + targetUrl.trim();
        boolean demoAllowed = false;
        try {
            demoAllowed = demoModeProperties != null && SsrfGuard.isAllowedDemoFixture(
                URI.create(normalized), demoModeProperties.isEnabled(), demoModeProperties.getAllowedFixtures());
        } catch (Exception ignored) {}

        String host = extractHost(normalized);
        var domainRes = sslAndDomainAnalyzer.checkDomainAndIp(host);
        var webRes = webContentAnalyzer.analyzeSafe(normalized);
        boolean ssrfBlocked = webRes.ssrfBlocked() || (domainRes.isPrivateOrLocalIp() && !demoAllowed);
        if (ssrfBlocked) {
            return new WebsiteEntities(true, true, normalized, normalized, host, null, null, null, List.of(), 0, 0, "BLOCKED", null);
        }

        PlaywrightBehaviorAnalyzer.DynamicBehaviorResult dynRes = playwrightAnalyzer.analyzeDynamic(normalized);
        String finalUrl = (dynRes != null && dynRes.finalUrl() != null && !dynRes.finalUrl().isBlank())
            ? dynRes.finalUrl() : webRes.finalUrl();
        String finalDomain = extractHost(finalUrl);
        String title = (dynRes != null && dynRes.dynamicTitle() != null && !dynRes.dynamicTitle().isBlank())
            ? dynRes.dynamicTitle() : webRes.pageTitle();

        boolean hasCredentialOrLoginContext = webRes.hasPasswordFields()
            || webRes.formCount() > 0
            || !webRes.externalFormDestinations().isEmpty()
            || !webRes.suspiciousContentKeywords().isEmpty()
            || (dynRes != null && dynRes.dynamicPasswordFieldCount() > 0)
            || hasLoginLureInTitle(title);

        String brandCorpus = (title != null ? title : "") + " " + String.join(" ", webRes.warnings());
        String claimedBrand = hasCredentialOrLoginContext
            ? brandRegistry.matchBrandInText(brandCorpus).map(m -> m.entry().brand()).orElse(null)
            : null;
        String impliedBrand = brandRegistry.inferBrandFromDomain(finalDomain)
            .map(BrandRegistryService.BrandEntry::brand)
            .orElse(null);

        Set<String> formTargets = new LinkedHashSet<>(webRes.externalFormDestinations());
        if (dynRes != null && dynRes.dynamicExternalFormDestinations() != null) {
            formTargets.addAll(dynRes.dynamicExternalFormDestinations());
        }

        return new WebsiteEntities(
            true,
            false,
            normalized,
            finalUrl,
            finalDomain,
            title,
            claimedBrand,
            impliedBrand,
            new ArrayList<>(formTargets),
            dynRes != null ? dynRes.redirectCount() : webRes.redirectCount(),
            dynRes != null ? dynRes.popupCount() : 0,
            dynRes != null ? dynRes.status().name() : "STATIC_ONLY",
            dynRes != null ? dynRes.screenshotPath() : null
        );
    }

    private Optional<BrandRegistryService.BrandEntry> findBrandEntry(String brandName) {
        return brandRegistry.getAllBrands().stream()
            .filter(b -> b.brand().equalsIgnoreCase(brandName))
            .findFirst();
    }

    private boolean hasLoginLureInTitle(String title) {
        if (title == null || title.isBlank()) return false;
        String lower = title.toLowerCase(Locale.ROOT);
        return lower.contains("login") || lower.contains("sign in") || lower.contains("net banking")
            || lower.contains("verify") || lower.contains("kyc") || lower.contains("password");
    }

    private String checkTess4jAvailability() {
        if (brandImageAnalyzer != null) {
            return brandImageAnalyzer.isOcrAvailable() ? "AVAILABLE" : "INCOMPLETE";
        }
        try {
            Path tessdata = Path.of("data", "tessdata", "eng.traineddata");
            if (!Files.exists(tessdata) && !Files.exists(Path.of("tessdata", "eng.traineddata"))) {
                return "INCOMPLETE";
            }
            Class.forName("net.sourceforge.tess4j.Tesseract");
            return "AVAILABLE";
        } catch (Throwable t) {
            return "INCOMPLETE";
        }
    }

    private byte[] extractFirstEmbeddedImageFromEml(String eml) {
        if (eml == null) return null;
        Pattern p = Pattern.compile(
            "Content-Type:\\s*image/(?:png|jpeg|jpg)[^\\r\\n]*[\\r\\n]+(?:[^\\r\\n]+[\\r\\n]+)*?Content-Transfer-Encoding:\\s*base64[\\r\\n]+\\r?\\n([A-Za-z0-9+/=\\r\\n]+)",
            Pattern.CASE_INSENSITIVE
        );
        Matcher m = p.matcher(eml);
        if (m.find()) {
            try {
                String b64 = m.group(1).replaceAll("\\s+", "");
                return Base64.getDecoder().decode(b64);
            } catch (Exception ignored) {}
        }
        return null;
    }

    private String extractHeader(String raw, String headerName) {
        Pattern p = Pattern.compile("(?im)^" + Pattern.quote(headerName) + ":\\s*(.+)$");
        Matcher m = p.matcher(raw);
        return m.find() ? m.group(1).trim() : null;
    }

    private String extractDisplayName(String fromHeader) {
        if (fromHeader == null) return null;
        int lt = fromHeader.indexOf('<');
        if (lt > 0) {
            return fromHeader.substring(0, lt).replace("\"", "").trim();
        }
        return null;
    }

    private String extractEmailAddress(String header) {
        if (header == null) return null;
        Matcher m = EMAIL_ADDR_PATTERN.matcher(header);
        return m.find() ? m.group(1).toLowerCase(Locale.ROOT) : null;
    }

    private String extractEmailDomain(String email) {
        if (email == null || !email.contains("@")) return null;
        return email.substring(email.indexOf('@') + 1).toLowerCase(Locale.ROOT);
    }

    private String extractHost(String url) {
        if (url == null || url.isBlank()) return null;
        try {
            URI u = URI.create(url.contains("://") ? url.trim() : "https://" + url.trim());
            return u.getHost() != null ? u.getHost().toLowerCase(Locale.ROOT) : null;
        } catch (Exception e) {
            return null;
        }
    }

    private boolean sameRegistrableDomain(String h1, String h2) {
        String d1 = registrable(h1);
        String d2 = registrable(h2);
        return !d1.isEmpty() && d1.equalsIgnoreCase(d2);
    }

    private String registrable(String host) {
        if (host == null) return "";
        String clean = host.toLowerCase(Locale.ROOT).replaceAll("^www\\.", "");
        String[] parts = clean.split("\\.");
        if (parts.length <= 2) return clean;
        return parts[parts.length - 2] + "." + parts[parts.length - 1];
    }

    private String firstNonBlank(String... vals) {
        for (String v : vals) {
            if (v != null && !v.isBlank()) return v.trim();
        }
        return null;
    }
}
