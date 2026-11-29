package com.phishguard.analyzer;

import com.phishguard.config.DemoModeProperties;
import com.phishguard.service.BrandRegistryService;
import com.phishguard.util.SsrfGuard;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URL;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import javax.net.ssl.SSLException;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

@Component
public class SafeWebContentAnalyzer {

    @Autowired(required = false)
    private DemoModeProperties demoModeProperties;

    @Autowired(required = false)
    private BrandRegistryService brandRegistryService;

    private static final int MAX_RESPONSE_SIZE = 1024 * 1024; // 1 MB limit
    private static final int CONNECT_TIMEOUT_MS = 3000;
    private static final int READ_TIMEOUT_MS = 3500;
    private static final long MAX_TOTAL_TIME_MS = 8000L;
    private static final int MAX_REDIRECTS = 5;

    private BrandRegistryService getRegistry() {
        return brandRegistryService != null ? brandRegistryService : new BrandRegistryService();
    }

    public record WebContentResult(
        String pageTitle,
        int redirectCount,
        String finalUrl,
        boolean hasPasswordFields,
        int passwordFieldCount,
        int formCount,
        boolean hasExternalFormActions,
        List<String> externalFormDestinations,
        List<String> redirectDestinations,
        List<String> suspiciousContentKeywords,
        String normalizedTextHash,
        String domStructureHash,
        boolean ssrfBlocked,
        List<String> warnings,
        int httpStatusCode,
        boolean redirectLoopDetected,
        boolean contentFetched,
        String fetchErrorReason,
        String normalizedText,
        String domSkeleton
    ) {
        public WebContentResult(
            String pageTitle, int redirectCount, String finalUrl, boolean hasPasswordFields,
            int passwordFieldCount, int formCount, boolean hasExternalFormActions,
            List<String> externalFormDestinations, List<String> redirectDestinations,
            List<String> suspiciousContentKeywords, String normalizedTextHash, String domStructureHash,
            boolean ssrfBlocked, List<String> warnings, int httpStatusCode,
            boolean redirectLoopDetected, boolean contentFetched, String fetchErrorReason
        ) {
            this(pageTitle, redirectCount, finalUrl, hasPasswordFields, passwordFieldCount, formCount,
                hasExternalFormActions, externalFormDestinations, redirectDestinations, suspiciousContentKeywords,
                normalizedTextHash, domStructureHash, ssrfBlocked, warnings, httpStatusCode,
                redirectLoopDetected, contentFetched, fetchErrorReason, "", "");
        }
    }

    public WebContentResult analyzeSafe(String initialUrl) {
        List<String> warnings = new ArrayList<>();
        List<String> redirectDestinations = new ArrayList<>();

        if (initialUrl == null || initialUrl.trim().isEmpty()) {
            warnings.add("URL is empty");
            return emptyResult(0, initialUrl, redirectDestinations, false, warnings, 0, false, "URL is empty");
        }

        String currentUrl = initialUrl.trim();
        if (!currentUrl.contains("://")) {
            currentUrl = "https://" + currentUrl;
        }

        int redirects = 0;
        int lastStatus = 0;
        boolean loopDetected = false;
        Set<String> visitedUrls = new LinkedHashSet<>();
        visitedUrls.add(currentUrl);
        long startTime = System.currentTimeMillis();
        HttpURLConnection conn = null;

        try {
            while (redirects < MAX_REDIRECTS) {
                long elapsed = System.currentTimeMillis() - startTime;
                if (elapsed >= MAX_TOTAL_TIME_MS) {
                    warnings.add("Static content fetch exceeded time budget (" + MAX_TOTAL_TIME_MS + "ms)");
                    return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings,
                        lastStatus, false, "Static fetch time budget exceeded during redirect traversal");
                }

                URI uri = URI.create(currentUrl);
                if (!SsrfGuard.isAllowedHttpUri(uri)) {
                    warnings.add("SSRF blocked: Unsupported protocol scheme: " + uri.getScheme());
                    return emptyResult(redirects, currentUrl, redirectDestinations, true, warnings,
                        lastStatus, false, "Blocked by SSRF protection (unsupported scheme)");
                }

                String host = uri.getHost();
                boolean demoAllowed = demoModeProperties != null && SsrfGuard.isAllowedDemoFixture(
                    uri, demoModeProperties.isEnabled(), demoModeProperties.getAllowedFixtures());
                if (host == null || (SsrfGuard.isRestrictedHostOrIp(host) && !demoAllowed)) {
                    warnings.add("SSRF blocked: Attempted request to private, loopback or restricted host: " + host);
                    return emptyResult(redirects, currentUrl, redirectDestinations, true, warnings,
                        lastStatus, false, "Blocked by SSRF protection (restricted host)");
                }

                int remainingMs = (int) Math.max(1000L, MAX_TOTAL_TIME_MS - elapsed);
                URL targetUrl = uri.toURL();
                conn = (HttpURLConnection) targetUrl.openConnection();
                conn.setConnectTimeout(Math.min(CONNECT_TIMEOUT_MS, remainingMs));
                conn.setReadTimeout(Math.min(READ_TIMEOUT_MS, remainingMs));
                conn.setInstanceFollowRedirects(false);
                conn.setRequestProperty("User-Agent", "PhishGuard-AI-ThreatScanner/1.0");

                lastStatus = conn.getResponseCode();
                if (lastStatus >= 300 && lastStatus < 400) {
                    String redirectLocation = conn.getHeaderField("Location");
                    conn.disconnect();
                    conn = null;
                    if (redirectLocation == null || redirectLocation.isBlank()) {
                        break;
                    }

                    if (!redirectLocation.startsWith("http://") && !redirectLocation.startsWith("https://")) {
                        redirectLocation = uri.resolve(redirectLocation).toString();
                    }

                    URI redirectUri = URI.create(redirectLocation);
                    if (!SsrfGuard.isAllowedHttpUri(redirectUri) || SsrfGuard.isRestrictedHostOrIp(redirectUri.getHost())) {
                        warnings.add("SSRF blocked: Redirect targeted restricted or non-HTTP host: " + redirectUri.getHost());
                        return emptyResult(redirects, currentUrl, redirectDestinations, true, warnings,
                            lastStatus, false, "Redirect destination blocked by SSRF protection");
                    }

                    redirectDestinations.add(redirectLocation);
                    redirects++;

                    if (!visitedUrls.add(redirectLocation)) {
                        loopDetected = true;
                        warnings.add("Redirect loop detected at hop " + redirects + ": " + redirectLocation);
                        return emptyResult(redirects, redirectLocation, redirectDestinations, false, warnings,
                            lastStatus, true, "Redirect loop detected");
                    }

                    currentUrl = redirectLocation;
                } else {
                    break;
                }
            }

            if (redirects >= MAX_REDIRECTS && conn == null) {
                warnings.add("Exceeded maximum redirect depth (" + MAX_REDIRECTS + ")");
                return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings,
                    lastStatus, false, "Exceeded maximum redirect depth (" + MAX_REDIRECTS + ")");
            }

            if (conn == null) {
                return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings,
                    lastStatus, loopDetected, "No HTTP response available after redirects");
            }

            if (lastStatus >= 400) {
                warnings.add("Target returned HTTP status " + lastStatus);
            }

            String contentType = conn.getContentType();
            if (contentType != null && !contentType.contains("text/html") && !contentType.contains("application/xhtml")) {
                warnings.add("Non-HTML response type: " + contentType);
                return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings,
                    lastStatus, false, "Non-HTML content type: " + contentType);
            }

            InputStream stream = lastStatus >= 400 ? conn.getErrorStream() : conn.getInputStream();
            if (stream == null) {
                return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings,
                    lastStatus, false, "Empty response body (HTTP " + lastStatus + ")");
            }

            byte[] buffer = new byte[MAX_RESPONSE_SIZE];
            int totalRead = 0;
            try (InputStream in = stream) {
                int read;
                while (totalRead < MAX_RESPONSE_SIZE && (read = in.read(buffer, totalRead, MAX_RESPONSE_SIZE - totalRead)) != -1) {
                    totalRead += read;
                }
            }

            String html = new String(buffer, 0, totalRead, StandardCharsets.UTF_8);
            return analyzeHtml(html, currentUrl, redirects, redirectDestinations, warnings, lastStatus);

        } catch (SocketTimeoutException e) {
            String msg = "Static website content fetch timed out: " + e.getMessage();
            warnings.add(msg);
            return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings, lastStatus, loopDetected, msg);
        } catch (UnknownHostException e) {
            String msg = "Destination host could not be resolved: " + e.getMessage();
            warnings.add(msg);
            return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings, lastStatus, loopDetected, msg);
        } catch (SSLException e) {
            String msg = "TLS/SSL handshake error during static fetch: " + e.getMessage();
            warnings.add(msg);
            return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings, lastStatus, loopDetected, msg);
        } catch (Exception e) {
            String msg = "Failed to inspect website content: " + e.getMessage();
            warnings.add(msg);
            return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings, lastStatus, loopDetected, msg);
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    public WebContentResult analyzeHtml(String html, String baseUrl, int redirects,
                                        List<String> redirectDestinations, List<String> warnings) {
        return analyzeHtml(html, baseUrl, redirects, redirectDestinations, warnings, 200);
    }

    public WebContentResult analyzeHtml(String html, String baseUrl, int redirects,
                                        List<String> redirectDestinations, List<String> warnings,
                                        int httpStatusCode) {
        List<String> suspiciousWords = new ArrayList<>();
        List<String> externalFormDestinations = new ArrayList<>();

        Document doc = Jsoup.parse(html, baseUrl);
        String title = doc.title();
        Elements forms = doc.select("form");
        int formCount = forms.size();
        Elements passwordInputs = doc.select("input[type=password]");
        int passwordFieldCount = passwordInputs.size();
        boolean hasPasswordFields = passwordFieldCount > 0;

        boolean hasExternalAction = false;
        boolean hasExternalPasswordForm = false;
        String baseHost = null;
        try {
            baseHost = URI.create(baseUrl).getHost();
        } catch (Exception ignored) {}

        for (Element form : forms) {
            String action = form.absUrl("action");
            boolean formHasPwd = !form.select("input[type=password]").isEmpty();
            if (!action.isEmpty()) {
                try {
                    String actionHost = URI.create(action).getHost();
                    if (actionHost != null && baseHost != null && !actionHost.equalsIgnoreCase(baseHost)) {
                        hasExternalAction = true;
                        if (!externalFormDestinations.contains(actionHost)) {
                            externalFormDestinations.add(actionHost);
                        }
                        if (formHasPwd) {
                            hasExternalPasswordForm = true;
                            warnings.add("Form submits credentials to external destination: " + actionHost);
                        }
                    }
                } catch (Exception ignored) {}
            }
        }

        if (hasExternalPasswordForm) {
            warnings.add("CRITICAL: Password input field submits to an external third-party domain");
        } else if (hasPasswordFields) {
            warnings.add("Website contains a password input field");
        }

        String bodyText = doc.body() != null ? doc.body().text().toLowerCase() : "";
        List<String> keywordsToCheck = Arrays.asList(
            "verify your account", "confirm identity", "unusual activity",
            "billing update", "immediate action required", "compromised", "restore access"
        );
        for (String kw : keywordsToCheck) {
            if (bodyText.contains(kw)) {
                suspiciousWords.add(kw);
            }
        }

        // Piracy / ad-heavy content heuristic (not proof of phishing)
        String lowerTitleAndBody = (title + " " + bodyText).toLowerCase();
        List<String> piracyKeywords = Arrays.asList(
            "movies download", "free download", "tamil movies download", "watch online free",
            "hd movies", "mp4moviez", "tamilrockers", "123movies", "filmyzilla", "moviesda"
        );
        for (String pkw : piracyKeywords) {
            if (lowerTitleAndBody.contains(pkw)) {
                warnings.add("Content category: piracy / ad-heavy site (heuristic — not proof of phishing)");
                break;
            }
        }

        // Brand-domain mismatch check via configurable BrandRegistryService (only when login/credential context is present)
        if (baseHost != null) {
            String lowerTitle = title.toLowerCase(Locale.ROOT);
            boolean hasLoginContext = hasPasswordFields || formCount > 0 || !suspiciousWords.isEmpty()
                || lowerTitle.contains("login") || lowerTitle.contains("sign in")
                || lowerTitle.contains("net banking") || lowerTitle.contains("verify") || lowerTitle.contains("kyc");
            if (hasLoginContext) {
                BrandRegistryService registry = getRegistry();
                Optional<BrandRegistryService.BrandMatch> titleMatch = registry.matchBrandInText(title);
                Optional<BrandRegistryService.BrandMatch> bodyMatch = hasPasswordFields
                    ? registry.matchBrandInText(title + " " + bodyText)
                    : titleMatch;
                Optional<BrandRegistryService.BrandMatch> match = titleMatch.isPresent() ? titleMatch : bodyMatch;
                if (match.isPresent() && !registry.isOfficialDomainForBrand(baseHost, match.get().entry())) {
                    warnings.add("Brand mismatch: Page references '" + match.get().entry().brand()
                        + "' on non-official domain '" + baseHost + "'");
                }
            }
        }

        // Check meta-refresh redirect directives in static HTML (fallback when dynamic analysis is not used)
        List<String> updatedRedirects = new ArrayList<>(redirectDestinations != null ? redirectDestinations : List.of());
        for (Element meta : doc.select("meta[http-equiv~=refresh]")) {
            String content = meta.attr("content");
            warnings.add("HTML contains meta-refresh automatic redirect directive");
            int urlIdx = content.toLowerCase().indexOf("url=");
            if (urlIdx >= 0) {
                String metaTarget = content.substring(urlIdx + 4).replaceAll("['\"]", "").trim();
                if (!metaTarget.isEmpty()) {
                    try {
                        String resolved = URI.create(baseUrl).resolve(metaTarget).toString();
                        if (!updatedRedirects.contains(resolved)) {
                            updatedRedirects.add(resolved);
                            redirects++;
                        }
                    } catch (Exception ignored) {}
                }
            }
        }

        String normalizedText = bodyText.replaceAll("\\s+", " ").trim();
        String textHash = sha256(normalizedText);
        String domSkeleton = buildDomSkeleton(doc);
        String domHash = sha256(domSkeleton);

        String truncatedText = normalizedText.length() > 4000 ? normalizedText.substring(0, 4000) : normalizedText;

        return new WebContentResult(
            title,
            redirects,
            baseUrl,
            hasPasswordFields,
            passwordFieldCount,
            formCount,
            hasExternalAction,
            externalFormDestinations,
            updatedRedirects,
            suspiciousWords,
            textHash,
            domHash,
            false,
            warnings,
            httpStatusCode,
            false,
            true,
            null,
            truncatedText,
            domSkeleton
        );
    }

    private WebContentResult emptyResult(int redirects, String url, List<String> redirectDestinations,
                                         boolean ssrfBlocked, List<String> warnings,
                                         int httpStatusCode, boolean redirectLoopDetected, String fetchErrorReason) {
        return new WebContentResult("", redirects, url, false, 0, 0, false,
            List.of(), redirectDestinations, List.of(), "", "", ssrfBlocked, warnings,
            httpStatusCode, redirectLoopDetected, false, fetchErrorReason);
    }

    private String buildDomSkeleton(Document doc) {
        StringBuilder sb = new StringBuilder();
        for (Element el : doc.select("body *")) {
            sb.append(el.tagName());
            if ("input".equalsIgnoreCase(el.tagName())) {
                sb.append("[").append(el.attr("type").toLowerCase()).append("]");
            }
            sb.append(">");
            if (sb.length() > 4000) break;
        }
        return sb.toString();
    }

    private String sha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (Exception e) {
            return "";
        }
    }
}
