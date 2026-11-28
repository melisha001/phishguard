package com.phishguard.analyzer;

import com.phishguard.util.SsrfGuard;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;
import org.springframework.stereotype.Component;

@Component
public class SafeWebContentAnalyzer {

    private static final int MAX_RESPONSE_SIZE = 1024 * 1024; // 1 MB limit
    private static final int TIMEOUT_MS = 5000;
    private static final int MAX_REDIRECTS = 5;

    private static final Map<String, String> BRAND_DOMAINS = Map.of(
        "paypal", "paypal.com",
        "microsoft", "microsoft.com",
        "google", "google.com",
        "apple", "apple.com",
        "amazon", "amazon.com"
    );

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
        List<String> warnings
    ) {}

    public WebContentResult analyzeSafe(String initialUrl) {
        List<String> warnings = new ArrayList<>();
        List<String> redirectDestinations = new ArrayList<>();

        if (initialUrl == null || initialUrl.trim().isEmpty()) {
            warnings.add("URL is empty");
            return emptyResult(0, initialUrl, redirectDestinations, false, warnings);
        }

        String currentUrl = initialUrl.trim();
        if (!currentUrl.contains("://")) {
            currentUrl = "https://" + currentUrl;
        }

        int redirects = 0;
        HttpURLConnection conn = null;

        try {
            while (redirects < MAX_REDIRECTS) {
                URI uri = URI.create(currentUrl);
                if (!SsrfGuard.isAllowedHttpUri(uri)) {
                    warnings.add("SSRF blocked: Unsupported protocol scheme: " + uri.getScheme());
                    return emptyResult(redirects, currentUrl, redirectDestinations, true, warnings);
                }

                String host = uri.getHost();
                if (host == null || SsrfGuard.isRestrictedHostOrIp(host)) {
                    warnings.add("SSRF blocked: Attempted request to private, loopback or restricted host: " + host);
                    return emptyResult(redirects, currentUrl, redirectDestinations, true, warnings);
                }

                URL targetUrl = uri.toURL();
                conn = (HttpURLConnection) targetUrl.openConnection();
                conn.setConnectTimeout(TIMEOUT_MS);
                conn.setReadTimeout(TIMEOUT_MS);
                conn.setInstanceFollowRedirects(false);
                conn.setRequestProperty("User-Agent", "PhishGuard-AI-ThreatScanner/1.0");

                int status = conn.getResponseCode();
                if (status >= 300 && status < 400) {
                    String redirectLocation = conn.getHeaderField("Location");
                    if (redirectLocation == null) break;

                    if (!redirectLocation.startsWith("http://") && !redirectLocation.startsWith("https://")) {
                        redirectLocation = uri.resolve(redirectLocation).toString();
                    }
                    redirectDestinations.add(redirectLocation);
                    currentUrl = redirectLocation;
                    redirects++;
                    conn.disconnect();
                } else {
                    break;
                }
            }

            if (redirects >= MAX_REDIRECTS) {
                warnings.add("Exceeded maximum redirect depth (" + MAX_REDIRECTS + ")");
            }

            String contentType = conn != null ? conn.getContentType() : null;
            if (contentType != null && !contentType.contains("text/html") && !contentType.contains("application/xhtml")) {
                warnings.add("Non-HTML response type: " + contentType);
                return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings);
            }

            byte[] buffer = new byte[MAX_RESPONSE_SIZE];
            int totalRead = 0;
            try (InputStream in = conn.getInputStream()) {
                int read;
                while (totalRead < MAX_RESPONSE_SIZE && (read = in.read(buffer, totalRead, MAX_RESPONSE_SIZE - totalRead)) != -1) {
                    totalRead += read;
                }
            }

            String html = new String(buffer, 0, totalRead, StandardCharsets.UTF_8);
            return analyzeHtml(html, currentUrl, redirects, redirectDestinations, warnings);

        } catch (Exception e) {
            warnings.add("Failed to inspect website content: " + e.getMessage());
            return emptyResult(redirects, currentUrl, redirectDestinations, false, warnings);
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    public WebContentResult analyzeHtml(String html, String baseUrl, int redirects,
                                        List<String> redirectDestinations, List<String> warnings) {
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
        String baseHost = null;
        try {
            baseHost = URI.create(baseUrl).getHost();
        } catch (Exception ignored) {}

        for (Element form : forms) {
            String action = form.absUrl("action");
            if (!action.isEmpty()) {
                try {
                    String actionHost = URI.create(action).getHost();
                    if (actionHost != null && baseHost != null && !actionHost.equalsIgnoreCase(baseHost)) {
                        hasExternalAction = true;
                        if (!externalFormDestinations.contains(actionHost)) {
                            externalFormDestinations.add(actionHost);
                        }
                        warnings.add("Form submits credentials to external destination: " + actionHost);
                    }
                } catch (Exception ignored) {}
            }
        }

        if (hasPasswordFields && hasExternalAction) {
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

        // Brand-domain mismatch check
        if (baseHost != null) {
            String lowerTitleAndText = (title + " " + bodyText).toLowerCase();
            String lowerHost = baseHost.toLowerCase();
            for (Map.Entry<String, String> entry : BRAND_DOMAINS.entrySet()) {
                String brand = entry.getKey();
                String officialDomain = entry.getValue();
                if ((title.toLowerCase().contains(brand) || (hasPasswordFields && lowerTitleAndText.contains(brand)))
                        && !lowerHost.equals(officialDomain) && !lowerHost.endsWith("." + officialDomain)) {
                    warnings.add("Brand mismatch: Page references '" + brand + "' on non-official domain '" + baseHost + "'");
                    break;
                }
            }
        }

        String normalizedText = bodyText.replaceAll("\\s+", " ").trim();
        String textHash = sha256(normalizedText);
        String domSkeleton = buildDomSkeleton(doc);
        String domHash = sha256(domSkeleton);

        return new WebContentResult(
            title,
            redirects,
            baseUrl,
            hasPasswordFields,
            passwordFieldCount,
            formCount,
            hasExternalAction,
            externalFormDestinations,
            redirectDestinations,
            suspiciousWords,
            textHash,
            domHash,
            false,
            warnings
        );
    }

    private WebContentResult emptyResult(int redirects, String url, List<String> redirectDestinations,
                                         boolean ssrfBlocked, List<String> warnings) {
        return new WebContentResult("", redirects, url, false, 0, 0, false,
            List.of(), redirectDestinations, List.of(), "", "", ssrfBlocked, warnings);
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
