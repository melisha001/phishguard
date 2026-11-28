package com.phishguard.analyzer;

import com.microsoft.playwright.*;
import com.microsoft.playwright.options.LoadState;
import com.microsoft.playwright.options.WaitUntilState;
import com.phishguard.util.SsrfGuard;
import java.net.URI;
import java.util.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Isolated Playwright Java analyzer for observing dynamic JS-rendered website behaviour.
 * Never captures screenshots, never submits forms/credentials, never downloads files,
 * and enforces SSRF protection on all network requests and redirects.
 */
@Component
public class PlaywrightBehaviorAnalyzer {

    private static final Logger logger = LoggerFactory.getLogger(PlaywrightBehaviorAnalyzer.class);

    public enum DynamicStatus {
        COMPLETED,
        INCOMPLETE,
        UNAVAILABLE
    }

    public record DynamicBehaviorResult(
        DynamicStatus status,
        String statusReason,
        String finalUrl,
        String dynamicTitle,
        int dynamicFormCount,
        int dynamicPasswordFieldCount,
        List<String> dynamicExternalFormDestinations,
        List<String> observedExternalRequestDomains,
        boolean clientSideRedirectDetected,
        int domNodeCount,
        List<String> warnings
    ) {}

    @Value("${app.dynamic-analysis.enabled:true}")
    private boolean enabled = true;

    @Value("${app.dynamic-analysis.timeout-ms:10000}")
    private int timeoutMs = 10000;

    @Value("${app.dynamic-analysis.max-external-requests:50}")
    private int maxExternalRequests = 50;

    @Value("${app.dynamic-analysis.block-private-ips:true}")
    private boolean blockPrivateIps = true;

    public DynamicBehaviorResult analyzeDynamic(String rawUrl) {
        List<String> warnings = new ArrayList<>();
        if (!enabled) {
            return unavailable("Dynamic browser analysis is disabled by configuration.", rawUrl, warnings);
        }

        if (rawUrl == null || rawUrl.isBlank()) {
            return unavailable("No URL provided for dynamic analysis.", rawUrl, warnings);
        }

        String targetUrl = rawUrl.trim();
        if (!targetUrl.contains("://")) {
            targetUrl = "https://" + targetUrl;
        }

        URI initialUri;
        try {
            initialUri = URI.create(targetUrl);
        } catch (Exception e) {
            return unavailable("Malformed URL cannot be opened in isolated browser.", targetUrl, warnings);
        }

        if (!SsrfGuard.isAllowedHttpUri(initialUri) || (blockPrivateIps && SsrfGuard.isRestrictedHostOrIp(initialUri.getHost()))) {
            warnings.add("SSRF blocked: Dynamic browser refused navigation to restricted or non-HTTP target.");
            return new DynamicBehaviorResult(
                DynamicStatus.UNAVAILABLE,
                "Blocked by SSRF protection before browser launch.",
                targetUrl, "", 0, 0, List.of(), List.of(), false, 0, warnings
            );
        }

        String initialHost = initialUri.getHost() != null ? initialUri.getHost().toLowerCase() : "";
        Set<String> externalDomains = new LinkedHashSet<>();

        try (Playwright playwright = Playwright.create()) {
            BrowserType.LaunchOptions launchOptions = new BrowserType.LaunchOptions()
                .setHeadless(true)
                .setArgs(List.of(
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-extensions",
                    "--disable-gpu"
                ));

            try (Browser browser = playwright.chromium().launch(launchOptions)) {
                Browser.NewContextOptions contextOptions = new Browser.NewContextOptions()
                    .setAcceptDownloads(false)
                    .setJavaScriptEnabled(true)
                    .setUserAgent("PhishGuard-AI-IsolatedSandbox/1.0");

                try (BrowserContext context = browser.newContext(contextOptions)) {
                    context.setDefaultTimeout(timeoutMs);

                    context.route("**/*", route -> {
                        String reqUrl = route.request().url();
                        try {
                            URI reqUri = URI.create(reqUrl);
                            if (!SsrfGuard.isAllowedHttpUri(reqUri)) {
                                route.abort();
                                return;
                            }
                            String reqHost = reqUri.getHost();
                            if (blockPrivateIps && SsrfGuard.isRestrictedHostOrIp(reqHost)) {
                                warnings.add("Dynamic sandbox blocked internal network request to: " + reqHost);
                                route.abort();
                                return;
                            }
                            if (reqHost != null && !reqHost.equalsIgnoreCase(initialHost)) {
                                if (externalDomains.size() < maxExternalRequests) {
                                    externalDomains.add(reqHost.toLowerCase());
                                }
                            }
                            route.resume();
                        } catch (Exception ex) {
                            route.abort();
                        }
                    });

                    Page page = context.newPage();
                    page.onDownload(Download::cancel);

                    page.navigate(targetUrl, new Page.NavigateOptions()
                        .setTimeout(timeoutMs)
                        .setWaitUntil(WaitUntilState.DOMCONTENTLOADED));

                    try {
                        page.waitForLoadState(LoadState.NETWORKIDLE, new Page.WaitForLoadStateOptions().setTimeout(3500));
                    } catch (PlaywrightException ignored) {
                        // Proceed with DOM inspection even if background polling keeps network busy
                    }

                    String finalUrl = page.url();
                    URI finalUri = URI.create(finalUrl);
                    String finalHost = finalUri.getHost() != null ? finalUri.getHost().toLowerCase() : "";
                    boolean redirected = !finalHost.isEmpty() && !finalHost.equals(initialHost);
                    if (redirected) {
                        warnings.add("Dynamic JS/browser navigation redirected to external host: " + finalHost);
                    }

                    String dynamicTitle = page.title();
                    int domNodes = ((Number) page.evaluate("() => document.querySelectorAll('*').length")).intValue();
                    int formCount = ((Number) page.evaluate("() => document.querySelectorAll('form').length")).intValue();
                    int passwordCount = ((Number) page.evaluate("() => document.querySelectorAll('input[type=\"password\"]').length")).intValue();

                    @SuppressWarnings("unchecked")
                    List<String> rawActions = (List<String>) page.evaluate(
                        "() => Array.from(document.querySelectorAll('form')).map(f => f.action || '').filter(a => a.length > 0)"
                    );

                    List<String> extFormDestinations = new ArrayList<>();
                    for (String action : rawActions) {
                        try {
                            String actionHost = URI.create(action).getHost();
                            if (actionHost != null && !finalHost.isEmpty() && !actionHost.equalsIgnoreCase(finalHost)) {
                                if (!extFormDestinations.contains(actionHost)) {
                                    extFormDestinations.add(actionHost);
                                }
                                warnings.add("Dynamic JS-rendered form submits to external host: " + actionHost);
                            }
                        } catch (Exception ignored) {}
                    }

                    if (passwordCount > 0) {
                        warnings.add("Dynamic DOM contains " + passwordCount + " password field(s) after JavaScript execution");
                    }

                    return new DynamicBehaviorResult(
                        DynamicStatus.COMPLETED,
                        "Dynamic browser observation completed in isolated sandbox.",
                        finalUrl,
                        dynamicTitle,
                        formCount,
                        passwordCount,
                        extFormDestinations,
                        new ArrayList<>(externalDomains),
                        redirected,
                        domNodes,
                        warnings
                    );
                }
            }
        } catch (PlaywrightException e) {
            logger.warn("Playwright dynamic analysis unavailable for {}: {}", targetUrl, e.getMessage());
            warnings.add("Dynamic browser analysis could not complete: " + e.getMessage());
            return new DynamicBehaviorResult(
                DynamicStatus.INCOMPLETE,
                "Dynamic browser sandbox unavailable or timed out: " + e.getMessage(),
                targetUrl, "", 0, 0, List.of(), new ArrayList<>(externalDomains), false, 0, warnings
            );
        } catch (Exception e) {
            logger.warn("Unexpected dynamic analysis failure: {}", e.getMessage());
            return unavailable("Dynamic browser sandbox unavailable: " + e.getMessage(), targetUrl, warnings);
        }
    }

    private DynamicBehaviorResult unavailable(String reason, String url, List<String> warnings) {
        return new DynamicBehaviorResult(
            DynamicStatus.UNAVAILABLE,
            reason,
            url, "", 0, 0, List.of(), List.of(), false, 0, warnings
        );
    }
}
