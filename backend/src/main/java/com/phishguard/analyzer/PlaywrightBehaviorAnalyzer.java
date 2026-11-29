package com.phishguard.analyzer;

import com.microsoft.playwright.*;
import com.microsoft.playwright.options.ViewportSize;
import com.microsoft.playwright.options.WaitUntilState;
import com.phishguard.util.SsrfGuard;
import jakarta.annotation.PostConstruct;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Isolated Playwright Java analyzer for observing dynamic JS-rendered website behaviour.
 * Runs dual-context (Desktop + Mobile) with trusted mouse.click / touchscreen.tap gestures,
 * collects DynamicEvidence events, captures a final screenshot, never submits credentials,
 * cancels downloads, and enforces SSRF protection on all requests, redirects, and popups.
 */
@Component
public class PlaywrightBehaviorAnalyzer {

    private static final Logger logger = LoggerFactory.getLogger(PlaywrightBehaviorAnalyzer.class);

    private static final String DESKTOP_UA =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    private static final String MOBILE_UA =
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1";

    private static final String INIT_SCRIPT = """
        (() => {
          try {
            Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
            Object.defineProperty(navigator, 'languages', { get: () => ['en-IN', 'en-US', 'en'] });
            Object.defineProperty(navigator, 'plugins', {
              get: () => [
                { name: 'Chrome PDF Plugin', filename: 'internal-pdf-viewer' },
                { name: 'Chrome PDF Viewer', filename: 'mhjfbmdgcfjbbpaeojofohoefgiehjai' },
                { name: 'Native Client', filename: 'internal-nacl-plugin' }
              ]
            });
            window.chrome = window.chrome || { runtime: {}, loadTimes: () => ({}), csi: () => ({}) };
            if (navigator.permissions && navigator.permissions.query) {
              const origQuery = navigator.permissions.query.bind(navigator.permissions);
              navigator.permissions.query = (params) => (
                params && params.name === 'notifications'
                  ? Promise.resolve({ state: Notification.permission })
                  : origQuery(params)
              );
            }
          } catch (e) {}
          window.__pgEvents = [];
          window.__pgGlobalListeners = [];
          window.__pgTrigger = 'LOAD';
          window.__pgGestureIdx = 0;
          const isExternalProto = (u) => {
            if (!u) return false;
            const s = String(u).trim().toLowerCase();
            return /^[a-z][a-z0-9+.-]*:/.test(s) && !s.startsWith('http://') && !s.startsWith('https://') && !s.startsWith('about:') && !s.startsWith('blob:');
          };
          const pushEv = (type, toUrl, details) => {
            try {
              const stack = (new Error().stack || '').split('\\n').slice(1, 5).join(' | ');
              window.__pgEvents.push({
                ts: Date.now(),
                type,
                trigger: window.__pgTrigger || 'LOAD',
                gestureIdx: window.__pgGestureIdx || 0,
                fromUrl: String(window.location.href || ''),
                toUrl: String(toUrl || ''),
                stack,
                details: String(details || '')
              });
            } catch (e) {}
          };

          try {
            document.addEventListener('click', (e) => {
              try {
                const a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
                if (a) {
                  const href = a.getAttribute('href') || '';
                  if (isExternalProto(href)) {
                    pushEv('OUTBOUND_LINK_CLICK', href, 'Declared anchor external link: ' + href);
                  }
                }
              } catch (err) {}
            }, true);
          } catch (e) {}

          try {
            const origAddListener = EventTarget.prototype.addEventListener;
            EventTarget.prototype.addEventListener = function(type, listener, options) {
              try {
                const evName = String(type || '').toLowerCase();
                if (['click', 'mousedown', 'pointerdown', 'touchstart'].includes(evName)) {
                  const isGlobal = this === document || this === window || this === document.body || this === document.documentElement;
                  if (isGlobal && listener) {
                    const targetName = this === window ? 'window' : (this === document ? 'document' : (this.tagName || 'element'));
                    const src = String(listener).replace(/\\s+/g, ' ').slice(0, 180);
                    if (window.__pgGlobalListeners.length < 30) {
                      window.__pgGlobalListeners.push({ target: targetName, eventType: evName, source: src });
                    }
                  }
                }
              } catch (e) {}
              return origAddListener.apply(this, arguments);
            };
          } catch (e) {}

          const origOpen = window.open;
          window.open = function(url, target, features) {
            const evType = isExternalProto(url) ? 'EXTERNAL_PROTOCOL_HANDLER_TRIGGER' : 'JS_NAVIGATION';
            pushEv(evType, url, 'window.open(' + (target || '') + ')');
            try { return origOpen.apply(this, arguments); } catch (e) { return null; }
          };

          try {
            const locProto = Location.prototype;
            const origAssign = locProto.assign;
            locProto.assign = function(url) {
              pushEv(isExternalProto(url) ? 'EXTERNAL_PROTOCOL_HANDLER_TRIGGER' : 'JS_NAVIGATION', url, 'location.assign');
              return origAssign.apply(this, arguments);
            };
            const origReplace = locProto.replace;
            locProto.replace = function(url) {
              pushEv(isExternalProto(url) ? 'EXTERNAL_PROTOCOL_HANDLER_TRIGGER' : 'JS_NAVIGATION', url, 'location.replace');
              return origReplace.apply(this, arguments);
            };
          } catch (e) {}

          try {
            const origPush = history.pushState;
            history.pushState = function(state, title, url) {
              if (url) pushEv('SPA_NAVIGATION', url, 'history.pushState');
              return origPush.apply(this, arguments);
            };
            const origHistReplace = history.replaceState;
            history.replaceState = function(state, title, url) {
              if (url) pushEv('SPA_NAVIGATION', url, 'history.replaceState');
              return origHistReplace.apply(this, arguments);
            };
          } catch (e) {}

          const loadStart = Date.now();
          const observeDom = () => {
            try {
              const root = document.documentElement || document.body;
              if (!root) return;
              const obs = new MutationObserver((mutations) => {
                for (const m of mutations) {
                  for (const node of m.addedNodes) {
                    if (!(node instanceof Element)) continue;
                    const tag = node.tagName ? node.tagName.toLowerCase() : '';
                    const elapsed = Date.now() - loadStart;
                    if (tag === 'input' && (node.getAttribute('type') || '').toLowerCase() === 'password') {
                      pushEv('FORM_INJECTED', window.location.href, 'Password input injected ' + elapsed + 'ms after load');
                    } else if (node.querySelector && node.querySelector('input[type="password"]')) {
                      pushEv('FORM_INJECTED', window.location.href, 'Password field subtree injected ' + elapsed + 'ms after load');
                    }
                    if (tag === 'iframe' || (node.querySelector && node.querySelector('iframe'))) {
                      pushEv('IFRAME', window.location.href, 'Iframe injected ' + elapsed + 'ms after load');
                    }
                  }
                }
              });
              obs.observe(root, { childList: true, subtree: true });
            } catch (e) {}
          };
          if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', observeDom);
          } else {
            observeDom();
          }
        })();
        """;

    public enum DynamicStatus {
        COMPLETED,
        INCOMPLETE,
        UNAVAILABLE
    }

    public record DynamicEvidence(
        long timestampMs,
        String type,
        String trigger,
        int gestureIndex,
        String contextType,
        String fromUrl,
        String toUrl,
        Integer statusCode,
        String scriptUrl,
        String details
    ) {}

    public record DynamicBehaviorResult(
        DynamicStatus status,
        String statusReason,
        String finalUrl,
        String finalDomain,
        String dynamicTitle,
        int dynamicFormCount,
        int dynamicPasswordFieldCount,
        List<String> dynamicExternalFormDestinations,
        List<String> observedExternalRequestDomains,
        boolean clientSideRedirectDetected,
        int domNodeCount,
        List<String> warnings,
        int redirectCount,
        int crossDomainRedirectCount,
        List<String> redirectChain,
        boolean redirectLoopDetected,
        int popupCount,
        int hiddenIframeCount,
        int thirdPartyDomainCount,
        boolean jsInjectedFormDetected,
        boolean clickHijackOverlayDetected,
        int downloadAttemptCount,
        String screenshotPath,
        List<DynamicEvidence> evidenceEvents
    ) {}

    @Value("${app.dynamic-analysis.enabled:true}")
    private boolean enabled = true;

    @Value("${app.dynamic-analysis.timeout-ms:15000}")
    private int timeoutMs = 15000;

    @Value("${app.dynamic-analysis.global-budget-ms:40000}")
    private long globalBudgetMs = 40000L;

    @Value("${app.dynamic-analysis.max-redirects:8}")
    private int maxRedirects = 8;

    @Value("${app.dynamic-analysis.max-external-requests:50}")
    private int maxExternalRequests = 50;

    @Value("${app.dynamic-analysis.block-private-ips:true}")
    private boolean blockPrivateIps = true;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.phishguard.config.DemoModeProperties demoModeProperties;

    @Value("${app.dynamic-analysis.screenshots-dir:data/screenshots}")
    private String screenshotsDir = "data/screenshots";

    private final Semaphore scanConcurrencyLimiter = new Semaphore(2);

    @PostConstruct
    public void verifyChromiumAtStartup() {
        if (!enabled) {
            logger.info("Playwright dynamic browser analysis is disabled by configuration.");
            return;
        }
        try (Playwright pw = Playwright.create()) {
            try (Browser browser = pw.chromium().launch(new BrowserType.LaunchOptions()
                    .setHeadless(true)
                    .setArgs(List.of("--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu")))) {
                logger.info("Playwright Chromium verified and ready (version: {}).", browser.version());
            }
        } catch (Exception e) {
            logger.warn("Playwright Chromium startup check failed (dynamic scans will report UNAVAILABLE): {}", e.getMessage());
        }
    }

    public DynamicBehaviorResult analyzeDynamic(String rawUrl) {
        return analyzeDynamicInternal(rawUrl, true, null, false, null, true);
    }

    public DynamicBehaviorResult analyzeDynamic(String rawUrl, boolean captureScreenshot) {
        return analyzeDynamicInternal(rawUrl, true, null, false, null, captureScreenshot);
    }

    public DynamicBehaviorResult analyzeDynamicDiagnostic(String rawUrl, boolean headless, String channel, List<String> diagnosticLogs) {
        return analyzeDynamicInternal(rawUrl, headless, channel, true, diagnosticLogs, true);
    }

    private DynamicBehaviorResult analyzeDynamicInternal(
        String rawUrl,
        boolean headless,
        String channel,
        boolean extendedDiagnostic,
        List<String> diagnosticLogs,
        boolean captureScreenshot
    ) {
        List<String> warnings = Collections.synchronizedList(new ArrayList<>());
        if (!enabled) {
            return unavailable("Dynamic browser analysis is disabled by configuration.", rawUrl, warnings);
        }
        if (rawUrl == null || rawUrl.isBlank()) {
            return unavailable("No URL provided for dynamic analysis.", rawUrl, warnings);
        }

        boolean acquired = false;
        try {
            acquired = scanConcurrencyLimiter.tryAcquire(5, TimeUnit.SECONDS);
            if (!acquired) {
                return unavailable("Dynamic sandbox busy (concurrency limit reached); try again shortly.", rawUrl, warnings);
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return unavailable("Dynamic analysis interrupted while waiting for sandbox slot.", rawUrl, warnings);
        }

        try {
            return runBrowserAnalysis(rawUrl, headless, channel, extendedDiagnostic, diagnosticLogs, warnings, captureScreenshot);
        } finally {
            if (acquired) {
                scanConcurrencyLimiter.release();
            }
        }
    }

    private DynamicBehaviorResult runBrowserAnalysis(
        String rawUrl,
        boolean headless,
        String channel,
        boolean extendedDiagnostic,
        List<String> diagnosticLogs,
        List<String> warnings,
        boolean captureScreenshot
    ) {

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

        boolean initialDemoAllowed = demoModeProperties != null && SsrfGuard.isAllowedDemoFixture(
            initialUri, demoModeProperties.isEnabled(), demoModeProperties.getAllowedFixtures());
        if (!SsrfGuard.isAllowedHttpUri(initialUri) || (blockPrivateIps && SsrfGuard.isRestrictedHostOrIp(initialUri.getHost())
                && !initialDemoAllowed)) {
            warnings.add("SSRF blocked: Dynamic browser refused navigation to restricted or non-HTTP target.");
            return unavailable("Blocked by SSRF protection before browser launch.", targetUrl, warnings);
        }

        long scanStart = System.currentTimeMillis();
        String initialHost = extractHost(targetUrl);
        String initialDomain = extractRegistrableDomain(initialHost);

        List<DynamicEvidence> allEvidence = new CopyOnWriteArrayList<>();
        Set<String> externalDomains = Collections.synchronizedSet(new LinkedHashSet<>());
        List<String> combinedRedirectChain = Collections.synchronizedList(new ArrayList<>());
        combinedRedirectChain.add(targetUrl);

        AtomicBoolean loopDetected = new AtomicBoolean(false);
        AtomicBoolean ssrfBlocked = new AtomicBoolean(false);
        AtomicInteger popupCounter = new AtomicInteger(0);
        AtomicInteger downloadCounter = new AtomicInteger(0);

        ContextSummary desktopSummary = null;
        ContextSummary mobileSummary = null;
        String screenshotPath = null;

        try (Playwright playwright = Playwright.create()) {
            BrowserType.LaunchOptions launchOptions = new BrowserType.LaunchOptions()
                .setHeadless(headless)
                .setArgs(List.of(
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-extensions",
                    "--disable-gpu",
                    "--disable-blink-features=AutomationControlled"
                ));
            if (channel != null && !channel.isBlank()) {
                launchOptions.setChannel(channel);
            }

            long effectiveBudget = extendedDiagnostic ? Math.max(globalBudgetMs, 45000L) : globalBudgetMs;

            try (Browser browser = playwright.chromium().launch(launchOptions)) {
                desktopSummary = runContextScan(
                    browser, targetUrl, initialHost, initialDomain, false,
                    scanStart, effectiveBudget, extendedDiagnostic, diagnosticLogs,
                    allEvidence, externalDomains, combinedRedirectChain,
                    loopDetected, ssrfBlocked, popupCounter, downloadCounter, warnings, captureScreenshot
                );
                if (desktopSummary != null && desktopSummary.screenshotPath() != null) {
                    screenshotPath = desktopSummary.screenshotPath();
                }

                long elapsed = System.currentTimeMillis() - scanStart;
                if (elapsed < effectiveBudget - 4000L && !ssrfBlocked.get()) {
                    mobileSummary = runContextScan(
                        browser, targetUrl, initialHost, initialDomain, true,
                        scanStart, effectiveBudget, extendedDiagnostic, diagnosticLogs,
                        allEvidence, externalDomains, combinedRedirectChain,
                        loopDetected, ssrfBlocked, popupCounter, downloadCounter, warnings, captureScreenshot && screenshotPath == null
                    );
                    if (screenshotPath == null && mobileSummary != null && mobileSummary.screenshotPath() != null) {
                        screenshotPath = mobileSummary.screenshotPath();
                    }
                }
            }
        } catch (PlaywrightException e) {
            String reason = classifyPlaywrightFailure(e.getMessage(), loopDetected.get(), ssrfBlocked.get());
            logger.warn("Playwright dynamic analysis failed for {}: {}", targetUrl, reason);
            warnings.add("Dynamic browser analysis could not complete: " + reason);
            return buildIncompleteResult(targetUrl, reason, externalDomains, combinedRedirectChain,
                loopDetected.get(), popupCounter.get(), downloadCounter.get(), screenshotPath, allEvidence, warnings);
        } catch (Exception e) {
            logger.warn("Unexpected dynamic analysis failure for {}: {}", targetUrl, e.getMessage());
            return unavailable("Dynamic browser sandbox unavailable: " + e.getMessage(), targetUrl, warnings);
        }

        ContextSummary primary = (desktopSummary != null && desktopSummary.pageLoaded())
            ? desktopSummary
            : (mobileSummary != null ? mobileSummary : desktopSummary);

        if (primary == null) {
            return unavailable("Dynamic browser contexts failed to initialize.", targetUrl, warnings);
        }

        String finalUrl = primary.finalUrl() != null && !primary.finalUrl().isBlank() ? primary.finalUrl() : targetUrl;
        String finalHost = extractHost(finalUrl);
        String finalDomain = extractRegistrableDomain(finalHost);

        int formCount = Math.max(desktopSummary != null ? desktopSummary.formCount() : 0,
                                 mobileSummary != null ? mobileSummary.formCount() : 0);
        int passwordCount = Math.max(desktopSummary != null ? desktopSummary.passwordCount() : 0,
                                     mobileSummary != null ? mobileSummary.passwordCount() : 0);
        int hiddenIframes = Math.max(desktopSummary != null ? desktopSummary.hiddenIframeCount() : 0,
                                     mobileSummary != null ? mobileSummary.hiddenIframeCount() : 0);
        int domNodes = Math.max(desktopSummary != null ? desktopSummary.domNodeCount() : 0,
                                mobileSummary != null ? mobileSummary.domNodeCount() : 0);

        Set<String> extForms = new LinkedHashSet<>();
        if (desktopSummary != null) extForms.addAll(desktopSummary.externalFormDestinations());
        if (mobileSummary != null) extForms.addAll(mobileSummary.externalFormDestinations());

        List<DynamicEvidence> dedupedEvidence = dedupeEvidence(allEvidence);
        boolean jsInjectedForm = dedupedEvidence.stream().anyMatch(e -> "FORM_INJECTED".equals(e.type()));
        boolean overlayHijack = dedupedEvidence.stream().anyMatch(e -> "CLICK_HIJACK_OVERLAY".equals(e.type()));

        int redirectEventsCount = (int) dedupedEvidence.stream()
            .filter(e -> "HTTP_3XX".equals(e.type()) || "META_REFRESH".equals(e.type())
                || "JS_NAVIGATION".equals(e.type()) || "UNEXPECTED_REDIRECT".equals(e.type())
                || "UNEXPECTED_POPUP".equals(e.type()) || "POPUP".equals(e.type()))
            .count();
        int chainRedirects = Math.max(0, combinedRedirectChain.size() - 1);
        int totalRedirects = Math.max(chainRedirects, redirectEventsCount);
        int crossDomainRedirects = countCrossDomainTransitions(initialDomain, combinedRedirectChain, dedupedEvidence);
        boolean clientRedirect = totalRedirects > 0 || (!finalDomain.isEmpty() && !finalDomain.equals(initialDomain));

        boolean anyNavFailure = (desktopSummary != null && !desktopSummary.pageLoaded())
            && (mobileSummary == null || !mobileSummary.pageLoaded());

        DynamicStatus status;
        String statusReason;
        if (ssrfBlocked.get()) {
            status = DynamicStatus.INCOMPLETE;
            statusReason = "Navigation or redirect blocked by SSRF protection.";
        } else if (anyNavFailure) {
            status = DynamicStatus.INCOMPLETE;
            statusReason = primary.failureReason() != null ? primary.failureReason() : "Target page could not be loaded in browser.";
        } else if (loopDetected.get()) {
            status = DynamicStatus.INCOMPLETE;
            statusReason = "Redirect loop detected during dynamic browser navigation.";
        } else {
            status = DynamicStatus.COMPLETED;
            statusReason = "Dual-context (Desktop + Mobile) dynamic observation completed in isolated sandbox.";
        }

        return new DynamicBehaviorResult(
            status,
            statusReason,
            finalUrl,
            finalDomain,
            primary.title(),
            formCount,
            passwordCount,
            new ArrayList<>(extForms),
            new ArrayList<>(externalDomains),
            clientRedirect,
            domNodes,
            new ArrayList<>(new LinkedHashSet<>(warnings)),
            totalRedirects,
            crossDomainRedirects,
            new ArrayList<>(combinedRedirectChain),
            loopDetected.get(),
            popupCounter.get(),
            hiddenIframes,
            externalDomains.size(),
            jsInjectedForm,
            overlayHijack,
            downloadCounter.get(),
            screenshotPath,
            dedupedEvidence
        );
    }

    private ContextSummary runContextScan(
        Browser browser,
        String targetUrl,
        String initialHost,
        String initialDomain,
        boolean mobile,
        long scanStart,
        long effectiveBudget,
        boolean extendedDiagnostic,
        List<String> diagnosticLogs,
        List<DynamicEvidence> allEvidence,
        Set<String> externalDomains,
        List<String> combinedRedirectChain,
        AtomicBoolean loopDetected,
        AtomicBoolean ssrfBlocked,
        AtomicInteger popupCounter,
        AtomicInteger downloadCounter,
        List<String> warnings,
        boolean captureScreenshot
    ) {
        String ctxLabel = mobile ? "MOBILE" : "DESKTOP";
        Browser.NewContextOptions ctxOpts = new Browser.NewContextOptions()
            .setAcceptDownloads(false)
            .setJavaScriptEnabled(true)
            .setLocale("en-IN")
            .setTimezoneId("Asia/Kolkata")
            .setUserAgent(mobile ? MOBILE_UA : DESKTOP_UA)
            .setViewportSize(mobile ? new ViewportSize(390, 844) : new ViewportSize(1280, 720));

        if (mobile) {
            ctxOpts.setIsMobile(true).setHasTouch(true);
        }

        final String[] currentTrigger = {"LOAD"};
        final AtomicInteger currentGestureIdx = new AtomicInteger(0);
        final AtomicBoolean gestureActivityDetected = new AtomicBoolean(false);
        final String[] expectedClickDomain = {""};
        final String[] lastClickedTag = {""};
        final String[] lastClickedHref = {""};
        final boolean[] lastClickedIsAnchor = {false};
        final List<String> contextChain = Collections.synchronizedList(new ArrayList<>());
        contextChain.add(targetUrl);
        String failureReason = null;
        boolean pageLoaded = false;
        String screenshotPath = null;

        try (BrowserContext context = browser.newContext(ctxOpts)) {
            context.setDefaultTimeout(timeoutMs);
            context.addInitScript(INIT_SCRIPT);

            Page page = context.newPage();

            context.route("**/*", route -> {
                Request req = route.request();
                String reqUrl = req.url();
                try {
                    URI reqUri = URI.create(reqUrl);
                    if (!SsrfGuard.isAllowedHttpUri(reqUri)) {
                        if (isExternalProtocolUri(reqUri)) {
                            boolean declaredAnchor = isDeclaredAnchorExternalProtocol(lastClickedTag[0], lastClickedHref[0], reqUrl);
                            allEvidence.add(new DynamicEvidence(
                                System.currentTimeMillis() - scanStart,
                                declaredAnchor ? "OUTBOUND_LINK_CLICK" : "EXTERNAL_PROTOCOL_HANDLER_TRIGGER",
                                currentTrigger[0],
                                currentGestureIdx.get(),
                                ctxLabel,
                                safePageUrl(page, targetUrl),
                                reqUrl,
                                null,
                                null,
                                (declaredAnchor ? "Declared anchor external link (<" + lastClickedTag[0] + "> href=" + lastClickedHref[0] + ") -> "
                                    : "External protocol handler triggered after " + currentTrigger[0] + " #" + currentGestureIdx.get()
                                        + " on <" + lastClickedTag[0] + "> (declared href=" + lastClickedHref[0] + ") -> ")
                                    + reqUrl
                            ));
                        }
                        route.abort();
                        return;
                    }
                    String reqHost = reqUri.getHost();
                    boolean reqDemoAllowed = demoModeProperties != null && SsrfGuard.isAllowedDemoFixture(
                        reqUri, demoModeProperties.isEnabled(), demoModeProperties.getAllowedFixtures());
                    if (blockPrivateIps && SsrfGuard.isRestrictedHostOrIp(reqHost) && !reqDemoAllowed) {
                        warnings.add("Dynamic sandbox blocked internal request to: " + reqHost);
                        if (req.isNavigationRequest()) {
                            ssrfBlocked.set(true);
                        }
                        route.abort();
                        return;
                    }
                    String reqDomain = extractRegistrableDomain(reqHost);
                    if (!reqDomain.isEmpty() && !reqDomain.equals(initialDomain)) {
                        if (externalDomains.size() < maxExternalRequests) {
                            externalDomains.add(reqHost.toLowerCase());
                        }
                    }
                    route.resume();
                } catch (Exception ex) {
                    route.abort();
                }
            });

            page.onDownload(download -> {
                downloadCounter.incrementAndGet();
                String dlUrl = download.url();
                allEvidence.add(new DynamicEvidence(
                    System.currentTimeMillis() - scanStart,
                    "DOWNLOAD_ATTEMPT",
                    currentTrigger[0],
                    currentGestureIdx.get(),
                    ctxLabel,
                    safePageUrl(page, targetUrl),
                    dlUrl,
                    null,
                    null,
                    "Blocked automatic download attempt: " + download.suggestedFilename()
                ));
                warnings.add("Dynamic sandbox cancelled download attempt (" + currentTrigger[0] + "): " + download.suggestedFilename());
                try { download.cancel(); } catch (Exception ignored) {}
            });

            page.onResponse(response -> {
                int st = response.status();
                Request req = response.request();
                if (st >= 300 && st < 400 && req.isNavigationRequest() && req.frame() == page.mainFrame()) {
                    String loc = response.headers().getOrDefault("location", "");
                    String resolved = resolveUrl(response.url(), loc);
                    if (!resolved.isBlank()) {
                        addChainHop(combinedRedirectChain, resolved);
                        gestureActivityDetected.set(true);
                        allEvidence.add(new DynamicEvidence(
                            System.currentTimeMillis() - scanStart,
                            "HTTP_3XX",
                            currentTrigger[0],
                            currentGestureIdx.get(),
                            ctxLabel,
                            response.url(),
                            resolved,
                            st,
                            null,
                            "HTTP " + st + " redirect -> " + resolved
                        ));
                    }
                }
            });

            page.onRequestFailed(req -> {
                String failure = req.failure();
                if (failure != null && (failure.contains("ERR_UNKNOWN_URL_SCHEME") || failure.contains("ERR_BLOCKED_BY_CLIENT"))) {
                    String rUrl = req.url();
                    if (rUrl != null && !rUrl.startsWith("http://") && !rUrl.startsWith("https://")
                            && !rUrl.startsWith("about:") && !rUrl.startsWith("data:")
                            && !rUrl.startsWith("blob:") && !rUrl.startsWith("javascript:")) {
                        boolean declaredAnchor = isDeclaredAnchorExternalProtocol(lastClickedTag[0], lastClickedHref[0], rUrl);
                        allEvidence.add(new DynamicEvidence(
                            System.currentTimeMillis() - scanStart,
                            declaredAnchor ? "OUTBOUND_LINK_CLICK" : "EXTERNAL_PROTOCOL_HANDLER_TRIGGER",
                            currentTrigger[0],
                            currentGestureIdx.get(),
                            ctxLabel,
                            safePageUrl(page, targetUrl),
                            rUrl,
                            null,
                            null,
                            (declaredAnchor ? "Declared anchor external link (<" + lastClickedTag[0] + "> href=" + lastClickedHref[0] + ") -> "
                                : "Failed external protocol request (" + failure + ") on <" + lastClickedTag[0] + "> -> ") + rUrl
                        ));
                    }
                }
            });

            page.onConsoleMessage(msg -> {
                if ("error".equalsIgnoreCase(msg.type())) {
                    logDiag(diagnosticLogs, ctxLabel + " console.error: " + msg.text());
                }
            });

            page.onFrameNavigated(frame -> {
                if (frame == page.mainFrame()) {
                    String navUrl = frame.url();
                    if (navUrl != null && !navUrl.isBlank()
                            && (navUrl.startsWith("http://") || navUrl.startsWith("https://"))) {
                        synchronized (contextChain) {
                            String last = contextChain.isEmpty() ? "" : contextChain.get(contextChain.size() - 1);
                            if (!navUrl.equals(last)) {
                                if ("LOAD".equals(currentTrigger[0]) && contextChain.contains(navUrl) && contextChain.size() > 1) {
                                    loopDetected.set(true);
                                }
                                if (contextChain.size() <= maxRedirects + 1) {
                                    contextChain.add(navUrl);
                                }
                                String navDomain = extractRegistrableDomain(extractHost(navUrl));
                                boolean isClickOrTap = "CLICK".equals(currentTrigger[0]) || "TAP".equals(currentTrigger[0]);
                                boolean matchesDeclaredHref = lastClickedIsAnchor[0]
                                    && !expectedClickDomain[0].isEmpty()
                                    && expectedClickDomain[0].equalsIgnoreCase(navDomain);

                                String type;
                                String detail;
                                if (isClickOrTap && matchesDeclaredHref) {
                                    type = "OUTBOUND_LINK_CLICK";
                                    detail = "Outbound link clicked (<" + lastClickedTag[0] + "> declared href=" + lastClickedHref[0] + ") -> " + navUrl;
                                } else if (isClickOrTap && !navDomain.isEmpty() && !navDomain.equalsIgnoreCase(initialDomain)) {
                                    type = "UNEXPECTED_REDIRECT";
                                    addChainHop(combinedRedirectChain, navUrl);
                                    detail = "Unexpected redirect after " + currentTrigger[0] + " #" + currentGestureIdx.get()
                                        + " on <" + lastClickedTag[0] + "> (declared href=" + (lastClickedHref[0].isEmpty() ? "none" : lastClickedHref[0])
                                        + ") -> " + navUrl;
                                } else if (isClickOrTap) {
                                    type = "SAME_DOMAIN_NAVIGATION";
                                    detail = "Same-domain navigation after " + currentTrigger[0] + " #" + currentGestureIdx.get()
                                        + " on <" + lastClickedTag[0] + "> -> " + navUrl;
                                } else {
                                    type = "JS_NAVIGATION";
                                    addChainHop(combinedRedirectChain, navUrl);
                                    detail = "Main frame navigated (" + currentTrigger[0] + " #" + currentGestureIdx.get() + ") -> " + navUrl;
                                }
                                gestureActivityDetected.set(true);
                                allEvidence.add(new DynamicEvidence(
                                    System.currentTimeMillis() - scanStart,
                                    type,
                                    currentTrigger[0],
                                    currentGestureIdx.get(),
                                    ctxLabel,
                                    last,
                                    navUrl,
                                    null,
                                    null,
                                    detail
                                ));
                            }
                        }
                    }
                }
            });

            List<Page> openedPopups = Collections.synchronizedList(new ArrayList<>());
            context.onPage(popup -> {
                if (popup == page) return;
                popupCounter.incrementAndGet();
                gestureActivityDetected.set(true);
                openedPopups.add(popup);
                String openerUrl = safePageUrl(page, targetUrl);
                String popupTrigger = currentTrigger[0];
                int popupIdx = currentGestureIdx.get();
                String clickedTag = lastClickedTag[0];
                String clickedHref = lastClickedHref[0];
                boolean clickedAnchor = lastClickedIsAnchor[0];
                String expectedDom = expectedClickDomain[0];
                String initialPopupUrl = safePageUrl(popup, "");
                String initialPopupDom = extractRegistrableDomain(extractHost(initialPopupUrl));
                boolean sameDomainInitialPopup = !initialPopupDom.isEmpty() && initialPopupDom.equalsIgnoreCase(initialDomain);

                allEvidence.add(new DynamicEvidence(
                    System.currentTimeMillis() - scanStart,
                    (clickedAnchor && !expectedDom.isEmpty()) || sameDomainInitialPopup ? "POPUP" : "UNEXPECTED_POPUP",
                    popupTrigger,
                    popupIdx,
                    ctxLabel,
                    openerUrl,
                    initialPopupUrl.isBlank() ? openerUrl : initialPopupUrl,
                    null,
                    null,
                    (clickedAnchor ? "Popup opened after " : "Unexpected popup on non-anchor <" + clickedTag + "> after ")
                        + popupTrigger + " #" + popupIdx + " (" + ctxLabel.toLowerCase() + ", declared href="
                        + (clickedHref.isEmpty() ? "none" : clickedHref) + ")"
                        + (initialPopupUrl.isBlank() ? "" : " -> " + initialPopupUrl)
                ));

                popup.onDownload(dl -> {
                    downloadCounter.incrementAndGet();
                    try { dl.cancel(); } catch (Exception ignored) {}
                });

                popup.onFrameNavigated(f -> {
                    if (f == popup.mainFrame()) {
                        String pUrl = f.url();
                        if (pUrl != null && !pUrl.isBlank() && (pUrl.startsWith("http://") || pUrl.startsWith("https://"))) {
                            String pDomain = extractRegistrableDomain(extractHost(pUrl));
                            boolean matches = clickedAnchor && !expectedDom.isEmpty() && expectedDom.equalsIgnoreCase(pDomain);
                            boolean sameDomPopup = !pDomain.isEmpty() && pDomain.equalsIgnoreCase(initialDomain);
                            String evType = matches ? "OUTBOUND_LINK_CLICK" : (sameDomPopup ? "SAME_DOMAIN_NAVIGATION" : "UNEXPECTED_POPUP");
                            if (!matches && !sameDomPopup) {
                                addChainHop(combinedRedirectChain, pUrl);
                            }
                            allEvidence.add(new DynamicEvidence(
                                System.currentTimeMillis() - scanStart,
                                evType,
                                popupTrigger,
                                popupIdx,
                                ctxLabel,
                                openerUrl,
                                pUrl,
                                null,
                                null,
                                (matches ? "Outbound link popup (<" + clickedTag + "> declared href=" + clickedHref + ") -> "
                                    : "Unexpected popup after " + popupTrigger + " #" + popupIdx + " on <" + clickedTag
                                        + "> (declared href=" + (clickedHref.isEmpty() ? "none" : clickedHref) + ") -> ")
                                    + pUrl
                            ));
                        }
                    }
                });
            });

            try {
                page.navigate(targetUrl, new Page.NavigateOptions()
                    .setTimeout(Math.min(timeoutMs, 15000))
                    .setWaitUntil(WaitUntilState.DOMCONTENTLOADED));
                pageLoaded = true;
                int postLoadWait = extendedDiagnostic ? 5000 : 2500;
                waitAndPollForActivity(page, postLoadWait, gestureActivityDetected);
                logDiag(diagnosticLogs, ctxLabel + " loaded: " + safePageUrl(page, targetUrl) + " (waited " + postLoadWait + "ms)");
            } catch (PlaywrightException navEx) {
                failureReason = classifyPlaywrightFailure(navEx.getMessage(), loopDetected.get(), ssrfBlocked.get());
                warnings.add(ctxLabel + " navigation issue: " + failureReason);
                logDiag(diagnosticLogs, ctxLabel + " navigation error: " + failureReason);
            }

            if (pageLoaded && !loopDetected.get() && !ssrfBlocked.get()) {
                // Check static meta-refresh in loaded DOM
                checkMetaRefreshInDom(page, scanStart, ctxLabel, allEvidence);

                // Phase 2: SCROLL simulation
                currentTrigger[0] = "SCROLL";
                currentGestureIdx.set(0);
                try {
                    page.evaluate("() => { window.__pgTrigger = 'SCROLL'; window.__pgGestureIdx = 0; window.scrollTo(0, Math.floor(document.body ? document.body.scrollHeight * 0.6 : 400)); }");
                    page.waitForTimeout(500);
                    page.evaluate("() => window.scrollTo(0, 0)");
                    page.waitForTimeout(500);
                } catch (Exception ignored) {}

                // Phase 3: CLICK (desktop) or TAP (mobile) trusted gesture simulation
                List<int[]> clickTargets = collectVisibleClickTargets(page, mobile, extendedDiagnostic ? 6 : 3);
                for (int i = 0; i < clickTargets.size(); i++) {
                    if (System.currentTimeMillis() - scanStart > effectiveBudget - 2500L) {
                        break;
                    }
                    int x = clickTargets.get(i)[0];
                    int y = clickTargets.get(i)[1];
                    currentTrigger[0] = mobile ? "TAP" : "CLICK";
                    currentGestureIdx.set(i + 1);
                    gestureActivityDetected.set(false);
                    try {
                        page.evaluate("() => { window.__pgTrigger = '" + currentTrigger[0] + "'; window.__pgGestureIdx = " + (i + 1) + "; }");
                    } catch (Exception ignored) {}

                    // Inspect elementFromPoint for transparent overlays or form/submit elements
                    Map<String, Object> pointInfo = inspectElementAtPoint(page, x, y);
                    String href = String.valueOf(pointInfo.getOrDefault("href", ""));
                    String tag = String.valueOf(pointInfo.getOrDefault("tag", "unknown"));
                    boolean isAnchor = Boolean.TRUE.equals(pointInfo.get("isAnchor"));
                    boolean isRealHttpHref = !href.isBlank() && !href.startsWith("#") && !href.toLowerCase().startsWith("javascript:");
                    lastClickedTag[0] = tag;
                    lastClickedHref[0] = href;
                    lastClickedIsAnchor[0] = isAnchor && isRealHttpHref;
                    expectedClickDomain[0] = isRealHttpHref ? extractRegistrableDomain(extractHost(resolveUrl(safePageUrl(page, targetUrl), href))) : "";
                    logDiag(diagnosticLogs, ctxLabel + " " + currentTrigger[0] + " #" + (i + 1) + " at (" + x + "," + y + ") target=" + pointInfo.getOrDefault("summary", "unknown"));
                    if (Boolean.TRUE.equals(pointInfo.get("isOverlay"))) {
                        allEvidence.add(new DynamicEvidence(
                            System.currentTimeMillis() - scanStart,
                            "CLICK_HIJACK_OVERLAY",
                            currentTrigger[0],
                            i + 1,
                            ctxLabel,
                            safePageUrl(page, targetUrl),
                            String.valueOf(pointInfo.getOrDefault("href", "")),
                            null,
                            null,
                            "Transparent/full-viewport overlay detected at (" + x + "," + y + "): " + pointInfo.get("summary")
                        ));
                        warnings.add("Click-hijack overlay detected (" + ctxLabel + "): " + pointInfo.get("summary"));
                    }

                    if (Boolean.TRUE.equals(pointInfo.get("isFormControl"))) {
                        continue; // Never click submit buttons or form inputs
                    }
                    if ("iframe".equalsIgnoreCase(tag) && !Boolean.TRUE.equals(pointInfo.get("isOverlay"))) {
                        continue; // Skip visible third-party iframes (e.g., ad slots) unless it is a hijack overlay
                    }

                    try {
                        if (mobile) {
                            page.touchscreen().tap(x, y);
                        } else {
                            page.mouse().click(x, y);
                        }
                    } catch (Exception ignored) {}

                    int waitAfterClick = extendedDiagnostic ? 4500 : 2200;
                    waitAndPollForActivity(page, waitAfterClick, gestureActivityDetected);
                    if (gestureActivityDetected.get()) {
                        page.waitForTimeout(1000);
                    }
                }

                // Follow any opened popups (even if initially about:blank) for up to 4s before reading URL and closing
                for (Page popup : new ArrayList<>(openedPopups)) {
                    try {
                        if (!popup.isClosed()) {
                            long pStart = System.currentTimeMillis();
                            String pUrl = safePageUrl(popup, "");
                            while ((pUrl.isBlank() || "about:blank".equals(pUrl)) && (System.currentTimeMillis() - pStart) < 4000L) {
                                popup.waitForTimeout(300);
                                pUrl = safePageUrl(popup, "");
                            }
                            if (!pUrl.isBlank() && !"about:blank".equals(pUrl)) {
                                addChainHop(combinedRedirectChain, pUrl);
                                logDiag(diagnosticLogs, ctxLabel + " popup settled -> " + pUrl);
                            } else {
                                logDiag(diagnosticLogs, ctxLabel + " popup remained about:blank after 4s");
                            }
                            popup.close();
                        }
                    } catch (Exception ignored) {}
                }

                // Collect init-script captured events (window.open, location.assign/replace, MutationObserver)
                collectInitScriptEvents(page, scanStart, ctxLabel, allEvidence);
            }

            // Extract final DOM metrics & screenshot
            String finalUrl = safePageUrl(page, targetUrl);
            String title = safeEvaluateString(page::title, "");
            int domNodes = safeEvaluateInt(() -> ((Number) page.evaluate("() => document.querySelectorAll('*').length")).intValue(), 0);
            int formCount = safeEvaluateInt(() -> ((Number) page.evaluate("() => document.querySelectorAll('form').length")).intValue(), 0);
            int pwdCount = safeEvaluateInt(() -> ((Number) page.evaluate("() => document.querySelectorAll('input[type=\"password\"]').length")).intValue(), 0);
            int hiddenIframes = safeEvaluateInt(() -> ((Number) page.evaluate("""
                () => Array.from(document.querySelectorAll('iframe')).filter(f => {
                  const r = f.getBoundingClientRect();
                  const s = getComputedStyle(f);
                  return r.width <= 2 || r.height <= 2 || s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity) === 0;
                }).length
                """)).intValue(), 0);

            if (hiddenIframes > 0) {
                allEvidence.add(new DynamicEvidence(
                    System.currentTimeMillis() - scanStart,
                    "IFRAME",
                    "LOAD",
                    0,
                    ctxLabel,
                    finalUrl,
                    finalUrl,
                    null,
                    null,
                    hiddenIframes + " hidden/zero-size iframe(s) present in DOM"
                ));
            }

            List<String> extFormHosts = new ArrayList<>();
            String finalHost = extractHost(finalUrl);
            try {
                @SuppressWarnings("unchecked")
                List<String> rawActions = (List<String>) page.evaluate(
                    "() => Array.from(document.querySelectorAll('form')).filter(f => f.querySelector('input[type=\"password\"]')).map(f => f.action || '').filter(a => a.length > 0)"
                );
                if (rawActions != null) {
                    for (String action : rawActions) {
                        String actionHost = extractHost(action);
                        if (!actionHost.isEmpty() && !finalHost.isEmpty() && !actionHost.equalsIgnoreCase(finalHost)) {
                            if (!extFormHosts.contains(actionHost)) {
                                extFormHosts.add(actionHost);
                            }
                        }
                    }
                }
            } catch (Exception ignored) {}

            if (captureScreenshot && pageLoaded) {
                screenshotPath = saveScreenshot(page);
            }

            return new ContextSummary(pageLoaded, failureReason, finalUrl, title, domNodes, formCount, pwdCount, hiddenIframes, extFormHosts, screenshotPath);
        } catch (Exception e) {
            logger.warn("Context scan error ({}): {}", ctxLabel, e.getMessage());
            return new ContextSummary(pageLoaded, e.getMessage(), targetUrl, "", 0, 0, 0, 0, List.of(), screenshotPath);
        }
    }

    private void logDiag(List<String> diagnosticLogs, String msg) {
        logger.debug(msg);
        if (diagnosticLogs != null) {
            diagnosticLogs.add(msg);
        }
    }

    @SuppressWarnings("unchecked")
    private List<int[]> collectVisibleClickTargets(Page page, boolean mobile, int maxElements) {
        List<int[]> points = new ArrayList<>();
        // Start with non-anchor body/margin/center points to catch global click hijacks
        if (mobile) {
            points.add(new int[]{195, 422});
            points.add(new int[]{40, 40});
            points.add(new int[]{350, 700});
        } else {
            points.add(new int[]{640, 360});
            points.add(new int[]{40, 40});
            points.add(new int[]{1200, 640});
        }
        try {
            Object raw = page.evaluate("""
                (limit) => {
                  const vw = window.innerWidth || 1280;
                  const vh = window.innerHeight || 720;
                  const pts = [];
                  // Prioritize non-anchor elements (headings, paragraphs, divs, standalone images)
                  const nonAnchors = Array.from(document.querySelectorAll('h1, h2, p, img, div, span'));
                  for (const el of nonAnchors) {
                    if (pts.length >= Math.max(3, limit - 2)) break;
                    if (el.closest('a') || el.closest('form') || el.closest('iframe')) continue;
                    const r = el.getBoundingClientRect();
                    if (r.width < 20 || r.height < 16) continue;
                    const cx = Math.round(r.left + r.width / 2);
                    const cy = Math.round(r.top + r.height / 2);
                    if (cx > 10 && cx < vw - 10 && cy > 10 && cy < vh - 10) {
                      pts.push([cx, cy]);
                    }
                  }
                  // Add up to 2 visible anchors to test link behavior
                  const anchors = Array.from(document.querySelectorAll('a[href], button'));
                  let aCount = 0;
                  for (const el of anchors) {
                    if (aCount >= 2 || pts.length >= limit) break;
                    const type = (el.getAttribute('type') || '').toLowerCase();
                    if (el.closest('form') || type === 'submit') continue;
                    const r = el.getBoundingClientRect();
                    if (r.width < 10 || r.height < 10) continue;
                    const cx = Math.round(r.left + r.width / 2);
                    const cy = Math.round(r.top + r.height / 2);
                    if (cx > 5 && cx < vw - 5 && cy > 5 && cy < vh - 5) {
                      pts.push([cx, cy]);
                      aCount++;
                    }
                  }
                  return pts;
                }
                """, maxElements);
            if (raw instanceof List<?> list) {
                for (Object item : list) {
                    if (item instanceof List<?> pair && pair.size() >= 2
                            && pair.get(0) instanceof Number nx && pair.get(1) instanceof Number ny) {
                        points.add(new int[]{nx.intValue(), ny.intValue()});
                    }
                }
            }
        } catch (Exception ignored) {}
        return points;
    }

    private void waitAndPollForActivity(Page page, int maxWaitMs, AtomicBoolean activityFlag) {
        int waited = 0;
        while (waited < maxWaitMs) {
            try {
                page.waitForTimeout(250);
            } catch (Exception e) {
                break;
            }
            waited += 250;
            if (activityFlag.get() && waited >= 750) {
                break;
            }
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> inspectElementAtPoint(Page page, int x, int y) {
        try {
            Object res = page.evaluate("""
                () => {
                  const el = document.elementFromPoint(%d, %d);
                  if (!el) return { isOverlay: false, isFormControl: false };
                  const tag = (el.tagName || '').toLowerCase();
                  const type = (el.getAttribute('type') || '').toLowerCase();
                  const isForm = tag === 'input' || tag === 'textarea' || tag === 'select'
                    || (tag === 'button' && (type === 'submit' || !!el.closest('form')));
                  const rect = el.getBoundingClientRect();
                  const style = getComputedStyle(el);
                  const vw = window.innerWidth || 1;
                  const vh = window.innerHeight || 1;
                  const coversLargeArea = rect.width >= vw * 0.65 && rect.height >= vh * 0.65;
                  const isPositioned = style.position === 'fixed' || style.position === 'absolute';
                  const opacityVal = parseFloat(style.opacity || '1');
                  const transparent = opacityVal <= 0.1 || style.backgroundColor === 'rgba(0, 0, 0, 0)';
                  const isOverlay = coversLargeArea && isPositioned && transparent && (tag === 'a' || tag === 'iframe' || opacityVal <= 0.15);
                  const closestA = el.closest ? el.closest('a[href]') : null;
                  const isAnchor = tag === 'a' || !!closestA;
                  const href = el.getAttribute('href') || (closestA ? closestA.getAttribute('href') : '') || '';
                  return {
                    tag,
                    isAnchor,
                    isOverlay,
                    isFormControl: isForm,
                    href,
                    summary: '<' + tag + '> ' + Math.round(rect.width) + 'x' + Math.round(rect.height) + ' z=' + style.zIndex + ' opacity=' + style.opacity + (href ? ' href=' + href : '')
                  };
                }
                """.formatted(x, y));
            if (res instanceof Map<?, ?> map) {
                return (Map<String, Object>) map;
            }
        } catch (Exception ignored) {}
        return Map.of("isOverlay", false, "isFormControl", false);
    }

    private void checkMetaRefreshInDom(Page page, long scanStart, String ctxLabel, List<DynamicEvidence> allEvidence) {
        try {
            String metaContent = (String) page.evaluate("""
                () => {
                  const m = document.querySelector('meta[http-equiv="refresh" i]');
                  return m ? (m.getAttribute('content') || '') : '';
                }
                """);
            if (metaContent != null && !metaContent.isBlank()) {
                String target = extractMetaRefreshUrl(metaContent);
                allEvidence.add(new DynamicEvidence(
                    System.currentTimeMillis() - scanStart,
                    "META_REFRESH",
                    "LOAD",
                    0,
                    ctxLabel,
                    safePageUrl(page, ""),
                    target,
                    null,
                    null,
                    "Meta refresh directive found: " + metaContent
                ));
            }
        } catch (Exception ignored) {}
    }

    @SuppressWarnings("unchecked")
    private void collectInitScriptEvents(Page page, long scanStart, String ctxLabel, List<DynamicEvidence> allEvidence) {
        try {
            Object raw = page.evaluate("() => window.__pgEvents || []");
            if (raw instanceof List<?> list) {
                for (Object item : list) {
                    if (item instanceof Map<?, ?> m) {
                        String type = String.valueOf(m.get("type"));
                        String trigger = m.get("trigger") != null ? String.valueOf(m.get("trigger")) : "LOAD";
                        int gestureIdx = m.get("gestureIdx") instanceof Number n ? n.intValue() : 0;
                        String fromUrl = String.valueOf(m.get("fromUrl"));
                        String toUrl = String.valueOf(m.get("toUrl"));
                        String stack = String.valueOf(m.get("stack"));
                        String details = String.valueOf(m.get("details"));
                        allEvidence.add(new DynamicEvidence(
                            System.currentTimeMillis() - scanStart,
                            type,
                            trigger,
                            gestureIdx,
                            ctxLabel,
                            fromUrl,
                            toUrl,
                            null,
                            extractScriptUrlFromStack(stack),
                            details + (stack != null && !stack.isBlank() ? " | " + stack : "")
                        ));
                    }
                }
            }
            Object listeners = page.evaluate("() => window.__pgGlobalListeners || []");
            if (listeners instanceof List<?> lList && !lList.isEmpty()) {
                for (Object item : lList) {
                    if (item instanceof Map<?, ?> m) {
                        String target = String.valueOf(m.get("target"));
                        String evType = String.valueOf(m.get("eventType"));
                        String src = String.valueOf(m.get("source"));
                        allEvidence.add(new DynamicEvidence(
                            System.currentTimeMillis() - scanStart,
                            "GLOBAL_CLICK_HANDLER",
                            "LOAD",
                            0,
                            ctxLabel,
                            safePageUrl(page, ""),
                            "",
                            null,
                            null,
                            "Page registers a global click handler (" + target + "." + evType + ") that can redirect on any click: " + src
                        ));
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    private boolean isDeclaredAnchorExternalProtocol(String tag, String href, String targetUrl) {
        if (href == null || href.isBlank()) return false;
        String lowerHref = href.trim().toLowerCase();
        String lowerTarget = targetUrl != null ? targetUrl.trim().toLowerCase() : "";
        return (lowerHref.startsWith("mailto:") || lowerHref.startsWith("tel:"))
            && (lowerTarget.startsWith("mailto:") || lowerTarget.startsWith("tel:"));
    }

    private boolean isExternalProtocolUri(URI uri) {
        if (uri == null || uri.getScheme() == null) return false;
        String s = uri.getScheme().toLowerCase();
        return !"http".equals(s) && !"https".equals(s) && !"about".equals(s) && !"blob".equals(s);
    }

    private String saveScreenshot(Page page) {
        try {
            Path dir = Paths.get(screenshotsDir);
            Files.createDirectories(dir);
            String filename = "scan_" + System.currentTimeMillis() + "_" + UUID.randomUUID().toString().substring(0, 8) + ".png";
            Path out = dir.resolve(filename);
            page.screenshot(new Page.ScreenshotOptions().setPath(out).setFullPage(false));
            return out.toString();
        } catch (Exception e) {
            logger.warn("Could not capture screenshot: {}", e.getMessage());
            return null;
        }
    }

    private List<DynamicEvidence> dedupeEvidence(List<DynamicEvidence> raw) {
        Map<String, DynamicEvidence> unique = new LinkedHashMap<>();
        for (DynamicEvidence ev : raw) {
            String key = ev.type() + "|" + ev.trigger() + "|" + ev.contextType() + "|" + ev.toUrl() + "|" + ev.details();
            unique.putIfAbsent(key, ev);
        }
        return new ArrayList<>(unique.values());
    }

    private void addChainHop(List<String> chain, String url) {
        if (url == null || url.isBlank() || "about:blank".equals(url)) return;
        synchronized (chain) {
            if (!chain.contains(url) && chain.size() <= maxRedirects + 2) {
                chain.add(url);
            }
        }
    }

    private int countCrossDomainTransitions(String initialDomain, List<String> chain, List<DynamicEvidence> evidence) {
        Set<String> externalTargetDomains = new LinkedHashSet<>();
        for (String hop : chain) {
            String d = extractRegistrableDomain(extractHost(hop));
            if (!d.isEmpty() && !initialDomain.isEmpty() && !d.equals(initialDomain)) {
                externalTargetDomains.add(d);
            }
        }
        for (DynamicEvidence ev : evidence) {
            if ("HTTP_3XX".equals(ev.type()) || "META_REFRESH".equals(ev.type()) || "JS_NAVIGATION".equals(ev.type()) || "POPUP".equals(ev.type())) {
                String d = extractRegistrableDomain(extractHost(ev.toUrl()));
                if (!d.isEmpty() && !initialDomain.isEmpty() && !d.equals(initialDomain)) {
                    externalTargetDomains.add(d);
                }
            }
        }
        return externalTargetDomains.size();
    }

    private DynamicBehaviorResult buildIncompleteResult(
        String targetUrl,
        String reason,
        Set<String> externalDomains,
        List<String> chain,
        boolean loopDetected,
        int popups,
        int downloads,
        String screenshotPath,
        List<DynamicEvidence> evidence,
        List<String> warnings
    ) {
        String finalUrl = chain.isEmpty() ? targetUrl : chain.get(chain.size() - 1);
        return new DynamicBehaviorResult(
            DynamicStatus.INCOMPLETE,
            reason,
            finalUrl,
            extractRegistrableDomain(extractHost(finalUrl)),
            "",
            0,
            0,
            List.of(),
            new ArrayList<>(externalDomains),
            chain.size() > 1,
            0,
            new ArrayList<>(new LinkedHashSet<>(warnings)),
            Math.max(0, chain.size() - 1),
            countCrossDomainTransitions(extractRegistrableDomain(extractHost(targetUrl)), chain, evidence),
            new ArrayList<>(chain),
            loopDetected,
            popups,
            0,
            externalDomains.size(),
            false,
            false,
            downloads,
            screenshotPath,
            dedupeEvidence(evidence)
        );
    }

    private DynamicBehaviorResult unavailable(String reason, String url, List<String> warnings) {
        String safeUrl = url != null ? url : "";
        return new DynamicBehaviorResult(
            DynamicStatus.UNAVAILABLE,
            reason,
            safeUrl,
            extractRegistrableDomain(extractHost(safeUrl)),
            "",
            0,
            0,
            List.of(),
            List.of(),
            false,
            0,
            warnings,
            0,
            0,
            safeUrl.isBlank() ? List.of() : List.of(safeUrl),
            false,
            0,
            0,
            0,
            false,
            false,
            0,
            null,
            List.of()
        );
    }

    private String classifyPlaywrightFailure(String rawMsg, boolean loopDetected, boolean ssrfBlocked) {
        if (ssrfBlocked) return "Navigation blocked by SSRF protection (restricted internal destination).";
        if (loopDetected) return "Redirect loop detected during browser navigation.";
        if (rawMsg == null) return "Dynamic browser navigation did not complete.";
        String lower = rawMsg.toLowerCase();
        if (lower.contains("timeout")) return "Page load timed out after " + timeoutMs + "ms; partial telemetry preserved.";
        if (lower.contains("err_name_not_resolved") || lower.contains("err_connection_refused")
                || lower.contains("err_connection_timed_out") || lower.contains("err_address_unreachable")) {
            return "Destination unreachable or refused connection (" + extractNetError(rawMsg) + ").";
        }
        if (lower.contains("err_too_many_redirects")) return "Excessive redirects or redirect loop encountered.";
        if (lower.contains("err_cert_") || lower.contains("ssl")) return "TLS/SSL certificate error during browser navigation.";
        return "Dynamic browser inspection incomplete: " + rawMsg.split("\n")[0];
    }

    private String extractNetError(String rawMsg) {
        int idx = rawMsg.indexOf("net::");
        if (idx >= 0) {
            String sub = rawMsg.substring(idx);
            int nl = sub.indexOf('\n');
            int sp = sub.indexOf(' ');
            int cut = (sp > 0 && nl > 0) ? Math.min(sp, nl) : Math.max(sp, nl);
            return cut > 0 ? sub.substring(0, cut).trim() : sub.trim();
        }
        return rawMsg.split("\n")[0];
    }

    private String extractScriptUrlFromStack(String stack) {
        if (stack == null || stack.isBlank()) return null;
        int idx = stack.indexOf("http");
        if (idx < 0) return null;
        String sub = stack.substring(idx);
        int end = sub.indexOf(':');
        int endParen = sub.indexOf(')');
        if (endParen > 0 && (end < 0 || endParen < end)) end = endParen;
        return end > 0 ? sub.substring(0, Math.min(sub.length(), end + 6)) : sub;
    }

    private String extractMetaRefreshUrl(String content) {
        int idx = content.toLowerCase().indexOf("url=");
        if (idx < 0) return "";
        return content.substring(idx + 4).replaceAll("['\"]", "").trim();
    }

    private String resolveUrl(String base, String location) {
        if (location == null || location.isBlank()) return "";
        try {
            return URI.create(base).resolve(location.trim()).toString();
        } catch (Exception e) {
            return location.trim();
        }
    }

    private String safePageUrl(Page page, String fallback) {
        try {
            String u = page.url();
            return (u != null && !u.isBlank() && !"about:blank".equals(u)) ? u : fallback;
        } catch (Exception e) {
            return fallback;
        }
    }

    private String safeEvaluateString(java.util.function.Supplier<String> fn, String fallback) {
        try {
            String v = fn.get();
            return v != null ? v : fallback;
        } catch (Exception e) {
            return fallback;
        }
    }

    private int safeEvaluateInt(java.util.function.Supplier<Integer> fn, int fallback) {
        try {
            Integer v = fn.get();
            return v != null ? v : fallback;
        } catch (Exception e) {
            return fallback;
        }
    }

    private String extractHost(String url) {
        if (url == null || url.isBlank()) return "";
        try {
            URI uri = URI.create(url.contains("://") ? url : "https://" + url);
            return uri.getHost() != null ? uri.getHost().toLowerCase() : "";
        } catch (Exception e) {
            return "";
        }
    }

    private String extractRegistrableDomain(String host) {
        if (host == null || host.isBlank()) return "";
        String clean = host.toLowerCase();
        if (clean.startsWith("www.")) clean = clean.substring(4);
        String[] parts = clean.split("\\.");
        if (parts.length <= 2) return clean;
        return parts[parts.length - 2] + "." + parts[parts.length - 1];
    }

    private record ContextSummary(
        boolean pageLoaded,
        String failureReason,
        String finalUrl,
        String title,
        int domNodeCount,
        int formCount,
        int passwordCount,
        int hiddenIframeCount,
        List<String> externalFormDestinations,
        String screenshotPath
    ) {}
}
