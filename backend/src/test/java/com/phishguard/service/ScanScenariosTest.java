package com.phishguard.service;

import com.phishguard.analyzer.PlaywrightBehaviorAnalyzer;
import com.phishguard.analyzer.SafeWebContentAnalyzer;
import com.phishguard.analyzer.SslAndDomainAnalyzer;
import com.phishguard.analyzer.TyposquattingDetector;
import com.phishguard.analyzer.UrlLexicalAnalyzer;
import com.phishguard.comparison.WebsiteComparisonService;
import com.phishguard.dto.UrlScanRequest;
import com.phishguard.dto.UrlScanResponse;
import com.phishguard.entity.Scan;
import com.phishguard.entity.WebsiteSnapshot;
import com.phishguard.ml.WekaUrlClassifier;
import com.phishguard.repository.DetectedIndicatorRepository;
import com.phishguard.repository.DomainAnalysisRepository;
import com.phishguard.repository.ScanEvidenceRepository;
import com.phishguard.repository.ScanRepository;
import com.phishguard.repository.ScanResultRepository;
import com.phishguard.repository.WebsiteSnapshotRepository;
import com.phishguard.service.impl.RiskScoringEngineImpl;
import com.phishguard.service.impl.UrlScanServiceImpl;
import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.*;

class ScanScenariosTest {

    private SslAndDomainAnalyzer.DomainNetworkResult nextDomainNet;
    private SslAndDomainAnalyzer.SslAnalysisResult nextSslRes;
    private SafeWebContentAnalyzer.WebContentResult nextWebContent;
    private PlaywrightBehaviorAnalyzer.DynamicBehaviorResult nextDynamicRes;
    private UrlScanServiceImpl urlScanService;

    @SuppressWarnings("unchecked")
    private <T> T noopProxy(Class<T> iface) {
        return (T) Proxy.newProxyInstance(
            iface.getClassLoader(),
            new Class<?>[]{iface},
            (proxy, method, args) -> {
                String name = method.getName();
                if ("save".equals(name) && args != null && args.length == 1) {
                    Object entity = args[0];
                    if (entity instanceof Scan s) {
                        ReflectionTestUtils.setField(s, "id", 101L);
                    } else if (entity instanceof WebsiteSnapshot snap) {
                        ReflectionTestUtils.setField(snap, "id", 202L);
                    }
                    return entity;
                }
                if (method.getReturnType() == Optional.class) {
                    return Optional.empty();
                }
                if (method.getReturnType() == List.class) {
                    return List.of();
                }
                return null;
            }
        );
    }

    @BeforeEach
    void setUp() {
        UrlLexicalAnalyzer lexicalAnalyzer = new UrlLexicalAnalyzer();
        TyposquattingDetector typosquattingDetector = new TyposquattingDetector();

        SslAndDomainAnalyzer sslAnalyzer = new SslAndDomainAnalyzer() {
            @Override
            public DomainNetworkResult checkDomainAndIp(String hostname) {
                return nextDomainNet;
            }

            @Override
            public SslAnalysisResult analyzeSsl(String hostname, int port) {
                return nextSslRes;
            }
        };

        SafeWebContentAnalyzer webContentAnalyzer = new SafeWebContentAnalyzer() {
            @Override
            public WebContentResult analyzeSafe(String initialUrl) {
                return nextWebContent;
            }
        };

        PlaywrightBehaviorAnalyzer playwrightAnalyzer = new PlaywrightBehaviorAnalyzer() {
            @Override
            public DynamicBehaviorResult analyzeDynamic(String rawUrl) {
                return nextDynamicRes;
            }
        };

        WekaUrlClassifier mlClassifier = new WekaUrlClassifier();
        ReflectionTestUtils.setField(mlClassifier, "datasetPath", "data/datasets/url_phishing_dataset.arff");
        ReflectionTestUtils.setField(mlClassifier, "modelPath", "data/models/weka_rf_phishing.model");
        mlClassifier.trainAndEvaluate();

        RiskScoringEngineImpl riskEngine = new RiskScoringEngineImpl();

        urlScanService = new UrlScanServiceImpl(
            lexicalAnalyzer,
            typosquattingDetector,
            sslAnalyzer,
            webContentAnalyzer,
            playwrightAnalyzer,
            mlClassifier,
            riskEngine,
            noopProxy(ScanRepository.class),
            noopProxy(ScanResultRepository.class),
            noopProxy(DetectedIndicatorRepository.class),
            noopProxy(DomainAnalysisRepository.class),
            noopProxy(WebsiteSnapshotRepository.class),
            noopProxy(WebsiteComparisonService.class),
            noopProxy(ScanEvidenceRepository.class)
        );
    }

    @Test
    void scenario1_normalLegitimateHttpsWebsite() {
        String url = "https://www.example.com";
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("www.example.com", "93.184.216.34", false, true, List.of());
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(true, "CN=DigiCert", "CN=example.com", Instant.now().plusSeconds(8640000), 100, false, false, List.of());
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult("Example Domain", 0, url, false, 0, 0, false, List.of(), List.of(), List.of(), "abc", "def", false, List.of(), 200, false, true, null);
        nextDynamicRes = new PlaywrightBehaviorAnalyzer.DynamicBehaviorResult(
            PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, "Dynamic browser observation completed in isolated sandbox.",
            url, "example.com", "Example Domain", 0, 0, List.of(), List.of(), false, 15, List.of(), 0, 0, List.of(url), false,
            0, 0, 0, false, false, 0, null, List.of());

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);

        UrlScanResponse urlRes = urlScanService.scanUrl(req);
        assertEquals("LOW_RISK", urlRes.getRiskCategory());
        assertTrue(urlRes.getRiskScore() <= 20);
        assertTrue(urlRes.isAnalysisComplete());

        UrlScanResponse webRes = urlScanService.scanWebsite(req);
        assertEquals("LOW_RISK", webRes.getRiskCategory());
        assertEquals("COMPLETED", webRes.getDynamicBehaviorResult().get("status"));
    }

    @Test
    void scenario2_multipleSameDomainRedirectsAreNotClassifiedAsPhishing() {
        String url = "https://example.com";
        List<String> hops = List.of("https://www.example.com/", "https://www.example.com/en", "https://www.example.com/en/home");
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("example.com", "93.184.216.34", false, true, List.of());
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(true, "CN=DigiCert", "CN=example.com", Instant.now().plusSeconds(8640000), 100, false, false, List.of());
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult("Example", 3, "https://www.example.com/en/home", false, 0, 0, false, List.of(), hops, List.of(), "abc", "def", false, List.of(), 200, false, true, null);
        nextDynamicRes = new PlaywrightBehaviorAnalyzer.DynamicBehaviorResult(
            PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, "Completed",
            "https://www.example.com/en/home", "example.com", "Example", 0, 0, List.of(), List.of(), false, 20, List.of(), 3, 0,
            List.of(url, "https://www.example.com/", "https://www.example.com/en", "https://www.example.com/en/home"), false,
            0, 0, 0, false, false, 0, null, List.of());

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);
        UrlScanResponse res = urlScanService.scanWebsite(req);

        assertEquals("LOW_RISK", res.getRiskCategory());
        assertTrue(res.getRiskScore() <= 20);
        assertEquals(3, res.getWebContentResult().get("redirectCount"));
        assertEquals(0, res.getWebContentResult().get("crossDomainRedirectCount"));
    }

    @Test
    void scenario3_slowResponseReturnsPartialResultsWithoutCrashing() {
        String url = "https://slow-site.example/";
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("slow-site.example", "93.184.216.34", false, true, List.of());
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(true, "CN=Let's Encrypt", "CN=slow-site.example", Instant.now().plusSeconds(8640000), 60, false, false, List.of());
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult("Slow Portal", 1, "https://slow-site.example/landing", false, 0, 1, false, List.of(), List.of("https://slow-site.example/landing"), List.of(), "abc", "def", false, List.of(), 200, false, true, null);
        nextDynamicRes = new PlaywrightBehaviorAnalyzer.DynamicBehaviorResult(
            PlaywrightBehaviorAnalyzer.DynamicStatus.INCOMPLETE,
            "Page load timed out after 8000ms (slow destination or stalled script); partial telemetry preserved.",
            "https://slow-site.example/landing", "slow-site.example", "Slow Portal", 1, 0, List.of(), List.of("cdn.slow-site.example"), true, 42,
            List.of("Dynamic navigation partial/incomplete: Page load timed out after 8000ms"), 1, 0,
            List.of(url, "https://slow-site.example/landing"), false,
            0, 0, 1, false, false, 0, null, List.of());

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);
        UrlScanResponse res = urlScanService.scanWebsite(req);

        assertFalse(res.isAnalysisComplete());
        assertTrue(res.getUnavailableModules().contains("DYNAMIC_BEHAVIOR"));
        assertEquals("INCOMPLETE", res.getDynamicBehaviorResult().get("status"));
        assertEquals("Slow Portal", res.getDynamicBehaviorResult().get("dynamicTitle"));
        assertEquals(1, res.getWebContentResult().get("redirectCount"));
    }

    @Test
    void scenario4_redirectLoopDetectedAndScoredAsSuspicious() {
        String url = "https://loop-site.example/";
        List<String> hops = List.of("https://loop-site.example/a", "https://loop-site.example/b", "https://loop-site.example/a");
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("loop-site.example", "93.184.216.34", false, true, List.of());
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(true, "CN=R3", "CN=loop-site.example", Instant.now().plusSeconds(8640000), 60, false, false, List.of());
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult("", 3, "https://loop-site.example/a", false, 0, 0, false, List.of(), hops, List.of(), "", "", false,
            List.of("Redirect loop detected at hop 3: https://loop-site.example/a"), 302, true, false, "Redirect loop detected");
        nextDynamicRes = new PlaywrightBehaviorAnalyzer.DynamicBehaviorResult(
            PlaywrightBehaviorAnalyzer.DynamicStatus.INCOMPLETE, "Redirect loop detected during browser navigation.",
            "https://loop-site.example/a", "loop-site.example", "", 0, 0, List.of(), List.of(), true, 0,
            List.of("Dynamic navigation redirect loop detected"), 3, 0, hops, true,
            0, 0, 0, false, false, 0, null, List.of());

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);
        UrlScanResponse res = urlScanService.scanWebsite(req);

        assertEquals("INCONCLUSIVE", res.getRiskCategory());
        assertNull(res.getRiskScore());
        assertEquals(true, res.getWebContentResult().get("redirectLoopDetected"));
    }

    @Test
    void scenario5_inaccessibleDestinationReturnsInconclusiveNotSafe() {
        String url = "https://unreachable-host.invalid/";
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("unreachable-host.invalid", null, false, false, List.of("Domain could not be resolved by DNS"));
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(false, "Unavailable", "Unavailable", null, 0, true, false, List.of("Unable to establish SSL handshake: UnknownHostException"));
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult("", 0, url, false, 0, 0, false, List.of(), List.of(), List.of(), "", "", false,
            List.of("Destination host could not be resolved: unreachable-host.invalid"), 0, false, false, "Destination host could not be resolved");

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);
        UrlScanResponse res = urlScanService.scanUrl(req);

        assertEquals("INCONCLUSIVE", res.getRiskCategory());
        assertNull(res.getRiskScore(), "INCONCLUSIVE must return null score, never 0/100");
        assertFalse(res.isAnalysisComplete());
        assertTrue(res.getUnavailableModules().contains("DNS_RESOLUTION"));
        assertTrue(res.getUnavailableModules().contains("STATIC_WEB_CONTENT"));
    }

    @Test
    void scenario6_suspiciousUrlCharacteristicsAndUncommonTld() {
        String url = "https://www.moviesda.sarl/";
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("www.moviesda.sarl", "104.21.10.5", false, true, List.of());
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(true, "CN=WE1", "CN=moviesda.sarl", Instant.now().plusSeconds(8640000), 60, false, false, List.of());
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult("", 0, url, false, 0, 0, false, List.of(), List.of(), List.of(), "", "", false,
            List.of("Static website content fetch timed out: Read timed out"), 0, false, false, "Static website content fetch timed out");

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);
        UrlScanResponse res = urlScanService.scanUrl(req);

        // Must NOT be declared SAFE / LEGITIMATE with 0 score when content is unverified and TLD is uncommon
        assertNotEquals("LOW_RISK", res.getRiskCategory());
        assertNull(res.getRiskScore(), "INCONCLUSIVE must return null score");
        assertEquals("INCONCLUSIVE", res.getRiskCategory());
        assertNotNull(res.getMachineLearningResult().get("assessmentNote"));
    }

    @Test
    void scenario8_ssrfBlockedReturnsNullScoreAndNoMl() {
        String url = "http://127.0.0.1:8080/admin";
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("127.0.0.1", "127.0.0.1", true, true, List.of("SSRF Hazard"));
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(false, "Unavailable", "Unavailable", null, 0, true, false, List.of());
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult("", 0, url, false, 0, 0, false, List.of(), List.of(), List.of(), "", "", true,
            List.of("SSRF blocked: Attempted request to private, loopback or restricted host: 127.0.0.1"), 0, false, false, "Blocked by SSRF");

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);
        UrlScanResponse res = urlScanService.scanUrl(req);

        assertEquals("BLOCKED", res.getRiskCategory());
        assertNull(res.getRiskScore());
        assertEquals("N/A", res.getMachineLearningResult().get("predictedClass"));
    }

    @Test
    void scenario9_outboundLinkClickDoesNotTriggerSuspiciousOrMalicious() {
        String url = "https://www.wikipedia.org";
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("www.wikipedia.org", "198.35.26.96", false, true, List.of());
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(true, "CN=Let's Encrypt", "CN=wikipedia.org", Instant.now().plusSeconds(8640000), 60, false, false, List.of());
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult("Wikipedia", 0, url, false, 0, 1, false, List.of(), List.of(), List.of(), "abc", "def", false, List.of(), 200, false, true, null);
        nextDynamicRes = new PlaywrightBehaviorAnalyzer.DynamicBehaviorResult(
            PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, "Completed",
            "https://wikimediafoundation.org/", "wikimediafoundation.org", "Wikimedia", 0, 0, List.of(), List.of("wikimediafoundation.org"), false, 50, List.of(),
            0, 0, List.of(url), false, 0, 0, 1, false, false, 0, null,
            List.of(new PlaywrightBehaviorAnalyzer.DynamicEvidence(
                1200L, "OUTBOUND_LINK_CLICK", "CLICK", 2, "DESKTOP", url, "https://wikimediafoundation.org/", null, null,
                "Outbound link clicked (<a> declared href=https://wikimediafoundation.org/) -> https://wikimediafoundation.org/")));

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);
        UrlScanResponse res = urlScanService.scanWebsite(req);

        assertEquals("LOW_RISK", res.getRiskCategory());
        assertEquals("NO THREATS OBSERVED", res.getVerdict());
        assertTrue(res.getRiskScore() <= 20);
    }

    @Test
    void scenario10_piracyHeuristicAndTldAloneCappedAtSuspicious() {
        String url = "https://www.moviesda.sarl/";
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("www.moviesda.sarl", "104.21.10.5", false, true, List.of());
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(true, "CN=WE1", "CN=moviesda.sarl", Instant.now().plusSeconds(8640000), 60, false, false, List.of());
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult("Moviesda Tamil Movies Download", 0, url, false, 0, 1, false, List.of(), List.of(), List.of(), "abc", "def", false,
            List.of("Content category: piracy / ad-heavy site (heuristic — not proof of phishing)"), 200, false, true, null);
        nextDynamicRes = new PlaywrightBehaviorAnalyzer.DynamicBehaviorResult(
            PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, "Completed",
            url, "moviesda.sarl", "Moviesda Tamil Movies Download", 1, 0, List.of(), List.of("t.me"), false, 120, List.of(),
            0, 0, List.of(url), false, 0, 0, 1, false, false, 0, null,
            List.of(new PlaywrightBehaviorAnalyzer.DynamicEvidence(
                1500L, "GLOBAL_CLICK_HANDLER", "LOAD", 0, "DESKTOP", url, "", null, null,
                "Page registers a global click handler (document.click) that can redirect on any click")));

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);
        UrlScanResponse res = urlScanService.scanWebsite(req);

        assertNotEquals("HIGH_RISK", res.getRiskCategory());
        assertNotEquals("CRITICAL_RISK", res.getRiskCategory());
        assertNotEquals("MALICIOUS", res.getVerdict());
        assertTrue(res.getRiskScore() <= 15, "Weak signals alone must be capped at weak-cap (15)");
    }

    @Test
    void scenario7_validSslWithCrossDomainRedirectsAndSuspiciousIndicators() {
        String url = "https://www.moviesda.sarl/";
        List<String> hops = List.of("https://moviesda.sarl/", "https://ad-redirect-portal.top/verify-account");
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("www.moviesda.sarl", "104.21.10.5", false, true, List.of());
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(true, "CN=Google Trust Services", "CN=moviesda.sarl", Instant.now().plusSeconds(8640000), 85, false, false, List.of());
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult(
            "Verify Your Account", 2, "https://ad-redirect-portal.top/verify-account",
            true, 1, 1, true, List.of("harvest.click"), hops,
            List.of("verify your account"), "hash1", "hash2", false,
            List.of("CRITICAL: Password input field submits to an external third-party domain"),
            200, false, true, null);

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);
        UrlScanResponse res = urlScanService.scanUrl(req);

        assertTrue(res.getRiskScore() >= 50, "Valid SSL must not mask cross-domain redirects and external password form");
        assertNotEquals("LOW_RISK", res.getRiskCategory());
        assertEquals(2, res.getWebContentResult().get("redirectCount"));
        assertTrue(((Number) res.getWebContentResult().get("crossDomainRedirectCount")).intValue() >= 1);
        assertNotNull(res.getMachineLearningResult().get("assessmentNote"));
    }

    @Test
    void scenario11_declaredOutboundLinkWithHttp302DoesNotTriggerUnexpectedRedirect() {
        String url = "https://news.ycombinator.com";
        nextDomainNet = new SslAndDomainAnalyzer.DomainNetworkResult("news.ycombinator.com", "209.216.230.207", false, true, List.of());
        nextSslRes = new SslAndDomainAnalyzer.SslAnalysisResult(true, "CN=R10", "CN=news.ycombinator.com", Instant.now().plusSeconds(8640000), 60, false, false, List.of());
        nextWebContent = new SafeWebContentAnalyzer.WebContentResult("Hacker News", 0, url, false, 0, 1, false, List.of(), List.of(), List.of(), "abc", "def", false, List.of(), 200, false, true, null);
        nextDynamicRes = new PlaywrightBehaviorAnalyzer.DynamicBehaviorResult(
            PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, "Completed",
            "https://external-article.example/post", "external-article.example", "Article", 0, 0, List.of(), List.of("external-article.example"), false, 50, List.of(url),
            1, 0, List.of(url), false, 0, 0, 1, false, false, 0, null,
            List.of(
                new PlaywrightBehaviorAnalyzer.DynamicEvidence(
                    1200L, "OUTBOUND_LINK_CLICK", "CLICK", 2, "DESKTOP", url, "https://external-article.example/post", null, null,
                    "Outbound link clicked (<a> declared href=https://external-article.example/post) -> https://external-article.example/post"),
                new PlaywrightBehaviorAnalyzer.DynamicEvidence(
                    1350L, "HTTP_3XX", "CLICK", 2, "DESKTOP", "http://external-article.example/post", "https://external-article.example/post", 301, null,
                    "HTTP 301 redirect -> https://external-article.example/post")
            ));

        UrlScanRequest req = new UrlScanRequest();
        req.setUrl(url);
        UrlScanResponse res = urlScanService.scanWebsite(req);

        assertEquals("LOW_RISK", res.getRiskCategory());
        assertEquals(0, res.getRiskScore());
        assertEquals("NO THREATS OBSERVED", res.getVerdict());
        assertFalse(res.getEvidenceItems().stream().anyMatch(e -> "UNEXPECTED_REDIRECT_OR_POPUP".equals(e.get("category"))));
    }
}
