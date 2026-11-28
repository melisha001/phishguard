package com.phishguard.analyzer;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.*;

class PlaywrightDynamicIntegrationTest {

    private static HttpServer server;
    private static int port;

    @BeforeAll
    static void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        port = server.getAddress().getPort();

        server.createContext("/target", ex -> respondHtml(ex, 200, "<html><head><title>Landing Target</title></head><body><h1>Landed</h1></body></html>"));

        // (a) Popup on first click
        server.createContext("/popup-on-click", ex -> respondHtml(ex, 200, """
            <html><head><title>Popup Test</title></head>
            <body style="margin:0;height:100vh;">
              <div id="content">Click anywhere</div>
              <script>
                document.addEventListener('click', function() {
                  window.open('/target', '_blank');
                }, { once: true });
              </script>
            </body></html>
            """));

        // (b) Transparent full-page overlay link
        server.createContext("/overlay-hijack", ex -> respondHtml(ex, 200, """
            <html><head><title>Overlay Test</title></head>
            <body style="margin:0;height:100vh;">
              <h1>Normal Article</h1>
              <a href="/target" style="position:fixed;inset:0;width:100vw;height:100vh;z-index:9999;opacity:0;display:block;"></a>
            </body></html>
            """));

        // (c) JS location redirect after click
        server.createContext("/js-redirect-on-click", ex -> respondHtml(ex, 200, """
            <html><head><title>JS Click Redirect</title></head>
            <body style="margin:0;height:100vh;">
              <div>Click body to redirect</div>
              <script>
                document.addEventListener('click', function() {
                  window.location.assign('/target');
                }, { once: true });
              </script>
            </body></html>
            """));

        // (d) HTTP 302 redirect
        server.createContext("/http-302", ex -> {
            ex.getResponseHeaders().add("Location", "http://127.0.0.1:" + port + "/target");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });

        // (e) Meta refresh redirect
        server.createContext("/meta-refresh", ex -> respondHtml(ex, 200, """
            <html><head>
              <meta http-equiv="refresh" content="0;url=/target">
              <title>Meta Refresh</title>
            </head><body>Redirecting...</body></html>
            """));

        // (f) Non-anchor global click handler triggering mailto: protocol + (g) document.addEventListener
        server.createContext("/protocol-hijack", ex -> respondHtml(ex, 200, """
            <html><head><title>Protocol Hijack</title></head>
            <body style="margin:0;height:100vh;">
              <h1>Click anywhere on this heading</h1>
              <script>
                document.addEventListener('click', function() {
                  window.open('mailto:hijack@evil.example', '_blank');
                }, { once: true });
              </script>
            </body></html>
            """));

        server.start();
    }

    @AfterAll
    static void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    private static void respondHtml(com.sun.net.httpserver.HttpExchange ex, int status, String html) throws IOException {
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "text/html; charset=UTF-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private PlaywrightBehaviorAnalyzer createTestAnalyzer() {
        PlaywrightBehaviorAnalyzer analyzer = new PlaywrightBehaviorAnalyzer();
        ReflectionTestUtils.setField(analyzer, "enabled", true);
        ReflectionTestUtils.setField(analyzer, "blockPrivateIps", false); // Test-only for localhost test server
        ReflectionTestUtils.setField(analyzer, "timeoutMs", 6000);
        ReflectionTestUtils.setField(analyzer, "globalBudgetMs", 35000L);
        return analyzer;
    }

    @Test
    void detectsPopupOnFirstClickWithClickTrigger() {
        var res = createTestAnalyzer().analyzeDynamic("http://127.0.0.1:" + port + "/popup-on-click");
        assertEquals(PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, res.status());
        assertTrue(res.popupCount() >= 1, "Expected popupCount >= 1");
        assertTrue(res.evidenceEvents().stream().anyMatch(e ->
            ("POPUP".equals(e.type()) || "UNEXPECTED_POPUP".equals(e.type()))
                && ("CLICK".equals(e.trigger()) || "TAP".equals(e.trigger()))),
            "Expected POPUP/UNEXPECTED_POPUP evidence with CLICK or TAP trigger");
    }

    @Test
    void detectsTransparentFullPageOverlay() {
        var res = createTestAnalyzer().analyzeDynamic("http://127.0.0.1:" + port + "/overlay-hijack");
        assertEquals(PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, res.status());
        assertTrue(res.clickHijackOverlayDetected(), "Expected clickHijackOverlayDetected");
        assertTrue(res.evidenceEvents().stream().anyMatch(e -> "CLICK_HIJACK_OVERLAY".equals(e.type())));
    }

    @Test
    void detectsJsLocationRedirectAfterClick() {
        var res = createTestAnalyzer().analyzeDynamic("http://127.0.0.1:" + port + "/js-redirect-on-click");
        assertEquals(PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, res.status());
        assertTrue(res.finalUrl().endsWith("/target"), "Expected finalUrl to end with /target, got: " + res.finalUrl());
        assertTrue(res.evidenceEvents().stream().anyMatch(e ->
            ("JS_NAVIGATION".equals(e.type()) || "UNEXPECTED_REDIRECT".equals(e.type()) || "SAME_DOMAIN_NAVIGATION".equals(e.type()))
                && ("CLICK".equals(e.trigger()) || "TAP".equals(e.trigger()))));
    }

    @Test
    void detectsHttp302Redirect() {
        var res = createTestAnalyzer().analyzeDynamic("http://127.0.0.1:" + port + "/http-302");
        assertEquals(PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, res.status());
        assertTrue(res.finalUrl().endsWith("/target"));
        assertTrue(res.evidenceEvents().stream().anyMatch(e -> "HTTP_3XX".equals(e.type()) && Integer.valueOf(302).equals(e.statusCode())));
    }

    @Test
    void detectsMetaRefreshRedirect() {
        var res = createTestAnalyzer().analyzeDynamic("http://127.0.0.1:" + port + "/meta-refresh");
        assertEquals(PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, res.status());
        assertTrue(res.finalUrl().endsWith("/target") || res.evidenceEvents().stream().anyMatch(e -> "META_REFRESH".equals(e.type())));
    }

    @Test
    void detectsGlobalClickHandlerAndExternalProtocolTrigger() {
        var res = createTestAnalyzer().analyzeDynamic("http://127.0.0.1:" + port + "/protocol-hijack");
        assertEquals(PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, res.status());
        assertTrue(res.evidenceEvents().stream().anyMatch(e -> "GLOBAL_CLICK_HANDLER".equals(e.type())),
            "Expected GLOBAL_CLICK_HANDLER evidence");
        assertTrue(res.evidenceEvents().stream().anyMatch(e -> "EXTERNAL_PROTOCOL_HANDLER_TRIGGER".equals(e.type())
                && e.toUrl() != null && e.toUrl().startsWith("mailto:")),
            "Expected EXTERNAL_PROTOCOL_HANDLER_TRIGGER for mailto:");
    }

    @Test
    void twentyConsecutiveLocalPopupScansDoNotLeakChromiumProcesses() {
        long before = ProcessHandle.allProcesses()
            .filter(p -> p.info().command().map(c -> c.toLowerCase().contains("chrome")).orElse(false))
            .count();

        PlaywrightBehaviorAnalyzer analyzer = createTestAnalyzer();
        ReflectionTestUtils.setField(analyzer, "globalBudgetMs", 12000L);
        for (int i = 0; i < 20; i++) {
            var res = analyzer.analyzeDynamic("http://127.0.0.1:" + port + "/popup-on-click");
            assertEquals(PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED, res.status());
        }

        long after = ProcessHandle.allProcesses()
            .filter(p -> p.info().command().map(c -> c.toLowerCase().contains("chrome")).orElse(false))
            .count();
        System.out.println("LOCAL_POPUP_20_SCAN_LEAK_CHECK: before=" + before + " after=" + after);
        assertTrue(after <= before, "Chromium processes leaked after 20 scans: before=" + before + ", after=" + after);
    }
}
