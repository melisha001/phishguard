package com.phishguard.analyzer;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import static org.junit.jupiter.api.Assertions.*;

class PlaywrightBehaviorAnalyzerTest {

    @Test
    void testBlocksPrivateAndLocalhostTargetsBeforeBrowserLaunch() {
        PlaywrightBehaviorAnalyzer analyzer = new PlaywrightBehaviorAnalyzer();
        ReflectionTestUtils.setField(analyzer, "enabled", true);
        ReflectionTestUtils.setField(analyzer, "blockPrivateIps", true);

        var res = analyzer.analyzeDynamic("http://127.0.0.1:8080/login");
        assertEquals(PlaywrightBehaviorAnalyzer.DynamicStatus.UNAVAILABLE, res.status());
        assertTrue(res.warnings().stream().anyMatch(w -> w.contains("SSRF blocked")));
    }

    @Test
    void testGracefulUnavailableFallbackWhenDisabled() {
        PlaywrightBehaviorAnalyzer analyzer = new PlaywrightBehaviorAnalyzer();
        ReflectionTestUtils.setField(analyzer, "enabled", false);

        var res = analyzer.analyzeDynamic("https://example.com");
        assertEquals(PlaywrightBehaviorAnalyzer.DynamicStatus.UNAVAILABLE, res.status());
        assertTrue(res.statusReason().toLowerCase().contains("disabled"));
    }
}
