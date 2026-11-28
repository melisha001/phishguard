package com.phishguard.analyzer;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class UrlLexicalAnalyzerTest {

    private final UrlLexicalAnalyzer analyzer = new UrlLexicalAnalyzer();
    private final TyposquattingDetector typosquat = new TyposquattingDetector();

    @Test
    void testLegitimateUrl() {
        UrlLexicalAnalyzer.LexicalAnalysisResult res = analyzer.analyze("https://www.google.com");
        assertTrue(res.hasHttps());
        assertFalse(res.hasIpAddress());
        assertFalse(res.isShortener());
        assertTrue(res.computedSubScore() <= 20);
    }

    @Test
    void testNumericIpAddressUrl() {
        UrlLexicalAnalyzer.LexicalAnalysisResult res = analyzer.analyze("http://192.168.1.1/login.php");
        assertTrue(res.hasIpAddress());
        assertFalse(res.hasHttps());
        assertTrue(res.computedSubScore() >= 45);
    }

    @Test
    void testTyposquattingDetection() {
        TyposquattingDetector.TyposquatResult res = typosquat.evaluate("paypa1-security.com");
        assertTrue(res.potentialImpersonation());
        assertEquals("paypal", res.targetedBrand());
    }
}
