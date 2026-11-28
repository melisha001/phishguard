package com.phishguard.service;

import com.phishguard.analyzer.UrlLexicalAnalyzer;
import com.phishguard.service.impl.RiskScoringEngineImpl;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class RiskScoringEngineTest {

    private final RiskScoringEngineImpl engine = new RiskScoringEngineImpl();

    @Test
    void testHttpOnlyWebsiteIsNotClassifiedAsPhishing() {
        UrlLexicalAnalyzer lexicalAnalyzer = new UrlLexicalAnalyzer();
        var lexical = lexicalAnalyzer.analyze("http://example-blog.org/articles/welcome");

        var result = engine.evaluateRisk(
            lexical.computedSubScore(),
            10,
            false,
            true,
            false,
            false,
            lexical.warnings(),
            true,
            List.of()
        );

        assertTrue(result.finalScore() <= 20, "Plain HTTP website without other indicators should remain LOW_RISK");
        assertEquals(RiskScoringEngine.RiskCategory.LOW_RISK, result.category());
    }

    @Test
    void testInconclusiveStateWhenDataInsufficient() {
        var result = engine.evaluateRisk(
            0,
            null,
            false,
            false,
            false,
            false,
            List.of("DNS lookup failed"),
            false,
            List.of("DNS_RESOLUTION", "STATIC_WEB_CONTENT", "SSL_HANDSHAKE")
        );

        assertEquals(RiskScoringEngine.RiskCategory.INCONCLUSIVE, result.category());
        assertFalse(result.analysisComplete());
        assertEquals(3, result.unavailableModules().size());
    }

    @Test
    void testDeduplicatesIndicatorsAndSeparatesRuleScore() {
        var result = engine.evaluateRisk(
            40,
            90,
            true,
            false,
            false,
            true,
            List.of("Duplicate warning", "Duplicate warning"),
            true,
            List.of()
        );

        assertTrue(result.finalScore() >= 80);
        assertEquals(result.finalScore(), result.ruleScore(), "Final score must equal sum of tier contributions (ML is experimental/reference-only)");
        long dupCount = result.detectedIndicators().stream().filter(s -> s.equals("Duplicate warning")).count();
        assertEquals(1, dupCount, "Duplicate warnings must be deduplicated");
    }
}
