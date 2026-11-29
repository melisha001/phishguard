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

    @Test
    void testFinalScoreEqualsSumOfContributionsAcrossCombinationsWithWeakCap() {
        // 1) Weak-only combination exceeding weakCap (uncommon TLD +8, piracy +10, third-party >= 8 -> +5 = 23 raw, capped to 15)
        var weakOnlySignals = new RiskScoringEngine.RedirectAndContentSignals(
            0, 0, false, false, 0, false, 0, 0, 0, false, false, false, 12, true, true, false, false, false, 0
        );
        var weakOnly = engine.evaluateRisk(
            0, 10, false, true, false, false,
            List.of("Domain uses uncommon or frequently abused TLD: .sarl"),
            true, List.of(), weakOnlySignals
        );
        int weakSum = weakOnly.evidenceItems().stream().mapToInt(RiskScoringEngine.EvidenceRecord::scoreContribution).sum();
        assertEquals(15, weakOnly.finalScore());
        assertEquals(weakSum, weakOnly.finalScore());
        assertEquals("LOW_RISK (limited analysis, heuristic flags present)", weakOnly.verdict());

        // 2) Weak + Strong combination (weak capped at 15 + external password +30 + brand mismatch +25 = 70)
        var weakPlusStrongSignals = new RiskScoringEngine.RedirectAndContentSignals(
            0, 0, false, false, 0, true, 0, 0, 0, false, false, false, 10, true, true, false, false, false, 0
        );
        var weakPlusStrong = engine.evaluateRisk(
            0, 20, false, true, false, true,
            List.of("Domain uses uncommon or frequently abused TLD: .top"),
            true, List.of(), weakPlusStrongSignals
        );
        int wsSum = weakPlusStrong.evidenceItems().stream().mapToInt(RiskScoringEngine.EvidenceRecord::scoreContribution).sum();
        assertEquals(70, weakPlusStrong.finalScore());
        assertEquals(wsSum, weakPlusStrong.finalScore());

        // 3) Info + Weak + Strong combination (INFO items contribute 0)
        var infoWeakStrongSignals = new RiskScoringEngine.RedirectAndContentSignals(
            1, 1, false, false, 0, false, 1, 2, 0, true, false, true, 9, true, false, true, true, true, 3
        );
        var infoWeakStrong = engine.evaluateRisk(
            20, 80, false, true, false, false,
            List.of(),
            true, List.of(), infoWeakStrongSignals
        );
        int iwsSum = infoWeakStrong.evidenceItems().stream().mapToInt(RiskScoringEngine.EvidenceRecord::scoreContribution).sum();
        assertEquals(infoWeakStrong.finalScore(), iwsSum);
        assertTrue(infoWeakStrong.evidenceItems().stream().anyMatch(e -> "INFO".equals(e.tier()) && e.scoreContribution() == 0));

        // 4) Score cap above 100 exposes evidenceSum, cap, and finalScore
        var cappedSignals = new RiskScoringEngine.RedirectAndContentSignals(
            2, 2, false, false, 2, true, 1, 0, 1, true, true, true, 10, true, false, true, true, false, 0
        );
        var capped = engine.evaluateRisk(
            30, 90, true, false, true, true,
            List.of("Domain uses uncommon or frequently abused TLD: .top"),
            true, List.of(), cappedSignals
        );
        int cappedSum = capped.evidenceItems().stream().mapToInt(RiskScoringEngine.EvidenceRecord::scoreContribution).sum();
        assertTrue(cappedSum > 100);
        assertEquals(100, capped.finalScore());
        assertEquals(cappedSum, capped.scoreBreakdown().get("evidenceSum"));
        assertEquals(100, capped.scoreBreakdown().get("cap"));
        assertEquals(100, capped.scoreBreakdown().get("finalScore"));
        assertNotNull(capped.scoreBreakdown().get("hybridFusion"));
    }
}
