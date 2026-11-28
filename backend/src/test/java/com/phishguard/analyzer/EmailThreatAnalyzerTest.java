package com.phishguard.analyzer;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class EmailThreatAnalyzerTest {

    private final EmailThreatAnalyzer analyzer = new EmailThreatAnalyzer();

    @Test
    void testPhishingEmailDetection() {
        String phish = "URGENT: Your account has been suspended! Immediate action required to verify your password: http://paypa1-security.com/login";
        EmailThreatAnalyzer.EmailAnalysisResult result = analyzer.analyzeEmail(phish, "support@paypal.gmail.com");

        assertTrue(result.urgencyDetected());
        assertTrue(result.credentialRequestDetected());
        assertEquals(1, result.detectedUrls().size());
        assertTrue(result.computedScore() >= 60);
    }

    @Test
    void testLegitimateEmail() {
        String legit = "Hi team, the monthly analytics report is available for review on the internal portal.";
        EmailThreatAnalyzer.EmailAnalysisResult result = analyzer.analyzeEmail(legit, "lead@company.com");

        assertFalse(result.urgencyDetected());
        assertFalse(result.credentialRequestDetected());
        assertTrue(result.computedScore() <= 25);
    }
}
