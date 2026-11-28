package com.phishguard.analyzer;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

@Disabled("Manual live diagnostic for moviesda.sarl 3-mode comparison")
class MoviesdaDiagnosticTest {

    @Test
    void runThreeModeDiagnostic() {
        String url = "https://www.moviesda.sarl/";
        PlaywrightBehaviorAnalyzer analyzer = new PlaywrightBehaviorAnalyzer();
        ReflectionTestUtils.setField(analyzer, "enabled", true);
        ReflectionTestUtils.setField(analyzer, "blockPrivateIps", true);
        ReflectionTestUtils.setField(analyzer, "timeoutMs", 8000);
        ReflectionTestUtils.setField(analyzer, "globalBudgetMs", 45000L);

        runMode(analyzer, "MODE_1_HEADLESS_BUNDLED_CHROMIUM", url, true, null);
        runMode(analyzer, "MODE_2_HEADLESS_REAL_CHROME", url, true, "chrome");
        runMode(analyzer, "MODE_3_HEADED_REAL_CHROME", url, false, "chrome");
    }

    private void runMode(PlaywrightBehaviorAnalyzer analyzer, String label, String url, boolean headless, String channel) {
        System.out.println("=== " + label + " ===");
        List<String> logs = Collections.synchronizedList(new ArrayList<>());
        try {
            var res = analyzer.analyzeDynamicDiagnostic(url, headless, channel, logs);
            System.out.println("status=" + res.status() + " reason=" + res.statusReason());
            System.out.println("finalUrl=" + res.finalUrl() + " redirects=" + res.redirectCount()
                + " crossDomain=" + res.crossDomainRedirectCount() + " popups=" + res.popupCount()
                + " overlay=" + res.clickHijackOverlayDetected() + " thirdParty=" + res.thirdPartyDomainCount());
            System.out.println("externalDomains=" + res.observedExternalRequestDomains());
            System.out.println("chain=" + res.redirectChain());
            System.out.println("evidenceCount=" + res.evidenceEvents().size());
            for (var ev : res.evidenceEvents()) {
                System.out.println("  EV: " + ev);
            }
            for (String l : logs) {
                System.out.println("  LOG: " + l);
            }
        } catch (Exception e) {
            System.out.println("FAILED: " + e.getMessage());
        }
    }
}
