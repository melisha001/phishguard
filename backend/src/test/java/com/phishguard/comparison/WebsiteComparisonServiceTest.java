package com.phishguard.comparison;

import com.phishguard.entity.WebsiteChangeEvent;
import com.phishguard.entity.WebsiteSnapshot;
import com.phishguard.repository.WebsiteChangeEventRepository;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.*;

@ExtendWith(MockitoExtension.class)
class WebsiteComparisonServiceTest {

    @Mock
    private WebsiteChangeEventRepository changeEventRepository;

    @InjectMocks
    private WebsiteComparisonServiceImpl comparisonService;

    private WebsiteSnapshot baseSnapshot(Long id, int version, int riskScore) {
        WebsiteSnapshot s = new WebsiteSnapshot();
        s.setId(id);
        s.setCanonicalUrl("https://portal.example.org/login");
        s.setVersionNumber(version);
        s.setPageTitle("Example Portal");
        s.setNormalizedTextHash("abc123");
        s.setDomStructureHash("dom123");
        s.setFormCount(1);
        s.setPasswordFieldCount(0);
        s.setExternalFormDestinations("");
        s.setRedirectDestinations("");
        s.setSuspiciousKeywordCount(0);
        s.setSslValid(true);
        s.setDynamicAnalysisStatus("COMPLETED");
        s.setRiskScore(riskScore);
        return s;
    }

    @Test
    void testNoMeaningfulChanges() {
        WebsiteSnapshot v1 = baseSnapshot(1L, 1, 15);
        WebsiteSnapshot v2 = baseSnapshot(2L, 2, 15);

        WebsiteChangeEvent event = comparisonService.compareSnapshots(v1, v2, List.of(), List.of());
        assertEquals("NONE", event.getMutationSeverity());
        assertEquals(0, event.getRiskScoreDelta());
        assertTrue(event.getChangeSummary().contains("No meaningful"));
    }

    @Test
    void testChangedTitleOnlyIsBenign() {
        WebsiteSnapshot v1 = baseSnapshot(1L, 1, 12);
        WebsiteSnapshot v2 = baseSnapshot(2L, 2, 14);
        v2.setPageTitle("Example Portal — Holiday Update");
        v2.setNormalizedTextHash("def456");

        WebsiteChangeEvent event = comparisonService.compareSnapshots(v1, v2, List.of(), List.of());
        assertEquals("BENIGN", event.getMutationSeverity());
        assertTrue(event.getModifiedElements().contains("Page title changed"));
    }

    @Test
    void testNewlyDetectedPasswordField() {
        WebsiteSnapshot v1 = baseSnapshot(1L, 1, 15);
        WebsiteSnapshot v2 = baseSnapshot(2L, 2, 55);
        v2.setPasswordFieldCount(1);

        WebsiteChangeEvent event = comparisonService.compareSnapshots(
            v1, v2, List.of(), List.of("Website contains a password input field")
        );
        assertEquals("CRITICAL", event.getMutationSeverity());
        assertEquals(40, event.getRiskScoreDelta());
        assertTrue(event.getAddedElements().contains("New password input field"));
        assertTrue(event.getChangeSummary().contains("new password/login form"));
    }

    @Test
    void testChangedExternalFormDestinationWithPasswordIsCritical() {
        WebsiteSnapshot v1 = baseSnapshot(1L, 1, 15);
        WebsiteSnapshot v2 = baseSnapshot(2L, 2, 76);
        v2.setPasswordFieldCount(1);
        v2.setExternalFormDestinations("evil-collect.example");

        WebsiteChangeEvent event = comparisonService.compareSnapshots(
            v1, v2, List.of(), List.of("CRITICAL: Password form submits to an external domain")
        );
        assertEquals("CRITICAL", event.getMutationSeverity());
        assertEquals(61, event.getRiskScoreDelta());
        assertTrue(event.getAddedElements().contains("evil-collect.example"));
        assertTrue(event.getChangeSummary().contains("15 to 76"));
    }

    @Test
    void testChangedRedirectDestination() {
        WebsiteSnapshot v1 = baseSnapshot(1L, 1, 15);
        WebsiteSnapshot v2 = baseSnapshot(2L, 2, 48);
        v2.setRedirectDestinations("https://redirect-trap.example/auth");

        WebsiteChangeEvent event = comparisonService.compareSnapshots(v1, v2, List.of(), List.of());
        assertEquals("CRITICAL", event.getMutationSeverity());
        assertTrue(event.getAddedElements().contains("redirect-trap.example"));
    }

    @Test
    void testIncompleteDynamicAnalysisIsNotedTransparently() {
        WebsiteSnapshot v1 = baseSnapshot(1L, 1, 15);
        WebsiteSnapshot v2 = baseSnapshot(2L, 2, 20);
        v2.setDynamicAnalysisStatus("INCOMPLETE");

        WebsiteChangeEvent event = comparisonService.compareSnapshots(v1, v2, List.of(), List.of());
        assertTrue(event.isLimitedComparison());
        assertTrue(event.getChangeSummary().toLowerCase().contains("limited"));
        assertTrue(event.getChangeSummary().contains("INCOMPLETE"));
    }

    @Test
    void testBenignNewsEditStaysBenignAndVisualShiftIsSuspicious() {
        WebsiteSnapshot v1 = baseSnapshot(1L, 1, 5);
        v1.setNormalizedText("Breaking news: markets steady today with technology stocks leading gains across major indices.");
        v1.setDomSkeleton("div>h1>p>p>footer");
        v1.setVisualDhash("0000000000000000");

        WebsiteSnapshot v2Benign = baseSnapshot(2L, 2, 5);
        v2Benign.setNormalizedTextHash("xyz789");
        v2Benign.setNormalizedText("Breaking news: markets steady today with technology and energy stocks leading gains across major indices.");
        v2Benign.setDomSkeleton("div>h1>p>p>footer");
        v2Benign.setVisualDhash("0000000000000003"); // 2 bits different -> ~96.9% visual sim

        WebsiteChangeEvent benignEv = comparisonService.compareSnapshots(v1, v2Benign, List.of(), List.of());
        assertEquals("BENIGN", benignEv.getMutationSeverity());
        assertTrue(benignEv.getTextSimilarityPercent() >= 65.0);
        assertEquals(100.0, benignEv.getDomSimilarityPercent());
        assertTrue(benignEv.getVisualSimilarityPercent() >= 75.0);

        // Big visual change (32/64 bits flipped -> 50% < 75%) -> SUSPICIOUS
        WebsiteSnapshot v3VisualShift = baseSnapshot(3L, 3, 15);
        v3VisualShift.setNormalizedText(v1.getNormalizedText());
        v3VisualShift.setDomSkeleton(v1.getDomSkeleton());
        v3VisualShift.setVisualDhash("ffffffff00000000");

        WebsiteChangeEvent visualEv = comparisonService.compareSnapshots(v1, v3VisualShift, List.of(), List.of());
        assertEquals("SUSPICIOUS", visualEv.getMutationSeverity());
        assertEquals(50.0, visualEv.getVisualSimilarityPercent());
    }

    @Test
    void testSameBrandRedirectGoogleToAboutGoogleIsBenignAndSummaryUsesFinalScores() {
        WebsiteSnapshot v3 = baseSnapshot(3L, 3, 0);
        v3.setCanonicalUrl("https://www.google.com/");
        v3.setPageTitle("Google");
        v3.setRedirectDestinations("https://about.google/?fg=1&utm_source=google-IN&utm_medium=referral&utm_campaign=hp-header");

        WebsiteSnapshot v4 = baseSnapshot(4L, 4, 0);
        v4.setCanonicalUrl("https://www.google.com/");
        v4.setPageTitle("Google");
        v4.setRedirectDestinations("https://about.google/?fg=1&utm_source=google-US&utm_medium=referral&utm_campaign=hp-header");

        // 1. utm_* param change only -> NONE (no new redirect)
        WebsiteChangeEvent utmOnlyEv = comparisonService.compareSnapshots(v3, v4, List.of(), List.of());
        assertEquals("NONE", utmOnlyEv.getMutationSeverity());

        // 2. New same-brand redirect (google.com -> about.google) -> BENIGN, not CRITICAL
        v3.setRedirectDestinations("");
        WebsiteChangeEvent sameBrandEv = comparisonService.compareSnapshots(v3, v4, List.of(), List.of());
        assertEquals("BENIGN", sameBrandEv.getMutationSeverity());
        assertTrue(sameBrandEv.getModifiedElements().contains("Same-brand/same-domain navigation observed"));
        assertFalse(sameBrandEv.getAddedElements().contains("cross-domain"));

        // 3. Final score update reflects actual scores (0 -> 30, +30) in summary & delta
        WebsiteSnapshot trap = baseSnapshot(5L, 5, 0);
        trap.setCanonicalUrl("https://www.google.com/");
        trap.setRedirectDestinations("https://evil-phish.example/login");
        WebsiteChangeEvent crossEv = comparisonService.compareSnapshots(v3, trap, List.of(), List.of());
        assertEquals("CRITICAL", crossEv.getMutationSeverity());
        org.mockito.Mockito.when(changeEventRepository.save(org.mockito.ArgumentMatchers.any()))
            .thenAnswer(inv -> inv.getArgument(0));
        WebsiteChangeEvent updated = comparisonService.updateFinalScoreAndPersist(crossEv, 30);
        assertEquals(30, updated.getCurrentRiskScore());
        assertEquals(30, updated.getRiskScoreDelta());
        assertTrue(updated.getChangeSummary().contains("changed from 0 to 30 (+30)"));
    }
}
