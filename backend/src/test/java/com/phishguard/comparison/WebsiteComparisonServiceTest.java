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
        assertEquals("SUSPICIOUS", event.getMutationSeverity());
        assertEquals(40, event.getRiskScoreDelta());
        assertTrue(event.getAddedElements().contains("New password input field"));
        assertTrue(event.getChangeSummary().contains("new password field"));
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
        assertEquals("SUSPICIOUS", event.getMutationSeverity());
        assertTrue(event.getAddedElements().contains("redirect-trap.example"));
    }

    @Test
    void testIncompleteDynamicAnalysisIsNotedTransparently() {
        WebsiteSnapshot v1 = baseSnapshot(1L, 1, 15);
        WebsiteSnapshot v2 = baseSnapshot(2L, 2, 20);
        v2.setDynamicAnalysisStatus("INCOMPLETE");

        WebsiteChangeEvent event = comparisonService.compareSnapshots(v1, v2, List.of(), List.of());
        assertTrue(event.getChangeSummary().contains("INCOMPLETE"));
    }
}
