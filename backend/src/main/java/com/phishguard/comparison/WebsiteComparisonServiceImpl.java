package com.phishguard.comparison;

import com.phishguard.entity.WebsiteChangeEvent;
import com.phishguard.entity.WebsiteSnapshot;
import com.phishguard.repository.WebsiteChangeEventRepository;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Independent feature-level comparison engine for Temporal Website Mutation Detection.
 * Distinguishes benign content updates from suspicious structural/behavioural mutations.
 */
@Service
public class WebsiteComparisonServiceImpl implements WebsiteComparisonService {

    private final WebsiteChangeEventRepository changeEventRepository;

    public WebsiteComparisonServiceImpl(WebsiteChangeEventRepository changeEventRepository) {
        this.changeEventRepository = changeEventRepository;
    }

    @Override
    public WebsiteChangeEvent compareSnapshots(
        WebsiteSnapshot previous,
        WebsiteSnapshot current,
        List<String> previousIndicators,
        List<String> currentIndicators
    ) {
        List<String> added = new ArrayList<>();
        List<String> removed = new ArrayList<>();
        List<String> modified = new ArrayList<>();
        List<String> suspiciousReasons = new ArrayList<>();

        int severityRank = 0; // 0=NONE, 1=BENIGN, 2=MODERATE, 3=SUSPICIOUS, 4=CRITICAL

        // 1. Page title comparison
        String prevTitle = safeStr(previous.getPageTitle());
        String currTitle = safeStr(current.getPageTitle());
        if (!prevTitle.equals(currTitle)) {
            modified.add("Page title changed from '" + prevTitle + "' to '" + currTitle + "'");
            severityRank = Math.max(severityRank, 1);
        }

        // 2. Content & DOM hash comparison (normal evolution unless paired with riskier changes)
        boolean textChanged = !safeStr(previous.getNormalizedTextHash()).equals(safeStr(current.getNormalizedTextHash()));
        boolean domChanged = !safeStr(previous.getDomStructureHash()).equals(safeStr(current.getDomStructureHash()));
        if (textChanged || domChanged) {
            modified.add("Website text or DOM structure updated (normal content change unless paired with high-risk elements)");
            severityRank = Math.max(severityRank, 1);
        }

        // 3. Password field count changes
        if (current.getPasswordFieldCount() > previous.getPasswordFieldCount()) {
            String msg = "New password input field(s) detected (" + previous.getPasswordFieldCount() + " -> " + current.getPasswordFieldCount() + ")";
            added.add(msg);
            suspiciousReasons.add("a new password field");
            severityRank = Math.max(severityRank, 3);
        } else if (current.getPasswordFieldCount() < previous.getPasswordFieldCount()) {
            removed.add("Password input field(s) removed (" + previous.getPasswordFieldCount() + " -> " + current.getPasswordFieldCount() + ")");
            severityRank = Math.max(severityRank, 1);
        }

        // 4. Form count changes
        if (current.getFormCount() > previous.getFormCount()) {
            added.add("HTML form count increased (" + previous.getFormCount() + " -> " + current.getFormCount() + ")");
            severityRank = Math.max(severityRank, 2);
        } else if (current.getFormCount() < previous.getFormCount()) {
            removed.add("HTML form count decreased (" + previous.getFormCount() + " -> " + current.getFormCount() + ")");
            severityRank = Math.max(severityRank, 1);
        }

        // 5. External form destination changes
        Set<String> prevExtForms = parseCsvSet(previous.getExternalFormDestinations());
        Set<String> currExtForms = parseCsvSet(current.getExternalFormDestinations());
        for (String dest : currExtForms) {
            if (!prevExtForms.contains(dest)) {
                added.add("New external form submission destination: " + dest);
                suspiciousReasons.add("an external form destination (" + dest + ")");
                severityRank = Math.max(severityRank, current.getPasswordFieldCount() > 0 ? 4 : 3);
            }
        }
        for (String dest : prevExtForms) {
            if (!currExtForms.contains(dest)) {
                removed.add("External form destination removed: " + dest);
            }
        }

        // 6. Redirect destination changes
        Set<String> prevRedirects = parseCsvSet(previous.getRedirectDestinations());
        Set<String> currRedirects = parseCsvSet(current.getRedirectDestinations());
        for (String redir : currRedirects) {
            if (!prevRedirects.contains(redir)) {
                added.add("New redirect destination observed: " + redir);
                suspiciousReasons.add("a new redirect destination (" + redir + ")");
                severityRank = Math.max(severityRank, 3);
            }
        }

        // 7. SSL validity changes
        if (previous.isSslValid() && !current.isSslValid()) {
            modified.add("SSL certificate became invalid or unavailable");
            suspiciousReasons.add("loss of valid SSL");
            severityRank = Math.max(severityRank, 3);
        } else if (!previous.isSslValid() && current.isSslValid()) {
            modified.add("SSL certificate is now valid");
            severityRank = Math.max(severityRank, 1);
        }

        // 8. Suspicious keyword count changes
        if (current.getSuspiciousKeywordCount() > previous.getSuspiciousKeywordCount()) {
            modified.add("Suspicious keyword count increased (" + previous.getSuspiciousKeywordCount() + " -> " + current.getSuspiciousKeywordCount() + ")");
            suspiciousReasons.add("newly appearing suspicious keywords");
            severityRank = Math.max(severityRank, 2);
        }

        // 9. Indicator diff
        Set<String> prevIndSet = new LinkedHashSet<>(previousIndicators != null ? previousIndicators : List.of());
        Set<String> currIndSet = new LinkedHashSet<>(currentIndicators != null ? currentIndicators : List.of());
        List<String> newInds = new ArrayList<>();
        List<String> disappearedInds = new ArrayList<>();
        for (String ind : currIndSet) {
            if (!prevIndSet.contains(ind)) newInds.add(ind);
        }
        for (String ind : prevIndSet) {
            if (!currIndSet.contains(ind)) disappearedInds.add(ind);
        }

        int prevScore = previous.getRiskScore();
        int currScore = current.getRiskScore();
        int delta = currScore - prevScore;

        String severity = switch (severityRank) {
            case 4 -> "CRITICAL";
            case 3 -> "SUSPICIOUS";
            case 2 -> "MODERATE";
            case 1 -> "BENIGN";
            default -> "NONE";
        };

        StringBuilder summary = new StringBuilder();
        if (severityRank == 0) {
            summary.append("No meaningful structural or behavioural changes detected compared with scan v")
                   .append(previous.getVersionNumber()).append(". Risk score remained ").append(currScore).append(".");
        } else if (!suspiciousReasons.isEmpty()) {
            summary.append("Compared with the previous scan (v").append(previous.getVersionNumber()).append("), ")
                   .append(String.join(" and ", suspiciousReasons))
                   .append(" detected. The website risk score changed from ")
                   .append(prevScore).append(" to ").append(currScore)
                   .append(" (").append(delta >= 0 ? "+" + delta : delta).append(").");
        } else {
            summary.append("Minor or benign content updates detected compared with scan v")
                   .append(previous.getVersionNumber()).append(" (no new credential-harvesting patterns). Risk score: ")
                   .append(prevScore).append(" -> ").append(currScore).append(".");
        }

        if (!"COMPLETED".equalsIgnoreCase(current.getDynamicAnalysisStatus())) {
            summary.append(" Note: Dynamic browser analysis was ")
                   .append(current.getDynamicAnalysisStatus())
                   .append("; comparison relies on available static and network signals.");
        }

        WebsiteChangeEvent event = new WebsiteChangeEvent();
        event.setCanonicalUrl(current.getCanonicalUrl());
        event.setPreviousSnapshotId(previous.getId());
        event.setCurrentSnapshotId(current.getId());
        event.setPreviousRiskScore(prevScore);
        event.setCurrentRiskScore(currScore);
        event.setRiskScoreDelta(delta);
        event.setMutationSeverity(severity);
        event.setAddedElements(String.join(" | ", added));
        event.setRemovedElements(String.join(" | ", removed));
        event.setModifiedElements(String.join(" | ", modified));
        event.setNewIndicators(String.join(" | ", newInds));
        event.setDisappearedIndicators(String.join(" | ", disappearedInds));
        event.setChangeSummary(summary.toString());
        return event;
    }

    @Override
    @Transactional
    public WebsiteChangeEvent compareAndPersist(
        WebsiteSnapshot previous,
        WebsiteSnapshot current,
        List<String> previousIndicators,
        List<String> currentIndicators
    ) {
        WebsiteChangeEvent event = compareSnapshots(previous, current, previousIndicators, currentIndicators);
        return changeEventRepository.save(event);
    }

    private String safeStr(String s) {
        return s == null ? "" : s.trim();
    }

    private Set<String> parseCsvSet(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        Set<String> set = new LinkedHashSet<>();
        for (String part : raw.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                set.add(trimmed);
            }
        }
        return set;
    }
}
