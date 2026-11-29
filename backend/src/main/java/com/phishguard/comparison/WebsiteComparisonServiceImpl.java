package com.phishguard.comparison;

import com.phishguard.entity.WebsiteChangeEvent;
import com.phishguard.entity.WebsiteSnapshot;
import com.phishguard.repository.WebsiteChangeEventRepository;
import com.phishguard.util.PerceptualHashUtil;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Independent feature-level comparison engine for Temporal Website Mutation Detection.
 * Distinguishes benign content updates from suspicious/critical structural & behavioural mutations.
 */
@Service
public class WebsiteComparisonServiceImpl implements WebsiteComparisonService {

    private final WebsiteChangeEventRepository changeEventRepository;

    @Value("${app.mutation.text-similarity-suspicious-threshold:65.0}")
    private double textSimilarityThreshold = 65.0;

    @Value("${app.mutation.dom-similarity-suspicious-threshold:65.0}")
    private double domSimilarityThreshold = 65.0;

    @Value("${app.mutation.visual-similarity-suspicious-threshold:75.0}")
    private double visualSimilarityThreshold = 75.0;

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

        // 2. Quantitative similarity metrics (Text, DOM, Visual dHash)
        Double textSim = computeTextSimilarityPercent(
            previous.getNormalizedText(), current.getNormalizedText(),
            previous.getNormalizedTextHash(), current.getNormalizedTextHash()
        );
        Double domSim = computeDomSimilarityPercent(
            previous.getDomSkeleton(), current.getDomSkeleton(),
            previous.getDomStructureHash(), current.getDomStructureHash()
        );
        Double visualSim = PerceptualHashUtil.computeSimilarityPercent(
            previous.getVisualDhash(), current.getVisualDhash()
        );

        boolean textChanged = !safeStr(previous.getNormalizedTextHash()).equals(safeStr(current.getNormalizedTextHash()));
        boolean domChanged = !safeStr(previous.getDomStructureHash()).equals(safeStr(current.getDomStructureHash()));
        if (textChanged || domChanged) {
            modified.add("Website text or DOM structure updated (Text similarity: "
                + (textSim != null ? textSim + "%" : "N/A")
                + ", DOM similarity: " + (domSim != null ? domSim + "%" : "N/A") + ")");
            severityRank = Math.max(severityRank, 1);
        }

        if (textSim != null && textSim < textSimilarityThreshold) {
            suspiciousReasons.add("sharp text similarity drop (" + textSim + "% < " + textSimilarityThreshold + "%)");
            severityRank = Math.max(severityRank, 3);
        }
        if (domSim != null && domSim < domSimilarityThreshold) {
            suspiciousReasons.add("major DOM structure change (" + domSim + "% < " + domSimilarityThreshold + "%)");
            severityRank = Math.max(severityRank, 3);
        }
        if (visualSim != null && visualSim < visualSimilarityThreshold) {
            modified.add("Visual layout shifted significantly (Visual similarity: " + visualSim + "%)");
            suspiciousReasons.add("visual similarity below threshold (" + visualSim + "% < " + visualSimilarityThreshold + "%)");
            severityRank = Math.max(severityRank, 3);
        }

        // 3. Password / JS-injected form changes (CRITICAL)
        if (current.getPasswordFieldCount() > previous.getPasswordFieldCount()) {
            String msg = "New password input field(s) detected (" + previous.getPasswordFieldCount() + " -> " + current.getPasswordFieldCount() + ")";
            added.add(msg);
            suspiciousReasons.add("a new password/login form");
            severityRank = Math.max(severityRank, 4);
        } else if (current.getPasswordFieldCount() < previous.getPasswordFieldCount()) {
            removed.add("Password input field(s) removed (" + previous.getPasswordFieldCount() + " -> " + current.getPasswordFieldCount() + ")");
            severityRank = Math.max(severityRank, 1);
        }

        if (!previous.isJsInjectedFormDetected() && current.isJsInjectedFormDetected()) {
            added.add("JavaScript-injected password/login form appeared");
            suspiciousReasons.add("a JS-injected login form");
            severityRank = Math.max(severityRank, 4);
        }

        // 4. Form count changes
        if (current.getFormCount() > previous.getFormCount()) {
            added.add("HTML form count increased (" + previous.getFormCount() + " -> " + current.getFormCount() + ")");
            severityRank = Math.max(severityRank, 2);
        } else if (current.getFormCount() < previous.getFormCount()) {
            removed.add("HTML form count decreased (" + previous.getFormCount() + " -> " + current.getFormCount() + ")");
            severityRank = Math.max(severityRank, 1);
        }

        // 5. External form destination changes (CRITICAL)
        Set<String> prevExtForms = parseCsvSet(previous.getExternalFormDestinations());
        Set<String> currExtForms = parseCsvSet(current.getExternalFormDestinations());
        for (String dest : currExtForms) {
            if (!prevExtForms.contains(dest)) {
                added.add("New external form submission destination: " + dest);
                suspiciousReasons.add("an external form destination (" + dest + ")");
                severityRank = Math.max(severityRank, 4);
            }
        }
        for (String dest : prevExtForms) {
            if (!currExtForms.contains(dest)) {
                removed.add("External form destination removed: " + dest);
            }
        }

        // 6. Redirect destination & popup changes
        Set<String> prevRedirects = parseCsvSet(previous.getRedirectDestinations());
        Set<String> currRedirects = parseCsvSet(current.getRedirectDestinations());
        Set<String> prevNormRedirects = new LinkedHashSet<>();
        for (String pr : prevRedirects) {
            prevNormRedirects.add(stripTrackingQueryParams(pr));
        }
        for (String redir : currRedirects) {
            String normRedir = stripTrackingQueryParams(redir);
            if (!prevRedirects.contains(redir) && !prevNormRedirects.contains(normRedir)) {
                if (isSameBrandOrDomainRedirect(current.getCanonicalUrl(), redir)) {
                    modified.add("Same-brand/same-domain navigation observed: " + redir);
                    severityRank = Math.max(severityRank, 1);
                } else {
                    added.add("New cross-domain redirect destination observed: " + redir);
                    suspiciousReasons.add("a new cross-domain redirect destination (" + redir + ")");
                    severityRank = Math.max(severityRank, 4);
                }
            }
        }
        if (current.getPopupCount() > previous.getPopupCount()) {
            added.add("New popup/new-tab behavior appeared (" + previous.getPopupCount() + " -> " + current.getPopupCount() + ")");
            suspiciousReasons.add("new popup behavior");
            severityRank = Math.max(severityRank, 3);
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
        if (delta >= 30) {
            severityRank = Math.max(severityRank, 4);
        }

        String severity = switch (severityRank) {
            case 4 -> "CRITICAL";
            case 3 -> "SUSPICIOUS";
            case 2 -> "MODERATE";
            case 1 -> "BENIGN";
            default -> "NONE";
        };

        boolean limited = !"COMPLETED".equalsIgnoreCase(current.getDynamicAnalysisStatus());

        String summaryText = buildChangeSummary(
            severityRank, limited, previous.getVersionNumber(),
            current.getDynamicAnalysisStatus(), suspiciousReasons,
            prevScore, currScore, delta
        );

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
        event.setTextSimilarityPercent(textSim);
        event.setDomSimilarityPercent(domSim);
        event.setVisualSimilarityPercent(visualSim);
        event.setLimitedComparison(limited);
        event.setChangeSummary(summaryText);
        return event;
    }

    @Override
    @Transactional
    public WebsiteChangeEvent updateFinalScoreAndPersist(WebsiteChangeEvent event, int finalCurrentScore) {
        if (event == null) return null;
        int prevScore = event.getPreviousRiskScore();
        int delta = finalCurrentScore - prevScore;
        event.setCurrentRiskScore(finalCurrentScore);
        event.setRiskScoreDelta(delta);
        if (delta >= 30) {
            event.setMutationSeverity("CRITICAL");
        }
        String summary = safeStr(event.getChangeSummary());
        String deltaStr = delta >= 0 ? "+" + delta : String.valueOf(delta);
        summary = summary.replaceAll(
            "The website risk score changed from \\d+ to \\d+ \\([+-]?\\d+\\)\\.",
            "The website risk score changed from " + prevScore + " to " + finalCurrentScore + " (" + deltaStr + ")."
        );
        summary = summary.replaceAll(
            "Risk score: \\d+ -> \\d+\\.",
            "Risk score: " + prevScore + " -> " + finalCurrentScore + "."
        );
        summary = summary.replaceAll(
            "Risk score remained \\d+\\.",
            "Risk score: " + prevScore + " -> " + finalCurrentScore + "."
        );
        event.setChangeSummary(summary);
        return changeEventRepository.save(event);
    }

    private String buildChangeSummary(
        int severityRank,
        boolean limited,
        int prevVersion,
        String dynamicStatus,
        List<String> suspiciousReasons,
        int prevScore,
        int currScore,
        int delta
    ) {
        StringBuilder summary = new StringBuilder();
        if (severityRank == 0) {
            summary.append(limited ? "Comparison is limited (" : "No meaningful structural or behavioural changes detected compared with scan v")
                   .append(limited ? dynamicStatus + "); no static differences observed vs scan v" : "")
                   .append(prevVersion).append(". Risk score remained ").append(currScore).append(".");
        } else if (!suspiciousReasons.isEmpty()) {
            summary.append("Compared with the previous scan (v").append(prevVersion).append("), ")
                   .append(String.join(" and ", suspiciousReasons))
                   .append(" detected. The website risk score changed from ")
                   .append(prevScore).append(" to ").append(currScore)
                   .append(" (").append(delta >= 0 ? "+" + delta : delta).append(").");
        } else {
            summary.append("Minor or benign content updates detected compared with scan v")
                   .append(prevVersion).append(" (no new credential-harvesting patterns). Risk score: ")
                   .append(prevScore).append(" -> ").append(currScore).append(".");
        }
        if (limited && severityRank > 0) {
            summary.append(" Comparison is limited (dynamic analysis status: ")
                   .append(dynamicStatus).append(").");
        }
        return summary.toString();
    }

    private String stripTrackingQueryParams(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) return "";
        try {
            java.net.URI u = java.net.URI.create(rawUrl.trim());
            String query = u.getRawQuery();
            if (query == null || query.isBlank()) {
                return rawUrl.trim();
            }
            List<String> kept = new ArrayList<>();
            for (String param : query.split("&")) {
                String lower = param.toLowerCase(Locale.ROOT);
                if (lower.startsWith("utm_") || lower.startsWith("fg=") || lower.startsWith("fbclid=")
                        || lower.startsWith("gclid=") || lower.startsWith("ref=")) {
                    continue;
                }
                kept.add(param);
            }
            String base = rawUrl.substring(0, rawUrl.indexOf('?'));
            return kept.isEmpty() ? base : base + "?" + String.join("&", kept);
        } catch (Exception e) {
            return rawUrl.trim();
        }
    }

    private boolean isSameBrandOrDomainRedirect(String canonicalUrl, String redirectTarget) {
        try {
            java.net.URI origin = java.net.URI.create(safeStr(canonicalUrl));
            java.net.URI target = java.net.URI.create(safeStr(redirectTarget));
            String originHost = origin.getHost();
            String targetHost = target.getHost();
            if (originHost == null || targetHost == null) return false;
            originHost = originHost.toLowerCase(Locale.ROOT).replaceFirst("^www\\.", "");
            targetHost = targetHost.toLowerCase(Locale.ROOT).replaceFirst("^www\\.", "");
            if (originHost.equals(targetHost)) return true;
            String originReg = extractRegistrableDomain(originHost);
            String targetReg = extractRegistrableDomain(targetHost);
            if (!originReg.isEmpty() && originReg.equals(targetReg)) return true;

            String originStem = extractBrandStem(originReg);
            String targetStem = extractBrandStem(targetReg);
            String originTld = extractTld(originReg);
            String targetTld = extractTld(targetReg);
            Set<String> genericOrReservedTlds = Set.of(
                "example", "test", "invalid", "localhost",
                "com", "org", "net", "edu", "gov", "mil", "int",
                "info", "biz", "io", "co", "ai", "dev", "app", "xyz", "site", "online", "top", "club"
            );
            boolean targetIsBrandTld = !genericOrReservedTlds.contains(targetTld) && originStem.equals(targetTld);
            boolean originIsBrandTld = !genericOrReservedTlds.contains(originTld) && targetStem.equals(originTld);
            if (originStem.length() >= 3 && (originStem.equals(targetStem) || targetIsBrandTld || originIsBrandTld)) {
                return true;
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private String extractRegistrableDomain(String host) {
        String[] parts = host.split("\\.");
        if (parts.length <= 2) return host;
        String last = parts[parts.length - 1];
        String secondLast = parts[parts.length - 2];
        if (last.length() == 2 && Set.of("co", "com", "org", "net", "gov", "edu", "ac").contains(secondLast) && parts.length >= 3) {
            return parts[parts.length - 3] + "." + secondLast + "." + last;
        }
        return secondLast + "." + last;
    }

    private String extractBrandStem(String regDomain) {
        int idx = regDomain.indexOf('.');
        return idx > 0 ? regDomain.substring(0, idx) : regDomain;
    }

    private String extractTld(String regDomain) {
        int idx = regDomain.lastIndexOf('.');
        return idx > 0 ? regDomain.substring(idx + 1) : "";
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

    /**
     * Hybrid text similarity: 50% token Jaccard + 50% normalized Levenshtein on bounded 600-char prefix.
     */
    public Double computeTextSimilarityPercent(String t1, String t2, String h1, String h2) {
        if ((t1 == null || t1.isBlank()) && (t2 == null || t2.isBlank())) {
            if (h1 != null && !h1.isBlank() && h1.equals(h2)) return 100.0;
            return null;
        }
        String a = safeStr(t1);
        String b = safeStr(t2);
        if (a.equals(b)) return 100.0;
        if (a.isEmpty() || b.isEmpty()) return 0.0;

        double jaccard = tokenJaccard(Arrays.asList(a.toLowerCase(Locale.ROOT).split("\\s+")),
                                      Arrays.asList(b.toLowerCase(Locale.ROOT).split("\\s+")));
        String pa = a.length() > 600 ? a.substring(0, 600) : a;
        String pb = b.length() > 600 ? b.substring(0, 600) : b;
        int dist = levenshtein(pa, pb);
        double levSim = 1.0 - ((double) dist / Math.max(pa.length(), pb.length()));
        return round2((0.5 * jaccard + 0.5 * levSim) * 100.0);
    }

    public Double computeDomSimilarityPercent(String d1, String d2, String h1, String h2) {
        if ((d1 == null || d1.isBlank()) && (d2 == null || d2.isBlank())) {
            if (h1 != null && !h1.isBlank() && h1.equals(h2)) return 100.0;
            return null;
        }
        String a = safeStr(d1);
        String b = safeStr(d2);
        if (a.equals(b)) return 100.0;
        if (a.isEmpty() || b.isEmpty()) return 0.0;

        double jaccard = tokenJaccard(Arrays.asList(a.split(">")), Arrays.asList(b.split(">")));
        return round2(jaccard * 100.0);
    }

    private double tokenJaccard(List<String> t1, List<String> t2) {
        Set<String> s1 = new HashSet<>();
        for (String s : t1) if (!s.isBlank()) s1.add(s);
        Set<String> s2 = new HashSet<>();
        for (String s : t2) if (!s.isBlank()) s2.add(s);
        if (s1.isEmpty() && s2.isEmpty()) return 1.0;
        if (s1.isEmpty() || s2.isEmpty()) return 0.0;
        Set<String> inter = new HashSet<>(s1);
        inter.retainAll(s2);
        Set<String> union = new HashSet<>(s1);
        union.addAll(s2);
        return (double) inter.size() / union.size();
    }

    private int levenshtein(String s1, String s2) {
        int[] prev = new int[s2.length() + 1];
        int[] curr = new int[s2.length() + 1];
        for (int j = 0; j <= s2.length(); j++) prev[j] = j;
        for (int i = 1; i <= s1.length(); i++) {
            curr[0] = i;
            for (int j = 1; j <= s2.length(); j++) {
                int cost = s1.charAt(i - 1) == s2.charAt(j - 1) ? 0 : 1;
                curr[j] = Math.min(Math.min(curr[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            int[] tmp = prev; prev = curr; curr = tmp;
        }
        return prev[s2.length()];
    }

    private double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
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
