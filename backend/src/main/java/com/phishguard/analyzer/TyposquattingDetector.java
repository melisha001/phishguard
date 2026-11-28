package com.phishguard.analyzer;

import java.util.*;
import org.springframework.stereotype.Component;

@Component
public class TyposquattingDetector {

    private static final List<String> HIGH_VALUE_BRANDS = Arrays.asList(
        "google", "paypal", "microsoft", "apple", "amazon", "netflix",
        "facebook", "instagram", "chase", "wellsfargo", "bankofamerica"
    );

    public record TyposquatResult(
        boolean potentialImpersonation,
        String targetedBrand,
        int distance,
        String rationale
    ) {}

    public TyposquatResult evaluate(String hostname) {
        if (hostname == null || hostname.trim().isEmpty()) {
            return new TyposquatResult(false, null, 0, "No hostname provided");
        }

        String host = hostname.toLowerCase();
        String domainCore = extractCoreDomain(host);

        for (String brand : HIGH_VALUE_BRANDS) {
            if (domainCore.equals(brand)) {
                return new TyposquatResult(false, brand, 0, "Exact brand match");
            }

            // Check if brand is embedded with hyphens or prefix/suffix e.g. paypa1-security
            String normalizedCore = domainCore.replace("1", "l").replace("0", "o").replace("5", "s");
            if (normalizedCore.contains(brand)) {
                return new TyposquatResult(
                    true,
                    brand,
                    1,
                    "Brand keyword or leetspeak variation embedded: " + brand
                );
            }

            int dist = computeLevenshtein(domainCore, brand);
            if (dist == 1 || (dist == 2 && domainCore.length() >= 6)) {
                return new TyposquatResult(
                    true,
                    brand,
                    dist,
                    "High similarity typosquatting targeting: " + brand
                );
            }
        }

        return new TyposquatResult(false, null, 0, "No brand impersonation detected");
    }

    private String extractCoreDomain(String host) {
        String clean = host.replaceAll("^www\\.", "");
        String[] parts = clean.split("\\.");
        if (parts.length >= 2) {
            return parts[parts.length - 2];
        }
        return parts[0];
    }

    private int computeLevenshtein(String s1, String s2) {
        int[] costs = new int[s2.length() + 1];
        for (int i = 0; i <= s1.length(); i++) {
            int lastVal = i;
            for (int j = 0; j <= s2.length(); j++) {
                if (i == 0) {
                    costs[j] = j;
                } else if (j > 0) {
                    int newVal = costs[j - 1];
                    if (s1.charAt(i - 1) != s2.charAt(j - 1)) {
                        newVal = Math.min(Math.min(newVal, lastVal), costs[j]) + 1;
                    }
                    costs[j - 1] = lastVal;
                    lastVal = newVal;
                }
            }
            if (i > 0) {
                costs[s2.length()] = lastVal;
            }
        }
        return costs[s2.length()];
    }
}
