package com.phishguard.analyzer;

import java.net.URI;
import java.util.*;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

@Component
public class UrlLexicalAnalyzer {

    private static final Pattern IP_PATTERN = Pattern.compile(
        "^((25[0-5]|(2[0-4]|1\\d|[1-9]|)\\d)(\\.(?!$)|$)){4}$"
    );

    private static final Set<String> SHORTENERS = new HashSet<>(Arrays.asList(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "adf.ly", "cutt.ly"
    ));

    private static final List<String> SUSPICIOUS_WORDS = Arrays.asList(
        "login", "verify", "secure", "account", "banking", "update", "signin",
        "confirm", "password", "credential", "wallet", "paypal", "apple", "support"
    );

    private static final Set<String> UNCOMMON_OR_ABUSED_TLDS = new HashSet<>(Arrays.asList(
        "sarl", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan",
        "work", "icu", "buzz", "rest", "cfd", "cam", "monster", "sbs", "zip", "mov"
    ));

    public record LexicalAnalysisResult(
        int urlLength,
        int dotCount,
        int specialCharCount,
        boolean hasIpAddress,
        boolean isShortener,
        boolean hasHttps,
        int subdomainCount,
        List<String> matchedSuspiciousKeywords,
        int computedSubScore,
        List<String> warnings
    ) {}

    public LexicalAnalysisResult analyze(String rawUrl) {
        List<String> warnings = new ArrayList<>();
        List<String> detectedKeywords = new ArrayList<>();

        if (rawUrl == null || rawUrl.trim().isEmpty()) {
            warnings.add("Empty URL provided");
            return new LexicalAnalysisResult(0, 0, 0, false, false, false, 0, detectedKeywords, 50, warnings);
        }

        String target = rawUrl.trim();
        boolean hasHttps = target.toLowerCase().startsWith("https://");

        String host = "";
        try {
            URI uri = URI.create(target.contains("://") ? target : "http://" + target);
            host = uri.getHost() != null ? uri.getHost().toLowerCase() : "";
        } catch (Exception e) {
            warnings.add("Malformed URL syntax");
        }

        int length = target.length();
        int dots = (int) target.chars().filter(ch -> ch == '.').count();
        int specialChars = (int) target.chars().filter(ch -> !Character.isLetterOrDigit(ch) && ch != '/' && ch != ':').count();

        boolean isIp = host.length() > 0 && IP_PATTERN.matcher(host).matches();
        boolean isShortener = SHORTENERS.contains(host);

        int subdomainCount = 0;
        if (!host.isEmpty() && !isIp) {
            String[] parts = host.split("\\.");
            if (parts.length > 2) {
                subdomainCount = parts.length - 2;
            }
        }

        String lowerUrl = target.toLowerCase();
        for (String word : SUSPICIOUS_WORDS) {
            if (lowerUrl.contains(word)) {
                detectedKeywords.add(word);
            }
        }

        int score = 0;
        if (isIp) {
            score += 30;
            warnings.add("URL host uses numeric IP address instead of domain");
        }
        if (isShortener) {
            score += 20;
            warnings.add("URL uses redirection shortening service");
        }
        if (!hasHttps) {
            score += 15;
            warnings.add("Connection uses unencrypted HTTP (lacks TLS encryption; not phishing by itself)");
        }
        if (target.contains("@")) {
            score += 25;
            warnings.add("URL contains '@' authority obfuscation pattern");
        }
        int schemeEnd = target.indexOf("://");
        String afterScheme = schemeEnd >= 0 ? target.substring(schemeEnd + 3) : target;
        if (afterScheme.contains("//")) {
            score += 15;
            warnings.add("Suspicious double-slash redirect pattern in URL path");
        }
        if (length > 75) {
            score += 15;
            warnings.add("Abnormally long URL string (>75 characters)");
        }
        if (dots > 3) {
            score += 10;
            warnings.add("High number of dots in URL path/host");
        }
        if (subdomainCount >= 2) {
            score += 15;
            warnings.add("Multiple nested subdomains detected");
        }
        if (!detectedKeywords.isEmpty()) {
            score += Math.min(25, detectedKeywords.size() * 10);
            warnings.add("Suspicious security keywords present: " + String.join(", ", detectedKeywords));
        }
        if (!host.isEmpty() && !isIp) {
            int lastDot = host.lastIndexOf('.');
            if (lastDot > 0 && lastDot < host.length() - 1) {
                String tld = host.substring(lastDot + 1);
                if (UNCOMMON_OR_ABUSED_TLDS.contains(tld)) {
                    score += 15;
                    warnings.add("Domain uses uncommon or frequently abused TLD: ." + tld);
                }
            }
        }

        int finalScore = Math.min(100, score);

        return new LexicalAnalysisResult(
            length,
            dots,
            specialChars,
            isIp,
            isShortener,
            hasHttps,
            subdomainCount,
            detectedKeywords,
            finalScore,
            warnings
        );
    }
}
