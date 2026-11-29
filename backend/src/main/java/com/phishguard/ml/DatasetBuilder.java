package com.phishguard.ml;

import com.phishguard.analyzer.UrlLexicalAnalyzer;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Block D: Reproducible ARFF feature-vector builder from raw Tranco, OpenPhish, and PhishTank feeds.
 * Outputs lexical-only feature vectors (no raw phishing URLs) to data/datasets/url_phishing_dataset.arff.
 */
public class DatasetBuilder {

    public static int buildDataset(Path rawDir, Path outputArff, int maxPerClass) throws IOException {
        UrlLexicalAnalyzer analyzer = new UrlLexicalAnalyzer();

        List<String> benignUrls = readTrancoUrls(rawDir.resolve("tranco_2026-11-29.csv"), maxPerClass);
        List<String> phishingUrls = new ArrayList<>();
        phishingUrls.addAll(readOpenPhishUrls(rawDir.resolve("openphish_2026-11-29.txt"), maxPerClass / 2));
        int remaining = maxPerClass - phishingUrls.size();
        phishingUrls.addAll(readPhishTankUrls(rawDir.resolve("phishtank_2026-11-29.csv"), remaining));

        if (outputArff.getParent() != null) {
            Files.createDirectories(outputArff.getParent());
        }

        int count = 0;
        try (BufferedWriter bw = Files.newBufferedWriter(outputArff, StandardCharsets.UTF_8)) {
            bw.write("@relation url_phishing_dataset\n\n");
            bw.write("@attribute url_length numeric\n");
            bw.write("@attribute dot_count numeric\n");
            bw.write("@attribute has_https {0, 1}\n");
            bw.write("@attribute is_ip_host {0, 1}\n");
            bw.write("@attribute has_suspicious_words {0, 1}\n");
            bw.write("@attribute special_char_count numeric\n");
            bw.write("@attribute subdomain_count numeric\n");
            bw.write("@attribute is_shortener {0, 1}\n");
            bw.write("@attribute class {legitimate, phishing}\n\n");
            bw.write("@data\n");
            bw.write("% Benign samples from Tranco Top-1M\n");
            for (String u : benignUrls) {
                bw.write(toArffRow(analyzer.analyze(u), "legitimate"));
                bw.write("\n");
                count++;
            }
            bw.write("% Phishing samples from OpenPhish & PhishTank\n");
            for (String u : phishingUrls) {
                bw.write(toArffRow(analyzer.analyze(u), "phishing"));
                bw.write("\n");
                count++;
            }
        }
        return count;
    }

    private static String toArffRow(UrlLexicalAnalyzer.LexicalAnalysisResult f, String label) {
        return f.urlLength() + ", "
            + f.dotCount() + ", "
            + (f.hasHttps() ? 1 : 0) + ", "
            + (f.hasIpAddress() ? 1 : 0) + ", "
            + (!f.matchedSuspiciousKeywords().isEmpty() ? 1 : 0) + ", "
            + f.specialCharCount() + ", "
            + f.subdomainCount() + ", "
            + (f.isShortener() ? 1 : 0) + ", "
            + label;
    }

    private static List<String> readTrancoUrls(Path path, int limit) throws IOException {
        List<String> out = new ArrayList<>();
        if (!Files.exists(path)) return out;
        try (BufferedReader br = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            int idx = 0;
            while ((line = br.readLine()) != null && out.size() < limit) {
                idx++;
                // Sample across ranks (every 50th) for diversity
                if (idx % 50 != 1) continue;
                String[] parts = line.split(",");
                if (parts.length >= 2) {
                    String domain = parts[1].trim();
                    if (!domain.isEmpty()) {
                        out.add("https://" + domain + "/");
                    }
                }
            }
        }
        return out;
    }

    private static List<String> readOpenPhishUrls(Path path, int limit) throws IOException {
        Set<String> out = new LinkedHashSet<>();
        if (!Files.exists(path)) return List.of();
        try (BufferedReader br = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            while ((line = br.readLine()) != null && out.size() < limit) {
                String u = line.trim();
                if (u.startsWith("http://") || u.startsWith("https://")) {
                    out.add(u);
                }
            }
        }
        return new ArrayList<>(out);
    }

    private static List<String> readPhishTankUrls(Path path, int limit) throws IOException {
        Set<String> out = new LinkedHashSet<>();
        if (!Files.exists(path)) return List.of();
        try (BufferedReader br = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line = br.readLine(); // skip header
            while ((line = br.readLine()) != null && out.size() < limit) {
                // CSV columns: phish_id,url,phish_detail_url,...
                int firstComma = line.indexOf(',');
                if (firstComma < 0) continue;
                int secondComma = line.indexOf(',', firstComma + 1);
                if (secondComma < 0) continue;
                String u = line.substring(firstComma + 1, secondComma).replace("\"", "").trim();
                if (u.startsWith("http://") || u.startsWith("https://")) {
                    out.add(u);
                }
            }
        }
        return new ArrayList<>(out);
    }

    public static void main(String[] args) throws IOException {
        Path rawDir = Path.of("data", "datasets", "raw");
        Path outArff = Path.of("data", "datasets", "url_phishing_dataset.arff");
        int total = buildDataset(rawDir, outArff, 500);
        System.out.println("Generated " + total + " ARFF instances at " + outArff.toAbsolutePath());
    }
}
