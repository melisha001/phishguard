package com.phishguard.ml;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.phishguard.analyzer.PlaywrightBehaviorAnalyzer;
import com.phishguard.analyzer.SafeWebContentAnalyzer;
import com.phishguard.analyzer.SslAndDomainAnalyzer;
import com.phishguard.analyzer.UrlLexicalAnalyzer;
import com.phishguard.util.SsrfGuard;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.jsoup.Jsoup;
import weka.attributeSelection.InfoGainAttributeEval;
import weka.classifiers.Evaluation;
import weka.classifiers.trees.RandomForest;
import weka.core.*;

/**
 * Phase 5: Real sandbox dataset collector (resume-able) + leakage-controlled grouped evaluation
 * comparing Static-Only (full URL), Static-Only (host-only), and Hybrid (static + dynamic) Random Forests.
 */
public class HybridDatasetPipeline {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    public record ScannedSample(
        String url,
        String registrableDomain,
        String label, // "legitimate" | "phishing"
        boolean dropped,
        String dropReason,
        HybridFeatureExtractor.HybridFeatures features,
        HybridFeatureExtractor.HybridFeatures hostOnlyFeatures
    ) {}

    public record ModelMetrics(
        String modelVariant,
        int sampleCount,
        int benignCount,
        int phishingCount,
        int cvFolds,
        double cvAccuracy,
        double cvPrecision,
        double cvRecall,
        double cvF1,
        double cvFalsePositiveRate,
        double cvRocAuc,
        double[][] cvConfusionMatrix,
        int holdoutTrainSize,
        int holdoutTestSize,
        double holdoutAccuracy,
        double holdoutPrecision,
        double holdoutRecall,
        double holdoutF1,
        double holdoutFpr,
        double holdoutRocAuc,
        List<Map<String, Object>> topFeatureImportance
    ) {}

    public static void main(String[] args) throws Exception {
        int targetPerClass = args.length > 0 ? Integer.parseInt(args[0]) : 150;
        Path rawDir = Path.of("data", "datasets", "raw");
        Path progressFile = rawDir.resolve("hybrid_scan_progress.jsonl");
        Path hybridArff = Path.of("data", "datasets", "hybrid_phishing_dataset.arff");
        Path hybridModelOut = Path.of("data", "models", "weka_rf_hybrid.model");
        Path evalJsonOut = Path.of("..", "docs", "samples", "hybrid_evaluation_summary.json");

        System.out.println("=== Phase 5 Hybrid Dataset Collection (targetPerClass=" + targetPerClass + ") ===");
        List<ScannedSample> allSamples = collectAndScan(rawDir, progressFile, targetPerClass);

        List<ScannedSample> valid = new ArrayList<>();
        Map<String, Integer> dropReasons = new LinkedHashMap<>();
        int benignValid = 0, phishValid = 0;
        for (ScannedSample s : allSamples) {
            if (s.dropped() || s.features() == null) {
                dropReasons.merge(s.dropReason() != null ? s.dropReason() : "UNKNOWN", 1, Integer::sum);
            } else {
                valid.add(s);
                if ("legitimate".equals(s.label())) benignValid++;
                else phishValid++;
            }
        }
        System.out.println("Valid samples: total=" + valid.size() + " (benign=" + benignValid + ", phishing=" + phishValid + ")");
        System.out.println("Dropped: " + dropReasons);

        writeHybridArff(valid, hybridArff);

        // Train & evaluate all 3 variants with grouped split + 10-fold stratified CV
        ModelMetrics staticFull = trainAndEvaluateVariant(valid, "static_full_url", false, false, null);
        ModelMetrics staticHost = trainAndEvaluateVariant(valid, "static_host_only", false, true, null);
        ModelMetrics hybrid = trainAndEvaluateVariant(valid, "hybrid_static_dynamic", true, false, hybridModelOut);

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("datasetCounts", Map.of(
            "totalAttempted", allSamples.size(),
            "validTotal", valid.size(),
            "validBenign", benignValid,
            "validPhishing", phishValid,
            "droppedTotal", allSamples.size() - valid.size(),
            "dropReasons", dropReasons
        ));
        summary.put("staticOnly", staticFull);
        summary.put("staticHostOnly", staticHost);
        summary.put("hybrid", hybrid);
        summary.put("limitations", List.of(
            "Dead/unreachable phishing URLs were dropped during live sandbox scanning; dataset reflects live-reachable URLs at collection time.",
            "RDAP domain age is -1 when missing or rate-limited (never fabricated).",
            "Grouped split ensures no registrable domain appears in both train and test sets."
        ));

        if (evalJsonOut.getParent() != null) Files.createDirectories(evalJsonOut.getParent());
        MAPPER.copy().enable(SerializationFeature.INDENT_OUTPUT).writeValue(evalJsonOut.toFile(), summary);
        // Also save inside data/models for runtime serving
        MAPPER.copy().enable(SerializationFeature.INDENT_OUTPUT)
            .writeValue(Path.of("data", "models", "hybrid_evaluation_summary.json").toFile(), summary);

        System.out.println("Static-Only (Full URL) CV Acc: " + staticFull.cvAccuracy() + "% | Holdout Acc: " + staticFull.holdoutAccuracy() + "%");
        System.out.println("Static-Only (Host-Only) CV Acc: " + staticHost.cvAccuracy() + "% | Holdout Acc: " + staticHost.holdoutAccuracy() + "%");
        System.out.println("Hybrid (Static+Dynamic) CV Acc: " + hybrid.cvAccuracy() + "% | Holdout Acc: " + hybrid.holdoutAccuracy() + "%");
    }

    private static List<ScannedSample> collectAndScan(Path rawDir, Path progressFile, int targetPerClass) throws Exception {
        Map<String, ScannedSample> byUrl = new LinkedHashMap<>();
        Set<String> seenDomains = ConcurrentHashMap.newKeySet();

        if (Files.exists(progressFile)) {
            try (BufferedReader br = Files.newBufferedReader(progressFile, StandardCharsets.UTF_8)) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (line.isBlank()) continue;
                    ScannedSample s = MAPPER.readValue(line, ScannedSample.class);
                    byUrl.put(s.url(), s);
                    if (!s.dropped() && s.registrableDomain() != null) {
                        seenDomains.add(s.registrableDomain());
                    }
                }
            }
        }

        int currentBenign = (int) byUrl.values().stream().filter(s -> !s.dropped() && "legitimate".equals(s.label())).count();
        int currentPhish = (int) byUrl.values().stream().filter(s -> !s.dropped() && "phishing".equals(s.label())).count();
        System.out.println("Resuming from progress file: benign=" + currentBenign + ", phishing=" + currentPhish);

        SafeWebContentAnalyzer webAnalyzer = new SafeWebContentAnalyzer();
        SslAndDomainAnalyzer sslAnalyzer = new SslAndDomainAnalyzer();
        UrlLexicalAnalyzer lexAnalyzer = new UrlLexicalAnalyzer();
        PlaywrightBehaviorAnalyzer pwAnalyzer = new PlaywrightBehaviorAnalyzer();
        setField(pwAnalyzer, "enabled", true);
        setField(pwAnalyzer, "blockPrivateIps", true);
        setField(pwAnalyzer, "timeoutMs", 5000);
        setField(pwAnalyzer, "globalBudgetMs", 10000L);

        ExecutorService pool = Executors.newFixedThreadPool(2); // Concurrency 2 as requested
        Object writeLock = new Object();

        // 1. Collect Benign URLs from Tranco (+ internal path links)
        if (currentBenign < targetPerClass) {
            List<String> trancoCandidates = readTrancoCandidates(rawDir.resolve("tranco_2026-11-29.csv"), targetPerClass * 3);
            AtomicInteger benignCount = new AtomicInteger(currentBenign);
            List<Future<?>> futures = new ArrayList<>();
            for (String u : trancoCandidates) {
                if (benignCount.get() >= targetPerClass) break;
                if (byUrl.containsKey(u)) continue;
                String regDom = HybridFeatureExtractor.extractRegistrableDomain(u);
                if (!seenDomains.add(regDom)) continue;

                futures.add(pool.submit(() -> {
                    if (benignCount.get() >= targetPerClass) return;
                    ScannedSample res = scanSingleUrl(u, regDom, "legitimate", lexAnalyzer, webAnalyzer, pwAnalyzer, sslAnalyzer);
                    appendProgress(progressFile, res, writeLock);
                    byUrl.put(u, res);
                    if (!res.dropped()) {
                        benignCount.incrementAndGet();
                        // Collect 1 internal link with path (to eliminate bare-domain vs path bias)
                        if (benignCount.get() < targetPerClass) {
                            String internalUrl = findOneInternalLinkWithPath(u);
                            if (internalUrl != null && !byUrl.containsKey(internalUrl)) {
                                ScannedSample subRes = scanSingleUrl(internalUrl, regDom, "legitimate", lexAnalyzer, webAnalyzer, pwAnalyzer, sslAnalyzer);
                                appendProgress(progressFile, subRes, writeLock);
                                byUrl.put(internalUrl, subRes);
                                if (!subRes.dropped()) benignCount.incrementAndGet();
                            }
                        }
                    }
                }));
            }
            for (Future<?> f : futures) {
                try { f.get(); } catch (Exception ignored) {}
            }
        }

        // 2. Collect Phishing URLs from OpenPhish + PhishTank
        if (currentPhish < targetPerClass) {
            List<String> phishCandidates = new ArrayList<>();
            phishCandidates.addAll(readOpenPhish(rawDir.resolve("openphish_2026-11-29.txt"), targetPerClass * 2));
            phishCandidates.addAll(readPhishTank(rawDir.resolve("phishtank_2026-11-29.csv"), targetPerClass * 2));

            AtomicInteger phishCount = new AtomicInteger(currentPhish);
            List<Future<?>> futures = new ArrayList<>();
            for (String u : phishCandidates) {
                if (phishCount.get() >= targetPerClass) break;
                if (byUrl.containsKey(u)) continue;
                String regDom = HybridFeatureExtractor.extractRegistrableDomain(u);
                if (regDom.isEmpty() || !seenDomains.add(regDom)) continue;

                futures.add(pool.submit(() -> {
                    if (phishCount.get() >= targetPerClass) return;
                    ScannedSample res = scanSingleUrl(u, regDom, "phishing", lexAnalyzer, webAnalyzer, pwAnalyzer, sslAnalyzer);
                    appendProgress(progressFile, res, writeLock);
                    byUrl.put(u, res);
                    if (!res.dropped()) phishCount.incrementAndGet();
                }));
            }
            for (Future<?> f : futures) {
                try { f.get(); } catch (Exception ignored) {}
            }
        }

        pool.shutdown();
        pool.awaitTermination(2, TimeUnit.MINUTES);
        return new ArrayList<>(byUrl.values());
    }

    private static ScannedSample scanSingleUrl(
        String url,
        String regDomain,
        String label,
        UrlLexicalAnalyzer lexAnalyzer,
        SafeWebContentAnalyzer webAnalyzer,
        PlaywrightBehaviorAnalyzer pwAnalyzer,
        SslAndDomainAnalyzer sslAnalyzer
    ) {
        try {
            URI uri = URI.create(url);
            if (!SsrfGuard.isAllowedHttpUri(uri) || SsrfGuard.isRestrictedHostOrIp(uri.getHost())) {
                return new ScannedSample(url, regDomain, label, true, "SSRF_BLOCKED", null, null);
            }
            var net = sslAnalyzer.checkDomainAndIp(uri.getHost());
            if (!net.isResolvable()) {
                return new ScannedSample(url, regDomain, label, true, "DNS_UNRESOLVABLE", null, null);
            }
            var web = webAnalyzer.analyzeSafe(url);
            var dyn = pwAnalyzer.analyzeDynamic(url);
            boolean dynOk = dyn != null && dyn.status() == PlaywrightBehaviorAnalyzer.DynamicStatus.COMPLETED;
            if (!web.contentFetched() && !dynOk) {
                String reason = web.fetchErrorReason() != null ? "HTTP_OR_FETCH_FAIL" : "UNREACHABLE";
                return new ScannedSample(url, regDomain, label, true, reason, null, null);
            }
            var ssl = "https".equalsIgnoreCase(uri.getScheme())
                ? sslAnalyzer.analyzeSsl(uri.getHost(), 443)
                : new SslAndDomainAnalyzer.SslAnalysisResult(false, "N/A", "N/A", null, 0, false, false, List.of());
            int ageDays = RdapDomainAgeLookup.lookupDomainAgeDays(regDomain);

            var lexFull = lexAnalyzer.analyze(url);
            var lexHost = lexAnalyzer.analyze(HybridFeatureExtractor.toHostOnlyUrl(url));
            var fullFeat = HybridFeatureExtractor.extract(url, lexFull, web, dyn, ssl, ageDays);
            var hostFeat = HybridFeatureExtractor.extract(HybridFeatureExtractor.toHostOnlyUrl(url), lexHost, web, dyn, ssl, ageDays);
            return new ScannedSample(url, regDomain, label, false, null, fullFeat, hostFeat);
        } catch (Exception e) {
            return new ScannedSample(url, regDomain, label, true, "EXCEPTION", null, null);
        }
    }

    private static String findOneInternalLinkWithPath(String baseUrl) {
        try {
            URI base = URI.create(baseUrl);
            var doc = Jsoup.connect(baseUrl).timeout(2500).followRedirects(true).get();
            for (var a : doc.select("a[href]")) {
                String href = a.absUrl("href");
                if (href.startsWith("http://") || href.startsWith("https://")) {
                    URI u = URI.create(href);
                    if (u.getHost() != null && u.getHost().equalsIgnoreCase(base.getHost())
                            && u.getPath() != null && u.getPath().length() > 2 && !u.getPath().equals("/")) {
                        return href;
                    }
                }
            }
        } catch (Exception ignored) {}
        return null;
    }

    private static void appendProgress(Path file, ScannedSample s, Object lock) {
        synchronized (lock) {
            try (BufferedWriter bw = Files.newBufferedWriter(file, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                bw.write(MAPPER.writeValueAsString(s));
                bw.newLine();
            } catch (Exception ignored) {}
        }
    }

    public static ModelMetrics trainAndEvaluateVariant(
        List<ScannedSample> samples,
        String variantName,
        boolean includeDynamic,
        boolean hostOnlyStatic,
        Path modelOutPath
    ) throws Exception {
        Instances fullInstances = buildInstances(samples, variantName, includeDynamic, hostOnlyStatic);
        int folds = Math.min(10, fullInstances.numInstances());

        RandomForest rf = new RandomForest();
        rf.setNumIterations(100);
        rf.setMaxDepth(15);
        rf.setSeed(42);
        rf.buildClassifier(fullInstances);

        Evaluation cvEval = new Evaluation(fullInstances);
        cvEval.crossValidateModel(rf, fullInstances, folds, new Random(42));

        // Grouped 80/20 split by registrable domain (no domain in both train and test)
        List<String> uniqueDomains = new ArrayList<>(new LinkedHashSet<>(samples.stream().map(ScannedSample::registrableDomain).toList()));
        Collections.shuffle(uniqueDomains, new Random(42));
        int splitIdx = (int) Math.round(uniqueDomains.size() * 0.8);
        Set<String> trainDomains = new HashSet<>(uniqueDomains.subList(0, splitIdx));
        List<ScannedSample> trainSamples = samples.stream().filter(s -> trainDomains.contains(s.registrableDomain())).toList();
        List<ScannedSample> testSamples = samples.stream().filter(s -> !trainDomains.contains(s.registrableDomain())).toList();

        Instances trainSet = buildInstances(trainSamples, variantName + "_train", includeDynamic, hostOnlyStatic);
        Instances testSet = buildInstances(testSamples, variantName + "_test", includeDynamic, hostOnlyStatic);
        RandomForest holdoutRf = new RandomForest();
        holdoutRf.setNumIterations(100);
        holdoutRf.setMaxDepth(15);
        holdoutRf.setSeed(42);
        holdoutRf.buildClassifier(trainSet);
        Evaluation holdEval = new Evaluation(trainSet);
        holdEval.evaluateModel(holdoutRf, testSet);

        // Top-10 feature importance via InfoGainAttributeEval
        InfoGainAttributeEval infoGain = new InfoGainAttributeEval();
        infoGain.buildEvaluator(fullInstances);
        List<Map<String, Object>> imp = new ArrayList<>();
        for (int i = 0; i < fullInstances.numAttributes() - 1; i++) {
            imp.add(Map.of(
                "feature", fullInstances.attribute(i).name(),
                "importance", round4(infoGain.evaluateAttribute(i))
            ));
        }
        imp.sort((a, b) -> Double.compare((Double) b.get("importance"), (Double) a.get("importance")));
        List<Map<String, Object>> top10 = imp.subList(0, Math.min(10, imp.size()));

        if (modelOutPath != null) {
            if (modelOutPath.getParent() != null) Files.createDirectories(modelOutPath.getParent());
            SerializationHelper.write(modelOutPath.toString(), rf);
        }

        int phishIdx = 1;
        int benignCount = (int) samples.stream().filter(s -> "legitimate".equals(s.label())).count();
        int phishCount = samples.size() - benignCount;

        return new ModelMetrics(
            variantName, samples.size(), benignCount, phishCount, folds,
            round2(cvEval.pctCorrect()),
            round2(cvEval.precision(phishIdx) * 100.0),
            round2(cvEval.recall(phishIdx) * 100.0),
            round2(cvEval.fMeasure(phishIdx) * 100.0),
            round2(cvEval.falsePositiveRate(phishIdx) * 100.0),
            round4(cvEval.areaUnderROC(phishIdx)),
            cvEval.confusionMatrix(),
            trainSamples.size(), testSamples.size(),
            round2(holdEval.pctCorrect()),
            round2(holdEval.precision(phishIdx) * 100.0),
            round2(holdEval.recall(phishIdx) * 100.0),
            round2(holdEval.fMeasure(phishIdx) * 100.0),
            round2(holdEval.falsePositiveRate(phishIdx) * 100.0),
            round4(holdEval.areaUnderROC(phishIdx)),
            top10
        );
    }

    private static Instances buildInstances(List<ScannedSample> samples, String relName, boolean includeDynamic, boolean hostOnlyStatic) {
        ArrayList<Attribute> attrs = new ArrayList<>();
        for (String name : HybridFeatureExtractor.STATIC_FEATURES) attrs.add(new Attribute(name));
        if (includeDynamic) {
            for (String name : HybridFeatureExtractor.DYNAMIC_FEATURES) attrs.add(new Attribute(name));
        }
        attrs.add(new Attribute("class", List.of("legitimate", "phishing")));
        Instances insts = new Instances(relName, attrs, samples.size());
        insts.setClassIndex(attrs.size() - 1);

        for (ScannedSample s : samples) {
            var feat = hostOnlyStatic ? s.hostOnlyFeatures() : s.features();
            double[] vals = includeDynamic ? feat.toHybridArray() : feat.toStaticArray();
            double[] row = new double[attrs.size()];
            System.arraycopy(vals, 0, row, 0, vals.length);
            row[attrs.size() - 1] = "legitimate".equals(s.label()) ? 0.0 : 1.0;
            insts.add(new DenseInstance(1.0, row));
        }
        return insts;
    }

    private static void writeHybridArff(List<ScannedSample> samples, Path out) throws Exception {
        Instances insts = buildInstances(samples, "hybrid_phishing_dataset", true, false);
        if (out.getParent() != null) Files.createDirectories(out.getParent());
        Files.writeString(out, insts.toString(), StandardCharsets.UTF_8);
    }

    private static List<String> readTrancoCandidates(Path path, int limit) throws Exception {
        List<String> out = new ArrayList<>();
        if (!Files.exists(path)) return out;
        try (BufferedReader br = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line; int idx = 0;
            while ((line = br.readLine()) != null && out.size() < limit) {
                idx++;
                if (idx % 100 != 1) continue;
                String[] parts = line.split(",");
                if (parts.length >= 2) out.add("https://" + parts[1].trim() + "/");
            }
        }
        return out;
    }

    private static List<String> readOpenPhish(Path path, int limit) throws Exception {
        List<String> out = new ArrayList<>();
        if (!Files.exists(path)) return out;
        try (BufferedReader br = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            while ((line = br.readLine()) != null && out.size() < limit) {
                String u = line.trim();
                if (u.startsWith("http://") || u.startsWith("https://")) out.add(u);
            }
        }
        return out;
    }

    private static List<String> readPhishTank(Path path, int limit) throws Exception {
        List<String> out = new ArrayList<>();
        if (!Files.exists(path)) return out;
        try (BufferedReader br = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            br.readLine();
            String line;
            while ((line = br.readLine()) != null && out.size() < limit) {
                int c1 = line.indexOf(','), c2 = c1 >= 0 ? line.indexOf(',', c1 + 1) : -1;
                if (c2 > c1) {
                    String u = line.substring(c1 + 1, c2).replace("\"", "").trim();
                    if (u.startsWith("http://") || u.startsWith("https://")) out.add(u);
                }
            }
        }
        return out;
    }

    private static void setField(Object target, String name, Object val) {
        try {
            var f = target.getClass().getDeclaredField(name);
            f.setAccessible(true);
            f.set(target, val);
        } catch (Exception ignored) {}
    }

    private static double round2(double v) { return (Double.isNaN(v) || Double.isInfinite(v)) ? 0.0 : Math.round(v * 100.0) / 100.0; }
    private static double round4(double v) { return (Double.isNaN(v) || Double.isInfinite(v)) ? 0.0 : Math.round(v * 10000.0) / 10000.0; }
}
