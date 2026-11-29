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
import weka.classifiers.Evaluation;
import weka.classifiers.trees.RandomForest;
import weka.core.*;

/**
 * Phase 5: Resumable live-sandbox dataset collector (matching live scan settings) +
 * leakage-controlled grouped evaluation (75/25 split + 10-fold stratified CV) comparing:
 * (1) static_full_url, (2) static_host_only, (3) hybrid_static_dynamic, (4) hybrid_no_domain_age.
 * Includes Wilson 95% CIs, McNemar's paired test, and RF permutation importance.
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

    public record CiBounds(double estimate, double ciLow95, double ciHigh95) {}

    public record ModelMetrics(
        String modelVariant,
        int sampleCount,
        int benignCount,
        int phishingCount,
        int cvFolds,
        CiBounds cvAccuracy,
        CiBounds cvPrecision,
        CiBounds cvRecall,
        double cvF1,
        CiBounds cvFalsePositiveRate,
        double cvRocAuc,
        double[][] cvConfusionMatrix,
        int holdoutTrainSize,
        int holdoutTestSize,
        CiBounds holdoutAccuracy,
        CiBounds holdoutPrecision,
        CiBounds holdoutRecall,
        double holdoutF1,
        CiBounds holdoutFpr,
        double holdoutRocAuc,
        List<Map<String, Object>> topFeatureImportance
    ) {}

    public static void main(String[] args) throws Exception {
        int targetPerClass = args.length > 0 ? Integer.parseInt(args[0]) : 250;
        Path rawDir = Path.of("data", "datasets", "raw");
        Path progressFile = rawDir.resolve("hybrid_scan_progress_v2.jsonl");
        Path hybridArff = Path.of("data", "datasets", "hybrid_phishing_dataset.arff");
        Path hybridModelOut = Path.of("data", "models", "weka_rf_hybrid.model");
        Path evalJsonOut = Path.of("..", "docs", "samples", "hybrid_evaluation_summary.json");
        Path evalCsvOut = Path.of("..", "docs", "samples", "hybrid_evaluation_summary.csv");

        System.out.println("=== Phase 5 Hybrid Dataset Collection (targetPerClass=" + targetPerClass + ", live settings 15s/25s) ===");
        List<ScannedSample> allSamples = collectAndScan(rawDir, progressFile, targetPerClass);

        List<ScannedSample> valid = new ArrayList<>();
        Map<String, Integer> benignDrops = new LinkedHashMap<>();
        Map<String, Integer> phishDrops = new LinkedHashMap<>();
        int benignValid = 0, phishValid = 0;
        int benignMissingAge = 0, phishMissingAge = 0;
        for (ScannedSample s : allSamples) {
            if (s.dropped() || s.features() == null) {
                String r = s.dropReason() != null ? s.dropReason() : "UNKNOWN";
                if ("legitimate".equals(s.label())) benignDrops.merge(r, 1, Integer::sum);
                else phishDrops.merge(r, 1, Integer::sum);
            } else {
                valid.add(s);
                if ("legitimate".equals(s.label())) {
                    benignValid++;
                    if (s.features().domainAgeDays() < 0) benignMissingAge++;
                } else {
                    phishValid++;
                    if (s.features().domainAgeDays() < 0) phishMissingAge++;
                }
            }
        }
        System.out.println("Valid samples: total=" + valid.size() + " (benign=" + benignValid + ", phishing=" + phishValid + ")");
        System.out.println("Benign drops: " + benignDrops + " | Phishing drops: " + phishDrops);
        System.out.println("Missing domain_age_days: benign=" + benignMissingAge + "/" + benignValid
            + ", phishing=" + phishMissingAge + "/" + phishValid);

        List<ScannedSample> mainEvalSamples = new ArrayList<>(valid);
        List<ScannedSample> extraBenignTestSet = new ArrayList<>();
        String imbalanceStrategy = "stratified_cv_all_valid";
        if (phishValid > 0 && benignValid > phishValid * 1.25) {
            List<ScannedSample> allBenign = new ArrayList<>(valid.stream().filter(s -> "legitimate".equals(s.label())).toList());
            List<ScannedSample> allPhish = valid.stream().filter(s -> "phishing".equals(s.label())).toList();
            Collections.shuffle(allBenign, new Random(42));
            List<ScannedSample> keptBenign = allBenign.subList(0, phishValid);
            extraBenignTestSet.addAll(allBenign.subList(phishValid, allBenign.size()));
            mainEvalSamples = new ArrayList<>(keptBenign);
            mainEvalSamples.addAll(allPhish);
            imbalanceStrategy = "subsampled_benign_to_match_phishing_with_extra_fp_set";
            System.out.println("Imbalance strategy: " + imbalanceStrategy
                + " (main benign=" + phishValid + ", phishing=" + phishValid
                + ", extraBenignFpSet=" + extraBenignTestSet.size() + ")");
        }

        writeHybridArff(mainEvalSamples, hybridArff);

        // Grouped 75/25 split by registrable domain
        List<String> uniqueDomains = new ArrayList<>(new LinkedHashSet<>(mainEvalSamples.stream().map(ScannedSample::registrableDomain).toList()));
        Collections.shuffle(uniqueDomains, new Random(42));
        int splitIdx = (int) Math.round(uniqueDomains.size() * 0.75);
        Set<String> trainDomains = new HashSet<>(uniqueDomains.subList(0, splitIdx));
        List<ScannedSample> trainSamples = mainEvalSamples.stream().filter(s -> trainDomains.contains(s.registrableDomain())).toList();
        List<ScannedSample> testSamples = mainEvalSamples.stream().filter(s -> !trainDomains.contains(s.registrableDomain())).toList();

        List<Boolean> staticCorrect = new ArrayList<>();
        List<Boolean> hybridCorrect = new ArrayList<>();

        ModelMetrics staticFull = trainAndEvaluateVariant(mainEvalSamples, trainSamples, testSamples, "static_full_url", false, false, true, null, staticCorrect);
        ModelMetrics staticHost = trainAndEvaluateVariant(mainEvalSamples, trainSamples, testSamples, "static_host_only", false, true, true, null, null);
        ModelMetrics hybrid = trainAndEvaluateVariant(mainEvalSamples, trainSamples, testSamples, "hybrid_static_dynamic", true, false, true, hybridModelOut, hybridCorrect);
        ModelMetrics hybridNoAge = trainAndEvaluateVariant(mainEvalSamples, trainSamples, testSamples, "hybrid_no_domain_age", true, false, false, null, null);

        Map<String, Object> extraFpEval = evaluateExtraBenignSet(mainEvalSamples, extraBenignTestSet, hybridModelOut);
        Map<String, Object> mcnemar = computeMcNemar(staticCorrect, hybridCorrect);

        Map<String, Object> summary = new LinkedHashMap<>();
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("totalAttempted", allSamples.size());
        counts.put("validTotal", valid.size());
        counts.put("validBenign", benignValid);
        counts.put("validPhishing", phishValid);
        counts.put("mainEvalTotal", mainEvalSamples.size());
        counts.put("extraBenignFpTestSet", extraBenignTestSet.size());
        counts.put("imbalanceStrategy", imbalanceStrategy);
        counts.put("droppedTotal", allSamples.size() - valid.size());
        counts.put("benignDrops", benignDrops);
        counts.put("phishingDrops", phishDrops);
        counts.put("missingDomainAgeBenign", benignMissingAge);
        counts.put("missingDomainAgePhishing", phishMissingAge);
        summary.put("datasetCounts", counts);
        summary.put("extraBenignFpEval", extraFpEval);
        summary.put("staticOnly", staticFull);
        summary.put("staticHostOnly", staticHost);
        summary.put("hybrid", hybrid);
        summary.put("hybridNoDomainAge", hybridNoAge);
        summary.put("mcnemarHybridVsStatic", mcnemar);
        summary.put("limitations", List.of(
            "Dead/unreachable phishing URLs were dropped during live sandbox scanning, which biases the dataset toward longer-lived phishing campaigns.",
            "RDAP domain_age_days is -1 when missing or rate-limited (never fabricated); ablation without domain_age_days is reported separately.",
            "Grouped 75/25 split ensures no registrable domain appears in both train and test sets.",
            "/demo/safe-bank can score ~75% phishing in the ML model due to localhost/missing domain age/no TLS, so ML fusion never raises the final score without corroborating strong/lexical signals."
        ));

        if (evalJsonOut.getParent() != null) Files.createDirectories(evalJsonOut.getParent());
        MAPPER.copy().enable(SerializationFeature.INDENT_OUTPUT).writeValue(evalJsonOut.toFile(), summary);
        MAPPER.copy().enable(SerializationFeature.INDENT_OUTPUT)
            .writeValue(Path.of("data", "models", "hybrid_evaluation_summary.json").toFile(), summary);
        writeEvaluationCsv(evalCsvOut, List.of(staticFull, staticHost, hybrid, hybridNoAge));

        System.out.println("Static-Only (Full URL) CV=" + staticFull.cvAccuracy().estimate() + "% Holdout=" + staticFull.holdoutAccuracy().estimate() + "%");
        System.out.println("Static-Only (Host-Only) CV=" + staticHost.cvAccuracy().estimate() + "% Holdout=" + staticHost.holdoutAccuracy().estimate() + "%");
        System.out.println("Hybrid (Static+Dynamic) CV=" + hybrid.cvAccuracy().estimate() + "% Holdout=" + hybrid.holdoutAccuracy().estimate() + "%");
        System.out.println("Hybrid (No Domain Age)  CV=" + hybridNoAge.cvAccuracy().estimate() + "% Holdout=" + hybridNoAge.holdoutAccuracy().estimate() + "%");
        System.out.println("McNemar (Hybrid vs Static): " + mcnemar);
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
        System.out.println("Resuming from " + progressFile.getFileName() + ": benign=" + currentBenign + ", phishing=" + currentPhish);

        SafeWebContentAnalyzer webAnalyzer = new SafeWebContentAnalyzer();
        SslAndDomainAnalyzer sslAnalyzer = new SslAndDomainAnalyzer();
        UrlLexicalAnalyzer lexAnalyzer = new UrlLexicalAnalyzer();
        PlaywrightBehaviorAnalyzer pwAnalyzer = new PlaywrightBehaviorAnalyzer();
        setField(pwAnalyzer, "enabled", true);
        setField(pwAnalyzer, "blockPrivateIps", true);
        // Match live scan settings
        setField(pwAnalyzer, "timeoutMs", 15000);
        setField(pwAnalyzer, "globalBudgetMs", 25000L);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        Object writeLock = new Object();
        AtomicInteger totalProcessed = new AtomicInteger(byUrl.size());

        // 1. Benign phase stopped for good if already >= 150
        if (currentBenign < Math.min(targetPerClass, 150)) {
            List<String> trancoCandidates = readDiverseTrancoCandidates(rawDir.resolve("tranco_2026-11-29.csv"), targetPerClass * 3);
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
                    int n = totalProcessed.incrementAndGet();
                    if (n % 25 == 0) {
                        System.out.println("[PROGRESS] total=" + n + " benignValid=" + benignCount.get() + " phishValid=" + currentPhish);
                    }
                    if (!res.dropped()) {
                        benignCount.incrementAndGet();
                        if (benignCount.get() < targetPerClass) {
                            String internalUrl = findOneInternalLinkWithPath(u);
                            if (internalUrl != null && !byUrl.containsKey(internalUrl)) {
                                ScannedSample subRes = scanSingleUrl(internalUrl, regDom, "legitimate", lexAnalyzer, webAnalyzer, pwAnalyzer, sslAnalyzer);
                                appendProgress(progressFile, subRes, writeLock);
                                byUrl.put(internalUrl, subRes);
                                totalProcessed.incrementAndGet();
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

        // 2. Phishing URLs from latest OpenPhish + PhishTank (60-minute cap, fail-fast, log every 25)
        if (currentPhish < targetPerClass) {
            List<String> phishCandidates = new ArrayList<>();
            Path latestOpenPhish = findLatestOpenPhish(rawDir);
            System.out.println("Using OpenPhish feed: " + (latestOpenPhish != null ? latestOpenPhish.getFileName() : "NONE"));
            if (latestOpenPhish != null) {
                phishCandidates.addAll(readOpenPhish(latestOpenPhish, targetPerClass * 4));
            }
            phishCandidates.addAll(readPhishTank(rawDir.resolve("phishtank_2026-11-29.csv"), targetPerClass * 6));

            long deadlineMs = System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(60);
            AtomicInteger phishCount = new AtomicInteger(currentPhish);
            AtomicInteger phishAttempted = new AtomicInteger(0);
            AtomicInteger phishRunValid = new AtomicInteger(0);
            AtomicInteger phishRunDead = new AtomicInteger(0);
            ConcurrentHashMap<String, AtomicInteger> runDropReasons = new ConcurrentHashMap<>();
            List<Future<?>> futures = new ArrayList<>();
            for (String u : phishCandidates) {
                if (phishCount.get() >= targetPerClass || System.currentTimeMillis() >= deadlineMs) break;
                if (byUrl.containsKey(u)) continue;
                String regDom = HybridFeatureExtractor.extractRegistrableDomain(u);
                if (regDom.isEmpty() || !seenDomains.add(regDom)) continue;

                futures.add(pool.submit(() -> {
                    if (phishCount.get() >= targetPerClass || System.currentTimeMillis() >= deadlineMs) return;
                    ScannedSample res = scanSingleUrl(u, regDom, "phishing", lexAnalyzer, webAnalyzer, pwAnalyzer, sslAnalyzer);
                    appendProgress(progressFile, res, writeLock);
                    byUrl.put(u, res);
                    if (res.dropped()) {
                        phishRunDead.incrementAndGet();
                        String r = res.dropReason() != null ? res.dropReason() : "UNKNOWN";
                        runDropReasons.computeIfAbsent(r, k -> new AtomicInteger(0)).incrementAndGet();
                    } else {
                        phishCount.incrementAndGet();
                        phishRunValid.incrementAndGet();
                    }
                    int att = phishAttempted.incrementAndGet();
                    if (att % 25 == 0) {
                        System.out.println("[PHISH PROGRESS] attempted=" + att
                            + " runValid=" + phishRunValid.get()
                            + " totalPhishValid=" + phishCount.get()
                            + " runDead=" + phishRunDead.get()
                            + " reasons=" + runDropReasons);
                    }
                    if (att == 100) {
                        System.out.println("[PHISH YIELD @ 100] validPer100=" + phishRunValid.get() + "/100");
                    }
                }));
            }
            for (Future<?> f : futures) {
                try { f.get(); } catch (Exception ignored) {}
            }
            System.out.println("[PHISH FINAL] attempted=" + phishAttempted.get()
                + " runValid=" + phishRunValid.get()
                + " totalPhishValid=" + phishCount.get()
                + " runDead=" + phishRunDead.get()
                + " reasons=" + runDropReasons);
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
            int port = uri.getPort() > 0 ? uri.getPort() : ("https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80);
            try (java.net.Socket sock = new java.net.Socket()) {
                sock.connect(new java.net.InetSocketAddress(uri.getHost(), port), 3000);
            } catch (Exception ce) {
                return new ScannedSample(url, regDomain, label, true, "CONNECT_FAIL_FAST", null, null);
            }
            var web = webAnalyzer.analyzeSafe(url);
            var dyn = pwAnalyzer.analyzeDynamic(url, false);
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
        List<ScannedSample> fullSamples,
        List<ScannedSample> trainSamples,
        List<ScannedSample> testSamples,
        String variantName,
        boolean includeDynamic,
        boolean hostOnlyStatic,
        boolean includeDomainAge,
        Path modelOutPath,
        List<Boolean> holdoutCorrectOut
    ) throws Exception {
        Instances fullInstances = buildInstances(fullSamples, variantName, includeDynamic, hostOnlyStatic, includeDomainAge);
        int folds = Math.min(10, fullInstances.numInstances());

        RandomForest rf = new RandomForest();
        rf.setNumIterations(100);
        rf.setMaxDepth(15);
        rf.setSeed(42);
        rf.buildClassifier(fullInstances);

        Evaluation cvEval = new Evaluation(fullInstances);
        cvEval.crossValidateModel(rf, fullInstances, folds, new Random(42));

        Instances trainSet = buildInstances(trainSamples, variantName + "_train", includeDynamic, hostOnlyStatic, includeDomainAge);
        Instances testSet = buildInstances(testSamples, variantName + "_test", includeDynamic, hostOnlyStatic, includeDomainAge);
        RandomForest holdoutRf = new RandomForest();
        holdoutRf.setNumIterations(100);
        holdoutRf.setMaxDepth(15);
        holdoutRf.setSeed(42);
        holdoutRf.buildClassifier(trainSet);
        Evaluation holdEval = new Evaluation(trainSet);
        holdEval.evaluateModel(holdoutRf, testSet);

        if (holdoutCorrectOut != null) {
            for (int i = 0; i < testSet.numInstances(); i++) {
                double pred = holdoutRf.classifyInstance(testSet.instance(i));
                holdoutCorrectOut.add(pred == testSet.instance(i).classValue());
            }
        }

        // RandomForest Permutation Importance on grouped hold-out test set
        double baseAcc = holdEval.pctCorrect();
        List<Map<String, Object>> imp = new ArrayList<>();
        Random permRng = new Random(42);
        for (int attrIdx = 0; attrIdx < testSet.numAttributes() - 1; attrIdx++) {
            Instances permuted = new Instances(testSet);
            List<Double> colVals = new ArrayList<>(permuted.numInstances());
            for (int r = 0; r < permuted.numInstances(); r++) colVals.add(permuted.instance(r).value(attrIdx));
            Collections.shuffle(colVals, permRng);
            for (int r = 0; r < permuted.numInstances(); r++) permuted.instance(r).setValue(attrIdx, colVals.get(r));
            Evaluation permEval = new Evaluation(trainSet);
            permEval.evaluateModel(holdoutRf, permuted);
            double drop = round4((baseAcc - permEval.pctCorrect()) / 100.0);
            imp.add(Map.of("feature", testSet.attribute(attrIdx).name(), "importance", drop));
        }
        imp.sort((a, b) -> Double.compare((Double) b.get("importance"), (Double) a.get("importance")));
        List<Map<String, Object>> top10 = imp.subList(0, Math.min(10, imp.size()));

        if (modelOutPath != null) {
            if (modelOutPath.getParent() != null) Files.createDirectories(modelOutPath.getParent());
            SerializationHelper.write(modelOutPath.toString(), rf);
        }

        int phishIdx = 1;
        int benignCount = (int) fullSamples.stream().filter(s -> "legitimate".equals(s.label())).count();
        int phishCount = fullSamples.size() - benignCount;

        int cvPredPos = (int) (cvEval.numTruePositives(phishIdx) + cvEval.numFalsePositives(phishIdx));
        int cvActPos = (int) (cvEval.numTruePositives(phishIdx) + cvEval.numFalseNegatives(phishIdx));
        int cvActNeg = (int) (cvEval.numTrueNegatives(phishIdx) + cvEval.numFalsePositives(phishIdx));

        int hPredPos = (int) (holdEval.numTruePositives(phishIdx) + holdEval.numFalsePositives(phishIdx));
        int hActPos = (int) (holdEval.numTruePositives(phishIdx) + holdEval.numFalseNegatives(phishIdx));
        int hActNeg = (int) (holdEval.numTrueNegatives(phishIdx) + holdEval.numFalsePositives(phishIdx));

        return new ModelMetrics(
            variantName, fullSamples.size(), benignCount, phishCount, folds,
            wilsonCi((int) cvEval.correct(), fullSamples.size()),
            wilsonCi((int) cvEval.numTruePositives(phishIdx), Math.max(1, cvPredPos)),
            wilsonCi((int) cvEval.numTruePositives(phishIdx), Math.max(1, cvActPos)),
            round2(cvEval.fMeasure(phishIdx) * 100.0),
            wilsonCi((int) cvEval.numFalsePositives(phishIdx), Math.max(1, cvActNeg)),
            round4(cvEval.areaUnderROC(phishIdx)),
            cvEval.confusionMatrix(),
            trainSamples.size(), testSamples.size(),
            wilsonCi((int) holdEval.correct(), testSamples.size()),
            wilsonCi((int) holdEval.numTruePositives(phishIdx), Math.max(1, hPredPos)),
            wilsonCi((int) holdEval.numTruePositives(phishIdx), Math.max(1, hActPos)),
            round2(holdEval.fMeasure(phishIdx) * 100.0),
            wilsonCi((int) holdEval.numFalsePositives(phishIdx), Math.max(1, hActNeg)),
            round4(holdEval.areaUnderROC(phishIdx)),
            top10
        );
    }

    private static CiBounds wilsonCi(int successes, int n) {
        if (n <= 0) return new CiBounds(0.0, 0.0, 0.0);
        double p = (double) successes / n;
        double z = 1.96;
        double z2 = z * z;
        double denom = 1.0 + z2 / n;
        double center = (p + z2 / (2.0 * n)) / denom;
        double half = (z * Math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom;
        return new CiBounds(
            round2(p * 100.0),
            round2(Math.max(0.0, center - half) * 100.0),
            round2(Math.min(1.0, center + half) * 100.0)
        );
    }

    private static Map<String, Object> computeMcNemar(List<Boolean> staticCorrect, List<Boolean> hybridCorrect) {
        int b = 0; // hybrid right, static wrong
        int c = 0; // static right, hybrid wrong
        int n = Math.min(staticCorrect.size(), hybridCorrect.size());
        for (int i = 0; i < n; i++) {
            boolean s = staticCorrect.get(i);
            boolean h = hybridCorrect.get(i);
            if (h && !s) b++;
            else if (s && !h) c++;
        }
        double chi2 = (b + c) > 0 ? Math.pow(Math.max(0, Math.abs(b - c) - 1), 2) / (double) (b + c) : 0.0;
        String conclusion = (b + c) < 5
            ? "INCONCLUSIVE (too few discordant pairs: b=" + b + ", c=" + c + ")"
            : (chi2 >= 3.841 ? (b > c ? "HYBRID_BETTER (p < 0.05)" : "STATIC_BETTER (p < 0.05)") : "EQUAL / NO_SIGNIFICANT_DIFFERENCE (p >= 0.05)");
        return Map.of(
            "testSamples", n,
            "hybridRightStaticWrong_b", b,
            "staticRightHybridWrong_c", c,
            "chiSquareCorrected", round4(chi2),
            "conclusion", conclusion
        );
    }

    private static Instances buildInstances(
        List<ScannedSample> samples,
        String relName,
        boolean includeDynamic,
        boolean hostOnlyStatic,
        boolean includeDomainAge
    ) {
        ArrayList<Attribute> attrs = new ArrayList<>();
        for (String name : HybridFeatureExtractor.STATIC_FEATURES) attrs.add(new Attribute(name));
        if (includeDynamic) {
            for (String name : HybridFeatureExtractor.DYNAMIC_FEATURES) {
                if (!includeDomainAge && "domain_age_days".equals(name)) continue;
                attrs.add(new Attribute(name));
            }
        }
        attrs.add(new Attribute("class", List.of("legitimate", "phishing")));
        Instances insts = new Instances(relName, attrs, samples.size());
        insts.setClassIndex(attrs.size() - 1);

        for (ScannedSample s : samples) {
            var feat = hostOnlyStatic ? s.hostOnlyFeatures() : s.features();
            double[] rawVals = includeDynamic ? feat.toHybridArray() : feat.toStaticArray();
            double[] row = new double[attrs.size()];
            int outIdx = 0;
            for (int i = 0; i < rawVals.length; i++) {
                if (includeDynamic && !includeDomainAge && i == 8 + 13) continue; // skip domain_age_days
                row[outIdx++] = rawVals[i];
            }
            row[attrs.size() - 1] = "legitimate".equals(s.label()) ? 0.0 : 1.0;
            insts.add(new DenseInstance(1.0, row));
        }
        return insts;
    }

    private static void writeHybridArff(List<ScannedSample> samples, Path out) throws Exception {
        Instances insts = buildInstances(samples, "hybrid_phishing_dataset", true, false, true);
        if (out.getParent() != null) Files.createDirectories(out.getParent());
        Files.writeString(out, insts.toString(), StandardCharsets.UTF_8);
    }

    private static void writeEvaluationCsv(Path out, List<ModelMetrics> variants) throws Exception {
        StringBuilder sb = new StringBuilder("variant,samples,cv_acc,cv_ci_low,cv_ci_high,cv_prec,cv_rec,cv_f1,cv_fpr,cv_roc_auc,holdout_test_n,holdout_acc,holdout_ci_low,holdout_ci_high,holdout_f1,holdout_fpr\n");
        for (ModelMetrics m : variants) {
            sb.append(String.format(Locale.ROOT,
                "%s,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.4f,%d,%.2f,%.2f,%.2f,%.2f,%.2f%n",
                m.modelVariant(), m.sampleCount(),
                m.cvAccuracy().estimate(), m.cvAccuracy().ciLow95(), m.cvAccuracy().ciHigh95(),
                m.cvPrecision().estimate(), m.cvRecall().estimate(), m.cvF1(),
                m.cvFalsePositiveRate().estimate(), m.cvRocAuc(),
                m.holdoutTestSize(), m.holdoutAccuracy().estimate(), m.holdoutAccuracy().ciLow95(), m.holdoutAccuracy().ciHigh95(),
                m.holdoutF1(), m.holdoutFpr().estimate()
            ));
        }
        Files.writeString(out, sb.toString(), StandardCharsets.UTF_8);
    }

    private static List<String> readDiverseTrancoCandidates(Path path, int limit) throws Exception {
        List<String> all = new ArrayList<>();
        if (!Files.exists(path)) return all;
        try (BufferedReader br = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line; int idx = 0;
            while ((line = br.readLine()) != null) {
                idx++;
                // Sample across full 1M range (every 1200th entry) for rank diversity
                if (idx % 1200 == 1) {
                    String[] parts = line.split(",");
                    if (parts.length >= 2) all.add("https://" + parts[1].trim() + "/");
                    if (all.size() >= limit) break;
                }
            }
        }
        return all;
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

    private static Map<String, Object> evaluateExtraBenignSet(
        List<ScannedSample> trainSamples,
        List<ScannedSample> extraBenign,
        Path hybridModelPath
    ) {
        if (extraBenign.isEmpty()) {
            return Map.of("count", 0, "falsePositives", 0, "fprPercent", 0.0);
        }
        try {
            Instances extraSet = buildInstances(extraBenign, "extra_benign_fp", true, false, true);
            RandomForest rf = (RandomForest) SerializationHelper.read(hybridModelPath.toString());
            int fp = 0;
            for (int i = 0; i < extraSet.numInstances(); i++) {
                double pred = rf.classifyInstance(extraSet.instance(i));
                if (pred == 1.0) fp++;
            }
            return Map.of(
                "count", extraBenign.size(),
                "falsePositives", fp,
                "fprPercent", round2(100.0 * fp / extraBenign.size())
            );
        } catch (Exception e) {
            return Map.of("count", extraBenign.size(), "error", e.getMessage());
        }
    }

    private static Path findLatestOpenPhish(Path rawDir) {
        try (var stream = Files.list(rawDir)) {
            return stream
                .filter(p -> p.getFileName().toString().startsWith("openphish_") && p.getFileName().toString().endsWith(".txt"))
                .max(Comparator.comparing(p -> p.getFileName().toString()))
                .orElse(null);
        } catch (Exception e) {
            return null;
        }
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
