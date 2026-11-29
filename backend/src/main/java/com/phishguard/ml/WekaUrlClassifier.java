package com.phishguard.ml;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishguard.analyzer.UrlLexicalAnalyzer;
import com.phishguard.entity.MlModelEvaluation;
import com.phishguard.repository.MlModelEvaluationRepository;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import weka.classifiers.Evaluation;
import weka.classifiers.trees.RandomForest;
import weka.core.*;
import weka.core.converters.ConverterUtils.DataSource;

@Service
public class WekaUrlClassifier {

    private static final Logger logger = LoggerFactory.getLogger(WekaUrlClassifier.class);

    private static final String MODEL_NAME = "Random Forest (Weka 3.8.6)";
    private static final String DATASET_NAME = "url_phishing_dataset.arff";
    private static final String DATASET_SOURCE = "Tranco Top-1M (Benign) + OpenPhish & PhishTank Feeds (Phishing), 2026-11-29";
    private static final String DATASET_LIMITATION_NOTE =
        "Evaluated via 5-fold cross-validation on a 1,000-sample balanced lexical dataset (500 benign from Tranco, 500 phishing from OpenPhish/PhishTank). " +
        "Lexical features alone cannot detect compromised legitimate domains or dynamic cloaking; therefore ML is fused as a bounded signal alongside static, dynamic, and mutation rules.";

    private RandomForest model;
    private Instances datasetHeader;
    private RandomForest hybridModel;
    private Instances hybridHeader;
    private Map<String, Object> hybridComparisonSummary;
    private boolean modelTrained = false;
    private double modelAccuracy = 0.0;
    private EvaluationSummary evaluationSummary;

    @Autowired(required = false)
    private MlModelEvaluationRepository evaluationRepository;

    @Value("${app.ml.dataset-path:data/datasets/url_phishing_dataset.arff}")
    private String datasetPath = "data/datasets/url_phishing_dataset.arff";

    @Value("${app.ml.model-path:data/models/weka_rf_phishing.model}")
    private String modelPath = "data/models/weka_rf_phishing.model";

    public record PredictionResult(
        String predictedClass,
        double confidence,
        double phishingProbability,
        double legitimateProbability,
        boolean isModelAvailable,
        double evaluationAccuracy
    ) {}

    public record HybridPredictionResult(
        String predictedClass,
        double confidence,
        double phishingProbability,
        double legitimateProbability,
        boolean isModelAvailable,
        String modelVariant,
        String reliabilityNote,
        int datasetSampleCount
    ) {}

    public record EvaluationSummary(
        String modelName,
        String datasetName,
        String datasetSource,
        String datasetLimitations,
        int sampleCount,
        int folds,
        double accuracy,
        double precision,
        double recall,
        double f1Score,
        double[][] confusionMatrix,
        List<String> classLabels,
        List<String> features
    ) {}

    public synchronized void trainAndEvaluate() {
        try {
            File arffFile = new File(datasetPath);
            if (!arffFile.exists()) {
                logger.warn("Weka dataset not found at: {}. Creating runtime dataset header.", datasetPath);
                setupRuntimeStructure();
                return;
            }

            DataSource source = new DataSource(datasetPath);
            Instances data = source.getDataSet();
            if (data.classIndex() == -1) {
                data.setClassIndex(data.numAttributes() - 1);
            }

            this.datasetHeader = new Instances(data, 0);

            RandomForest rf = new RandomForest();
            rf.setNumIterations(100);
            rf.setMaxDepth(15);
            rf.buildClassifier(data);

            int folds = Math.min(5, data.numInstances());
            Evaluation eval = new Evaluation(data);
            eval.crossValidateModel(rf, data, folds, new java.util.Random(42));

            this.model = rf;
            this.modelAccuracy = round2(eval.pctCorrect());
            this.modelTrained = true;

            int phishingIdx = data.classAttribute().indexOfValue("phishing");
            if (phishingIdx < 0) phishingIdx = 1;

            double precision = round2(eval.precision(phishingIdx) * 100.0);
            double recall = round2(eval.recall(phishingIdx) * 100.0);
            double f1 = round2(eval.fMeasure(phishingIdx) * 100.0);
            double[][] matrix = eval.confusionMatrix();

            List<String> labels = new ArrayList<>();
            for (int i = 0; i < data.classAttribute().numValues(); i++) {
                labels.add(data.classAttribute().value(i));
            }
            List<String> features = new ArrayList<>();
            for (int i = 0; i < data.numAttributes() - 1; i++) {
                features.add(data.attribute(i).name());
            }

            this.evaluationSummary = new EvaluationSummary(
                MODEL_NAME,
                DATASET_NAME,
                DATASET_SOURCE,
                DATASET_LIMITATION_NOTE,
                data.numInstances(),
                folds,
                this.modelAccuracy,
                precision,
                recall,
                f1,
                matrix,
                labels,
                features
            );

            if (evaluationRepository != null) {
                String matrixJson = Arrays.deepToString(matrix);
                evaluationRepository.save(new MlModelEvaluation(
                    MODEL_NAME,
                    DATASET_NAME,
                    DATASET_SOURCE,
                    this.modelAccuracy,
                    precision,
                    recall,
                    f1,
                    matrixJson
                ));
            }

            File modelDest = new File(modelPath);
            if (modelDest.getParentFile() != null) {
                modelDest.getParentFile().mkdirs();
            }
            SerializationHelper.write(modelPath, rf);
            loadHybridArtifacts();

            logger.info("Random Forest URL model trained. {}-Fold CV Accuracy: {}%, Precision: {}%, Recall: {}%, F1: {}%",
                folds, modelAccuracy, precision, recall, f1);
        } catch (Exception e) {
            logger.error("Failed to train Weka Random Forest model: {}", e.getMessage(), e);
            setupRuntimeStructure();
        }
    }

    private double round2(double val) {
        if (Double.isNaN(val) || Double.isInfinite(val)) return 0.0;
        return Math.round(val * 100.0) / 100.0;
    }

    private void setupRuntimeStructure() {
        ArrayList<Attribute> attributes = new ArrayList<>();
        attributes.add(new Attribute("url_length"));
        attributes.add(new Attribute("dot_count"));
        attributes.add(new Attribute("has_https", Arrays.asList("0", "1")));
        attributes.add(new Attribute("is_ip_host", Arrays.asList("0", "1")));
        attributes.add(new Attribute("has_suspicious_words", Arrays.asList("0", "1")));
        attributes.add(new Attribute("special_char_count"));
        attributes.add(new Attribute("subdomain_count"));
        attributes.add(new Attribute("is_shortener", Arrays.asList("0", "1")));
        attributes.add(new Attribute("class", Arrays.asList("legitimate", "phishing")));

        datasetHeader = new Instances("UrlPhishingStructure", attributes, 0);
        datasetHeader.setClassIndex(datasetHeader.numAttributes() - 1);
    }

    public PredictionResult predict(UrlLexicalAnalyzer.LexicalAnalysisResult features) {
        if (!modelTrained || model == null) {
            trainAndEvaluate();
        }

        if (!modelTrained || model == null) {
            return new PredictionResult("UNKNOWN", 0.0, 0.0, 0.0, false, 0.0);
        }

        try {
            Instance inst = new DenseInstance(datasetHeader.numAttributes());
            inst.setDataset(datasetHeader);

            inst.setValue(0, features.urlLength());
            inst.setValue(1, features.dotCount());
            inst.setValue(2, features.hasHttps() ? "1" : "0");
            inst.setValue(3, features.hasIpAddress() ? "1" : "0");
            inst.setValue(4, !features.matchedSuspiciousKeywords().isEmpty() ? "1" : "0");
            inst.setValue(5, features.specialCharCount());
            inst.setValue(6, features.subdomainCount());
            inst.setValue(7, features.isShortener() ? "1" : "0");

            double[] distribution = model.distributionForInstance(inst);
            double probLegit = distribution.length > 0 ? distribution[0] : 0.5;
            double probPhish = distribution.length > 1 ? distribution[1] : 0.5;

            double classIndex = model.classifyInstance(inst);
            String predClass = datasetHeader.classAttribute().value((int) classIndex);
            double confidence = Math.max(probLegit, probPhish) * 100.0;

            return new PredictionResult(
                predClass,
                Math.round(confidence * 10.0) / 10.0,
                Math.round(probPhish * 1000.0) / 10.0,
                Math.round(probLegit * 1000.0) / 10.0,
                true,
                Math.round(modelAccuracy * 10.0) / 10.0
            );
        } catch (Exception e) {
            logger.error("Error during Weka inference: {}", e.getMessage());
            return new PredictionResult("ERROR", 0.0, 0.0, 0.0, false, modelAccuracy);
        }
    }

    private void loadHybridArtifacts() {
        try {
            Path hybridModelFile = Path.of("data", "models", "weka_rf_hybrid.model");
            if (Files.exists(hybridModelFile)) {
                this.hybridModel = (RandomForest) SerializationHelper.read(hybridModelFile.toString());
                ArrayList<Attribute> attrs = new ArrayList<>();
                for (String name : HybridFeatureExtractor.STATIC_FEATURES) attrs.add(new Attribute(name));
                for (String name : HybridFeatureExtractor.DYNAMIC_FEATURES) attrs.add(new Attribute(name));
                attrs.add(new Attribute("class", List.of("legitimate", "phishing")));
                this.hybridHeader = new Instances("hybrid_phishing_dataset", attrs, 0);
                this.hybridHeader.setClassIndex(attrs.size() - 1);
            }
            Path summaryFile = Path.of("data", "models", "hybrid_evaluation_summary.json");
            if (Files.exists(summaryFile)) {
                this.hybridComparisonSummary = new ObjectMapper().readValue(summaryFile.toFile(), new TypeReference<>() {});
            }
        } catch (Exception e) {
            logger.warn("Could not load hybrid ML artifacts: {}", e.getMessage());
        }
    }

    public HybridPredictionResult predictHybrid(
        HybridFeatureExtractor.HybridFeatures hybridFeatures,
        UrlLexicalAnalyzer.LexicalAnalysisResult lexicalFeatures,
        boolean dynamicAvailable
    ) {
        if (!modelTrained || model == null) {
            trainAndEvaluate();
        }
        int hybridCount = 102;
        if (hybridComparisonSummary != null && hybridComparisonSummary.get("datasetCounts") instanceof Map<?, ?> dc) {
            Object vt = dc.get("validTotal");
            if (vt instanceof Number n) hybridCount = n.intValue();
        }

        if (dynamicAvailable && hybridModel != null && hybridHeader != null && hybridFeatures != null) {
            try {
                Instance inst = new DenseInstance(hybridHeader.numAttributes());
                inst.setDataset(hybridHeader);
                double[] vals = hybridFeatures.toHybridArray();
                for (int i = 0; i < vals.length; i++) inst.setValue(i, vals[i]);
                double[] dist = hybridModel.distributionForInstance(inst);
                double probLegit = dist.length > 0 ? dist[0] : 0.5;
                double probPhish = dist.length > 1 ? dist[1] : 0.5;
                String predClass = hybridHeader.classAttribute().value((int) hybridModel.classifyInstance(inst));
                double conf = Math.max(probLegit, probPhish) * 100.0;
                return new HybridPredictionResult(
                    predClass,
                    Math.round(conf * 10.0) / 10.0,
                    Math.round(probPhish * 1000.0) / 10.0,
                    Math.round(probLegit * 1000.0) / 10.0,
                    true,
                    "HYBRID",
                    "Hybrid static+dynamic Random Forest (n=" + hybridCount + " live-scanned URLs; bounded fusion signal)",
                    hybridCount
                );
            } catch (Exception e) {
                logger.warn("Hybrid prediction failed, falling back to static-only: {}", e.getMessage());
            }
        }

        PredictionResult staticRes = predict(lexicalFeatures);
        return new HybridPredictionResult(
            staticRes.predictedClass(),
            staticRes.confidence(),
            staticRes.phishingProbability(),
            staticRes.legitimateProbability(),
            staticRes.isModelAvailable(),
            "static-only (dynamic unavailable)",
            "Dynamic features unavailable; fell back to static-only lexical model (n=1000; not standalone proof)",
            evaluationSummary != null ? evaluationSummary.sampleCount() : 1000
        );
    }

    public Map<String, Object> getHybridComparisonSummary() {
        if (!modelTrained) trainAndEvaluate();
        return hybridComparisonSummary;
    }

    public EvaluationSummary getEvaluationSummary() {
        if (!modelTrained || evaluationSummary == null) {
            trainAndEvaluate();
        }
        return evaluationSummary;
    }

    public double getModelAccuracy() {
        return modelAccuracy;
    }

    public boolean isModelTrained() {
        return modelTrained;
    }
}
