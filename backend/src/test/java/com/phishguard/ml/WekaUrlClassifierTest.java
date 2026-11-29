package com.phishguard.ml;

import com.phishguard.analyzer.UrlLexicalAnalyzer;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import static org.junit.jupiter.api.Assertions.*;

class WekaUrlClassifierTest {

    @Test
    void testModelTrainingEvaluationAndInference() {
        WekaUrlClassifier classifier = new WekaUrlClassifier();
        ReflectionTestUtils.setField(classifier, "datasetPath", "data/datasets/url_phishing_dataset.arff");
        ReflectionTestUtils.setField(classifier, "modelPath", "data/models/weka_rf_phishing.model");

        classifier.trainAndEvaluate();
        assertTrue(classifier.isModelTrained());
        assertTrue(classifier.getModelAccuracy() > 70.0);

        WekaUrlClassifier.EvaluationSummary summary = classifier.getEvaluationSummary();
        assertNotNull(summary);
        assertTrue(summary.precision() > 70.0);
        assertTrue(summary.recall() > 70.0);
        assertTrue(summary.f1Score() > 70.0);
        assertEquals(2, summary.confusionMatrix().length);
        assertEquals(1000, summary.sampleCount());
        assertTrue(summary.datasetSource().contains("Tranco"));
        assertTrue(summary.datasetLimitations().contains("1,000-sample"));

        UrlLexicalAnalyzer lexicalAnalyzer = new UrlLexicalAnalyzer();
        UrlLexicalAnalyzer.LexicalAnalysisResult features = lexicalAnalyzer.analyze("http://192.168.1.1/paypal/verify.php");

        WekaUrlClassifier.PredictionResult prediction = classifier.predict(features);
        assertNotNull(prediction);
        assertTrue(prediction.isModelAvailable());
        assertEquals("phishing", prediction.predictedClass());
        assertTrue(prediction.phishingProbability() > 50.0);

        var hybridFeat = HybridFeatureExtractor.extract("http://192.168.1.1/paypal/verify.php", features, null, null, null, -1);
        var fallbackPred = classifier.predictHybrid(hybridFeat, features, false);
        assertEquals("static-only (dynamic unavailable)", fallbackPred.modelVariant());

        var hybridPred = classifier.predictHybrid(hybridFeat, features, true);
        assertTrue(hybridPred.isModelAvailable());
        assertEquals("HYBRID", hybridPred.modelVariant());
        assertNotNull(classifier.getHybridComparisonSummary());
    }
}
