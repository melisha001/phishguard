package com.phishguard.controller;

import com.phishguard.dto.ApiResponse;
import com.phishguard.ml.WekaUrlClassifier;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/ml")
public class MlController {

    private final WekaUrlClassifier classifier;

    public MlController(WekaUrlClassifier classifier) {
        this.classifier = classifier;
    }

    @GetMapping("/evaluation")
    public ResponseEntity<ApiResponse<Map<String, Object>>> getModelEvaluation() {
        WekaUrlClassifier.EvaluationSummary summary = classifier.getEvaluationSummary();
        Map<String, Object> payload = new LinkedHashMap<>();
        if (summary != null) {
            payload.put("modelName", summary.modelName());
            payload.put("datasetName", summary.datasetName());
            payload.put("datasetSource", summary.datasetSource());
            payload.put("datasetLimitations", summary.datasetLimitations());
            payload.put("sampleCount", summary.sampleCount());
            payload.put("folds", summary.folds());
            payload.put("accuracy", summary.accuracy());
            payload.put("precision", summary.precision());
            payload.put("recall", summary.recall());
            payload.put("f1Score", summary.f1Score());
            payload.put("confusionMatrix", summary.confusionMatrix());
            payload.put("classLabels", summary.classLabels());
            payload.put("features", summary.features());
        }
        Map<String, Object> hybrid = classifier.getHybridComparisonSummary();
        if (hybrid != null) {
            payload.put("hybridComparison", hybrid);
        }
        return ResponseEntity.ok(ApiResponse.success("ML model evaluation metrics retrieved", payload));
    }

    @PostMapping("/retrain")
    public ResponseEntity<ApiResponse<WekaUrlClassifier.EvaluationSummary>> retrainModel() {
        classifier.trainAndEvaluate();
        return ResponseEntity.ok(ApiResponse.success(
            "ML model retrained and evaluated",
            classifier.getEvaluationSummary()
        ));
    }
}
