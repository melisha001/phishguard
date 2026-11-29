package com.phishguard.controller;

import com.phishguard.dto.ApiResponse;
import com.phishguard.ml.WekaUrlClassifier;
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
    public ResponseEntity<ApiResponse<WekaUrlClassifier.EvaluationSummary>> getModelEvaluation() {
        return ResponseEntity.ok(ApiResponse.success(
            "ML model evaluation metrics retrieved",
            classifier.getEvaluationSummary()
        ));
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
