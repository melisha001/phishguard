package com.phishguard.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "ml_model_evaluations")
public class MlModelEvaluation {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "model_name", nullable = false, length = 100)
    private String modelName;

    @Column(name = "dataset_name", nullable = false, length = 150)
    private String datasetName;

    @Column(name = "dataset_source", length = 255)
    private String datasetSource;

    @Column(name = "accuracy", nullable = false)
    private double accuracy;

    @Column(name = "precision_score", nullable = false)
    private double precisionScore;

    @Column(name = "recall_score", nullable = false)
    private double recallScore;

    @Column(name = "f1_score", nullable = false)
    private double f1Score;

    @Column(name = "confusion_matrix_json", columnDefinition = "TEXT")
    private String confusionMatrixJson;

    @Column(name = "evaluated_at", updatable = false)
    private Instant evaluatedAt = Instant.now();

    public MlModelEvaluation() {}

    public MlModelEvaluation(String modelName, String datasetName, String datasetSource, double accuracy,
                             double precisionScore, double recallScore, double f1Score, String confusionMatrixJson) {
        this.modelName = modelName;
        this.datasetName = datasetName;
        this.datasetSource = datasetSource;
        this.accuracy = accuracy;
        this.precisionScore = precisionScore;
        this.recallScore = recallScore;
        this.f1Score = f1Score;
        this.confusionMatrixJson = confusionMatrixJson;
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getModelName() { return modelName; }
    public void setModelName(String modelName) { this.modelName = modelName; }
    public String getDatasetName() { return datasetName; }
    public void setDatasetName(String datasetName) { this.datasetName = datasetName; }
    public String getDatasetSource() { return datasetSource; }
    public void setDatasetSource(String datasetSource) { this.datasetSource = datasetSource; }
    public double getAccuracy() { return accuracy; }
    public void setAccuracy(double accuracy) { this.accuracy = accuracy; }
    public double getPrecisionScore() { return precisionScore; }
    public void setPrecisionScore(double precisionScore) { this.precisionScore = precisionScore; }
    public double getRecallScore() { return recallScore; }
    public void setRecallScore(double recallScore) { this.recallScore = recallScore; }
    public double getF1Score() { return f1Score; }
    public void setF1Score(double f1Score) { this.f1Score = f1Score; }
    public String getConfusionMatrixJson() { return confusionMatrixJson; }
    public void setConfusionMatrixJson(String confusionMatrixJson) { this.confusionMatrixJson = confusionMatrixJson; }
    public Instant getEvaluatedAt() { return evaluatedAt; }
    public void setEvaluatedAt(Instant evaluatedAt) { this.evaluatedAt = evaluatedAt; }
}
