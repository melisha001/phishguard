package com.phishguard.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "scan_results")
public class ScanResult {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @JsonIgnore
    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scan_id", nullable = false, unique = true)
    private Scan scan;

    @Column(name = "ml_predicted_class", length = 50)
    private String mlPredictedClass;

    @Column(name = "ml_confidence")
    private Double mlConfidence;

    @Column(name = "rule_score")
    private Integer ruleScore;

    @Column(name = "final_verdict", length = 100)
    private String finalVerdict;

    @Column(name = "summary_notes", columnDefinition = "TEXT")
    private String summaryNotes;

    @Column(name = "created_at", updatable = false)
    private Instant createdAt = Instant.now();

    public ScanResult() {}

    public ScanResult(Scan scan, String mlPredictedClass, Double mlConfidence, Integer ruleScore, String finalVerdict, String summaryNotes) {
        this.scan = scan;
        this.mlPredictedClass = mlPredictedClass;
        this.mlConfidence = mlConfidence;
        this.ruleScore = ruleScore;
        this.finalVerdict = finalVerdict;
        this.summaryNotes = summaryNotes;
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Scan getScan() { return scan; }
    public void setScan(Scan scan) { this.scan = scan; }
    public String getMlPredictedClass() { return mlPredictedClass; }
    public void setMlPredictedClass(String mlPredictedClass) { this.mlPredictedClass = mlPredictedClass; }
    public Double getMlConfidence() { return mlConfidence; }
    public void setMlConfidence(Double mlConfidence) { this.mlConfidence = mlConfidence; }
    public Integer getRuleScore() { return ruleScore; }
    public void setRuleScore(Integer ruleScore) { this.ruleScore = ruleScore; }
    public String getFinalVerdict() { return finalVerdict; }
    public void setFinalVerdict(String finalVerdict) { this.finalVerdict = finalVerdict; }
    public String getSummaryNotes() { return summaryNotes; }
    public void setSummaryNotes(String summaryNotes) { this.summaryNotes = summaryNotes; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
