package com.phishguard.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "website_change_events")
public class WebsiteChangeEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "canonical_url", nullable = false, length = 512)
    private String canonicalUrl;

    @Column(name = "previous_snapshot_id", nullable = false)
    private Long previousSnapshotId;

    @Column(name = "current_snapshot_id", nullable = false)
    private Long currentSnapshotId;

    @Column(name = "previous_risk_score", nullable = false)
    private int previousRiskScore;

    @Column(name = "current_risk_score", nullable = false)
    private int currentRiskScore;

    @Column(name = "risk_score_delta", nullable = false)
    private int riskScoreDelta;

    @Column(name = "mutation_severity", nullable = false, length = 20)
    private String mutationSeverity = "NONE";

    @Column(name = "added_elements", columnDefinition = "TEXT")
    private String addedElements;

    @Column(name = "removed_elements", columnDefinition = "TEXT")
    private String removedElements;

    @Column(name = "modified_elements", columnDefinition = "TEXT")
    private String modifiedElements;

    @Column(name = "new_indicators", columnDefinition = "TEXT")
    private String newIndicators;

    @Column(name = "disappeared_indicators", columnDefinition = "TEXT")
    private String disappearedIndicators;

    @Column(name = "change_summary", nullable = false, columnDefinition = "TEXT")
    private String changeSummary;

    @Column(name = "text_similarity_percent")
    private Double textSimilarityPercent;

    @Column(name = "dom_similarity_percent")
    private Double domSimilarityPercent;

    @Column(name = "visual_similarity_percent")
    private Double visualSimilarityPercent;

    @Column(name = "limited_comparison")
    private boolean limitedComparison;

    @Column(name = "created_at", updatable = false)
    private Instant createdAt = Instant.now();

    public WebsiteChangeEvent() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getCanonicalUrl() { return canonicalUrl; }
    public void setCanonicalUrl(String canonicalUrl) { this.canonicalUrl = canonicalUrl; }
    public Long getPreviousSnapshotId() { return previousSnapshotId; }
    public void setPreviousSnapshotId(Long previousSnapshotId) { this.previousSnapshotId = previousSnapshotId; }
    public Long getCurrentSnapshotId() { return currentSnapshotId; }
    public void setCurrentSnapshotId(Long currentSnapshotId) { this.currentSnapshotId = currentSnapshotId; }
    public int getPreviousRiskScore() { return previousRiskScore; }
    public void setPreviousRiskScore(int previousRiskScore) { this.previousRiskScore = previousRiskScore; }
    public int getCurrentRiskScore() { return currentRiskScore; }
    public void setCurrentRiskScore(int currentRiskScore) { this.currentRiskScore = currentRiskScore; }
    public int getRiskScoreDelta() { return riskScoreDelta; }
    public void setRiskScoreDelta(int riskScoreDelta) { this.riskScoreDelta = riskScoreDelta; }
    public String getMutationSeverity() { return mutationSeverity; }
    public void setMutationSeverity(String mutationSeverity) { this.mutationSeverity = mutationSeverity; }
    public String getAddedElements() { return addedElements; }
    public void setAddedElements(String addedElements) { this.addedElements = addedElements; }
    public String getRemovedElements() { return removedElements; }
    public void setRemovedElements(String removedElements) { this.removedElements = removedElements; }
    public String getModifiedElements() { return modifiedElements; }
    public void setModifiedElements(String modifiedElements) { this.modifiedElements = modifiedElements; }
    public String getNewIndicators() { return newIndicators; }
    public void setNewIndicators(String newIndicators) { this.newIndicators = newIndicators; }
    public String getDisappearedIndicators() { return disappearedIndicators; }
    public void setDisappearedIndicators(String disappearedIndicators) { this.disappearedIndicators = disappearedIndicators; }
    public String getChangeSummary() { return changeSummary; }
    public void setChangeSummary(String changeSummary) { this.changeSummary = changeSummary; }
    public Double getTextSimilarityPercent() { return textSimilarityPercent; }
    public void setTextSimilarityPercent(Double textSimilarityPercent) { this.textSimilarityPercent = textSimilarityPercent; }
    public Double getDomSimilarityPercent() { return domSimilarityPercent; }
    public void setDomSimilarityPercent(Double domSimilarityPercent) { this.domSimilarityPercent = domSimilarityPercent; }
    public Double getVisualSimilarityPercent() { return visualSimilarityPercent; }
    public void setVisualSimilarityPercent(Double visualSimilarityPercent) { this.visualSimilarityPercent = visualSimilarityPercent; }
    public boolean isLimitedComparison() { return limitedComparison; }
    public void setLimitedComparison(boolean limitedComparison) { this.limitedComparison = limitedComparison; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
