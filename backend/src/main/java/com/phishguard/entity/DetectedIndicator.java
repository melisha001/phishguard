package com.phishguard.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "detected_indicators")
public class DetectedIndicator {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @JsonIgnore
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scan_id", nullable = false)
    private Scan scan;

    @Column(name = "category", nullable = false, length = 80)
    private String category;

    @Column(name = "indicator_title", nullable = false, length = 200)
    private String indicatorTitle;

    @Column(name = "severity", nullable = false, length = 20)
    private String severity;

    @Column(name = "weight", nullable = false)
    private int weight = 5;

    @Column(name = "description", columnDefinition = "TEXT")
    private String description;

    @Column(name = "created_at", updatable = false)
    private Instant createdAt = Instant.now();

    public DetectedIndicator() {}

    public DetectedIndicator(Scan scan, String category, String indicatorTitle, String severity, int weight, String description) {
        this.scan = scan;
        this.category = category;
        this.indicatorTitle = indicatorTitle;
        this.severity = severity;
        this.weight = weight;
        this.description = description;
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Scan getScan() { return scan; }
    public void setScan(Scan scan) { this.scan = scan; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public String getIndicatorTitle() { return indicatorTitle; }
    public void setIndicatorTitle(String indicatorTitle) { this.indicatorTitle = indicatorTitle; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public int getWeight() { return weight; }
    public void setWeight(int weight) { this.weight = weight; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
