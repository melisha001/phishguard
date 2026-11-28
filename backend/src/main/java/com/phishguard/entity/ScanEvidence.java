package com.phishguard.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;

@Entity
@Table(name = "scan_evidences")
public class ScanEvidence {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @JsonIgnore
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scan_id", nullable = false)
    private Scan scan;

    @Column(name = "category", nullable = false, length = 64)
    private String category;

    @Column(name = "tier", nullable = false, length = 16)
    private String tier; // INFO, WEAK, STRONG

    @Column(name = "description", nullable = false, columnDefinition = "TEXT")
    private String description;

    @Column(name = "severity", nullable = false, length = 20)
    private String severity;

    @Column(name = "timestamp_ms")
    private Long timestampMs;

    @Column(name = "trigger_type", length = 24)
    private String trigger; // LOAD, SCROLL, CLICK, TAP, STATIC

    @Column(name = "clicked_element", length = 255)
    private String clickedElement;

    @Column(name = "declared_href", columnDefinition = "TEXT")
    private String declaredHref;

    @Column(name = "actual_destination", columnDefinition = "TEXT")
    private String actualDestination;

    @Column(name = "script_source", columnDefinition = "TEXT")
    private String scriptSource;

    @Column(name = "score_contribution", nullable = false)
    private int scoreContribution;

    public ScanEvidence() {}

    public ScanEvidence(
        Scan scan,
        String category,
        String tier,
        String description,
        String severity,
        Long timestampMs,
        String trigger,
        String clickedElement,
        String declaredHref,
        String actualDestination,
        String scriptSource,
        int scoreContribution
    ) {
        this.scan = scan;
        this.category = category;
        this.tier = tier;
        this.description = description;
        this.severity = severity;
        this.timestampMs = timestampMs;
        this.trigger = trigger;
        this.clickedElement = clickedElement;
        this.declaredHref = declaredHref;
        this.actualDestination = actualDestination;
        this.scriptSource = scriptSource;
        this.scoreContribution = scoreContribution;
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Scan getScan() { return scan; }
    public void setScan(Scan scan) { this.scan = scan; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public String getTier() { return tier; }
    public void setTier(String tier) { this.tier = tier; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public Long getTimestampMs() { return timestampMs; }
    public void setTimestampMs(Long timestampMs) { this.timestampMs = timestampMs; }
    public String getTrigger() { return trigger; }
    public void setTrigger(String trigger) { this.trigger = trigger; }
    public String getClickedElement() { return clickedElement; }
    public void setClickedElement(String clickedElement) { this.clickedElement = clickedElement; }
    public String getDeclaredHref() { return declaredHref; }
    public void setDeclaredHref(String declaredHref) { this.declaredHref = declaredHref; }
    public String getActualDestination() { return actualDestination; }
    public void setActualDestination(String actualDestination) { this.actualDestination = actualDestination; }
    public String getScriptSource() { return scriptSource; }
    public void setScriptSource(String scriptSource) { this.scriptSource = scriptSource; }
    public int getScoreContribution() { return scoreContribution; }
    public void setScoreContribution(int scoreContribution) { this.scoreContribution = scoreContribution; }
}
