package com.phishguard.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "scans")
public class Scan {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "public_id", nullable = false, unique = true, length = 36)
    private String publicId = UUID.randomUUID().toString();

    @Column(name = "scan_type", nullable = false, length = 20)
    private String scanType;

    @Column(name = "target_input", nullable = false, columnDefinition = "TEXT")
    private String targetInput;

    @Column(name = "url_hash", length = 64)
    private String urlHash;

    @Column(name = "risk_score")
    private Integer riskScore;

    @Column(name = "risk_category", nullable = false, length = 30)
    private String riskCategory;

    @Column(name = "status", length = 30)
    private String status = "COMPLETED";

    @Column(name = "created_at", updatable = false)
    private Instant createdAt = Instant.now();

    public Scan() {}

    public Scan(String scanType, String targetInput, Integer riskScore, String riskCategory) {
        this.scanType = scanType;
        this.targetInput = targetInput;
        this.riskScore = riskScore;
        this.riskCategory = riskCategory;
        this.status = "COMPLETED";
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getPublicId() { return publicId; }
    public void setPublicId(String publicId) { this.publicId = publicId; }
    public String getScanType() { return scanType; }
    public void setScanType(String scanType) { this.scanType = scanType; }
    public String getTargetInput() { return targetInput; }
    public void setTargetInput(String targetInput) { this.targetInput = targetInput; }
    public String getUrlHash() { return urlHash; }
    public void setUrlHash(String urlHash) { this.urlHash = urlHash; }
    public Integer getRiskScore() { return riskScore; }
    public void setRiskScore(Integer riskScore) { this.riskScore = riskScore; }
    public String getRiskCategory() { return riskCategory; }
    public void setRiskCategory(String riskCategory) { this.riskCategory = riskCategory; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
