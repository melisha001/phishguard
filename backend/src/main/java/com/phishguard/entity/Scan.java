package com.phishguard.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "scans")
public class Scan {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @JsonIgnore
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id")
    private User user;

    @Column(name = "scan_type", nullable = false, length = 20)
    private String scanType;

    @Column(name = "target_input", nullable = false, columnDefinition = "TEXT")
    private String targetInput;

    @Column(name = "risk_score", nullable = false)
    private int riskScore;

    @Column(name = "risk_category", nullable = false, length = 30)
    private String riskCategory;

    @Column(name = "status", length = 30)
    private String status = "COMPLETED";

    @Column(name = "created_at", updatable = false)
    private Instant createdAt = Instant.now();

    public Scan() {}

    public Scan(User user, String scanType, String targetInput, int riskScore, String riskCategory) {
        this.user = user;
        this.scanType = scanType;
        this.targetInput = targetInput;
        this.riskScore = riskScore;
        this.riskCategory = riskCategory;
        this.status = "COMPLETED";
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }
    public String getScanType() { return scanType; }
    public void setScanType(String scanType) { this.scanType = scanType; }
    public String getTargetInput() { return targetInput; }
    public void setTargetInput(String targetInput) { this.targetInput = targetInput; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public String getRiskCategory() { return riskCategory; }
    public void setRiskCategory(String riskCategory) { this.riskCategory = riskCategory; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
