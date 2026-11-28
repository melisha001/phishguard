package com.phishguard.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;

@Entity
@Table(name = "email_scans")
public class EmailScan {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @JsonIgnore
    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scan_id", nullable = false, unique = true)
    private Scan scan;

    @Column(name = "sender_input", length = 255)
    private String senderInput;

    @Column(name = "detected_phrases", columnDefinition = "TEXT")
    private String detectedPhrases;

    @Column(name = "extracted_urls", columnDefinition = "TEXT")
    private String extractedUrls;

    @Column(name = "urgency_detected")
    private boolean urgencyDetected;

    @Column(name = "credential_request_detected")
    private boolean credentialRequestDetected;

    @Column(name = "financial_request_detected")
    private boolean financialRequestDetected;

    public EmailScan() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Scan getScan() { return scan; }
    public void setScan(Scan scan) { this.scan = scan; }
    public String getSenderInput() { return senderInput; }
    public void setSenderInput(String senderInput) { this.senderInput = senderInput; }
    public String getDetectedPhrases() { return detectedPhrases; }
    public void setDetectedPhrases(String detectedPhrases) { this.detectedPhrases = detectedPhrases; }
    public String getExtractedUrls() { return extractedUrls; }
    public void setExtractedUrls(String extractedUrls) { this.extractedUrls = extractedUrls; }
    public boolean isUrgencyDetected() { return urgencyDetected; }
    public void setUrgencyDetected(boolean urgencyDetected) { this.urgencyDetected = urgencyDetected; }
    public boolean isCredentialRequestDetected() { return credentialRequestDetected; }
    public void setCredentialRequestDetected(boolean credentialRequestDetected) { this.credentialRequestDetected = credentialRequestDetected; }
    public boolean isFinancialRequestDetected() { return financialRequestDetected; }
    public void setFinancialRequestDetected(boolean financialRequestDetected) { this.financialRequestDetected = financialRequestDetected; }
}
