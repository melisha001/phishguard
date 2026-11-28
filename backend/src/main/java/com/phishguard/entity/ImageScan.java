package com.phishguard.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;

@Entity
@Table(name = "image_scans")
public class ImageScan {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @JsonIgnore
    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scan_id", nullable = false, unique = true)
    private Scan scan;

    @Column(name = "original_file_name", length = 255)
    private String originalFileName;

    @Column(name = "matched_brand_name", length = 150)
    private String matchedBrandName;

    @Column(name = "similarity_score")
    private double similarityScore;

    @Column(name = "extracted_ocr_text", columnDefinition = "TEXT")
    private String extractedOcrText;

    @Column(name = "impersonation_flag")
    private boolean impersonationFlag;

    public ImageScan() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Scan getScan() { return scan; }
    public void setScan(Scan scan) { this.scan = scan; }
    public String getOriginalFileName() { return originalFileName; }
    public void setOriginalFileName(String originalFileName) { this.originalFileName = originalFileName; }
    public String getMatchedBrandName() { return matchedBrandName; }
    public void setMatchedBrandName(String matchedBrandName) { this.matchedBrandName = matchedBrandName; }
    public double getSimilarityScore() { return similarityScore; }
    public void setSimilarityScore(double similarityScore) { this.similarityScore = similarityScore; }
    public String getExtractedOcrText() { return extractedOcrText; }
    public void setExtractedOcrText(String extractedOcrText) { this.extractedOcrText = extractedOcrText; }
    public boolean isImpersonationFlag() { return impersonationFlag; }
    public void setImpersonationFlag(boolean impersonationFlag) { this.impersonationFlag = impersonationFlag; }
}
