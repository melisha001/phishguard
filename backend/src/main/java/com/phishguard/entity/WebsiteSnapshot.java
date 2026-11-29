package com.phishguard.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "website_snapshots")
public class WebsiteSnapshot {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @JsonIgnore
    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scan_id", nullable = false, unique = true)
    private Scan scan;

    @Column(name = "scan_id", insertable = false, updatable = false)
    private Long scanId;

    @Column(name = "url_hash", length = 64)
    private String urlHash;

    @Column(name = "canonical_url", nullable = false, length = 512)
    private String canonicalUrl;

    @Column(name = "version_number", nullable = false)
    private int versionNumber = 1;

    @Column(name = "page_title", length = 500)
    private String pageTitle;

    @Column(name = "normalized_text_hash", length = 64)
    private String normalizedTextHash;

    @Column(name = "dom_structure_hash", length = 64)
    private String domStructureHash;

    @Column(name = "form_count")
    private int formCount;

    @Column(name = "password_field_count")
    private int passwordFieldCount;

    @Column(name = "external_form_destinations", columnDefinition = "TEXT")
    private String externalFormDestinations;

    @Column(name = "redirect_destinations", columnDefinition = "TEXT")
    private String redirectDestinations;

    @Column(name = "suspicious_keyword_count")
    private int suspiciousKeywordCount;

    @Column(name = "domain_name", length = 255)
    private String domainName;

    @Column(name = "ssl_valid")
    private boolean sslValid;

    @Column(name = "static_findings", columnDefinition = "TEXT")
    private String staticFindings;

    @Column(name = "dynamic_findings", columnDefinition = "TEXT")
    private String dynamicFindings;

    @Column(name = "dynamic_analysis_status", length = 20)
    private String dynamicAnalysisStatus = "UNAVAILABLE";

    @Column(name = "screenshot_path", length = 512)
    private String screenshotPath;

    @Column(name = "normalized_text", columnDefinition = "TEXT")
    private String normalizedText;

    @Column(name = "dom_skeleton", columnDefinition = "TEXT")
    private String domSkeleton;

    @Column(name = "visual_dhash", length = 16)
    private String visualDhash;

    @Column(name = "js_injected_form_detected")
    private boolean jsInjectedFormDetected;

    @Column(name = "popup_count")
    private int popupCount;

    @Column(name = "risk_score")
    private int riskScore;

    @Column(name = "risk_category", length = 30)
    private String riskCategory;

    @Column(name = "created_at", updatable = false)
    private Instant createdAt = Instant.now();

    public WebsiteSnapshot() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Scan getScan() { return scan; }
    public void setScan(Scan scan) { this.scan = scan; }
    public Long getScanId() { return scanId; }
    public void setScanId(Long scanId) { this.scanId = scanId; }
    public String getUrlHash() { return urlHash; }
    public void setUrlHash(String urlHash) { this.urlHash = urlHash; }
    public String getCanonicalUrl() { return canonicalUrl; }
    public void setCanonicalUrl(String canonicalUrl) { this.canonicalUrl = canonicalUrl; }
    public int getVersionNumber() { return versionNumber; }
    public void setVersionNumber(int versionNumber) { this.versionNumber = versionNumber; }
    public String getPageTitle() { return pageTitle; }
    public void setPageTitle(String pageTitle) { this.pageTitle = pageTitle; }
    public String getNormalizedTextHash() { return normalizedTextHash; }
    public void setNormalizedTextHash(String normalizedTextHash) { this.normalizedTextHash = normalizedTextHash; }
    public String getDomStructureHash() { return domStructureHash; }
    public void setDomStructureHash(String domStructureHash) { this.domStructureHash = domStructureHash; }
    public int getFormCount() { return formCount; }
    public void setFormCount(int formCount) { this.formCount = formCount; }
    public int getPasswordFieldCount() { return passwordFieldCount; }
    public void setPasswordFieldCount(int passwordFieldCount) { this.passwordFieldCount = passwordFieldCount; }
    public String getExternalFormDestinations() { return externalFormDestinations; }
    public void setExternalFormDestinations(String externalFormDestinations) { this.externalFormDestinations = externalFormDestinations; }
    public String getRedirectDestinations() { return redirectDestinations; }
    public void setRedirectDestinations(String redirectDestinations) { this.redirectDestinations = redirectDestinations; }
    public int getSuspiciousKeywordCount() { return suspiciousKeywordCount; }
    public void setSuspiciousKeywordCount(int suspiciousKeywordCount) { this.suspiciousKeywordCount = suspiciousKeywordCount; }
    public String getDomainName() { return domainName; }
    public void setDomainName(String domainName) { this.domainName = domainName; }
    public boolean isSslValid() { return sslValid; }
    public void setSslValid(boolean sslValid) { this.sslValid = sslValid; }
    public String getStaticFindings() { return staticFindings; }
    public void setStaticFindings(String staticFindings) { this.staticFindings = staticFindings; }
    public String getDynamicFindings() { return dynamicFindings; }
    public void setDynamicFindings(String dynamicFindings) { this.dynamicFindings = dynamicFindings; }
    public String getDynamicAnalysisStatus() { return dynamicAnalysisStatus; }
    public void setDynamicAnalysisStatus(String dynamicAnalysisStatus) { this.dynamicAnalysisStatus = dynamicAnalysisStatus; }
    public String getScreenshotPath() { return screenshotPath; }
    public void setScreenshotPath(String screenshotPath) { this.screenshotPath = screenshotPath; }
    public String getNormalizedText() { return normalizedText; }
    public void setNormalizedText(String normalizedText) { this.normalizedText = normalizedText; }
    public String getDomSkeleton() { return domSkeleton; }
    public void setDomSkeleton(String domSkeleton) { this.domSkeleton = domSkeleton; }
    public String getVisualDhash() { return visualDhash; }
    public void setVisualDhash(String visualDhash) { this.visualDhash = visualDhash; }
    public boolean isJsInjectedFormDetected() { return jsInjectedFormDetected; }
    public void setJsInjectedFormDetected(boolean jsInjectedFormDetected) { this.jsInjectedFormDetected = jsInjectedFormDetected; }
    public int getPopupCount() { return popupCount; }
    public void setPopupCount(int popupCount) { this.popupCount = popupCount; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public String getRiskCategory() { return riskCategory; }
    public void setRiskCategory(String riskCategory) { this.riskCategory = riskCategory; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
