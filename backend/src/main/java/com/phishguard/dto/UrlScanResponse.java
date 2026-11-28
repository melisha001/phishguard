package com.phishguard.dto;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public class UrlScanResponse {

    private Long scanId;
    private String scanPublicId;
    private String scannedUrl;
    private Integer riskScore;
    private String riskCategory;
    private String verdict;
    private List<String> detectedIndicators;
    private List<String> recommendations;
    private Map<String, Object> lexicalAttributes;
    private Map<String, Object> machineLearningResult;
    private Map<String, Object> domainAndSslResult;
    private Map<String, Object> webContentResult;
    private Map<String, Object> dynamicBehaviorResult;
    private Long websiteSnapshotId;
    private Map<String, Object> mutationSummary;
    private Integer ruleScore;
    private boolean analysisComplete = true;
    private List<String> unavailableModules;
    private List<Map<String, Object>> evidenceItems;
    private Map<String, Object> scoreBreakdown;
    private boolean demoMode;
    private Instant timestamp;

    public UrlScanResponse() {
        this.timestamp = Instant.now();
    }

    public UrlScanResponse(Long scanId, String scannedUrl, Integer riskScore, String riskCategory, String verdict,
                           List<String> detectedIndicators, List<String> recommendations,
                           Map<String, Object> lexicalAttributes, Map<String, Object> machineLearningResult,
                           Map<String, Object> domainAndSslResult, Map<String, Object> webContentResult) {
        this.scanId = scanId;
        this.scannedUrl = scannedUrl;
        this.riskScore = riskScore;
        this.riskCategory = riskCategory;
        this.verdict = verdict;
        this.detectedIndicators = detectedIndicators;
        this.recommendations = recommendations;
        this.lexicalAttributes = lexicalAttributes;
        this.machineLearningResult = machineLearningResult;
        this.domainAndSslResult = domainAndSslResult;
        this.webContentResult = webContentResult;
        this.timestamp = Instant.now();
    }

    public Long getScanId() { return scanId; }
    public void setScanId(Long scanId) { this.scanId = scanId; }
    public String getScanPublicId() { return scanPublicId; }
    public void setScanPublicId(String scanPublicId) { this.scanPublicId = scanPublicId; }
    public String getScannedUrl() { return scannedUrl; }
    public void setScannedUrl(String scannedUrl) { this.scannedUrl = scannedUrl; }
    public Integer getRiskScore() { return riskScore; }
    public void setRiskScore(Integer riskScore) { this.riskScore = riskScore; }
    public String getRiskCategory() { return riskCategory; }
    public void setRiskCategory(String riskCategory) { this.riskCategory = riskCategory; }
    public String getVerdict() { return verdict; }
    public void setVerdict(String verdict) { this.verdict = verdict; }
    public List<String> getDetectedIndicators() { return detectedIndicators; }
    public void setDetectedIndicators(List<String> detectedIndicators) { this.detectedIndicators = detectedIndicators; }
    public List<String> getRecommendations() { return recommendations; }
    public void setRecommendations(List<String> recommendations) { this.recommendations = recommendations; }
    public Map<String, Object> getLexicalAttributes() { return lexicalAttributes; }
    public void setLexicalAttributes(Map<String, Object> lexicalAttributes) { this.lexicalAttributes = lexicalAttributes; }
    public Map<String, Object> getMachineLearningResult() { return machineLearningResult; }
    public void setMachineLearningResult(Map<String, Object> machineLearningResult) { this.machineLearningResult = machineLearningResult; }
    public Map<String, Object> getDomainAndSslResult() { return domainAndSslResult; }
    public void setDomainAndSslResult(Map<String, Object> domainAndSslResult) { this.domainAndSslResult = domainAndSslResult; }
    public Map<String, Object> getWebContentResult() { return webContentResult; }
    public void setWebContentResult(Map<String, Object> webContentResult) { this.webContentResult = webContentResult; }
    public Map<String, Object> getDynamicBehaviorResult() { return dynamicBehaviorResult; }
    public void setDynamicBehaviorResult(Map<String, Object> dynamicBehaviorResult) { this.dynamicBehaviorResult = dynamicBehaviorResult; }
    public Long getWebsiteSnapshotId() { return websiteSnapshotId; }
    public void setWebsiteSnapshotId(Long websiteSnapshotId) { this.websiteSnapshotId = websiteSnapshotId; }
    public Map<String, Object> getMutationSummary() { return mutationSummary; }
    public void setMutationSummary(Map<String, Object> mutationSummary) { this.mutationSummary = mutationSummary; }
    public Integer getRuleScore() { return ruleScore; }
    public void setRuleScore(Integer ruleScore) { this.ruleScore = ruleScore; }
    public boolean isAnalysisComplete() { return analysisComplete; }
    public void setAnalysisComplete(boolean analysisComplete) { this.analysisComplete = analysisComplete; }
    public List<String> getUnavailableModules() { return unavailableModules; }
    public void setUnavailableModules(List<String> unavailableModules) { this.unavailableModules = unavailableModules; }
    public List<Map<String, Object>> getEvidenceItems() { return evidenceItems; }
    public void setEvidenceItems(List<Map<String, Object>> evidenceItems) { this.evidenceItems = evidenceItems; }
    public Map<String, Object> getScoreBreakdown() { return scoreBreakdown; }
    public void setScoreBreakdown(Map<String, Object> scoreBreakdown) { this.scoreBreakdown = scoreBreakdown; }
    public boolean isDemoMode() { return demoMode; }
    public void setDemoMode(boolean demoMode) { this.demoMode = demoMode; }
    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
}
