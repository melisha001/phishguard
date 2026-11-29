package com.phishguard.service;

import com.lowagie.text.*;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfWriter;
import com.phishguard.entity.*;
import com.phishguard.exception.ResourceNotFoundException;
import com.phishguard.repository.*;
import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class PdfReportService {

    private final ScanRepository scanRepository;
    private final ScanResultRepository scanResultRepository;
    private final DetectedIndicatorRepository indicatorRepository;
    private final DomainAnalysisRepository domainAnalysisRepository;
    private final WebsiteSnapshotRepository snapshotRepository;
    private final WebsiteChangeEventRepository changeEventRepository;
    private final ScanEvidenceRepository scanEvidenceRepository;

    public PdfReportService(
        ScanRepository scanRepository,
        ScanResultRepository scanResultRepository,
        DetectedIndicatorRepository indicatorRepository,
        DomainAnalysisRepository domainAnalysisRepository,
        WebsiteSnapshotRepository snapshotRepository,
        WebsiteChangeEventRepository changeEventRepository,
        ScanEvidenceRepository scanEvidenceRepository
    ) {
        this.scanRepository = scanRepository;
        this.scanResultRepository = scanResultRepository;
        this.indicatorRepository = indicatorRepository;
        this.domainAnalysisRepository = domainAnalysisRepository;
        this.snapshotRepository = snapshotRepository;
        this.changeEventRepository = changeEventRepository;
        this.scanEvidenceRepository = scanEvidenceRepository;
    }

    public byte[] generateSecurityReport(Long scanId) {
        Scan scan = scanRepository.findById(scanId)
            .orElseThrow(() -> new ResourceNotFoundException("Scan record not found with ID: " + scanId));

        ScanResult result = scanResultRepository.findByScanId(scanId).orElse(null);
        List<DetectedIndicator> indicators = indicatorRepository.findByScanId(scanId);
        List<ScanEvidence> evidenceList = scanEvidenceRepository.findByScanIdOrderByIdAsc(scanId);
        DomainAnalysis domain = domainAnalysisRepository.findByScanId(scanId).orElse(null);
        WebsiteSnapshot snapshot = snapshotRepository.findByScanId(scanId).orElse(null);

        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Document document = new Document(PageSize.A4, 36, 36, 40, 40);
            PdfWriter.getInstance(document, out);
            document.open();

            Font titleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 20, new Color(7, 13, 25));
            Paragraph header = new Paragraph("PhishGuard AI - Cyber Threat Analysis Report", titleFont);
            header.setAlignment(Element.ALIGN_CENTER);
            header.setSpacingAfter(8);
            document.add(header);

            Font subFont = FontFactory.getFont(FontFactory.HELVETICA, 10, Color.GRAY);
            Paragraph sub = new Paragraph("Intelligent Phishing Detection, Dynamic Behaviour & Mutation Audit", subFont);
            sub.setAlignment(Element.ALIGN_CENTER);
            sub.setSpacingAfter(16);
            document.add(sub);

            PdfPTable table = new PdfPTable(2);
            table.setWidthPercentage(100);
            table.setSpacingAfter(14);
            table.setWidths(new float[]{1.2f, 2.5f});

            addRow(table, "Scan ID", String.valueOf(scan.getId()));
            addRow(table, "Scan Type", scan.getScanType());
            addRow(table, "Scanned Target", scan.getTargetInput());
            addRow(table, "Risk Score", scan.getRiskScore() != null ? scan.getRiskScore() + " / 100" : "N/A");
            addRow(table, "Risk Category", scan.getRiskCategory());
            if (result != null) {
                addRow(table, "Final Verdict", result.getFinalVerdict() != null ? result.getFinalVerdict() : scan.getRiskCategory());
                addRow(table, "Rule-Based Score", result.getRuleScore() != null ? result.getRuleScore() + " / 100" : "N/A");
                addRow(table, "ML Prediction", result.getMlPredictedClass() != null
                    ? result.getMlPredictedClass() + " (" + result.getMlConfidence() + "% confidence)"
                    : "Not applicable");
            }
            if (domain != null) {
                addRow(table, "Domain / Resolved IP", domain.getDomainName() + " (" + (domain.getIpAddress() != null ? domain.getIpAddress() : "Unresolved") + ")");
                addRow(table, "SSL Certificate Valid", domain.isSslValid() ? "Yes (" + domain.getSslIssuer() + ")" : "No / Unavailable");
                addRow(table, "Redirect Count", String.valueOf(domain.getRedirectCount()));
            }
            String formattedDate = scan.getCreatedAt() != null
                ? DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z").withZone(ZoneId.systemDefault()).format(scan.getCreatedAt())
                : "N/A";
            addRow(table, "Scan Timestamp", formattedDate);
            document.add(table);

            Font secFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 13, new Color(15, 23, 42));
            Font bodyFont = FontFactory.getFont(FontFactory.HELVETICA, 10, Color.DARK_GRAY);

            if (!evidenceList.isEmpty()) {
                Paragraph sbTitle = new Paragraph("Score Breakdown (Evidence -> Tier -> Points)", secFont);
                sbTitle.setSpacingAfter(6);
                document.add(sbTitle);

                PdfPTable sbTable = new PdfPTable(4);
                sbTable.setWidthPercentage(100);
                sbTable.setWidths(new float[]{3.0f, 1.2f, 1.3f, 1.0f});
                addHeaderRow(sbTable, "Category", "Tier", "Trigger", "Points");
                int sumPoints = 0;
                for (ScanEvidence ev : evidenceList) {
                    sumPoints += ev.getScoreContribution();
                    addCell(sbTable, ev.getCategory(), bodyFont);
                    addCell(sbTable, ev.getTier(), bodyFont);
                    addCell(sbTable, ev.getTrigger() != null ? ev.getTrigger() : "STATIC", bodyFont);
                    addCell(sbTable, (ev.getScoreContribution() > 0 ? "+" : "") + ev.getScoreContribution(), bodyFont);
                }
                int finalScore = scan.getRiskScore() != null ? scan.getRiskScore() : Math.min(100, sumPoints);
                String totalDisplay = sumPoints > finalScore
                    ? finalScore + " / 100 (evidence sum " + sumPoints + ", capped to " + finalScore + ")"
                    : finalScore + " / 100 (evidence sum " + sumPoints + ")";
                addCell(sbTable, "TOTAL RISK SCORE (Sum of Tiers, Weak Capped)", FontFactory.getFont(FontFactory.HELVETICA_BOLD, 9, Color.BLACK));
                addCell(sbTable, "-", bodyFont);
                addCell(sbTable, "-", bodyFont);
                addCell(sbTable, totalDisplay, FontFactory.getFont(FontFactory.HELVETICA_BOLD, 9, Color.BLACK));
                document.add(sbTable);
                document.add(Chunk.NEWLINE);

                Paragraph evTitle = new Paragraph("Forensic Evidence & Dynamic Event Timeline", secFont);
                evTitle.setSpacingAfter(6);
                document.add(evTitle);
                for (ScanEvidence ev : evidenceList) {
                    StringBuilder line = new StringBuilder();
                    line.append("• [").append(ev.getTier()).append(" | ").append(ev.getTrigger() != null ? ev.getTrigger() : "STATIC").append(" | +")
                        .append(ev.getScoreContribution()).append(" pts] ");
                    if (ev.getTimestampMs() != null) {
                        line.append("(").append(ev.getTimestampMs()).append("ms) ");
                    }
                    line.append(ev.getDescription());
                    if (ev.getClickedElement() != null && !ev.getClickedElement().isBlank()) {
                        line.append(" | Element: ").append(ev.getClickedElement());
                    }
                    if (ev.getDeclaredHref() != null && !ev.getDeclaredHref().isBlank()) {
                        line.append(" | Declared Href: ").append(ev.getDeclaredHref());
                    }
                    if (ev.getActualDestination() != null && !ev.getActualDestination().isBlank()) {
                        line.append(" | Actual Dest: ").append(ev.getActualDestination());
                    }
                    if (ev.getScriptSource() != null && !ev.getScriptSource().isBlank()) {
                        line.append(" | Script: ").append(ev.getScriptSource());
                    }
                    document.add(new Paragraph(line.toString(), bodyFont));
                }
                document.add(Chunk.NEWLINE);
            }

            if (!indicators.isEmpty()) {
                Paragraph indTitle = new Paragraph("Detected Risk Indicators", secFont);
                indTitle.setSpacingAfter(6);
                document.add(indTitle);
                for (DetectedIndicator ind : indicators) {
                    document.add(new Paragraph("• [" + ind.getSeverity() + "] " + ind.getDescription(), bodyFont));
                }
                document.add(Chunk.NEWLINE);
            }

            if (domain != null) {
                Paragraph domTitle = new Paragraph("SSL & Domain Intelligence", secFont);
                domTitle.setSpacingAfter(6);
                document.add(domTitle);
                document.add(new Paragraph("Domain: " + domain.getDomainName()
                    + " | SSL Valid: " + domain.isSslValid()
                    + " | Issuer: " + (domain.getSslIssuer() != null ? domain.getSslIssuer() : "N/A")
                    + " | Redirects: " + domain.getRedirectCount(), bodyFont));
                document.add(Chunk.NEWLINE);
            }

            if (result != null) {
                Paragraph mlTitle = new Paragraph("Machine Learning Reference (Experimental)", secFont);
                mlTitle.setSpacingAfter(6);
                document.add(mlTitle);
                document.add(new Paragraph("Weka Random Forest Prediction: " + result.getMlPredictedClass()
                    + " (" + result.getMlConfidence() + "% confidence). Note: ML output is experimental/reference-only and does not override rule-based forensic evidence.", bodyFont));
                document.add(Chunk.NEWLINE);
            }

            if (snapshot != null) {
                Paragraph wsTitle = new Paragraph("Website Snapshot & Temporal Mutation Status (v" + snapshot.getVersionNumber() + ")", secFont);
                wsTitle.setSpacingAfter(6);
                document.add(wsTitle);
                document.add(new Paragraph("Page Title: " + (snapshot.getPageTitle() != null ? snapshot.getPageTitle() : "N/A"), bodyFont));
                document.add(new Paragraph("Forms: " + snapshot.getFormCount() + " | Password Fields: " + snapshot.getPasswordFieldCount()
                    + " | Dynamic Analysis: " + snapshot.getDynamicAnalysisStatus(), bodyFont));

                List<WebsiteChangeEvent> events = changeEventRepository.findByCanonicalUrlOrderByCreatedAtDesc(snapshot.getCanonicalUrl());
                WebsiteChangeEvent matchedEvent = events.stream()
                    .filter(ev -> ev.getCurrentSnapshotId().equals(snapshot.getId()))
                    .findFirst()
                    .orElse(null);

                if (matchedEvent != null) {
                    document.add(new Paragraph("Temporal Mutation (" + matchedEvent.getMutationSeverity()
                        + (matchedEvent.isLimitedComparison() ? ", LIMITED" : "") + "): "
                        + matchedEvent.getChangeSummary(), bodyFont));
                    document.add(new Paragraph("Similarity Metrics: Text="
                        + (matchedEvent.getTextSimilarityPercent() != null ? matchedEvent.getTextSimilarityPercent() + "%" : "N/A")
                        + " | DOM=" + (matchedEvent.getDomSimilarityPercent() != null ? matchedEvent.getDomSimilarityPercent() + "%" : "N/A")
                        + " | Visual=" + (matchedEvent.getVisualSimilarityPercent() != null ? matchedEvent.getVisualSimilarityPercent() + "%" : "N/A"), bodyFont));
                    if (matchedEvent.getAddedElements() != null && !matchedEvent.getAddedElements().isBlank()) {
                        document.add(new Paragraph("Added Elements: " + matchedEvent.getAddedElements(), bodyFont));
                    }
                    WebsiteSnapshot prevSnap = snapshotRepository.findById(matchedEvent.getPreviousSnapshotId()).orElse(null);
                    if (prevSnap != null && prevSnap.getScreenshotPath() != null && !prevSnap.getScreenshotPath().isBlank()) {
                        try {
                            Path prevImg = Path.of(prevSnap.getScreenshotPath());
                            if (Files.exists(prevImg)) {
                                Paragraph prevTitle = new Paragraph("Previous Version Screenshot (v" + prevSnap.getVersionNumber() + ")", secFont);
                                prevTitle.setSpacingBefore(6);
                                prevTitle.setSpacingAfter(4);
                                document.add(prevTitle);
                                Image pShot = Image.getInstance(prevImg.toAbsolutePath().toString());
                                pShot.scaleToFit(460f, 220f);
                                document.add(pShot);
                            }
                        } catch (Exception ignored) {}
                    }
                }

                if (snapshot.getScreenshotPath() != null && !snapshot.getScreenshotPath().isBlank()) {
                    try {
                        Path imgPath = Path.of(snapshot.getScreenshotPath());
                        if (Files.exists(imgPath)) {
                            Paragraph imgTitle = new Paragraph("Captured Sandbox Screenshot", secFont);
                            imgTitle.setSpacingBefore(6);
                            imgTitle.setSpacingAfter(6);
                            document.add(imgTitle);
                            Image screenshot = Image.getInstance(imgPath.toAbsolutePath().toString());
                            screenshot.scaleToFit(460f, 280f);
                            document.add(screenshot);
                        }
                    } catch (Exception ignored) {}
                }
                document.add(Chunk.NEWLINE);
            }

            Paragraph recTitle = new Paragraph("Security Recommendations", secFont);
            recTitle.setSpacingAfter(6);
            document.add(recTitle);
            if (result != null && result.getSummaryNotes() != null && !result.getSummaryNotes().isBlank()) {
                for (String rec : result.getSummaryNotes().split(" \\| ")) {
                    document.add(new Paragraph("• " + rec, bodyFont));
                }
            } else {
                document.add(new Paragraph("• Verify domain authenticity and SSL status before entering any sensitive credentials.", bodyFont));
            }
            document.add(Chunk.NEWLINE);

            Paragraph limTitle = new Paragraph("Honest Limitations & Sandbox Scope", secFont);
            limTitle.setSpacingAfter(6);
            document.add(limTitle);
            document.add(new Paragraph("• Dynamic checks run inside an isolated headless Chromium sandbox; ad networks or cloaked payloads that require a specific user profile, cookies, residential IP, or manual interaction beyond simulated clicks may not trigger in the sandbox.", bodyFont));
            document.add(new Paragraph("• Absence of an observed redirect in the sandbox does not guarantee a site is free of client-side ad redirects in a live user browser.", bodyFont));

            document.close();
            return out.toByteArray();
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate PDF report: " + e.getMessage(), e);
        }
    }

    private void addRow(PdfPTable table, String label, String value) {
        Font labelFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 10, new Color(30, 41, 59));
        Font valFont = FontFactory.getFont(FontFactory.HELVETICA, 10, Color.BLACK);

        PdfPCell c1 = new PdfPCell(new Phrase(label, labelFont));
        c1.setBackgroundColor(new Color(241, 245, 249));
        c1.setPadding(6);
        table.addCell(c1);

        PdfPCell c2 = new PdfPCell(new Phrase(value != null ? value : "N/A", valFont));
        c2.setPadding(6);
        table.addCell(c2);
    }

    private void addHeaderRow(PdfPTable table, String... headers) {
        Font hFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 9, Color.WHITE);
        for (String h : headers) {
            PdfPCell cell = new PdfPCell(new Phrase(h, hFont));
            cell.setBackgroundColor(new Color(15, 23, 42));
            cell.setPadding(5);
            table.addCell(cell);
        }
    }

    private void addCell(PdfPTable table, String text, Font font) {
        PdfPCell cell = new PdfPCell(new Phrase(text != null ? text : "N/A", font));
        cell.setPadding(5);
        table.addCell(cell);
    }
}
