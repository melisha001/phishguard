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

    public PdfReportService(
        ScanRepository scanRepository,
        ScanResultRepository scanResultRepository,
        DetectedIndicatorRepository indicatorRepository,
        DomainAnalysisRepository domainAnalysisRepository,
        WebsiteSnapshotRepository snapshotRepository,
        WebsiteChangeEventRepository changeEventRepository
    ) {
        this.scanRepository = scanRepository;
        this.scanResultRepository = scanResultRepository;
        this.indicatorRepository = indicatorRepository;
        this.domainAnalysisRepository = domainAnalysisRepository;
        this.snapshotRepository = snapshotRepository;
        this.changeEventRepository = changeEventRepository;
    }

    public byte[] generateSecurityReport(Long scanId) {
        Scan scan = scanRepository.findById(scanId)
            .orElseThrow(() -> new ResourceNotFoundException("Scan record not found with ID: " + scanId));

        ScanResult result = scanResultRepository.findByScanId(scanId).orElse(null);
        List<DetectedIndicator> indicators = indicatorRepository.findByScanId(scanId);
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
            addRow(table, "Risk Score", scan.getRiskScore() + " / 100");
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

            if (!indicators.isEmpty()) {
                Paragraph indTitle = new Paragraph("Detected Risk Indicators", secFont);
                indTitle.setSpacingAfter(6);
                document.add(indTitle);
                for (DetectedIndicator ind : indicators) {
                    document.add(new Paragraph("• [" + ind.getSeverity() + "] " + ind.getDescription(), bodyFont));
                }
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
                events.stream()
                    .filter(ev -> ev.getCurrentSnapshotId().equals(snapshot.getId()))
                    .findFirst()
                    .ifPresent(ev -> {
                        try {
                            document.add(new Paragraph("Previous Scan Comparison (" + ev.getMutationSeverity() + "): " + ev.getChangeSummary(), bodyFont));
                        } catch (DocumentException ignored) {}
                    });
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
}
