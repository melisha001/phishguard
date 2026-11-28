package com.phishguard.controller;

import com.lowagie.text.*;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfWriter;
import com.phishguard.dto.ApiResponse;
import com.phishguard.dto.CrossSourceCorrelationResult;
import com.phishguard.dto.CrossSourceCorrelationResult.CorrelationEvidence;
import com.phishguard.exception.ResourceNotFoundException;
import com.phishguard.service.CrossSourceCorrelationService;
import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/correlate")
public class CorrelationController {

    private final CrossSourceCorrelationService correlationService;

    public CorrelationController(CrossSourceCorrelationService correlationService) {
        this.correlationService = correlationService;
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<ApiResponse<CrossSourceCorrelationResult>> correlateMultipart(
        @RequestParam(value = "emailText", required = false) String emailText,
        @RequestParam(value = "emlFile", required = false) MultipartFile emlFile,
        @RequestParam(value = "qrFile", required = false) MultipartFile qrFile,
        @RequestParam(value = "url", required = false) String url
    ) {
        try {
            byte[] emlBytes = (emlFile != null && !emlFile.isEmpty()) ? emlFile.getBytes() : null;
            byte[] qrBytes = (qrFile != null && !qrFile.isEmpty()) ? qrFile.getBytes() : null;
            String qrName = qrFile != null ? qrFile.getOriginalFilename() : null;

            CrossSourceCorrelationResult result = correlationService.correlate(emailText, emlBytes, qrBytes, qrName, url);
            return ResponseEntity.ok(ApiResponse.success("Cross-source correlation completed", result));
        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(ApiResponse.error("Correlation failed: " + e.getMessage()));
        }
    }

    @GetMapping("/{id}/json")
    public ResponseEntity<CrossSourceCorrelationResult> downloadJson(@PathVariable String id) {
        CrossSourceCorrelationResult res = correlationService.getStoredResult(id);
        if (res == null) {
            throw new ResourceNotFoundException("Correlation report not found: " + id);
        }
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setContentDisposition(ContentDisposition.attachment().filename("PhishGuard_Correlation_" + id + ".json").build());
        return new ResponseEntity<>(res, headers, HttpStatus.OK);
    }

    @GetMapping("/{id}/pdf")
    public ResponseEntity<byte[]> downloadPdf(@PathVariable String id) {
        CrossSourceCorrelationResult res = correlationService.getStoredResult(id);
        if (res == null) {
            throw new ResourceNotFoundException("Correlation report not found: " + id);
        }
        byte[] pdfBytes = generateCorrelationPdf(res);
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_PDF);
        headers.setContentDisposition(ContentDisposition.attachment().filename("PhishGuard_Correlation_" + id + ".pdf").build());
        return new ResponseEntity<>(pdfBytes, headers, HttpStatus.OK);
    }

    private byte[] generateCorrelationPdf(CrossSourceCorrelationResult res) {
        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Document doc = new Document(PageSize.A4, 36, 36, 40, 40);
            PdfWriter.getInstance(doc, out);
            doc.open();

            Font titleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 18, new Color(7, 13, 25));
            Font secFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 13, new Color(15, 23, 42));
            Font bodyFont = FontFactory.getFont(FontFactory.HELVETICA, 10, Color.DARK_GRAY);

            Paragraph title = new Paragraph("PhishGuard AI - Cross-Source Correlation Report", titleFont);
            title.setAlignment(Element.ALIGN_CENTER);
            title.setSpacingAfter(12);
            doc.add(title);

            PdfPTable summary = new PdfPTable(2);
            summary.setWidthPercentage(100);
            summary.setWidths(new float[]{1.3f, 2.5f});
            addRow(summary, "Correlation ID", res.correlationId());
            addRow(summary, "Verdict", res.verdict());
            addRow(summary, "Coordinated Attack", res.coordinatedAttack() ? "YES (" + res.independentSourcesMatched() + " independent sources)" : "NO");
            String scoreStr = res.evidenceSum() > res.finalScore()
                ? res.finalScore() + " / " + res.cap() + " (evidence sum " + res.evidenceSum() + ", capped to " + res.finalScore() + ")"
                : res.finalScore() + " / " + res.cap() + " (evidence sum " + res.evidenceSum() + ")";
            addRow(summary, "Risk Score", scoreStr);
            addRow(summary, "Matched Brand", res.matchedBrand() != null ? res.matchedBrand() : "none");
            addRow(summary, "Official Domains", res.officialDomains() != null && !res.officialDomains().isEmpty() ? String.join(", ", res.officialDomains()) : "none");
            addRow(summary, "OCR Status", res.ocrStatus());
            doc.add(summary);
            doc.add(Chunk.NEWLINE);

            Paragraph chainTitle = new Paragraph("Cross-Source Chain (Email -> QR -> Website)", secFont);
            chainTitle.setSpacingAfter(6);
            doc.add(chainTitle);
            doc.add(new Paragraph("Email: sender=" + safe(res.emailSummary().senderAddress())
                + " | claimedBrand=" + safe(res.emailSummary().claimedBrand())
                + " | urls=" + res.emailSummary().urls().size(), bodyFont));
            doc.add(new Paragraph("QR: decoded=" + res.qrSummary().decoded()
                + " | payload=" + safe(res.qrSummary().payload())
                + " | shortener=" + res.qrSummary().isShortener(), bodyFont));
            doc.add(new Paragraph("Website: target=" + safe(res.websiteSummary().targetUrl())
                + " | finalDomain=" + safe(res.websiteSummary().finalDomain())
                + " | claimedBrand=" + safe(res.websiteSummary().claimedBrand())
                + " | redirects=" + res.websiteSummary().redirectCount()
                + " | popups=" + res.websiteSummary().popupCount(), bodyFont));
            doc.add(new Paragraph("Reason: " + res.coordinationReason(), bodyFont));
            doc.add(Chunk.NEWLINE);

            if (!res.evidenceItems().isEmpty()) {
                Paragraph evTitle = new Paragraph("Cross-Source Evidence Breakdown", secFont);
                evTitle.setSpacingAfter(6);
                doc.add(evTitle);

                PdfPTable evTable = new PdfPTable(4);
                evTable.setWidthPercentage(100);
                evTable.setWidths(new float[]{1.1f, 2.2f, 1.0f, 0.9f});
                addHeader(evTable, "Source", "Category", "Tier", "Points");
                for (CorrelationEvidence ev : res.evidenceItems()) {
                    evTable.addCell(new Phrase(ev.source(), bodyFont));
                    evTable.addCell(new Phrase(ev.category(), bodyFont));
                    evTable.addCell(new Phrase(ev.tier(), bodyFont));
                    evTable.addCell(new Phrase("+" + ev.scoreContribution(), bodyFont));
                }
                doc.add(evTable);
                doc.add(Chunk.NEWLINE);
            }

            if (res.websiteSummary().screenshotPath() != null && !res.websiteSummary().screenshotPath().isBlank()) {
                try {
                    Path imgPath = Path.of(res.websiteSummary().screenshotPath());
                    if (Files.exists(imgPath)) {
                        Paragraph imgTitle = new Paragraph("Destination Sandbox Screenshot", secFont);
                        imgTitle.setSpacingAfter(6);
                        doc.add(imgTitle);
                        Image img = Image.getInstance(imgPath.toAbsolutePath().toString());
                        img.scaleToFit(460f, 260f);
                        doc.add(img);
                        doc.add(Chunk.NEWLINE);
                    }
                } catch (Exception ignored) {}
            }

            Paragraph limTitle = new Paragraph("Honest Limitations", secFont);
            limTitle.setSpacingAfter(6);
            doc.add(limTitle);
            for (String lim : res.limitations()) {
                doc.add(new Paragraph("• " + lim, bodyFont));
            }

            doc.close();
            return out.toByteArray();
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate correlation PDF: " + e.getMessage(), e);
        }
    }

    private void addRow(PdfPTable table, String k, String v) {
        Font kf = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 10, new Color(30, 41, 59));
        Font vf = FontFactory.getFont(FontFactory.HELVETICA, 10, Color.BLACK);
        PdfPCell c1 = new PdfPCell(new Phrase(k, kf));
        c1.setBackgroundColor(new Color(241, 245, 249));
        c1.setPadding(5);
        table.addCell(c1);
        PdfPCell c2 = new PdfPCell(new Phrase(v != null ? v : "none", vf));
        c2.setPadding(5);
        table.addCell(c2);
    }

    private void addHeader(PdfPTable table, String... cols) {
        Font hf = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 9, Color.WHITE);
        for (String c : cols) {
            PdfPCell cell = new PdfPCell(new Phrase(c, hf));
            cell.setBackgroundColor(new Color(15, 23, 42));
            cell.setPadding(5);
            table.addCell(cell);
        }
    }

    private String safe(String s) {
        return (s == null || s.isBlank()) ? "none" : s;
    }
}
