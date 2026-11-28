package com.phishguard.controller;

import com.phishguard.dto.ApiResponse;
import com.phishguard.dto.UrlScanResponse;
import com.phishguard.entity.Scan;
import com.phishguard.entity.WebsiteChangeEvent;
import com.phishguard.exception.ResourceNotFoundException;
import com.phishguard.repository.ScanRepository;
import com.phishguard.repository.WebsiteChangeEventRepository;
import com.phishguard.service.PdfReportService;
import com.phishguard.service.UrlScanService;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class DashboardAndReportController {

    private final ScanRepository scanRepository;
    private final WebsiteChangeEventRepository changeEventRepository;
    private final PdfReportService pdfReportService;
    private final UrlScanService urlScanService;

    public DashboardAndReportController(
        ScanRepository scanRepository,
        WebsiteChangeEventRepository changeEventRepository,
        PdfReportService pdfReportService,
        UrlScanService urlScanService
    ) {
        this.scanRepository = scanRepository;
        this.changeEventRepository = changeEventRepository;
        this.pdfReportService = pdfReportService;
        this.urlScanService = urlScanService;
    }

    @GetMapping("/scans")
    public ResponseEntity<ApiResponse<List<Scan>>> getScanHistory() {
        List<Scan> scans = scanRepository.findAllByOrderByCreatedAtDesc();
        return ResponseEntity.ok(ApiResponse.success("Scan history retrieved", scans));
    }

    @GetMapping("/scans/{id}")
    public ResponseEntity<ApiResponse<Scan>> getScanById(@PathVariable Long id) {
        Scan scan = scanRepository.findById(id)
            .orElseThrow(() -> new ResourceNotFoundException("Scan record not found with ID: " + id));
        return ResponseEntity.ok(ApiResponse.success("Scan record retrieved", scan));
    }

    @DeleteMapping("/scans/{id}")
    public ResponseEntity<ApiResponse<Void>> deleteScan(@PathVariable Long id) {
        if (!scanRepository.existsById(id)) {
            throw new ResourceNotFoundException("Scan record not found with ID: " + id);
        }
        scanRepository.deleteById(id);
        return ResponseEntity.ok(ApiResponse.success("Scan record deleted successfully", null));
    }

    @GetMapping({"/dashboard/user", "/dashboard/public"})
    public ResponseEntity<ApiResponse<Map<String, Object>>> getPublicDashboardStats() {
        List<Scan> allScans = scanRepository.findAllByOrderByCreatedAtDesc();
        Map<String, Object> stats = buildScanStats(allScans);

        List<WebsiteChangeEvent> alerts = changeEventRepository.findAll().stream()
            .filter(ev -> !"NONE".equals(ev.getMutationSeverity()))
            .sorted(Comparator.comparing(WebsiteChangeEvent::getCreatedAt, Comparator.nullsLast(Comparator.reverseOrder())))
            .limit(8)
            .collect(Collectors.toList());
        stats.put("mutationAlerts", alerts);

        return ResponseEntity.ok(ApiResponse.success("Dashboard metrics loaded", stats));
    }

    private Map<String, Object> buildScanStats(List<Scan> scans) {
        long totalScans = scans.size();
        long safeScans = scans.stream().filter(s -> s.getRiskScore() != null && s.getRiskScore() <= 20).count();
        long moderateScans = scans.stream().filter(s -> s.getRiskScore() != null && s.getRiskScore() > 20 && s.getRiskScore() <= 60).count();
        long criticalScans = scans.stream().filter(s -> s.getRiskScore() != null && s.getRiskScore() > 60).count();

        Map<String, Long> typeCounts = scans.stream()
            .collect(Collectors.groupingBy(Scan::getScanType, Collectors.counting()));

        Map<String, Long> categoryCounts = scans.stream()
            .collect(Collectors.groupingBy(Scan::getRiskCategory, Collectors.counting()));

        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("totalScans", totalScans);
        stats.put("safeScans", safeScans);
        stats.put("suspiciousScans", moderateScans);
        stats.put("criticalPhishingDetections", criticalScans);
        stats.put("scanTypeDistribution", typeCounts);
        stats.put("riskCategoryDistribution", categoryCounts);
        stats.put("recentScans", scans.stream().limit(6).collect(Collectors.toList()));
        return stats;
    }

    @GetMapping("/reports/{scanId}/pdf")
    public ResponseEntity<byte[]> downloadPdfReport(@PathVariable Long scanId) {
        if (!scanRepository.existsById(scanId)) {
            throw new ResourceNotFoundException("Scan record not found with ID: " + scanId);
        }
        byte[] pdfBytes = pdfReportService.generateSecurityReport(scanId);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_PDF);
        headers.setContentDisposition(ContentDisposition.attachment().filename("PhishGuard_Report_" + scanId + ".pdf").build());

        return new ResponseEntity<>(pdfBytes, headers, HttpStatus.OK);
    }

    @GetMapping("/reports/{scanId}/json")
    public ResponseEntity<UrlScanResponse> downloadJsonReport(@PathVariable Long scanId) {
        UrlScanResponse report = urlScanService.getUrlScanDetails(scanId);
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setContentDisposition(ContentDisposition.attachment().filename("PhishGuard_Report_" + scanId + ".json").build());
        return new ResponseEntity<>(report, headers, HttpStatus.OK);
    }
}
