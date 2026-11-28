package com.phishguard.service;

import com.phishguard.entity.*;
import com.phishguard.repository.*;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class PdfReportServiceTest {

    @SuppressWarnings("unchecked")
    private <T> T repoProxy(Class<T> iface, java.util.function.BiFunction<String, Object[], Object> handler) {
        return (T) Proxy.newProxyInstance(
            iface.getClassLoader(),
            new Class<?>[]{iface},
            (proxy, method, args) -> handler.apply(method.getName(), args)
        );
    }

    @Test
    void generatesForensicPdfWithScoreBreakdownAndEvidenceTimeline() throws Exception {
        Scan scan = new Scan("WEBSITE", "https://login-microsoft-secure.top/auth", 80, "CRITICAL_RISK");
        scan.setId(42L);
        scan.setCreatedAt(Instant.now());

        ScanResult result = new ScanResult(scan, "PHISHING", 94.0, 80, "MALICIOUS",
            "Do not enter credentials; external password form and unexpected click hijack detected");

        List<DetectedIndicator> indicators = List.of(
            new DetectedIndicator(scan, "URL_ANALYSIS", "External password form", "CRITICAL", 30,
                "CRITICAL: Password input field submits to an external third-party domain"),
            new DetectedIndicator(scan, "URL_ANALYSIS", "Unexpected click redirect", "HIGH", 25,
                "Click on non-anchor element triggered unexpected redirect to evil-drop.top")
        );

        List<ScanEvidence> evidence = List.of(
            new ScanEvidence(scan, "EXTERNAL_PASSWORD_FORM", "STRONG",
                "Password input field submits to an external third-party domain", "CRITICAL",
                1200L, "LOAD", "<form action='https://evil-drop.top/collect'>",
                null, "https://evil-drop.top/collect", null, 30),
            new ScanEvidence(scan, "UNEXPECTED_REDIRECT", "STRONG",
                "Click on non-anchor <div> triggered navigation to evil-drop.top", "HIGH",
                4500L, "CLICK", "<div>Download Now</div>",
                "#", "https://evil-drop.top/payload", "https://login-microsoft-secure.top/ad.js", 25),
            new ScanEvidence(scan, "BRAND_IMPERSONATION", "STRONG",
                "Brand mismatch: page references Microsoft on unrelated domain", "HIGH",
                null, "STATIC", null, null, null, null, 25),
            new ScanEvidence(scan, "GLOBAL_CLICK_HANDLER", "INFO",
                "Page registers a global document/window click handler", "INFO",
                300L, "LOAD", "document/window", null, null, null, 0)
        );

        DomainAnalysis domain = new DomainAnalysis();
        domain.setScan(scan);
        domain.setDomainName("login-microsoft-secure.top");
        domain.setSslValid(true);
        domain.setSslIssuer("CN=Let's Encrypt");
        domain.setRedirectCount(2);

        WebsiteSnapshot snapshot = new WebsiteSnapshot();
        snapshot.setId(7L);
        snapshot.setScan(scan);
        snapshot.setCanonicalUrl("https://login-microsoft-secure.top/auth");
        snapshot.setVersionNumber(1);
        snapshot.setPageTitle("Microsoft Account Sign In");
        snapshot.setFormCount(1);
        snapshot.setPasswordFieldCount(1);
        snapshot.setDynamicAnalysisStatus("COMPLETED");

        PdfReportService service = new PdfReportService(
            repoProxy(ScanRepository.class, (m, a) -> "findById".equals(m) ? Optional.of(scan) : null),
            repoProxy(ScanResultRepository.class, (m, a) -> "findByScanId".equals(m) ? Optional.of(result) : Optional.empty()),
            repoProxy(DetectedIndicatorRepository.class, (m, a) -> "findByScanId".equals(m) ? indicators : List.of()),
            repoProxy(DomainAnalysisRepository.class, (m, a) -> "findByScanId".equals(m) ? Optional.of(domain) : Optional.empty()),
            repoProxy(WebsiteSnapshotRepository.class, (m, a) -> "findByScanId".equals(m) ? Optional.of(snapshot) : Optional.empty()),
            repoProxy(WebsiteChangeEventRepository.class, (m, a) -> List.of()),
            repoProxy(ScanEvidenceRepository.class, (m, a) -> "findByScanIdOrderByIdAsc".equals(m) ? evidence : List.of())
        );

        byte[] pdfBytes = service.generateSecurityReport(42L);
        assertNotNull(pdfBytes);
        assertTrue(pdfBytes.length > 1500, "Generated PDF should be non-trivial");
        String header = new String(pdfBytes, 0, 5, StandardCharsets.US_ASCII);
        assertEquals("%PDF-", header);

        Path targetPdf = Path.of("target", "sample_phishing_report.pdf");
        Files.createDirectories(targetPdf.getParent());
        Files.write(targetPdf, pdfBytes);
    }
}
