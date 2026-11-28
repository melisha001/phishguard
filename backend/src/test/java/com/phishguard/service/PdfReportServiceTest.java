package com.phishguard.service;

import com.phishguard.entity.Scan;
import com.phishguard.repository.ScanRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
class PdfReportServiceTest {

    @Autowired
    private ScanRepository scanRepository;

    @Autowired
    private PdfReportService pdfReportService;

    @Test
    void testPdfReportGeneration() {
        Scan scan = new Scan(null, "URL", "https://suspicious-domain-phishing.com/verify", 85, "HIGH_RISK");
        Scan saved = scanRepository.save(scan);

        byte[] pdfBytes = pdfReportService.generateSecurityReport(saved.getId());
        assertNotNull(pdfBytes);
        assertTrue(pdfBytes.length > 500, "Generated PDF should contain non-trivial byte length");

        // First 4 bytes of valid PDF are %PDF
        String header = new String(pdfBytes, 0, 4);
        assertEquals("%PDF", header);
    }
}
