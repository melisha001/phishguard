package com.phishguard.service;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.phishguard.analyzer.PlaywrightBehaviorAnalyzer;
import com.phishguard.analyzer.QrCodePhishingAnalyzer;
import com.phishguard.analyzer.SafeWebContentAnalyzer;
import com.phishguard.analyzer.SslAndDomainAnalyzer;
import com.phishguard.analyzer.TyposquattingDetector;
import com.phishguard.dto.CrossSourceCorrelationResult;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class CrossSourceCorrelationServiceTest {

    private final BrandRegistryService brandRegistry = new BrandRegistryService();
    private final QrCodePhishingAnalyzer qrAnalyzer = new QrCodePhishingAnalyzer();
    private final TyposquattingDetector typosquattingDetector = new TyposquattingDetector();

    private byte[] generateQrPng(String payload) throws Exception {
        BitMatrix matrix = new QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, 200, 200);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        MatrixToImageWriter.writeToStream(matrix, "PNG", baos);
        return baos.toByteArray();
    }

    private CrossSourceCorrelationService createService(
        String webTitle,
        String webFinalUrl,
        List<String> externalForms,
        List<String> webWarnings,
        int redirectCount,
        int popupCount
    ) {
        SafeWebContentAnalyzer stubWeb = new SafeWebContentAnalyzer() {
            @Override
            public WebContentResult analyzeSafe(String initialUrl) {
                return new WebContentResult(
                    webTitle, redirectCount, webFinalUrl, !externalForms.isEmpty(), externalForms.size(), externalForms.isEmpty() ? 0 : 1,
                    !externalForms.isEmpty(), externalForms, List.of(), List.of(), "h1", "h2", false,
                    webWarnings, 200, false, true, null
                );
            }
        };
        PlaywrightBehaviorAnalyzer stubDyn = new PlaywrightBehaviorAnalyzer() {
            @Override
            public DynamicBehaviorResult analyzeDynamic(String targetUrl) {
                String host = java.net.URI.create(webFinalUrl).getHost();
                return new DynamicBehaviorResult(
                    DynamicStatus.COMPLETED, "Completed", webFinalUrl, host, webTitle,
                    externalForms.isEmpty() ? 0 : 1, externalForms.isEmpty() ? 0 : 1, externalForms, List.of(), false, 10, List.of(webFinalUrl),
                    redirectCount, 0, List.of(), false, popupCount, 0, 0, false, false, 0, null, List.of()
                );
            }
        };
        SslAndDomainAnalyzer stubSsl = new SslAndDomainAnalyzer() {
            @Override
            public DomainNetworkResult checkDomainAndIp(String hostname) {
                return new DomainNetworkResult(hostname, "93.184.216.34", false, true, List.of());
            }
        };
        return new CrossSourceCorrelationService(
            brandRegistry, qrAnalyzer, stubWeb, stubDyn, stubSsl, typosquattingDetector
        );
    }

    @Test
    void brandRegistryHasOverThirtyBrandsIncludingIndianBrands() {
        assertTrue(brandRegistry.getAllBrands().size() >= 30);
        var sbi = brandRegistry.matchBrandInText("Urgent: SBI Net Banking KYC update");
        assertTrue(sbi.isPresent());
        assertEquals("SBI", sbi.get().entry().brand());
        assertTrue(brandRegistry.isOfficialDomainForBrand("onlinesbi.sbi", sbi.get().entry()));
        assertFalse(brandRegistry.isOfficialDomainForBrand("sbi-verify.evil.example", sbi.get().entry()));
    }

    @Test
    void emailExtractionCapturesHeadersReplyToMismatchAndBrand() {
        var service = createService("Safe", "https://example.com", List.of(), List.of(), 0, 0);
        String eml = """
            From: "SBI Alert" <alerts@fake-sender.example>
            Reply-To: <collector@other-domain.example>
            Subject: Urgent SBI Net Banking KYC Suspension
            
            Please verify your SBI account via the attached QR or https://sbi-kyc.evil.example/login
            """;
        var email = service.extractEmailEntities(eml, eml.getBytes(StandardCharsets.UTF_8));
        assertTrue(email.present());
        assertEquals("SBI Alert", email.senderDisplayName());
        assertEquals("alerts@fake-sender.example", email.senderAddress());
        assertTrue(email.replyToMismatch());
        assertEquals("SBI", email.claimedBrand());
        assertEquals(List.of("https://sbi-kyc.evil.example/login"), email.urls());
    }

    @Test
    void coordinatedAttackWhenEmailQrAndWebsiteAgreeOnBrandDomainMismatch() throws Exception {
        var service = createService(
            "SBI Net Banking - Verify Account",
            "http://sbi-kyc-portal.example/demo/phish-sbi",
            List.of("http://evil-collector.example/collect"),
            List.of("Brand mismatch: Page references 'SBI' on non-official domain 'sbi-kyc-portal.example'"),
            1, 1
        );
        String eml = """
            From: "SBI Support" <support@mailer-alert.example>
            Subject: SBI Net Banking Verification Required
            
            Scan the QR code to verify your SBI account.
            """;
        byte[] qr = generateQrPng("http://localhost:8080/demo/phish-sbi");
        java.nio.file.Path samplesDir = java.nio.file.Path.of("..", "docs", "samples");
        java.nio.file.Files.createDirectories(samplesDir);
        java.nio.file.Files.write(samplesDir.resolve("sbi_phish_demo_qr.png"), qr);
        CrossSourceCorrelationResult res = service.correlate(eml, eml.getBytes(StandardCharsets.UTF_8), qr, "sbi-qr.png", null);

        assertTrue(res.coordinatedAttack());
        assertEquals("COORDINATED_ATTACK", res.verdict());
        assertTrue(res.independentSourcesMatched() >= 2);
        assertEquals("SBI", res.matchedBrand());
        int sum = res.evidenceItems().stream().mapToInt(CrossSourceCorrelationResult.CorrelationEvidence::scoreContribution).sum();
        assertEquals(sum, res.evidenceSum());
        assertEquals(Math.min(100, sum), res.finalScore());
    }

    @Test
    void negativeCasesDoNotClaimCoordinatedAttackOrBrandMismatch() throws Exception {
        // 1. Genuine email whose link is the official domain (sbi.co.in)
        var genuineService = createService("State Bank of India", "https://www.sbi.co.in/login", List.of(), List.of(), 0, 0);
        String genuineEml = """
            From: "SBI Official" <noreply@sbi.co.in>
            Subject: Your SBI Monthly Statement
            
            View your statement at https://www.sbi.co.in/login
            """;
        var genuineRes = genuineService.correlate(genuineEml, null, null, null, null);
        assertFalse(genuineRes.coordinatedAttack());
        assertNotEquals("COORDINATED_ATTACK", genuineRes.verdict());
        assertEquals("LOW_RISK", genuineRes.verdict());

        // 2. Email with QR to an unrelated site and NO brand evidence -> no brand mismatch
        var unrelatedService = createService("Community Newsletter", "https://example.org/events", List.of(), List.of(), 0, 0);
        String unrelatedEml = "From: <news@newsletter.example>\nSubject: Weekly Events\nSee attached QR.";
        byte[] unrelatedQr = generateQrPng("https://example.org/events");
        var unrelatedRes = unrelatedService.correlate(unrelatedEml, null, unrelatedQr, "events.png", null);
        assertFalse(unrelatedRes.coordinatedAttack());
        assertFalse(unrelatedRes.evidenceItems().stream().anyMatch(e -> e.category().contains("BRAND")));

        // 3. Email only claiming a brand (no QR, no site) -> must NOT be COORDINATED_ATTACK
        var emailOnlyService = createService("None", "https://example.com", List.of(), List.of(), 0, 0);
        String emailOnly = "From: <alert@unknown-host.example>\nSubject: SBI Net Banking Notice\nPlease contact branch.";
        var emailOnlyRes = emailOnlyService.correlate(emailOnly, null, null, null, null);
        assertFalse(emailOnlyRes.coordinatedAttack());
        assertNotEquals("COORDINATED_ATTACK", emailOnlyRes.verdict());

        // 4. News article mentioning SBI with no login form and no email brand claim -> LOW_RISK
        var newsService = createService("Financial Daily - SBI Quarterly Results", "https://news-portal.example/sbi-q4", List.of(), List.of(), 0, 0);
        var newsRes = newsService.correlate(null, null, null, null, "https://news-portal.example/sbi-q4");
        assertFalse(newsRes.coordinatedAttack());
        assertEquals("LOW_RISK", newsRes.verdict());
        assertFalse(newsRes.evidenceItems().stream().anyMatch(e -> e.category().contains("BRAND")));

        // 5. Netflix case: email claims Netflix, QR leads to site with NO Netflix branding on different domain
        var netflixService = createService("Example Safe Portal", "https://unrelated-site.example/welcome", List.of(), List.of(), 0, 0);
        String netflixEml = "From: <billing@mailer-promo.example>\nSubject: Netflix Membership Update\nScan QR to review.";
        byte[] netflixQr = generateQrPng("https://unrelated-site.example/welcome");
        var netflixRes = netflixService.correlate(netflixEml, null, netflixQr, "netflix-qr.png", null);
        assertFalse(netflixRes.coordinatedAttack());
        assertEquals("EMAIL_SITE_BRAND_MISMATCH", netflixRes.verdict());
        assertTrue(netflixRes.finalScore() <= 45);
        assertTrue(netflixRes.evidenceItems().stream().anyMatch(e ->
            "EMAIL_SITE_BRAND_MISMATCH".equals(e.category())
            && e.description().contains("absent on the destination")));
    }
}
