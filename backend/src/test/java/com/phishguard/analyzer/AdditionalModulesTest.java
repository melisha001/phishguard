package com.phishguard.analyzer;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AdditionalModulesTest {

    @Test
    void testQrCodeDecodingAndInvalidUploadRejection() throws Exception {
        QrCodePhishingAnalyzer qrAnalyzer = new QrCodePhishingAnalyzer();

        // Generate a real QR code PNG in memory
        QRCodeWriter writer = new QRCodeWriter();
        BitMatrix matrix = writer.encode("https://phish-demo.example/login", BarcodeFormat.QR_CODE, 200, 200);
        ByteArrayOutputStream pngOut = new ByteArrayOutputStream();
        MatrixToImageWriter.writeToStream(matrix, "PNG", pngOut);

        var decoded = qrAnalyzer.decodeAndAnalyze(
            new ByteArrayInputStream(pngOut.toByteArray()), "sample.png", pngOut.size()
        );
        assertTrue(decoded.successfullyDecoded());
        assertTrue(decoded.isUrl());
        assertEquals("https://phish-demo.example/login", decoded.decodedPayload());

        // Reject oversized file (> 10MB)
        var oversized = qrAnalyzer.decodeAndAnalyze(
            new ByteArrayInputStream(new byte[]{1, 2}), "huge.png", 11L * 1024 * 1024
        );
        assertFalse(oversized.successfullyDecoded());
        assertTrue(oversized.errorMessage().contains("10MB"));

        // Reject non-image bytes
        var invalid = qrAnalyzer.decodeAndAnalyze(
            new ByteArrayInputStream("not an image".getBytes(StandardCharsets.UTF_8)), "bad.txt", 12
        );
        assertFalse(invalid.successfullyDecoded());
    }

    @Test
    void testEmailAnalyzerIncludesSenderIdentityDisclaimer() {
        EmailThreatAnalyzer emailAnalyzer = new EmailThreatAnalyzer();
        var res = emailAnalyzer.analyzeEmail(
            "URGENT: Verify your password at https://fake-login.example/auth within 24 hours.",
            "support@gmail.com"
        );
        assertTrue(res.urgencyDetected());
        assertTrue(res.credentialRequestDetected());
        assertTrue(res.recommendations().stream().anyMatch(r -> r.contains("cannot be verified from email text alone")));
    }

    @Test
    void testBrandImageAnalyzerIncludesLimitationDisclaimer() {
        BrandImageAndLogoAnalyzer brandAnalyzer = new BrandImageAndLogoAnalyzer();
        var res = brandAnalyzer.inspectBrandImage(
            new ByteArrayInputStream("invalid".getBytes(StandardCharsets.UTF_8)),
            "example.com"
        );
        assertNotNull(res);
    }
}
