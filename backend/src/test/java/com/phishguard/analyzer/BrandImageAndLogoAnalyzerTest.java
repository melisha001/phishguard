package com.phishguard.analyzer;

import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class BrandImageAndLogoAnalyzerTest {

    private byte[] renderTextPng(String text) throws Exception {
        BufferedImage img = new BufferedImage(480, 120, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setColor(Color.WHITE);
        g.fillRect(0, 0, 480, 120);
        g.setColor(Color.BLACK);
        g.setFont(new Font("SansSerif", Font.BOLD, 36));
        g.drawString(text, 24, 72);
        g.dispose();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ImageIO.write(img, "png", baos);
        return baos.toByteArray();
    }

    @Test
    void ocrExtractsSbiAndNetflixWhenTessdataAvailableOtherwiseReportsIncomplete() throws Exception {
        BrandImageAndLogoAnalyzer analyzer = new BrandImageAndLogoAnalyzer();
        byte[] sbiPng = renderTextPng("SBI Net Banking");
        byte[] netflixPng = renderTextPng("Netflix");

        var sbiRes = analyzer.inspectBrandImage(new ByteArrayInputStream(sbiPng), "evil-host.example");
        var netflixRes = analyzer.inspectBrandImage(new ByteArrayInputStream(netflixPng), "evil-host.example");

        if (analyzer.isOcrAvailable()) {
            assertEquals("SBI", sbiRes.matchedBrand());
            assertTrue(sbiRes.potentialImpersonation());
            assertEquals("Netflix", netflixRes.matchedBrand());
            assertTrue(netflixRes.potentialImpersonation());
        } else {
            assertTrue(sbiRes.extractedOcrText().startsWith("INCOMPLETE:"),
                "Expected INCOMPLETE OCR notice when eng.traineddata is missing, got: " + sbiRes.extractedOcrText());
            assertTrue(netflixRes.extractedOcrText().startsWith("INCOMPLETE:"));
            assertFalse(sbiRes.detectedIndicators().isEmpty());
        }
    }
}
