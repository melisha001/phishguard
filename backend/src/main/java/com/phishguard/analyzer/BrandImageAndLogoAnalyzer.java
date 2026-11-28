package com.phishguard.analyzer;

import java.awt.image.BufferedImage;
import java.io.InputStream;
import java.util.*;
import javax.imageio.ImageIO;
import net.sourceforge.tess4j.Tesseract;
import org.springframework.stereotype.Component;

@Component
public class BrandImageAndLogoAnalyzer {

    private static final List<String> PROTECTED_BRANDS = Arrays.asList(
        "PayPal", "Microsoft", "Google", "Apple", "Netflix", "Amazon", "Chase", "Wells Fargo"
    );

    public record BrandInspectionResult(
        String matchedBrand,
        double similarityConfidence,
        String extractedOcrText,
        boolean potentialImpersonation,
        List<String> detectedIndicators,
        List<String> recommendations
    ) {}

    public BrandInspectionResult inspectBrandImage(InputStream imageStream, String claimUrlOrHost) {
        List<String> indicators = new ArrayList<>();
        List<String> recommendations = new ArrayList<>();

        String ocrText = "";
        String matchedBrand = null;
        double confidence = 0.0;
        boolean impersonation = false;

        try {
            BufferedImage image = ImageIO.read(imageStream);
            if (image == null) {
                indicators.add("Unreadable image payload");
                return new BrandInspectionResult(null, 0.0, "", false, indicators, recommendations);
            }

            // 1. OCR text extraction via Tesseract
            try {
                Tesseract tesseract = new Tesseract();
                // Set language or let defaults apply
                ocrText = tesseract.doOCR(image).trim();
            } catch (Throwable ocrErr) {
                // Graceful fallback if native Tesseract training binaries aren't installed on host
                ocrText = "OCR Native Library unavailable on host system";
            }

            // 2. Identify brand keywords in OCR text or image context
            String lowerOcr = ocrText.toLowerCase();
            for (String brand : PROTECTED_BRANDS) {
                if (lowerOcr.contains(brand.toLowerCase())) {
                    matchedBrand = brand;
                    confidence = 88.0;
                    break;
                }
            }

            // 3. Brand & Domain mismatch detection
            if (matchedBrand != null) {
                indicators.add("Visual or textual brand watermark detected: " + matchedBrand);

                if (claimUrlOrHost != null && !claimUrlOrHost.trim().isEmpty()) {
                    String cleanHost = claimUrlOrHost.toLowerCase().replaceAll("^www\\.", "");
                    String expectedCore = matchedBrand.toLowerCase().replaceAll("\\s+", "");

                    if (!cleanHost.contains(expectedCore)) {
                        impersonation = true;
                        indicators.add("BRAND MISMATCH: Brand '" + matchedBrand + "' logo used on unassociated host: " + claimUrlOrHost);
                        recommendations.add("Impersonation Alert: This site presents '" + matchedBrand + "' branding but is hosted on an unverified domain.");
                    } else {
                        recommendations.add("Brand matches destination host.");
                    }
                }
            } else {
                recommendations.add("No high-profile brand logos recognized in uploaded imagery.");
            }
            recommendations.add("Note: Image/OCR similarity is an investigative indicator, not proof of fraud, and cannot detect every manipulated or AI-generated image.");

        } catch (Exception e) {
            indicators.add("Image processing notice: " + e.getMessage());
        }

        return new BrandInspectionResult(
            matchedBrand,
            confidence,
            ocrText,
            impersonation,
            indicators,
            recommendations
        );
    }
}
