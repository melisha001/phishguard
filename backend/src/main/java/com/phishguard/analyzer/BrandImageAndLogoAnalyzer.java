package com.phishguard.analyzer;

import com.phishguard.service.BrandRegistryService;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import javax.imageio.ImageIO;
import net.sourceforge.tess4j.Tesseract;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class BrandImageAndLogoAnalyzer {

    @Value("${app.ocr.tessdata-path:data/tessdata}")
    private String tessdataPath = "data/tessdata";

    @Autowired(required = false)
    private BrandRegistryService brandRegistryService;

    public record BrandInspectionResult(
        String matchedBrand,
        double similarityConfidence,
        String extractedOcrText,
        boolean potentialImpersonation,
        List<String> detectedIndicators,
        List<String> recommendations
    ) {}

    public String getTessdataPath() {
        return tessdataPath;
    }

    public boolean isOcrAvailable() {
        return resolveTessdataDir() != null;
    }

    private Path resolveTessdataDir() {
        List<Path> candidates = List.of(
            Path.of(tessdataPath),
            Path.of("data", "tessdata"),
            Path.of("tessdata")
        );
        for (Path dir : candidates) {
            if (Files.exists(dir.resolve("eng.traineddata"))) {
                return dir;
            }
        }
        return null;
    }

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

            Path tessDir = resolveTessdataDir();
            if (tessDir == null) {
                ocrText = "INCOMPLETE: eng.traineddata missing (configured path: " + tessdataPath + ")";
                indicators.add("OCR status INCOMPLETE: Tesseract language data (eng.traineddata) not found");
            } else {
                try {
                    BufferedImage preprocessed = preprocessForOcr(image);
                    Tesseract tesseract = new Tesseract();
                    tesseract.setDatapath(tessDir.toAbsolutePath().toString());
                    tesseract.setLanguage("eng");
                    ocrText = tesseract.doOCR(preprocessed).trim();
                } catch (Throwable ocrErr) {
                    ocrText = "INCOMPLETE: OCR native execution failed (" + ocrErr.getMessage() + ")";
                    indicators.add("OCR status INCOMPLETE: " + ocrErr.getMessage());
                }
            }

            BrandRegistryService registry = brandRegistryService != null ? brandRegistryService : new BrandRegistryService();
            var match = registry.matchBrandInText(ocrText);
            if (match.isPresent()) {
                matchedBrand = match.get().entry().brand();
                confidence = 88.0;
                indicators.add("Visual or textual brand watermark detected: " + matchedBrand);

                if (claimUrlOrHost != null && !claimUrlOrHost.trim().isEmpty()) {
                    if (!registry.isOfficialDomainForBrand(claimUrlOrHost, match.get().entry())) {
                        impersonation = true;
                        indicators.add("BRAND MISMATCH: Brand '" + matchedBrand + "' logo used on unassociated host: " + claimUrlOrHost);
                        recommendations.add("Impersonation Alert: This site presents '" + matchedBrand + "' branding but is hosted on an unverified domain.");
                    } else {
                        recommendations.add("Brand matches destination host.");
                    }
                }
            } else if (!ocrText.startsWith("INCOMPLETE:")) {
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

    private BufferedImage preprocessForOcr(BufferedImage src) {
        int scale = (src.getWidth() < 400 || src.getHeight() < 120) ? 2 : 1;
        int w = src.getWidth() * scale;
        int h = src.getHeight() * scale;
        BufferedImage gray = new BufferedImage(w, h, BufferedImage.TYPE_BYTE_GRAY);
        Graphics2D g = gray.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
        g.drawImage(src, 0, 0, w, h, null);
        g.dispose();
        return gray;
    }
}
