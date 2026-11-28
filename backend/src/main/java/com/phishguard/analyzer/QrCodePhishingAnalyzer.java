package com.phishguard.analyzer;

import com.google.zxing.*;
import com.google.zxing.client.j2se.BufferedImageLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import java.awt.image.BufferedImage;
import java.io.InputStream;
import java.util.*;
import javax.imageio.ImageIO;
import org.springframework.stereotype.Component;

@Component
public class QrCodePhishingAnalyzer {

    public record QrScanResult(
        boolean successfullyDecoded,
        String decodedPayload,
        boolean isUrl,
        String errorMessage,
        List<String> warnings
    ) {}

    public QrScanResult decodeAndAnalyze(InputStream imageStream, String originalFilename, long fileSizeBytes) {
        List<String> warnings = new ArrayList<>();

        if (fileSizeBytes > 10 * 1024 * 1024) {
            return new QrScanResult(false, null, false, "File exceeds maximum size of 10MB", warnings);
        }

        try {
            BufferedImage image = ImageIO.read(imageStream);
            if (image == null) {
                return new QrScanResult(false, null, false, "Uploaded file is not a supported image format", warnings);
            }

            LuminanceSource source = new BufferedImageLuminanceSource(image);
            BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));

            Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
            hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);

            Result result = new MultiFormatReader().decode(bitmap, hints);
            String payload = result.getText();

            boolean isUrl = payload != null && (
                payload.toLowerCase().startsWith("http://") || 
                payload.toLowerCase().startsWith("https://") ||
                payload.toLowerCase().contains("://")
            );

            if (!isUrl) {
                warnings.add("QR code contains non-URL text payload");
            } else {
                warnings.add("QR code encodes an external web destination (Quishing hazard)");
            }

            return new QrScanResult(true, payload, isUrl, null, warnings);

        } catch (NotFoundException e) {
            return new QrScanResult(false, null, false, "No QR code pattern detected in the uploaded image", warnings);
        } catch (Exception e) {
            return new QrScanResult(false, null, false, "Error reading QR code: " + e.getMessage(), warnings);
        }
    }
}
