package com.phishguard.util;

import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.imageio.ImageIO;

/**
 * Computes 64-bit difference hash (dHash) for screenshot visual similarity.
 */
public final class PerceptualHashUtil {

    private PerceptualHashUtil() {}

    public static String computeDHashHex(String imagePath) {
        if (imagePath == null || imagePath.isBlank()) {
            return null;
        }
        try {
            Path p = Path.of(imagePath);
            if (!Files.exists(p)) {
                return null;
            }
            BufferedImage img = ImageIO.read(p.toFile());
            return computeDHashHex(img);
        } catch (Exception e) {
            return null;
        }
    }

    public static String computeDHashHex(BufferedImage src) {
        if (src == null) {
            return null;
        }
        BufferedImage resized = new BufferedImage(9, 8, BufferedImage.TYPE_BYTE_GRAY);
        Graphics2D g = resized.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
        g.drawImage(src, 0, 0, 9, 8, null);
        g.dispose();

        long hash = 0L;
        int bit = 0;
        for (int y = 0; y < 8; y++) {
            for (int x = 0; x < 8; x++) {
                int left = resized.getRaster().getSample(x, y, 0);
                int right = resized.getRaster().getSample(x + 1, y, 0);
                if (left > right) {
                    hash |= (1L << bit);
                }
                bit++;
            }
        }
        return String.format("%016x", hash);
    }

    public static Double computeSimilarityPercent(String hex1, String hex2) {
        if (hex1 == null || hex2 == null || hex1.length() != 16 || hex2.length() != 16) {
            return null;
        }
        try {
            long h1 = Long.parseUnsignedLong(hex1, 16);
            long h2 = Long.parseUnsignedLong(hex2, 16);
            int hamming = Long.bitCount(h1 ^ h2);
            return Math.round((100.0 * (64 - hamming) / 64.0) * 100.0) / 100.0;
        } catch (Exception e) {
            return null;
        }
    }
}
