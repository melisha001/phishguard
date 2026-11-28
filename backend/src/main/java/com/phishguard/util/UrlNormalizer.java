package com.phishguard.util;

import java.net.URI;

/**
 * Normalizes URLs into a canonical key for temporal website snapshot tracking.
 */
public final class UrlNormalizer {

    private UrlNormalizer() {}

    public static String normalize(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        String trimmed = rawUrl.trim();
        if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
            trimmed = "https://" + trimmed;
        }
        try {
            URI uri = URI.create(trimmed);
            String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase() : "https";
            String host = uri.getHost() != null ? uri.getHost().toLowerCase() : "";
            int port = uri.getPort();
            String path = uri.getPath() != null ? uri.getPath() : "";
            if (path.endsWith("/") && path.length() > 1) {
                path = path.substring(0, path.length() - 1);
            }
            String portPart = (port > 0 && port != 80 && port != 443) ? ":" + port : "";
            return scheme + "://" + host + portPart + path;
        } catch (Exception e) {
            return trimmed.toLowerCase();
        }
    }
}
