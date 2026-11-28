package com.phishguard.util;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;

/**
 * Shared SSRF protection utility used by both Static (Jsoup) and Dynamic (Playwright) analyzers.
 */
public final class SsrfGuard {

    private SsrfGuard() {}

    public static boolean isAllowedHttpUri(URI uri) {
        if (uri == null || uri.getScheme() == null) {
            return false;
        }
        String scheme = uri.getScheme().toLowerCase();
        return "http".equals(scheme) || "https".equals(scheme);
    }

    public static boolean isRestrictedHostOrIp(String host) {
        if (host == null || host.isBlank()) {
            return true;
        }
        String lower = host.trim().toLowerCase();
        if (lower.equals("localhost") || lower.equals("127.0.0.1") || lower.equals("::1")
                || lower.equals("0.0.0.0") || lower.endsWith(".local") || lower.endsWith(".internal")
                || lower.equals("metadata.google.internal")) {
            return true;
        }
        try {
            InetAddress[] addresses = InetAddress.getAllByName(lower);
            for (InetAddress address : addresses) {
                if (isRestrictedAddress(address)) {
                    return true;
                }
            }
            return false;
        } catch (Exception e) {
            // Unresolvable hosts are not private IPs, handled separately by DNS checks
            return false;
        }
    }

    public static boolean isRestrictedAddress(InetAddress address) {
        if (address == null) {
            return true;
        }
        if (address.isLoopbackAddress() || address.isSiteLocalAddress()
                || address.isLinkLocalAddress() || address.isAnyLocalAddress()
                || address.isMulticastAddress()) {
            return true;
        }
        byte[] raw = address.getAddress();
        if (raw.length == 4) {
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            // 100.64.0.0/10 (Carrier-Grade NAT) or 0.0.0.0/8 or 169.254.0.0/16
            if (b0 == 0 || (b0 == 100 && b1 >= 64 && b1 <= 127) || (b0 == 169 && b1 == 254)) {
                return true;
            }
        } else if (address instanceof Inet6Address) {
            int firstByte = raw[0] & 0xFF;
            // fc00::/7 Unique Local Address
            if ((firstByte & 0xFE) == 0xFC) {
                return true;
            }
        }
        return false;
    }

    /**
     * In demo mode ONLY, allows loopback requests whose scheme, host, port, and normalized path
     * match a configured fixture prefix (e.g. http://localhost:8080/demo/).
     */
    public static boolean isAllowedDemoFixture(URI uri, boolean demoEnabled, java.util.List<String> allowedPrefixes) {
        if (!demoEnabled || uri == null || allowedPrefixes == null || allowedPrefixes.isEmpty()) {
            return false;
        }
        if (!isAllowedHttpUri(uri)) {
            return false;
        }
        String rawPath = uri.getRawPath();
        if (rawPath == null || rawPath.contains("..") || rawPath.contains("\\")) {
            return false;
        }
        URI normalized = uri.normalize();
        String normPath = normalized.getPath();
        String host = normalized.getHost();
        if (host == null || normPath == null) {
            return false;
        }
        int port = normalized.getPort() > 0 ? normalized.getPort() : ("https".equalsIgnoreCase(normalized.getScheme()) ? 443 : 80);

        for (String prefix : allowedPrefixes) {
            if (prefix == null || prefix.isBlank()) {
                continue;
            }
            try {
                URI pUri = URI.create(prefix.trim());
                if (!isAllowedHttpUri(pUri) || pUri.getHost() == null || pUri.getPath() == null) {
                    continue;
                }
                int pPort = pUri.getPort() > 0 ? pUri.getPort() : ("https".equalsIgnoreCase(pUri.getScheme()) ? 443 : 80);
                if (pUri.getScheme().equalsIgnoreCase(normalized.getScheme())
                        && pUri.getHost().equalsIgnoreCase(host)
                        && pPort == port
                        && normPath.startsWith(pUri.getPath())) {
                    return true;
                }
            } catch (Exception ignored) {
                // Skip malformed prefix
            }
        }
        return false;
    }
}
