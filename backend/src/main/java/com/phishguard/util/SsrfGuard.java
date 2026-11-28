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
}
