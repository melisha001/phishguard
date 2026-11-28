package com.phishguard.analyzer;

import java.net.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;
import javax.net.ssl.*;
import org.springframework.stereotype.Component;

@Component
public class SslAndDomainAnalyzer {

    public record SslAnalysisResult(
        boolean sslValid,
        String issuer,
        String subject,
        Instant expiryDate,
        long daysUntilExpiration,
        boolean isExpired,
        boolean selfSigned,
        List<String> warnings
    ) {}

    public record DomainNetworkResult(
        String domainName,
        String resolvedIp,
        boolean isPrivateOrLocalIp,
        boolean isResolvable,
        List<String> warnings
    ) {}

    public DomainNetworkResult checkDomainAndIp(String hostname) {
        List<String> warnings = new ArrayList<>();
        if (hostname == null || hostname.trim().isEmpty()) {
            warnings.add("No hostname supplied");
            return new DomainNetworkResult("", null, false, false, warnings);
        }

        String cleanHost = hostname.trim().toLowerCase();
        try {
            InetAddress address = InetAddress.getByName(cleanHost);
            String ip = address.getHostAddress();
            boolean isPrivate = address.isSiteLocalAddress() || address.isLoopbackAddress() 
                                || address.isLinkLocalAddress() || address.isAnyLocalAddress();

            if (isPrivate) {
                warnings.add("Target resolves to a private, loopback, or link-local IP (SSRF Hazard)");
            }

            return new DomainNetworkResult(cleanHost, ip, isPrivate, true, warnings);
        } catch (UnknownHostException e) {
            warnings.add("Domain could not be resolved by DNS");
            return new DomainNetworkResult(cleanHost, null, false, false, warnings);
        }
    }

    public SslAnalysisResult analyzeSsl(String hostname, int port) {
        List<String> warnings = new ArrayList<>();
        if (hostname == null || hostname.trim().isEmpty()) {
            warnings.add("No hostname provided for SSL inspection");
            return new SslAnalysisResult(false, "N/A", "N/A", null, 0, false, false, warnings);
        }

        try {
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, null, null);
            SSLSocketFactory factory = sslContext.getSocketFactory();

            try (SSLSocket socket = (SSLSocket) factory.createSocket()) {
                socket.connect(new InetSocketAddress(hostname, port > 0 ? port : 443), 4000);
                socket.setSoTimeout(4000);
                socket.startHandshake();

                SSLSession session = socket.getSession();
                java.security.cert.Certificate[] certs = session.getPeerCertificates();

                if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate x509) {
                    Date notAfter = x509.getNotAfter();
                    Instant expiry = notAfter.toInstant();
                    boolean expired = new Date().after(notAfter);
                    long daysUntilExpiry = (notAfter.getTime() - System.currentTimeMillis()) / (1000 * 60 * 60 * 24);

                    String issuer = x509.getIssuerX500Principal().getName();
                    String subject = x509.getSubjectX500Principal().getName();
                    boolean selfSigned = issuer.equals(subject);

                    if (expired) {
                        warnings.add("SSL certificate has expired");
                    }
                    if (selfSigned) {
                        warnings.add("SSL certificate is self-signed (untrusted authority)");
                    }
                    if (daysUntilExpiry < 14 && !expired) {
                        warnings.add("SSL certificate expires in less than 14 days");
                    }

                    boolean isValid = !expired && !selfSigned;
                    return new SslAnalysisResult(isValid, issuer, subject, expiry, daysUntilExpiry, expired, selfSigned, warnings);
                }
            }
        } catch (Exception e) {
            warnings.add("Unable to establish SSL handshake: " + e.getMessage());
        }

        return new SslAnalysisResult(false, "Unavailable", "Unavailable", null, 0, true, false, warnings);
    }
}
