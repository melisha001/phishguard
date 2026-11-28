package com.phishguard.analyzer;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class SslAndDomainAnalyzerTest {

    private final SslAndDomainAnalyzer sslAnalyzer = new SslAndDomainAnalyzer();
    private final SafeWebContentAnalyzer webContentAnalyzer = new SafeWebContentAnalyzer();

    @Test
    void testDomainNetworkResolution() {
        SslAndDomainAnalyzer.DomainNetworkResult res = sslAnalyzer.checkDomainAndIp("google.com");
        assertTrue(res.isResolvable());
        assertNotNull(res.resolvedIp());
        assertFalse(res.isPrivateOrLocalIp());
    }

    @Test
    void testPrivateIpSsrfBlock() {
        SslAndDomainAnalyzer.DomainNetworkResult res = sslAnalyzer.checkDomainAndIp("127.0.0.1");
        assertTrue(res.isPrivateOrLocalIp());

        SafeWebContentAnalyzer.WebContentResult webRes = webContentAnalyzer.analyzeSafe("http://127.0.0.1:8080");
        assertTrue(webRes.ssrfBlocked());
    }
}
