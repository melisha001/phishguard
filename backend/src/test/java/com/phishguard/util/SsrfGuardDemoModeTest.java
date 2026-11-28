package com.phishguard.util;

import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SsrfGuardDemoModeTest {

    private static final List<String> ALLOWED = List.of(
        "http://localhost:8080/demo/",
        "http://127.0.0.1:8080/demo/"
    );

    @Test
    void demoModeAllowsOnlyConfiguredDemoFixtures() {
        assertTrue(SsrfGuard.isAllowedDemoFixture(URI.create("http://localhost:8080/demo/phish-sbi"), true, ALLOWED));
        assertTrue(SsrfGuard.isAllowedDemoFixture(URI.create("http://127.0.0.1:8080/demo/safe-bank"), true, ALLOWED));

        // Disabled by default -> always blocked
        assertFalse(SsrfGuard.isAllowedDemoFixture(URI.create("http://localhost:8080/demo/phish-sbi"), false, ALLOWED));

        // Restricted paths, ports, traversal, and internal IPs remain blocked even in demo mode
        assertFalse(SsrfGuard.isAllowedDemoFixture(URI.create("http://127.0.0.1:8080/admin"), true, ALLOWED));
        assertFalse(SsrfGuard.isAllowedDemoFixture(URI.create("http://127.0.0.1:8080/api/scans"), true, ALLOWED));
        assertFalse(SsrfGuard.isAllowedDemoFixture(URI.create("http://localhost:8080/demo/../admin"), true, ALLOWED));
        assertFalse(SsrfGuard.isAllowedDemoFixture(URI.create("http://localhost:9090/demo/phish-sbi"), true, ALLOWED));
        assertFalse(SsrfGuard.isAllowedDemoFixture(URI.create("http://192.168.1.10:8080/demo/phish-sbi"), true, ALLOWED));
        assertFalse(SsrfGuard.isAllowedDemoFixture(URI.create("http://10.0.0.1:8080/demo/phish-sbi"), true, ALLOWED));
        assertFalse(SsrfGuard.isAllowedDemoFixture(URI.create("http://169.254.169.254/latest/meta-data"), true, ALLOWED));
    }
}
