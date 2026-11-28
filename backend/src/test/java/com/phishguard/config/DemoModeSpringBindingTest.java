package com.phishguard.config;

import com.phishguard.util.SsrfGuard;
import java.net.URI;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles({"test", "demo"})
class DemoModeSpringBindingTest {

    @Autowired
    private DemoModeProperties demoModeProperties;

    @Test
    void demoProfileBindsAllowedFixturesListFromYaml() {
        assertTrue(demoModeProperties.isEnabled());
        assertFalse(demoModeProperties.getAllowedFixtures().isEmpty());
        assertTrue(SsrfGuard.isAllowedDemoFixture(
            URI.create("http://localhost:8080/demo/phish-sbi"),
            demoModeProperties.isEnabled(),
            demoModeProperties.getAllowedFixtures()
        ));
        assertFalse(SsrfGuard.isAllowedDemoFixture(
            URI.create("http://127.0.0.1:8080/admin"),
            demoModeProperties.isEnabled(),
            demoModeProperties.getAllowedFixtures()
        ));
    }
}
