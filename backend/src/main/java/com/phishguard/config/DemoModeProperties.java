package com.phishguard.config;

import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "app.demo")
public class DemoModeProperties {

    private boolean enabled = false;
    private List<String> allowedFixtures = new ArrayList<>();

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public List<String> getAllowedFixtures() {
        return allowedFixtures;
    }

    public void setAllowedFixtures(List<String> allowedFixtures) {
        this.allowedFixtures = allowedFixtures != null ? allowedFixtures : new ArrayList<>();
    }
}
