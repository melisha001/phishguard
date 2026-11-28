package com.phishguard.dto;

import java.time.Instant;
import java.util.Map;

public class SystemHealthResponse {
    private String status;
    private String appName;
    private String version;
    private String environment;
    private Instant timestamp;
    private Map<String, String> services;

    public SystemHealthResponse() {
    }

    public SystemHealthResponse(String status, String appName, String version, String environment, Instant timestamp, Map<String, String> services) {
        this.status = status;
        this.appName = appName;
        this.version = version;
        this.environment = environment;
        this.timestamp = timestamp;
        this.services = services;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getAppName() {
        return appName;
    }

    public void setAppName(String appName) {
        this.appName = appName;
    }

    public String getVersion() {
        return version;
    }

    public void setVersion(String version) {
        this.version = version;
    }

    public String getEnvironment() {
        return environment;
    }

    public void setEnvironment(String environment) {
        this.environment = environment;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(Instant timestamp) {
        this.timestamp = timestamp;
    }

    public Map<String, String> getServices() {
        return services;
    }

    public void setServices(Map<String, String> services) {
        this.services = services;
    }
}
