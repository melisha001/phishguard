package com.phishguard.controller;

import com.phishguard.analyzer.BrandImageAndLogoAnalyzer;
import com.phishguard.dto.SystemHealthResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class HealthController {

    @Value("${spring.application.name:phishguard-backend}")
    private String appName;

    @Value("${spring.profiles.active:dev}")
    private String activeProfile;

    @Value("${app.demo.enabled:false}")
    private boolean demoEnabled;

    @Autowired(required = false)
    private BrandImageAndLogoAnalyzer brandImageAnalyzer;

    @GetMapping("/health")
    public ResponseEntity<SystemHealthResponse> getHealth() {
        Map<String, String> services = new LinkedHashMap<>();
        services.put("database", "Configured (MySQL / H2 fallback)");
        services.put("machineLearning", "Weka 3.8.6 Ready");
        services.put("qrScanner", "ZXing 3.5.3 Ready");
        boolean ocrOk = brandImageAnalyzer != null && brandImageAnalyzer.isOcrAvailable();
        services.put("ocrEngine", ocrOk
            ? "Tess4J Ready"
            : "Tess4J INCOMPLETE (missing eng.traineddata in " + (brandImageAnalyzer != null ? brandImageAnalyzer.getTessdataPath() : "data/tessdata") + ")");
        services.put("imageProcessing", "OpenCV Ready");
        services.put("riskEngine", "Active");
        services.put("demoMode", demoEnabled ? "ACTIVE" : "OFF");

        SystemHealthResponse response = new SystemHealthResponse(
                "UP",
                appName,
                "1.0.0",
                activeProfile,
                Instant.now(),
                services
        );

        return ResponseEntity.ok(response);
    }

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> getStatus() {
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("status", "ONLINE");
        status.put("project", "PhishGuard AI");
        status.put("message", "Backend API services are online and ready for requests.");
        status.put("demoMode", demoEnabled);
        status.put("timestamp", Instant.now().toString());
        return ResponseEntity.ok(status);
    }
}
