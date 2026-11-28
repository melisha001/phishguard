package com.phishguard.controller;

import com.phishguard.dto.*;
import com.phishguard.security.UserPrincipal;
import com.phishguard.service.UrlScanService;
import com.phishguard.service.impl.MultiModalScanService;
import jakarta.validation.Valid;
import java.util.*;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/scan")
public class ScanController {

    private static final long MAX_UPLOAD_BYTES = 10L * 1024 * 1024;

    private final UrlScanService urlScanService;
    private final MultiModalScanService multiModalScanService;

    public ScanController(UrlScanService urlScanService, MultiModalScanService multiModalScanService) {
        this.urlScanService = urlScanService;
        this.multiModalScanService = multiModalScanService;
    }

    @PostMapping("/url")
    public ResponseEntity<ApiResponse<UrlScanResponse>> scanUrl(
        @Valid @RequestBody UrlScanRequest request,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        Long userId = (currentUser != null) ? currentUser.getId() : null;
        UrlScanResponse response = urlScanService.scanUrl(request, userId);
        return ResponseEntity.ok(ApiResponse.success("URL analysis completed", response));
    }

    @GetMapping("/url/{id}")
    public ResponseEntity<ApiResponse<UrlScanResponse>> getUrlScan(
        @PathVariable Long id,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        Long userId = (currentUser != null) ? currentUser.getId() : null;
        boolean isAdmin = currentUser != null && currentUser.getAuthorities().stream()
            .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));
        UrlScanResponse response = urlScanService.getUrlScanDetails(id, userId, isAdmin);
        return ResponseEntity.ok(ApiResponse.success("URL scan details retrieved", response));
    }

    @PostMapping("/website")
    public ResponseEntity<ApiResponse<UrlScanResponse>> scanWebsite(
        @Valid @RequestBody UrlScanRequest request,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        Long userId = (currentUser != null) ? currentUser.getId() : null;
        UrlScanResponse response = urlScanService.scanWebsite(request, userId);
        return ResponseEntity.ok(ApiResponse.success("Hybrid static + dynamic website analysis completed", response));
    }

    @GetMapping("/website/{id}")
    public ResponseEntity<ApiResponse<UrlScanResponse>> getWebsiteScan(
        @PathVariable Long id,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        Long userId = (currentUser != null) ? currentUser.getId() : null;
        boolean isAdmin = currentUser != null && currentUser.getAuthorities().stream()
            .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));
        UrlScanResponse response = urlScanService.getUrlScanDetails(id, userId, isAdmin);
        return ResponseEntity.ok(ApiResponse.success("Website scan details retrieved", response));
    }

    @PostMapping("/email")
    public ResponseEntity<ApiResponse<Map<String, Object>>> scanEmail(
        @Valid @RequestBody EmailScanRequest request,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        Long userId = (currentUser != null) ? currentUser.getId() : null;
        Map<String, Object> result = multiModalScanService.processEmailScan(
            request.getEmailContent(),
            request.getSenderAddress(),
            userId
        );
        return ResponseEntity.ok(ApiResponse.success("Email threat analysis completed", result));
    }

    @PostMapping("/qr")
    public ResponseEntity<ApiResponse<Map<String, Object>>> scanQrCode(
        @RequestParam("file") MultipartFile file,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        if (file.isEmpty()) {
            return ResponseEntity.badRequest().body(ApiResponse.error("QR Code image file cannot be empty"));
        }
        if (file.getSize() > MAX_UPLOAD_BYTES) {
            return ResponseEntity.badRequest().body(ApiResponse.error("Uploaded file exceeds 10MB limit"));
        }

        try {
            Long userId = (currentUser != null) ? currentUser.getId() : null;
            Map<String, Object> response = multiModalScanService.processQrScan(
                file.getInputStream(),
                file.getOriginalFilename(),
                file.getSize(),
                userId
            );
            return ResponseEntity.ok(ApiResponse.success("QR Code processed successfully", response));
        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(ApiResponse.error("Failed to process QR Code: " + e.getMessage()));
        }
    }

    @PostMapping("/image")
    public ResponseEntity<ApiResponse<Map<String, Object>>> scanImage(
        @RequestParam("file") MultipartFile file,
        @RequestParam(value = "targetDomain", required = false) String targetDomain,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        if (file.isEmpty()) {
            return ResponseEntity.badRequest().body(ApiResponse.error("Brand logo file cannot be empty"));
        }
        if (file.getSize() > MAX_UPLOAD_BYTES) {
            return ResponseEntity.badRequest().body(ApiResponse.error("Uploaded file exceeds 10MB limit"));
        }

        try {
            Long userId = (currentUser != null) ? currentUser.getId() : null;
            Map<String, Object> result = multiModalScanService.processImageScan(
                file.getInputStream(),
                file.getOriginalFilename(),
                targetDomain,
                userId
            );
            return ResponseEntity.ok(ApiResponse.success("Brand imagery inspected successfully", result));
        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(ApiResponse.error("Failed to inspect brand image: " + e.getMessage()));
        }
    }
}
