package com.phishguard.controller;

import com.phishguard.comparison.WebsiteComparisonService;
import com.phishguard.dto.ApiResponse;
import com.phishguard.dto.UrlScanRequest;
import com.phishguard.dto.UrlScanResponse;
import com.phishguard.entity.DetectedIndicator;
import com.phishguard.entity.WebsiteChangeEvent;
import com.phishguard.entity.WebsiteSnapshot;
import com.phishguard.exception.ResourceNotFoundException;
import com.phishguard.repository.DetectedIndicatorRepository;
import com.phishguard.repository.WebsiteChangeEventRepository;
import com.phishguard.repository.WebsiteSnapshotRepository;
import com.phishguard.security.UserPrincipal;
import com.phishguard.service.UrlScanService;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/websites")
public class WebsiteComparisonController {

    private final WebsiteSnapshotRepository snapshotRepository;
    private final WebsiteChangeEventRepository changeEventRepository;
    private final DetectedIndicatorRepository indicatorRepository;
    private final WebsiteComparisonService comparisonService;
    private final UrlScanService urlScanService;

    public WebsiteComparisonController(
        WebsiteSnapshotRepository snapshotRepository,
        WebsiteChangeEventRepository changeEventRepository,
        DetectedIndicatorRepository indicatorRepository,
        WebsiteComparisonService comparisonService,
        UrlScanService urlScanService
    ) {
        this.snapshotRepository = snapshotRepository;
        this.changeEventRepository = changeEventRepository;
        this.indicatorRepository = indicatorRepository;
        this.comparisonService = comparisonService;
        this.urlScanService = urlScanService;
    }

    private boolean isAdmin(UserPrincipal user) {
        return user != null && user.getAuthorities().stream()
            .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));
    }

    private WebsiteSnapshot getAuthorizedSnapshot(Long websiteId, UserPrincipal currentUser) {
        WebsiteSnapshot snapshot = snapshotRepository.findById(websiteId)
            .orElseThrow(() -> new ResourceNotFoundException("Tracked website snapshot not found with ID: " + websiteId));
        if (!isAdmin(currentUser) && (snapshot.getUser() == null || !snapshot.getUser().getId().equals(currentUser.getId()))) {
            throw new AccessDeniedException("You do not have permission to access this tracked website");
        }
        return snapshot;
    }

    @GetMapping
    public ResponseEntity<ApiResponse<List<WebsiteSnapshot>>> listTrackedWebsites(
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        List<WebsiteSnapshot> snapshots = isAdmin(currentUser)
            ? snapshotRepository.findAll()
            : snapshotRepository.findByUserIdOrderByCreatedAtDesc(currentUser.getId());

        // Deduplicate to latest snapshot per canonicalUrl
        Map<String, WebsiteSnapshot> latestByUrl = new LinkedHashMap<>();
        snapshots.stream()
            .sorted(Comparator.comparing(WebsiteSnapshot::getCreatedAt, Comparator.nullsLast(Comparator.reverseOrder())))
            .forEach(s -> latestByUrl.putIfAbsent(s.getCanonicalUrl(), s));

        return ResponseEntity.ok(ApiResponse.success("Tracked websites retrieved", new ArrayList<>(latestByUrl.values())));
    }

    @GetMapping("/{websiteId}/scans")
    public ResponseEntity<ApiResponse<Map<String, Object>>> getWebsiteScanTimeline(
        @PathVariable Long websiteId,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        WebsiteSnapshot target = getAuthorizedSnapshot(websiteId, currentUser);
        List<WebsiteSnapshot> versions = isAdmin(currentUser)
            ? snapshotRepository.findByCanonicalUrlOrderByVersionNumberDesc(target.getCanonicalUrl())
            : snapshotRepository.findByUserIdAndCanonicalUrlOrderByVersionNumberDesc(currentUser.getId(), target.getCanonicalUrl());
        List<WebsiteChangeEvent> events = changeEventRepository.findByCanonicalUrlOrderByCreatedAtDesc(target.getCanonicalUrl());

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("canonicalUrl", target.getCanonicalUrl());
        payload.put("versions", versions);
        payload.put("changeEvents", events);
        return ResponseEntity.ok(ApiResponse.success("Website scan timeline retrieved", payload));
    }

    @GetMapping("/{websiteId}/compare")
    public ResponseEntity<ApiResponse<Map<String, Object>>> compareWebsiteScans(
        @PathVariable Long websiteId,
        @RequestParam(required = false) Long fromId,
        @RequestParam(required = false) Long toId,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        WebsiteSnapshot target = getAuthorizedSnapshot(websiteId, currentUser);
        List<WebsiteSnapshot> versions = isAdmin(currentUser)
            ? snapshotRepository.findByCanonicalUrlOrderByVersionNumberDesc(target.getCanonicalUrl())
            : snapshotRepository.findByUserIdAndCanonicalUrlOrderByVersionNumberDesc(currentUser.getId(), target.getCanonicalUrl());

        if (versions.size() < 2 && (fromId == null || toId == null)) {
            Map<String, Object> baselineOnly = new LinkedHashMap<>();
            baselineOnly.put("canonicalUrl", target.getCanonicalUrl());
            baselineOnly.put("baselineOnly", true);
            baselineOnly.put("currentSnapshot", versions.isEmpty() ? target : versions.get(0));
            baselineOnly.put("versions", versions);
            baselineOnly.put("message", "Only 1 baseline scan exists. Perform a manual rescan to compare temporal changes.");
            return ResponseEntity.ok(ApiResponse.success("Baseline snapshot only", baselineOnly));
        }

        WebsiteSnapshot current = toId != null ? getAuthorizedSnapshot(toId, currentUser) : versions.get(0);
        WebsiteSnapshot previous = fromId != null ? getAuthorizedSnapshot(fromId, currentUser) : versions.get(1);

        WebsiteChangeEvent event = changeEventRepository
            .findTopByPreviousSnapshotIdAndCurrentSnapshotId(previous.getId(), current.getId())
            .orElseGet(() -> {
                List<String> prevInds = indicatorRepository.findByScanId(previous.getScanId()).stream()
                    .map(DetectedIndicator::getDescription).collect(Collectors.toList());
                List<String> currInds = indicatorRepository.findByScanId(current.getScanId()).stream()
                    .map(DetectedIndicator::getDescription).collect(Collectors.toList());
                return comparisonService.compareSnapshots(previous, current, prevInds, currInds);
            });

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("canonicalUrl", target.getCanonicalUrl());
        payload.put("baselineOnly", false);
        payload.put("previousSnapshot", previous);
        payload.put("currentSnapshot", current);
        payload.put("changeEvent", event);
        payload.put("versions", versions);
        return ResponseEntity.ok(ApiResponse.success("Website scan comparison completed", payload));
    }

    @PostMapping("/{websiteId}/rescan")
    public ResponseEntity<ApiResponse<UrlScanResponse>> rescanWebsite(
        @PathVariable Long websiteId,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        WebsiteSnapshot target = getAuthorizedSnapshot(websiteId, currentUser);
        UrlScanResponse res = urlScanService.scanWebsite(new UrlScanRequest(target.getCanonicalUrl()), currentUser.getId());
        return ResponseEntity.ok(ApiResponse.success("Website rescan and mutation analysis completed", res));
    }
}
