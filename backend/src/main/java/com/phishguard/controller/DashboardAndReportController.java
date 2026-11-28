package com.phishguard.controller;

import com.phishguard.dto.ApiResponse;
import com.phishguard.dto.UserProfileResponse;
import com.phishguard.entity.Role;
import com.phishguard.entity.Scan;
import com.phishguard.entity.User;
import com.phishguard.entity.WebsiteChangeEvent;
import com.phishguard.entity.WebsiteSnapshot;
import com.phishguard.exception.ResourceNotFoundException;
import com.phishguard.repository.RoleRepository;
import com.phishguard.repository.ScanRepository;
import com.phishguard.repository.UserRepository;
import com.phishguard.repository.WebsiteChangeEventRepository;
import com.phishguard.repository.WebsiteSnapshotRepository;
import com.phishguard.security.UserPrincipal;
import com.phishguard.service.PdfReportService;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.http.*;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class DashboardAndReportController {

    private final ScanRepository scanRepository;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final WebsiteSnapshotRepository snapshotRepository;
    private final WebsiteChangeEventRepository changeEventRepository;
    private final PdfReportService pdfReportService;

    public DashboardAndReportController(
        ScanRepository scanRepository,
        UserRepository userRepository,
        RoleRepository roleRepository,
        WebsiteSnapshotRepository snapshotRepository,
        WebsiteChangeEventRepository changeEventRepository,
        PdfReportService pdfReportService
    ) {
        this.scanRepository = scanRepository;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.snapshotRepository = snapshotRepository;
        this.changeEventRepository = changeEventRepository;
        this.pdfReportService = pdfReportService;
    }

    private boolean isAdmin(UserPrincipal user) {
        return user != null && user.getAuthorities().stream()
            .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));
    }

    private void assertScanOwnership(Scan scan, UserPrincipal currentUser) {
        if (currentUser == null) {
            throw new AccessDeniedException("Authentication required");
        }
        if (isAdmin(currentUser)) {
            return;
        }
        if (scan.getUser() == null || !scan.getUser().getId().equals(currentUser.getId())) {
            throw new AccessDeniedException("You do not have permission to access this scan record");
        }
    }

    @GetMapping("/scans")
    public ResponseEntity<ApiResponse<List<Scan>>> getScanHistory(
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        List<Scan> scans = isAdmin(currentUser)
            ? scanRepository.findAll()
            : scanRepository.findByUserIdOrderByCreatedAtDesc(currentUser.getId());
        return ResponseEntity.ok(ApiResponse.success("Scan history retrieved", scans));
    }

    @GetMapping("/scans/{id}")
    public ResponseEntity<ApiResponse<Scan>> getScanById(
        @PathVariable Long id,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        Scan scan = scanRepository.findById(id)
            .orElseThrow(() -> new ResourceNotFoundException("Scan record not found with ID: " + id));
        assertScanOwnership(scan, currentUser);
        return ResponseEntity.ok(ApiResponse.success("Scan record retrieved", scan));
    }

    @DeleteMapping("/scans/{id}")
    public ResponseEntity<ApiResponse<Void>> deleteScan(
        @PathVariable Long id,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        Scan scan = scanRepository.findById(id)
            .orElseThrow(() -> new ResourceNotFoundException("Scan record not found with ID: " + id));
        assertScanOwnership(scan, currentUser);

        scanRepository.deleteById(id);
        return ResponseEntity.ok(ApiResponse.success("Scan record deleted successfully", null));
    }

    @GetMapping("/dashboard/user")
    public ResponseEntity<ApiResponse<Map<String, Object>>> getUserDashboardStats(
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        List<Scan> userScans = scanRepository.findByUserIdOrderByCreatedAtDesc(currentUser.getId());
        Map<String, Object> stats = buildScanStats(userScans);

        Set<String> userUrls = snapshotRepository.findByUserIdOrderByCreatedAtDesc(currentUser.getId()).stream()
            .map(WebsiteSnapshot::getCanonicalUrl)
            .collect(Collectors.toSet());

        List<WebsiteChangeEvent> alerts = changeEventRepository.findAll().stream()
            .filter(ev -> userUrls.contains(ev.getCanonicalUrl()))
            .filter(ev -> !"NONE".equals(ev.getMutationSeverity()))
            .sorted(Comparator.comparing(WebsiteChangeEvent::getCreatedAt, Comparator.nullsLast(Comparator.reverseOrder())))
            .limit(5)
            .collect(Collectors.toList());
        stats.put("mutationAlerts", alerts);

        return ResponseEntity.ok(ApiResponse.success("Dashboard metrics loaded", stats));
    }

    @GetMapping({"/dashboard/admin", "/admin/statistics"})
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<ApiResponse<Map<String, Object>>> getAdminDashboardStats() {
        List<Scan> allScans = scanRepository.findAll().stream()
            .sorted(Comparator.comparing(Scan::getCreatedAt, Comparator.nullsLast(Comparator.reverseOrder())))
            .collect(Collectors.toList());

        Map<String, Object> stats = buildScanStats(allScans);
        List<User> allUsers = userRepository.findAll();
        stats.put("totalUsers", allUsers.size());
        stats.put("activeUsers", allUsers.stream().filter(User::isActive).count());

        List<WebsiteChangeEvent> allEvents = changeEventRepository.findAll().stream()
            .sorted(Comparator.comparing(WebsiteChangeEvent::getCreatedAt, Comparator.nullsLast(Comparator.reverseOrder())))
            .collect(Collectors.toList());
        long suspiciousMutations = allEvents.stream()
            .filter(e -> "SUSPICIOUS".equals(e.getMutationSeverity()) || "CRITICAL".equals(e.getMutationSeverity()))
            .count();

        stats.put("totalMutationEvents", allEvents.size());
        stats.put("suspiciousMutationAlerts", suspiciousMutations);
        stats.put("recentMutationEvents", allEvents.stream().limit(8).collect(Collectors.toList()));

        return ResponseEntity.ok(ApiResponse.success("Admin statistics loaded", stats));
    }

    private Map<String, Object> buildScanStats(List<Scan> scans) {
        long totalScans = scans.size();
        long safeScans = scans.stream().filter(s -> s.getRiskScore() <= 20).count();
        long moderateScans = scans.stream().filter(s -> s.getRiskScore() > 20 && s.getRiskScore() <= 60).count();
        long criticalScans = scans.stream().filter(s -> s.getRiskScore() > 60).count();

        Map<String, Long> typeCounts = scans.stream()
            .collect(Collectors.groupingBy(Scan::getScanType, Collectors.counting()));

        Map<String, Long> categoryCounts = scans.stream()
            .collect(Collectors.groupingBy(Scan::getRiskCategory, Collectors.counting()));

        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("totalScans", totalScans);
        stats.put("safeScans", safeScans);
        stats.put("suspiciousScans", moderateScans);
        stats.put("criticalPhishingDetections", criticalScans);
        stats.put("scanTypeDistribution", typeCounts);
        stats.put("riskCategoryDistribution", categoryCounts);
        stats.put("recentScans", scans.stream().limit(6).collect(Collectors.toList()));
        return stats;
    }

    @GetMapping("/admin/users")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<ApiResponse<List<UserProfileResponse>>> getAllUsers() {
        List<UserProfileResponse> profiles = userRepository.findAll().stream()
            .map(this::toUserProfileResponse)
            .collect(Collectors.toList());
        return ResponseEntity.ok(ApiResponse.success("Users list retrieved", profiles));
    }

    @PutMapping("/admin/users/{id}/status")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<ApiResponse<UserProfileResponse>> toggleUserStatus(
        @PathVariable Long id,
        @RequestParam boolean active,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        if (currentUser.getId().equals(id) && !active) {
            return ResponseEntity.badRequest().body(ApiResponse.error("Administrators cannot deactivate their own account"));
        }
        User user = userRepository.findById(id)
            .orElseThrow(() -> new ResourceNotFoundException("User not found with ID: " + id));
        user.setActive(active);
        return ResponseEntity.ok(ApiResponse.success("User status updated", toUserProfileResponse(userRepository.save(user))));
    }

    @PutMapping("/admin/users/{id}/role")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<ApiResponse<UserProfileResponse>> updateUserRole(
        @PathVariable Long id,
        @RequestParam String roleName,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        String normalizedRole = roleName.startsWith("ROLE_") ? roleName.toUpperCase() : "ROLE_" + roleName.toUpperCase();
        if (!normalizedRole.equals("ROLE_USER") && !normalizedRole.equals("ROLE_ADMIN")) {
            return ResponseEntity.badRequest().body(ApiResponse.error("Unsupported role: " + roleName));
        }
        if (currentUser.getId().equals(id) && !normalizedRole.equals("ROLE_ADMIN")) {
            return ResponseEntity.badRequest().body(ApiResponse.error("Administrators cannot demote their own account"));
        }

        User user = userRepository.findById(id)
            .orElseThrow(() -> new ResourceNotFoundException("User not found with ID: " + id));
        Role role = roleRepository.findByName(normalizedRole)
            .orElseThrow(() -> new ResourceNotFoundException("Role not found: " + normalizedRole));

        user.getRoles().clear();
        user.getRoles().add(role);
        return ResponseEntity.ok(ApiResponse.success("User role updated", toUserProfileResponse(userRepository.save(user))));
    }

    @GetMapping("/reports/{scanId}/pdf")
    public ResponseEntity<byte[]> downloadPdfReport(
        @PathVariable Long scanId,
        @AuthenticationPrincipal UserPrincipal currentUser
    ) {
        Scan scan = scanRepository.findById(scanId)
            .orElseThrow(() -> new ResourceNotFoundException("Scan record not found with ID: " + scanId));
        assertScanOwnership(scan, currentUser);

        byte[] pdfBytes = pdfReportService.generateSecurityReport(scanId);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_PDF);
        headers.setContentDisposition(ContentDisposition.attachment().filename("PhishGuard_Report_" + scanId + ".pdf").build());

        return new ResponseEntity<>(pdfBytes, headers, HttpStatus.OK);
    }

    private UserProfileResponse toUserProfileResponse(User user) {
        List<String> roles = user.getRoles().stream()
            .map(Role::getName)
            .collect(Collectors.toList());
        return new UserProfileResponse(
            user.getId(),
            user.getUsername(),
            user.getEmail(),
            user.getFullName(),
            user.isActive(),
            roles,
            user.getCreatedAt()
        );
    }
}
