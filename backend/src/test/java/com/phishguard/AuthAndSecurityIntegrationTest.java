package com.phishguard;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishguard.dto.LoginRequest;
import com.phishguard.dto.RegisterRequest;
import com.phishguard.dto.UpdateProfileRequest;
import com.phishguard.entity.Scan;
import com.phishguard.entity.User;
import com.phishguard.repository.ScanRepository;
import com.phishguard.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthAndSecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private ScanRepository scanRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private String registerAndGetToken(String username, String email, String password) throws Exception {
        RegisterRequest req = new RegisterRequest();
        req.setUsername(username);
        req.setEmail(email);
        req.setPassword(password);
        req.setFullName(username + " Full");

        MvcResult res = mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(req)))
            .andExpect(status().isCreated())
            .andReturn();

        JsonNode root = objectMapper.readTree(res.getResponse().getContentAsString());
        return root.get("data").get("token").asText();
    }

    @Test
    void testRegistrationDuplicateEmailAndLogin() throws Exception {
        String token = registerAndGetToken("phase2user1", "phase2user1@example.com", "Password@123");
        assertNotNull(token);

        User stored = userRepository.findByUsername("phase2user1").orElseThrow();
        assertNotEquals("Password@123", stored.getPasswordHash());
        assertTrue(passwordEncoder.matches("Password@123", stored.getPasswordHash()));

        // Duplicate email must fail with 409 Conflict
        RegisterRequest dupEmail = new RegisterRequest();
        dupEmail.setUsername("phase2user1_other");
        dupEmail.setEmail("phase2user1@example.com");
        dupEmail.setPassword("Password@123");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(dupEmail)))
            .andExpect(status().isConflict());

        // Login with username/password
        LoginRequest login = new LoginRequest();
        login.setUsernameOrEmail("phase2user1");
        login.setPassword("Password@123");
        mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(login)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.token").isNotEmpty());
    }

    @Test
    void testProfileUpdateAndRoleAuthorization() throws Exception {
        String userToken = registerAndGetToken("phase2user2", "phase2user2@example.com", "Password@123");

        // Update profile name
        UpdateProfileRequest update = new UpdateProfileRequest();
        update.setFullName("Updated Operator Name");
        mockMvc.perform(put("/api/auth/profile")
                .header("Authorization", "Bearer " + userToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(update)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.fullName").value("Updated Operator Name"));

        // Standard user cannot access admin endpoints
        mockMvc.perform(get("/api/admin/users")
                .header("Authorization", "Bearer " + userToken))
            .andExpect(status().isForbidden());

        // Seeded admin can access admin endpoints
        LoginRequest adminLogin = new LoginRequest();
        adminLogin.setUsernameOrEmail("admin");
        adminLogin.setPassword("Admin@123456");
        MvcResult adminRes = mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(adminLogin)))
            .andExpect(status().isOk())
            .andReturn();
        String adminToken = objectMapper.readTree(adminRes.getResponse().getContentAsString())
            .get("data").get("token").asText();

        mockMvc.perform(get("/api/admin/users")
                .header("Authorization", "Bearer " + adminToken))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data[0].passwordHash").doesNotExist());
    }

    @Test
    void testScanOwnershipEnforcement() throws Exception {
        String tokenA = registerAndGetToken("ownerA", "ownerA@example.com", "Password@123");
        String tokenB = registerAndGetToken("ownerB", "ownerB@example.com", "Password@123");

        User ownerA = userRepository.findByUsername("ownerA").orElseThrow();
        Scan scanA = scanRepository.save(new Scan(ownerA, "URL", "https://example.org", 10, "LOW_RISK"));

        // Unauthenticated blocked from private history
        mockMvc.perform(get("/api/scans")).andExpect(status().isUnauthorized());

        // Owner A can view & download PDF
        mockMvc.perform(get("/api/scans/" + scanA.getId())
                .header("Authorization", "Bearer " + tokenA))
            .andExpect(status().isOk());

        // User B cannot view, download PDF, or delete Owner A's scan
        mockMvc.perform(get("/api/scans/" + scanA.getId())
                .header("Authorization", "Bearer " + tokenB))
            .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/reports/" + scanA.getId() + "/pdf")
                .header("Authorization", "Bearer " + tokenB))
            .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/scans/" + scanA.getId())
                .header("Authorization", "Bearer " + tokenB))
            .andExpect(status().isForbidden());
    }
}
