package com.phishguard;

import com.phishguard.config.RateLimitFilter;
import com.phishguard.util.UrlNormalizer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PublicApiAndRateLimitTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RateLimitFilter rateLimitFilter;

    @Test
    void publicEndpointsWorkWithoutAuthenticationToken() throws Exception {
        mockMvc.perform(get("/api/health")).andExpect(status().isOk());
        mockMvc.perform(get("/api/scans")).andExpect(status().isOk());
        mockMvc.perform(get("/api/websites")).andExpect(status().isOk());
        mockMvc.perform(get("/api/dashboard/public")).andExpect(status().isOk());
        mockMvc.perform(get("/api/ml/evaluation")).andExpect(status().isOk());
    }

    @Test
    void strictUrlValidationRejectsNonHttpScheme() throws Exception {
        mockMvc.perform(post("/api/scan/url")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"ftp://example.com/file\"}"))
            .andExpect(status().isBadRequest());
    }

    @Test
    void rateLimiterBlocksExcessiveScansFromSameIp() throws Exception {
        ReflectionTestUtils.setField(rateLimitFilter, "scansPerMinute", 2);
        try {
            mockMvc.perform(post("/api/scan/email")
                    .with(req -> { req.setRemoteAddr("203.0.113.99"); return req; })
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"emailContent\":\"Hello team, meeting at 3pm.\",\"senderAddress\":\"alice@example.com\"}"))
                .andExpect(status().isOk());

            mockMvc.perform(post("/api/scan/email")
                    .with(req -> { req.setRemoteAddr("203.0.113.99"); return req; })
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"emailContent\":\"Reminder: lunch at noon.\",\"senderAddress\":\"bob@example.com\"}"))
                .andExpect(status().isOk());

            mockMvc.perform(post("/api/scan/email")
                    .with(req -> { req.setRemoteAddr("203.0.113.99"); return req; })
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"emailContent\":\"Third request in same minute.\",\"senderAddress\":\"carol@example.com\"}"))
                .andExpect(status().isTooManyRequests());
        } finally {
            ReflectionTestUtils.setField(rateLimitFilter, "scansPerMinute", 10);
        }
    }

    @Test
    void urlHashIsDeterministicSha256() {
        String h1 = UrlNormalizer.sha256Hex(UrlNormalizer.normalize("https://example.com/"));
        String h2 = UrlNormalizer.sha256Hex(UrlNormalizer.normalize("https://example.com"));
        assertEquals(64, h1.length());
        assertEquals(h1, h2);
    }
}
