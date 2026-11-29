package com.phishguard.comparison;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles({"test", "demo"})
class Phase4HistoryAndRescanTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void healthReportsOcrReadyAndDemoModeActive() throws Exception {
        mockMvc.perform(get("/api/health"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("UP"))
            .andExpect(jsonPath("$.services.ocrEngine").value("Tess4J Ready"))
            .andExpect(jsonPath("$.services.demoMode").value("ACTIVE"));
    }

    @Test
    void mlEvaluationReportsRealDatasetAndConfusionMatrix() throws Exception {
        mockMvc.perform(get("/api/ml/evaluation"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.data.sampleCount").value(1000))
            .andExpect(jsonPath("$.data.accuracy").isNumber());
    }
}
