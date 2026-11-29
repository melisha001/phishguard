package com.phishguard.ml;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Lightweight RDAP domain-age lookup. Returns -1 when registration date is missing or unavailable
 * (never fabricates values).
 */
public final class RdapDomainAgeLookup {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Map<String, Integer> CACHE = new ConcurrentHashMap<>();

    private RdapDomainAgeLookup() {}

    public static int lookupDomainAgeDays(String registrableDomain) {
        if (registrableDomain == null || registrableDomain.isBlank() || !registrableDomain.contains(".")) {
            return -1;
        }
        return CACHE.computeIfAbsent(registrableDomain.toLowerCase(), RdapDomainAgeLookup::fetchAgeDays);
    }

    private static int fetchAgeDays(String domain) {
        try {
            HttpURLConnection conn = (HttpURLConnection) new URL("https://rdap.org/domain/" + domain).openConnection();
            conn.setConnectTimeout(2500);
            conn.setReadTimeout(2500);
            conn.setRequestProperty("Accept", "application/rdap+json, application/json");
            if (conn.getResponseCode() != 200) {
                return -1;
            }
            try (InputStream is = conn.getInputStream()) {
                JsonNode root = MAPPER.readTree(is);
                JsonNode events = root.get("events");
                if (events != null && events.isArray()) {
                    for (JsonNode ev : events) {
                        String action = ev.has("eventAction") ? ev.get("eventAction").asText("") : "";
                        if ("registration".equalsIgnoreCase(action) && ev.has("eventDate")) {
                            Instant reg = Instant.parse(ev.get("eventDate").asText());
                            long days = ChronoUnit.DAYS.between(reg, Instant.now());
                            return (int) Math.max(0, days);
                        }
                    }
                }
            }
        } catch (Exception ignored) {
            // Missing or rate-limited -> -1
        }
        return -1;
    }
}
