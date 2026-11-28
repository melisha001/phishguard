package com.phishguard.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import java.io.InputStream;
import java.util.*;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Service;

/**
 * Configurable JSON brand registry (35+ global & Indian brands) for brand-domain correlation
 * and impersonation detection.
 */
@Service
public class BrandRegistryService {

    public record BrandEntry(String brand, List<String> aliases, List<String> officialDomains) {}

    public record BrandMatch(BrandEntry entry, String matchedAlias) {}

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final ResourceLoader resourceLoader;

    @Value("${app.brand-registry-path:classpath:brand-registry.json}")
    private String registryPath = "classpath:brand-registry.json";

    private volatile List<BrandEntry> entries = List.of();

    public BrandRegistryService(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
        loadDefaultFromClasspath();
    }

    public BrandRegistryService() {
        this.resourceLoader = null;
        loadDefaultFromClasspath();
    }

    @PostConstruct
    public void loadRegistry() {
        if (resourceLoader != null && registryPath != null && !registryPath.isBlank()) {
            try {
                Resource res = resourceLoader.getResource(registryPath);
                if (res.exists()) {
                    try (InputStream is = res.getInputStream()) {
                        entries = objectMapper.readValue(is, new TypeReference<>() {});
                        return;
                    }
                }
            } catch (Exception ignored) {
                // Fall back to classpath default
            }
        }
        loadDefaultFromClasspath();
    }

    private void loadDefaultFromClasspath() {
        try (InputStream is = BrandRegistryService.class.getResourceAsStream("/brand-registry.json")) {
            if (is != null) {
                entries = objectMapper.readValue(is, new TypeReference<>() {});
            }
        } catch (Exception ignored) {
            entries = List.of();
        }
    }

    public List<BrandEntry> getAllBrands() {
        return entries;
    }

    public Optional<BrandMatch> matchBrandInText(String text) {
        if (text == null || text.isBlank()) {
            return Optional.empty();
        }
        String lower = text.toLowerCase(Locale.ROOT);
        for (BrandEntry entry : entries) {
            if (entry.aliases() == null) continue;
            // Check longer aliases first for specificity
            List<String> sortedAliases = new ArrayList<>(entry.aliases());
            sortedAliases.sort((a, b) -> Integer.compare(b.length(), a.length()));
            for (String alias : sortedAliases) {
                if (alias == null || alias.isBlank()) continue;
                String aLower = alias.toLowerCase(Locale.ROOT);
                if (containsWord(lower, aLower)) {
                    return Optional.of(new BrandMatch(entry, alias));
                }
            }
        }
        return Optional.empty();
    }

    public List<BrandMatch> matchAllBrandsInText(String text) {
        if (text == null || text.isBlank()) {
            return List.of();
        }
        String lower = text.toLowerCase(Locale.ROOT);
        List<BrandMatch> matches = new ArrayList<>();
        Set<String> seenBrands = new HashSet<>();
        for (BrandEntry entry : entries) {
            if (entry.aliases() == null || seenBrands.contains(entry.brand())) continue;
            for (String alias : entry.aliases()) {
                if (alias == null || alias.isBlank()) continue;
                if (containsWord(lower, alias.toLowerCase(Locale.ROOT))) {
                    matches.add(new BrandMatch(entry, alias));
                    seenBrands.add(entry.brand());
                    break;
                }
            }
        }
        return matches;
    }

    public boolean isOfficialDomainForBrand(String host, BrandEntry entry) {
        if (host == null || host.isBlank() || entry == null || entry.officialDomains() == null) {
            return false;
        }
        String lowerHost = host.trim().toLowerCase(Locale.ROOT);
        for (String official : entry.officialDomains()) {
            if (official == null || official.isBlank()) continue;
            String off = official.trim().toLowerCase(Locale.ROOT);
            if (lowerHost.equals(off) || lowerHost.endsWith("." + off)) {
                return true;
            }
        }
        return false;
    }

    public Optional<BrandEntry> inferBrandFromDomain(String host) {
        if (host == null || host.isBlank()) {
            return Optional.empty();
        }
        for (BrandEntry entry : entries) {
            if (isOfficialDomainForBrand(host, entry)) {
                return Optional.of(entry);
            }
        }
        return Optional.empty();
    }

    private static boolean containsWord(String textLower, String aliasLower) {
        Pattern p = Pattern.compile("(?<![a-z0-9])" + Pattern.quote(aliasLower) + "(?![a-z0-9])");
        return p.matcher(textLower).find();
    }
}
