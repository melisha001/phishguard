package com.phishguard.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "reference_logos")
public class ReferenceLogo {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "brand_name", nullable = false, unique = true, length = 150)
    private String brandName;

    @Column(name = "official_domain", nullable = false, length = 255)
    private String officialDomain;

    @Column(name = "logo_file_path", nullable = false, length = 255)
    private String logoFilePath;

    @Column(name = "description", length = 255)
    private String description;

    @Column(name = "created_at", updatable = false)
    private Instant createdAt = Instant.now();

    public ReferenceLogo() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getBrandName() { return brandName; }
    public void setBrandName(String brandName) { this.brandName = brandName; }
    public String getOfficialDomain() { return officialDomain; }
    public void setOfficialDomain(String officialDomain) { this.officialDomain = officialDomain; }
    public String getLogoFilePath() { return logoFilePath; }
    public void setLogoFilePath(String logoFilePath) { this.logoFilePath = logoFilePath; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
