package com.phishguard.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "domain_analysis")
public class DomainAnalysis {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @JsonIgnore
    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scan_id", nullable = false, unique = true)
    private Scan scan;

    @Column(name = "domain_name", nullable = false, length = 255)
    private String domainName;

    @Column(name = "ip_address", length = 100)
    private String ipAddress;

    @Column(name = "is_ip_host")
    private boolean ipHost;

    @Column(name = "ssl_valid")
    private boolean sslValid;

    @Column(name = "ssl_issuer", length = 255)
    private String sslIssuer;

    @Column(name = "ssl_expiry_date")
    private Instant sslExpiryDate;

    @Column(name = "redirect_count")
    private int redirectCount;

    @Column(name = "final_destination_url", columnDefinition = "TEXT")
    private String finalDestinationUrl;

    @Column(name = "is_shortener")
    private boolean shortener;

    @Column(name = "subdomain_count")
    private int subdomainCount;

    @Column(name = "created_at", updatable = false)
    private Instant createdAt = Instant.now();

    public DomainAnalysis() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Scan getScan() { return scan; }
    public void setScan(Scan scan) { this.scan = scan; }
    public String getDomainName() { return domainName; }
    public void setDomainName(String domainName) { this.domainName = domainName; }
    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }
    public boolean isIpHost() { return ipHost; }
    public void setIpHost(boolean ipHost) { this.ipHost = ipHost; }
    public boolean isSslValid() { return sslValid; }
    public void setSslValid(boolean sslValid) { this.sslValid = sslValid; }
    public String getSslIssuer() { return sslIssuer; }
    public void setSslIssuer(String sslIssuer) { this.sslIssuer = sslIssuer; }
    public Instant getSslExpiryDate() { return sslExpiryDate; }
    public void setSslExpiryDate(Instant sslExpiryDate) { this.sslExpiryDate = sslExpiryDate; }
    public int getRedirectCount() { return redirectCount; }
    public void setRedirectCount(int redirectCount) { this.redirectCount = redirectCount; }
    public String getFinalDestinationUrl() { return finalDestinationUrl; }
    public void setFinalDestinationUrl(String finalDestinationUrl) { this.finalDestinationUrl = finalDestinationUrl; }
    public boolean isShortener() { return shortener; }
    public void setShortener(boolean shortener) { this.shortener = shortener; }
    public int getSubdomainCount() { return subdomainCount; }
    public void setSubdomainCount(int subdomainCount) { this.subdomainCount = subdomainCount; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
