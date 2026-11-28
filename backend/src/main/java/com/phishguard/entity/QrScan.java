package com.phishguard.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;

@Entity
@Table(name = "qr_scans")
public class QrScan {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @JsonIgnore
    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scan_id", nullable = false, unique = true)
    private Scan scan;

    @Column(name = "original_file_name", length = 255)
    private String originalFileName;

    @Column(name = "file_size_bytes")
    private long fileSizeBytes;

    @Column(name = "decoded_payload", columnDefinition = "TEXT")
    private String decodedPayload;

    @Column(name = "is_valid_url")
    private boolean validUrl;

    public QrScan() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Scan getScan() { return scan; }
    public void setScan(Scan scan) { this.scan = scan; }
    public String getOriginalFileName() { return originalFileName; }
    public void setOriginalFileName(String originalFileName) { this.originalFileName = originalFileName; }
    public long getFileSizeBytes() { return fileSizeBytes; }
    public void setFileSizeBytes(long fileSizeBytes) { this.fileSizeBytes = fileSizeBytes; }
    public String getDecodedPayload() { return decodedPayload; }
    public void setDecodedPayload(String decodedPayload) { this.decodedPayload = decodedPayload; }
    public boolean isValidUrl() { return validUrl; }
    public void setValidUrl(boolean validUrl) { this.validUrl = validUrl; }
}
