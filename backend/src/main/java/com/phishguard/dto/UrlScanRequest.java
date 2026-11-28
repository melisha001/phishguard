package com.phishguard.dto;

import jakarta.validation.constraints.NotBlank;

public class UrlScanRequest {

    @NotBlank(message = "Target URL cannot be empty")
    private String url;

    public UrlScanRequest() {}

    public UrlScanRequest(String url) {
        this.url = url;
    }

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }
}
