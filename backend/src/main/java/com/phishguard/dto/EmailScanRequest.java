package com.phishguard.dto;

import jakarta.validation.constraints.NotBlank;

public class EmailScanRequest {

    @NotBlank(message = "Email body text cannot be empty")
    private String emailContent;

    private String senderAddress;

    public EmailScanRequest() {}

    public EmailScanRequest(String emailContent, String senderAddress) {
        this.emailContent = emailContent;
        this.senderAddress = senderAddress;
    }

    public String getEmailContent() { return emailContent; }
    public void setEmailContent(String emailContent) { this.emailContent = emailContent; }
    public String getSenderAddress() { return senderAddress; }
    public void setSenderAddress(String senderAddress) { this.senderAddress = senderAddress; }
}
