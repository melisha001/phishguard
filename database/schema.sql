-- PhishGuard AI - Relational Database Schema
-- Database: phishguard_db

CREATE DATABASE IF NOT EXISTS phishguard_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE phishguard_db;

-- 1. Roles Table
CREATE TABLE IF NOT EXISTS roles (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(50) NOT NULL UNIQUE,
    description VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. Users Table
CREATE TABLE IF NOT EXISTS users (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    email VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(150),
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_user_email (email),
    INDEX idx_user_username (username)
) ENGINE=InnoDB;

-- 3. User Roles Mapping
CREATE TABLE IF NOT EXISTS user_roles (
    user_id BIGINT NOT NULL,
    role_id BIGINT NOT NULL,
    PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_ur_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_ur_role FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 4. Scans Table (Unified Master Log)
CREATE TABLE IF NOT EXISTS scans (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NULL,
    scan_type ENUM('URL', 'QR', 'EMAIL', 'IMAGE', 'WEBSITE') NOT NULL,
    target_input TEXT NOT NULL,
    risk_score INT NOT NULL,
    risk_category ENUM('LOW_RISK', 'MODERATE_RISK', 'MEDIUM_RISK', 'HIGH_RISK', 'CRITICAL_RISK', 'INCONCLUSIVE') NOT NULL,
    status ENUM('COMPLETED', 'FAILED', 'IN_PROGRESS') DEFAULT 'COMPLETED',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_scan_user (user_id),
    INDEX idx_scan_type (scan_type),
    INDEX idx_scan_created (created_at),
    CONSTRAINT fk_scan_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 5. Scan Results Detail
CREATE TABLE IF NOT EXISTS scan_results (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_id BIGINT NOT NULL UNIQUE,
    ml_predicted_class VARCHAR(50),
    ml_confidence DOUBLE,
    rule_score INT,
    final_verdict VARCHAR(100),
    summary_notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_sr_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 6. Detected Indicators
CREATE TABLE IF NOT EXISTS detected_indicators (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_id BIGINT NOT NULL,
    category VARCHAR(80) NOT NULL,
    indicator_title VARCHAR(200) NOT NULL,
    severity ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL,
    weight INT NOT NULL DEFAULT 5,
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_di_scan (scan_id),
    CONSTRAINT fk_di_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 7. Email Scans Detail
CREATE TABLE IF NOT EXISTS email_scans (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_id BIGINT NOT NULL UNIQUE,
    sender_input VARCHAR(255),
    detected_phrases JSON,
    extracted_urls JSON,
    urgency_detected BOOLEAN DEFAULT FALSE,
    credential_request_detected BOOLEAN DEFAULT FALSE,
    financial_request_detected BOOLEAN DEFAULT FALSE,
    CONSTRAINT fk_es_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 8. QR Scans Detail
CREATE TABLE IF NOT EXISTS qr_scans (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_id BIGINT NOT NULL UNIQUE,
    original_file_name VARCHAR(255),
    file_size_bytes BIGINT,
    decoded_payload TEXT,
    is_valid_url BOOLEAN DEFAULT FALSE,
    CONSTRAINT fk_qr_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 9. Image / Brand Scans Detail
CREATE TABLE IF NOT EXISTS image_scans (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_id BIGINT NOT NULL UNIQUE,
    original_file_name VARCHAR(255),
    matched_brand_name VARCHAR(150),
    similarity_score DOUBLE,
    extracted_ocr_text TEXT,
    impersonation_flag BOOLEAN DEFAULT FALSE,
    CONSTRAINT fk_img_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 10. Domain & SSL Analysis Detail
CREATE TABLE IF NOT EXISTS domain_analysis (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_id BIGINT NOT NULL UNIQUE,
    domain_name VARCHAR(255) NOT NULL,
    ip_address VARCHAR(100),
    is_ip_host BOOLEAN DEFAULT FALSE,
    ssl_valid BOOLEAN DEFAULT FALSE,
    ssl_issuer VARCHAR(255),
    ssl_expiry_date TIMESTAMP NULL,
    redirect_count INT DEFAULT 0,
    final_destination_url TEXT,
    is_shortener BOOLEAN DEFAULT FALSE,
    subdomain_count INT DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_da_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 11. Reference Logos Table
CREATE TABLE IF NOT EXISTS reference_logos (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    brand_name VARCHAR(150) NOT NULL UNIQUE,
    official_domain VARCHAR(255) NOT NULL,
    logo_file_path VARCHAR(255) NOT NULL,
    description VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- Seed Default Roles
INSERT INTO roles (id, name, description) VALUES
(1, 'ROLE_ADMIN', 'Platform Administrator with system oversight and analytics'),
(2, 'ROLE_USER', 'Standard registered security operator')
ON DUPLICATE KEY UPDATE name=name;

-- Seed Sample Reference Brands
INSERT INTO reference_logos (brand_name, official_domain, logo_file_path, description) VALUES
('PayPal', 'paypal.com', 'data/reference_logos/paypal.png', 'PayPal Official Payment Portal'),
('Microsoft', 'microsoft.com', 'data/reference_logos/microsoft.png', 'Microsoft 365 Accounts'),
('Google', 'google.com', 'data/reference_logos/google.png', 'Google Identity Platform'),
('Apple', 'apple.com', 'data/reference_logos/apple.png', 'Apple ID Security')
ON DUPLICATE KEY UPDATE brand_name=brand_name;

-- 12. Website Snapshots Table (Temporal Website Mutation Baseline & Versions)
CREATE TABLE IF NOT EXISTS website_snapshots (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_id BIGINT NOT NULL UNIQUE,
    user_id BIGINT NULL,
    canonical_url VARCHAR(512) NOT NULL,
    version_number INT NOT NULL DEFAULT 1,
    page_title VARCHAR(500),
    normalized_text_hash VARCHAR(64),
    dom_structure_hash VARCHAR(64),
    form_count INT DEFAULT 0,
    password_field_count INT DEFAULT 0,
    external_form_destinations TEXT,
    redirect_destinations TEXT,
    suspicious_keyword_count INT DEFAULT 0,
    domain_name VARCHAR(255),
    ssl_valid BOOLEAN DEFAULT FALSE,
    static_findings JSON,
    dynamic_findings JSON,
    dynamic_analysis_status ENUM('COMPLETED', 'INCOMPLETE', 'UNAVAILABLE') DEFAULT 'UNAVAILABLE',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_ws_canonical_url (canonical_url),
    INDEX idx_ws_user_url (user_id, canonical_url),
    CONSTRAINT fk_ws_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    CONSTRAINT fk_ws_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 13. Website Change Events Table (Temporal Mutation Diffs)
CREATE TABLE IF NOT EXISTS website_change_events (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    canonical_url VARCHAR(512) NOT NULL,
    previous_snapshot_id BIGINT NOT NULL,
    current_snapshot_id BIGINT NOT NULL,
    previous_risk_score INT NOT NULL,
    current_risk_score INT NOT NULL,
    risk_score_delta INT NOT NULL,
    mutation_severity ENUM('NONE', 'BENIGN', 'MODERATE', 'SUSPICIOUS', 'CRITICAL') NOT NULL DEFAULT 'NONE',
    added_elements TEXT,
    removed_elements TEXT,
    modified_elements TEXT,
    new_indicators TEXT,
    disappeared_indicators TEXT,
    change_summary TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_wce_url (canonical_url),
    CONSTRAINT fk_wce_prev_snap FOREIGN KEY (previous_snapshot_id) REFERENCES website_snapshots(id) ON DELETE CASCADE,
    CONSTRAINT fk_wce_curr_snap FOREIGN KEY (current_snapshot_id) REFERENCES website_snapshots(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 14. ML Model Evaluations Table
CREATE TABLE IF NOT EXISTS ml_model_evaluations (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    model_name VARCHAR(100) NOT NULL,
    dataset_name VARCHAR(150) NOT NULL,
    dataset_source VARCHAR(255),
    accuracy DOUBLE NOT NULL,
    precision_score DOUBLE NOT NULL,
    recall_score DOUBLE NOT NULL,
    f1_score DOUBLE NOT NULL,
    confusion_matrix_json TEXT,
    evaluated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;
