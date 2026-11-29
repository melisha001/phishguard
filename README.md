# PhishGuard AI — Intelligent Phishing Detection, Dynamic Website Behaviour & Threat Intelligence Platform

A final-year B.Tech Information Technology capstone platform built with **Java 17**, **Spring Boot 3.3.5**, **Weka 3.8.6**, **Playwright Java**, **Jsoup**, **ZXing**, **OpenCV / Tess4J**, **OpenPDF**, **MySQL**, and **React + Vite**.

---

## Key Innovations

1. **Temporal Website Mutation Detection:**
   - Captures normalized `WebsiteSnapshot` baselines (title, text SHA-256, DOM skeleton SHA-256, form count, password field count, external form destinations, redirect targets, SSL status).
   - Supports manual rescanning and feature-level diffing (`WebsiteComparisonService`), distinguishing benign content updates from suspicious/critical mutations (e.g., newly injected password fields or external credential harvesting forms).
2. **Hybrid Static + Dynamic Behaviour Analysis:**
   - **Static Layer:** SSRF-protected Jsoup HTML parsing (`SafeWebContentAnalyzer` + `SsrfGuard`), DNS/SSL inspection (`SslAndDomainAnalyzer`), lexical & typosquatting checks.
   - **Dynamic Layer:** Isolated Playwright Java headless Chromium (`PlaywrightBehaviorAnalyzer`) with private-IP route blocking, `acceptDownloads=false`, zero screenshots, zero credential submission, and transparent `UNAVAILABLE` / `INCOMPLETE` fallback.
3. **Explainable Centralized Risk Engine & Weka ML:**
   - Configurable risk weights (`application.yml`), deduplicated human-readable indicators, `INCONCLUSIVE` state when verification data is insufficient, and separate Weka Random Forest predictions with 5-fold CV accuracy, precision, recall, F1-score, and confusion matrix (`GET /api/ml/evaluation`).
4. **Multi-Modal Scanners & Forensic Reporting:**
   - URL Scanner, Hybrid Website Analyzer, Email Threat Analyzer, QR Code Scanner (ZXing), Brand Logo Impersonation Inspector (Tess4J/OpenCV), and downloadable PDF Threat Reports (OpenPDF).

---

## Local Windows 11 Setup

### Prerequisites
- **Java 17+** (`java -version`)
- **Apache Maven 3.9+** (`mvn -version`)
- **Node.js 20+** & **npm** (`node -v`)
- **MySQL 8.x** (optional for `mysql` profile; `dev` profile uses embedded H2 automatically)

### 1. Database Configuration (MySQL)
Run the schema script in MySQL:
```sql
SOURCE database/schema.sql;
```
Set environment variables (optional overrides for `application-mysql.yml`):
```powershell
$env:SPRING_PROFILES_ACTIVE="mysql"
$env:DB_URL="jdbc:mysql://localhost:3306/phishguard_db?createDatabaseIfNotExist=true&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC"
$env:DB_USERNAME="root"
$env:DB_PASSWORD="your_mysql_password"
```
*(If MySQL is not running locally, keep the default `dev` profile — Spring Boot uses H2 automatically.)*

### 2. Optional: Install Playwright Chromium (for Dynamic Behaviour Analysis)
```powershell
cd backend
mvn exec:java -e -Dexec.mainClass=com.microsoft.playwright.CLI -Dexec.args="install chromium"
```
*(If skipped, dynamic analysis gracefully reports `INCOMPLETE` / `UNAVAILABLE` without breaking scans.)*

### 3. Startup Commands
**One-Command Launch (PowerShell):**
```powershell
.\start.ps1
# or
.\start.bat
```
**Manual Launch:**
- **Backend:** `cd backend; mvn spring-boot:run "-Dspring-boot.run.profiles=dev"` (port `8080`)
- **Backend (Demo Mode for local `/demo/**` fixtures):** `cd backend; mvn spring-boot:run "-Dspring-boot.run.profiles=dev,demo"`
- **OCR (`Tess4J`):** Place `eng.traineddata` in `backend/data/tessdata/eng.traineddata` (or set `TESSDATA_PREFIX` / `app.ocr.tessdata-path`). If missing, `/api/health` and correlation reports honestly mark OCR as `INCOMPLETE`.
- **Frontend:** `cd frontend; npm install; npm run dev` (port `5173`)

---

## Verification Commands
```powershell
# Backend unit & integration tests
cd backend
mvn test

# Frontend production build
cd frontend
npm run build
```
