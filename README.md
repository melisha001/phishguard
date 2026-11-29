# PhishGuard AI — Intelligent Phishing Detection, Dynamic Website Behaviour & Threat Intelligence Platform

A final-year B.Tech Information Technology capstone platform built with **Java 17**, **Spring Boot 3.3.5**, **Weka 3.8.6**, **Playwright Java**, **Jsoup**, **ZXing**, **Tess4J (Tesseract OCR)**, **OpenPDF**, **MySQL / H2**, and **React + Vite**.

---

## Key Innovations

1. **Temporal Website Mutation Detection:**
   - Captures normalized `WebsiteSnapshot` baselines (title, text SHA-256, DOM skeleton SHA-256, form count, password field count, external form destinations, redirect targets, SSL status, and page screenshot).
   - Supports manual rescanning and feature-level diffing (`WebsiteComparisonService`), distinguishing benign content updates (`BENIGN_CONTENT_EDIT`) from suspicious/critical mutations (`CRITICAL_CREDENTIAL_MUTATION` when password fields or external form actions are injected).
   - Side-by-side baseline vs latest screenshots, similarity %, and structured change list exported in PDF reports.

2. **Hybrid Static + Dynamic Behaviour Analysis (with Block D Related-Site Redirect Handling):**
   - **Static Layer:** SSRF-protected Jsoup HTML parsing (`SafeWebContentAnalyzer` + `SsrfGuard`), DNS/SSL/RDAP inspection (`SslAndDomainAnalyzer`), lexical & typosquatting checks.
   - **Dynamic Layer:** Isolated Playwright Java headless Chromium (`PlaywrightBehaviorAnalyzer`) with private-IP route blocking, `acceptDownloads=false`, zero credential submission, click-gesture simulation, delayed-form observation, viewport screenshots, and transparent `UNAVAILABLE` / `INCOMPLETE` fallback.
   - **Block D (Related-Site Redirect Handling):** On cross-domain redirects/popups, runs a bounded depth-1 child scan (same SSRF guard & sandbox, no grandchild scans). Labels `RELATED_SITE_REDIRECT` (INFO/weak 0–5 pts) only when content/DOM/visual similarity and a related-domain hint (shared stem, TLS SAN/org, or favicon hash) match AND the destination has no strong phishing evidence; otherwise escalates.

3. **Multi-Modal Correlation Engine (Email + QR + OCR + Website):**
   - Decodes QR codes from uploaded images (`ZXing`), extracts visible brand/page text via `Tess4J` OCR (`eng.traineddata`), checks against the Indian & global brand registry (SBI, HDFC, ICICI, Axis, Paytm, PhonePe, IRCTC, Netflix, etc.), and cross-correlates email brand claims with QR/destination domains and live website scans.
   - Distinguishes genuine official-domain links, benign news mentions, and single-source mismatches (`EMAIL_SITE_BRAND_MISMATCH`) from multi-source `COORDINATED_ATTACK`s.

4. **Explainable Risk Engine + Weka Hybrid Random Forest:**
   - Configurable risk weights (`application.yml`), deduplicated evidence items with `clickedElement`, `declaredHref`, and `actualDestination`, plus downloadable OpenPDF forensic reports.
   - Standalone Weka Random Forest trained on live-sandbox hybrid features; conservative fusion adds a bounded +5/+10 corroboration boost only when strong/lexical signals already exist (never raising a clean site's score on ML probability alone).

---

## Architecture

```mermaid
flowchart LR
  UI["React + Vite Frontend (/ , /compare, /correlate, /demo)"] -->|REST /api/*| API["Spring Boot 3.3.5 API"]
  API --> SSRF["SsrfGuard + SafeWebContentAnalyzer"]
  API --> PW["Playwright Java Sandbox (Desktop + Mobile)"]
  API --> SSL["SslAndDomainAnalyzer + RDAP"]
  API --> CORR["CorrelationService (ZXing QR + Tess4J OCR + BrandRegistry)"]
  SSRF & PW & SSL --> FEAT["HybridFeatureExtractor -> Weka RF (22 features)"]
  SSRF & PW & SSL & FEAT --> RISK["Explainable RiskEngine + Mutation Diff"]
  RISK --> DB["H2 (dev) / MySQL 8 (mysql)"]
  RISK --> PDF["OpenPDF Forensic Report Generator"]
```

---

## Local Windows 11 Setup

### Prerequisites
- **Java 17+** (`java -version`)
- **Apache Maven 3.9+** (`mvn -version`)
- **Node.js 20+** & **npm** (`node -v`)
- **MySQL 8.x** (optional for `mysql` profile; `dev` profile uses embedded H2 automatically)

### 1. Install Playwright Chromium
```powershell
cd backend
mvn exec:java -e -Dexec.mainClass=com.microsoft.playwright.CLI -Dexec.args="install chromium"
```
*(If skipped, dynamic analysis gracefully reports `INCOMPLETE` / `UNAVAILABLE` without breaking scans.)*

### 2. OCR Setup (`Tess4J`)
Place `eng.traineddata` (from `tesseract-ocr/tessdata_fast`) in `backend/data/tessdata/eng.traineddata` (or set `TESSDATA_PREFIX` / `app.ocr.tessdata-path` in `application.yml`). `backend/data/tessdata/` is git-ignored.

### 3. Running Backend (`dev` vs `demo` profile)
- **Standard Development (`dev` profile — H2 database, SSRF guard blocks all loopback/private IPs):**
  ```powershell
  cd backend
  mvn spring-boot:run "-Dspring-boot.run.profiles=dev"
  ```
- **Demo Mode (`dev,demo` profiles — enables local `/demo/**` fixtures + `/demo` UI controls; SSRF guard still blocks `/admin`, `/api/**`, `127.0.0.1`, `192.168.x.x`, `10.x.x.x`, `169.254.x.x`):**
  ```powershell
  cd backend
  mvn spring-boot:run "-Dspring-boot.run.profiles=dev,demo"
  ```

### 4. Running Frontend
```powershell
cd frontend
npm install
npm run dev
```

### 5. Running Tests & Verification
```powershell
# Backend full test suite
cd backend
mvn clean test

# Frontend lint & production build
cd frontend
npm run lint
npm run build

# 9-site live regression (requires backend running on port 8080)
powershell -ExecutionPolicy Bypass -File scripts/regression.ps1
```

---

## Phase 5 Hybrid ML Evaluation & Limitations

Collected using live sandbox settings (`15s` timeout, `25s` global budget, click simulation, screenshot skipped during bulk collection, `3s` TCP connect fail-fast):
- **Valid samples:** `402` (`251` Tranco legitimate across rank ranges + internal path links, `151` OpenPhish live phishing).
- **Imbalance handling:** Subsampled benign to `151` to match phishing (`302` balanced main evaluation) and evaluated the remaining `100` benign sites as an extra false-positive test set (`9/100 = 9.0%` standalone ML FPR).
- **Grouped 75/25 split:** Zero registrable-domain overlap between train (`229`) and hold-out test (`73`).

| Variant | 10-Fold CV Acc (95% Wilson CI) | CV ROC AUC | Hold-out Acc (`n=73`, 95% CI) | Hold-out F1 |
| --- | --- | --- | --- | --- |
| `static_full_url` | `83.11%` (`78.48–86.92%`) | `0.9095` | `89.04%` (`79.84–94.34%`) | `89.19%` |
| `static_host_only` | `78.81%` (`73.85–83.04%`) | `0.8380` | `82.19%` (`71.88–89.29%`) | `81.69%` |
| `hybrid_static_dynamic` | **`92.38%` (`88.83–94.87%`)** | **`0.9841`** | **`94.52%` (`86.74–97.85%`)** | **`95.00%`** |
| `hybrid_no_domain_age` | `90.07%` (`86.17–92.95%`) | `0.9724` | `90.41%` (`81.50–95.28%`) | `90.91%` |

- **McNemar's paired test (Hold-out `n=73`):** `b=5` (hybrid right, static wrong), `c=1` (static right, hybrid wrong), `chi2=1.5` (`p >= 0.05`) -> `EQUAL / NO_SIGNIFICANT_DIFFERENCE` on the 73-sample holdout alone, while 10-fold CV (`n=302`) shows a `+9.27` percentage-point improvement with non-overlapping 95% CIs.
- **Limitations:**
  1. Dead/unreachable phishing URLs (`121` dropped in the phishing collection pass, mostly `DNS_UNRESOLVABLE`) bias the dataset toward longer-lived phishing campaigns.
  2. RDAP `domain_age_days` is `-1` when missing or rate-limited (`58/251` benign, `23/151` phishing); the `hybrid_no_domain_age` ablation confirms `90.07%` CV accuracy without it.
  3. `/demo/safe-bank` can score ~75% phishing in the standalone ML model due to `localhost`, missing domain age (`-1`), and no TLS; conservative fusion never raises a clean site's final risk score without corroborating strong/lexical signals.

---

## Safety Notes
- **SSRF Protection:** `SsrfGuard` blocks loopback, RFC1918 private networks, link-local (`169.254.0.0/16`), and non-HTTP schemes across both Jsoup static fetches and Playwright browser routes.
- **Sandbox Isolation:** Playwright runs headless with `acceptDownloads=false`, zero credential submission, and bounded budgets.
- **Threat Feeds:** Raw phishing feed files (`backend/data/datasets/raw/`) and `backend/data/tessdata/` are excluded via `.gitignore`.
