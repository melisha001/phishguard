# PhishGuard AI: Comprehensive Cyber Threat & Phishing Detection System
## Final-Year B.Tech Information Technology Project

### Executive Overview
PhishGuard AI is an enterprise-grade multi-vector threat intelligence platform engineered purely using Java 17, Spring Boot 3, and React 18. It protects users by identifying malicious URLs, deceptive email content, weaponized QR codes, and fraudulent brand logos through machine learning, computer vision, and cryptographic validation.

---

### Key Technical Accomplishments
1. **No Python Rule Enforced:**
   - All machine learning, feature extraction, computer vision, and QR decoding are executed strictly within the native Java virtual machine.
2. **Machine Learning Layer (Weka 3.8.6):**
   - Trained a Java Random Forest classifier with 5-fold cross-validation achieving **96.67% accuracy** on structural and lexical indicators.
3. **Multi-Vector Scanning Capabilities:**
   - **Deep URL Scanner:** Detects IP-based hosts, Levenshtein brand typosquatting, shorteners, and malicious keywords.
   - **Domain & SSL Handshake:** Performs direct TLS socket inspections, validates X.509 certificate expiry/self-signing, and resolves DNS.
   - **Safe Web Content (SSRF-Protected):** Jsoup-driven content extraction blocking private IP ranges (`127.0.0.1`, `10.0.0.0/8`, etc.), analyzing HTML forms, and detecting cross-domain password posting without executing JavaScript or capturing screenshots.
   - **Email Threat Engine:** Identifies psychological urgency lures, financial bait, and embedded external URLs.
   - **QR Code Engine (ZXing):** Decodes QR codes up to 10MB and routes embedded URLs into the deep scanning pipeline.
   - **Brand & Logo OCR (Tess4J / Vision):** Extracts watermark text and flags brand-domain mismatches.
4. **Centralized Risk Scoring Engine:**
   - Generates unified 0–100 threat scores categorized into:
     - `0–20`: Low Risk (Safe)
     - `21–40`: Moderate Risk
     - `41–60`: Medium Risk (Suspicious)
     - `61–80`: High Risk (Phishing Probability)
     - `81–100`: Critical Risk (Confirmed Phishing)
5. **Auditing & Forensic Reporting:**
   - Real-time Analytics Dashboard built with Recharts (pie and bar distributions).
   - Filterable Audit History linked with OpenPDF for downloadable forensic PDF incident reports.
6. **Authentication & RBAC:**
   - Stateless JWT tokens (HMAC-SHA256) with BCrypt password hashing and `ROLE_ADMIN` / `ROLE_USER` access control.

---

### Project Structure
```
PhishGuard-AI/
├── backend/
│   ├── src/main/java/com/phishguard/
│   │   ├── analyzer/           (Lexical, Typosquat, SSL, SSRF Web Content, QR, Email, Brand Logo)
│   │   ├── config/             (SecurityConfig, WebConfig, DataInitializer)
│   │   ├── controller/         (AuthController, ScanController, DashboardAndReportController, HealthController)
│   │   ├── dto/                (Request & Response DTOs)
│   │   ├── entity/             (User, Role, Scan)
│   │   ├── exception/          (GlobalExceptionHandler & Custom Exceptions)
│   │   ├── ml/                 (WekaUrlClassifier)
│   │   ├── repository/         (UserRepository, RoleRepository, ScanRepository)
│   │   ├── security/           (JwtTokenProvider, JwtAuthenticationFilter, UserPrincipal)
│   │   └── service/            (AuthService, UrlScanService, RiskScoringEngine, PdfReportService)
│   ├── src/main/resources/     (application.yml, application-dev.yml, application-mysql.yml, application-test.yml)
│   ├── data/datasets/          (url_phishing_dataset.arff)
│   ├── data/models/            (weka_rf_phishing.model)
│   └── pom.xml
├── frontend/
│   ├── src/
│   │   ├── components/         (UrlScanner, EmailScanner, FileAndMediaScanner, AnalyticsDashboard, ScanHistoryTable, AuthModal)
│   │   ├── context/            (AuthContext)
│   │   ├── services/           (api.js, scanService.js)
│   │   ├── App.jsx
│   │   └── index.css
│   └── package.json
├── database/
│   └── schema.sql              (MySQL 8 DDL with 10 relational tables)
└── README.md
```

---

### Verification and Test Summary
- **Backend Test Suite:** `10/10` tests passed (`BUILD SUCCESS`, Total time: 26.7s).
- **Frontend Production Build:** Vite compiled successfully in 462ms (`0 errors`).
