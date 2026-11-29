# PhishGuard AI — College Viva Notes

## 1. Cross-Source Correlation Engine (Email + QR + Website)
### 5-Line Explanation
Phishing campaigns rarely use a single channel; attackers send an email claiming a trusted brand (e.g., SBI), hide the destination inside a QR code ("quishing"), and host a credential-harvesting page on an unrelated domain. PhishGuard extracts entities from each channel independently: email headers/reply-to/brand/URLs, ZXing QR payloads/shorteners, and Playwright-rendered page titles/forms/redirects. It cross-checks them against a configurable 35-brand registry (`brand-registry.json`) and `TyposquattingDetector`. A `COORDINATED_ATTACK` verdict is issued **only** when at least 2 independent sources (`EMAIL`, `QR`, `WEBSITE`) agree on the same brand/domain mismatch. Single-source anomalies (like an email claiming Netflix linking to an unrelated page with no Netflix branding) are labeled honestly (`EMAIL_SITE_BRAND_MISMATCH`) without overclaiming coordination.

### Demo Steps
1. Open `/correlate` (**Attack Correlation**) or `/demo` (**Demo Scenarios** -> Scenario 4).
2. Upload `docs/samples/sbi_phish_demo.eml` and `docs/samples/sbi_phish_demo_qr.png` (which encodes `http://localhost:8080/demo/phish-sbi`).
3. Click **Run Cross-Source Correlation** -> observe `COORDINATED_ATTACK` (`3` independent sources), `Email -> QR -> Website` graph, and export PDF/JSON.

### Likely Examiner Questions & Honest Answers
- **Q: Why not flag any email + QR to a different domain as a coordinated attack?**  
  A: Legitimate newsletters and marketing emails often use third-party tracking/ESP domains. Requiring >= 2 independent sources agreeing on a brand/domain mismatch avoids false positives.
- **Q: How does logo/brand recognition work in images?**  
  A: It uses Tess4J OCR (`eng.traineddata`) plus HTML title, visible text, and `<img alt>` matching against our 35-brand JSON registry—not deep-learning visual logo embeddings. If `eng.traineddata` is missing, OCR reports `INCOMPLETE` rather than safe.
- **Q: What if an email only mentions a brand with no QR or URL?**  
  A: It will not trigger `COORDINATED_ATTACK`; there is no destination domain mismatch to correlate.

---

## 2. Temporal Website Mutation Detector
### 5-Line Explanation
Attackers often evade first-pass scanners by serving a benign page initially and injecting a phishing login form days later ("low-and-slow" attack). PhishGuard keys every website scan by the SHA-256 hash of its canonical URL and stores a full `WebsiteSnapshot` (normalized text, DOM skeleton, form/password counts, external form targets, redirect/popup counts, and a 64-bit dHash of the Playwright screenshot). On rescan, `WebsiteComparisonServiceImpl` computes text similarity (token Jaccard + 600-char prefix Levenshtein), DOM Jaccard similarity, and visual dHash Hamming similarity. Benign news/text edits stay `BENIGN` (0 pts), large layout/text shifts trigger `SUSPICIOUS` (+15 pts), and newly appearing password forms, external form actions, or cross-domain redirects/popups trigger `CRITICAL` (+30 pts). If dynamic analysis fails, the comparison is explicitly marked `limited` rather than claiming no change.

### Demo Steps
1. Open `/demo` -> Scenario 3 (**Temporal Mutation Day 1 -> Day 2**), or scan `http://localhost:8080/demo/mutating-site` in `/scanner/website`.
2. Observe Day 1 (`v1`): `score=4`, `LOW_RISK / NO THREATS OBSERVED`.
3. Switch fixture state (`POST /demo/mutating-site/state?version=2`) and click **Re-scan and Compare** in **Mutation Monitor** (`/websites/compare`).
4. Observe Day 2 (`v2`): `CRITICAL` mutation, password form added, similarity metrics, and side-by-side screenshots in the UI and PDF.

### Likely Examiner Questions & Honest Answers
- **Q: How do you avoid flagging daily news site updates as phishing?**  
  A: Configurable similarity thresholds (`65%` text/DOM, `75%` visual) and structural rules separate benign text edits (`BENIGN`, 0 pts) from structural credential-harvesting changes (new password field, external form target, new redirect).
- **Q: What mutations can this NOT detect?**  
  A: Geo-fenced, cookie-gated, or residential-IP cloaked payloads that never render inside a headless Chromium sandbox.
- **Q: Why use a 64-bit dHash instead of pixel-by-pixel diff?**  
  A: dHash is fast, compact (16 hex chars), and tolerant of minor anti-aliasing/font differences, though it only captures coarse layout shifts rather than small inline text changes.

---

## 3. Explainable Evidence Scoring & Hybrid Static+Dynamic ML Pilot
### 5-Line Explanation
Instead of an opaque black-box score, every rule, dynamic sandbox event, mutation, and ML signal emits a structured `ScanEvidence` record with tier (`INFO`, `WEAK`, `STRONG`), trigger (`STATIC`, `LOAD`, `CLICK`, `TAP`, `MUTATION`), clicked element, declared `href`, and actual destination. Weak signals are capped (`weakCap=15`), and `finalScore == min(100, sum(scoreContribution))` always holds, with `evidenceSum` and `cap` shown in the JSON, UI, and PDF. For ML, we trained Weka Random Forests on live sandbox-scanned Tranco (benign) and OpenPhish/PhishTank (phishing) URLs using a shared `HybridFeatureExtractor` (8 lexical + 15 dynamic/domain features) with grouped domain splits. In scoring, ML is a bounded fusion item (max +20 pts) that only contributes when corroborating signals exist—so ML alone never flags a clean page (e.g., `/demo/safe-bank`).

### Demo Steps
1. Open `/dashboard` to view the **Static-Only vs Hybrid ML Comparison** chart & table (with 95% Wilson CIs and McNemar's test).
2. Scan `http://localhost:8080/demo/phish-sbi` and `http://localhost:8080/demo/safe-bank` in `/scanner/website`, and export the PDF report to inspect the tiered score breakdown and dynamic timeline.

### Likely Examiner Questions & Honest Answers
- **Q: Why didn't you let the Random Forest decide the final verdict alone?**  
  A: Lexical/ML features can false-positive on unusual local or developer URLs (e.g., `/demo/safe-bank` scores ~75% phishing in ML due to `localhost`/no TLS/missing RDAP age). Bounding ML to +20 pts with corroboration keeps false positives low.
- **Q: Why did you train both a host-only static model and a full-URL static model?**  
  A: To measure path/length bias honestly: Tranco lists bare domains while phishing feeds have long paths, so comparing against host-only exposes how much accuracy comes from URL path length.
- **Q: What happens if Playwright fails or times out during a live scan?**  
  A: The ML classifier falls back to `static-only (dynamic unavailable)` and the risk engine returns `INCONCLUSIVE` (null score) rather than reporting a failed scan as safe.
