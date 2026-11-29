# PhishGuard AI — Dataset & OCR Sources

All raw threat feeds are stored under `backend/data/datasets/raw/` and excluded from git via `.gitignore`.

| Dataset / Asset | Official Source URL | Download Date | File Size | Row Count | Local Path |
|---|---|---|---:|---:|---|
| Tesseract English (`tessdata_fast`) | `https://github.com/tesseract-ocr/tessdata_fast/raw/main/eng.traineddata` | 2026-11-29 | 4,113,088 bytes (~3.92 MB) | N/A | `backend/data/tessdata/eng.traineddata` |
| Tranco Top 1M (Benign) | `https://tranco-list.eu/top-1m.csv.zip` | 2026-11-29 | 22,693,391 bytes | 1,000,000 | `backend/data/datasets/raw/tranco_2026-11-29.csv` |
| OpenPhish Community Feed (Phishing) | `https://openphish.com/feed.txt` | 2026-11-29 | 16,050 bytes | 300 | `backend/data/datasets/raw/openphish_2026-11-29.txt` |
| PhishTank Verified Online (Phishing) | `https://data.phishtank.com/data/online-valid.csv` | 2026-11-29 | 8,173,301 bytes | 42,410 (incl. header) | `backend/data/datasets/raw/phishtank_2026-11-29.csv` |

## Safety & Hygiene Notes
- Raw phishing URLs are never opened in a regular browser or executed.
- Dynamic inspections of feed samples use the isolated Playwright sandbox (`dev` profile, SSRF guard enabled, downloads disabled).
