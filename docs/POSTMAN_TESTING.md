# PhishGuard AI — Postman API Testing Guide

Base URL: `http://localhost:8080/api`

---

## 1. Health & ML Transparency
- **GET** `/health` — Verifies backend status (`UP`) and active engines.
- **GET** `/ml/evaluation` — Returns Weka Random Forest accuracy, precision, recall, F1-score, 2×2 confusion matrix, and dataset limitations.

## 2. Authentication
- **POST** `/auth/register`
  ```json
  {
    "username": "operator1",
    "email": "operator1@example.com",
    "fullName": "Security Operator",
    "password": "Password@123"
  }
  ```
- **POST** `/auth/login`
  ```json
  {
    "usernameOrEmail": "operator1",
    "password": "Password@123"
  }
  ```
  Copy `data.token` and set **Authorization -> Bearer Token** for protected endpoints.
- **GET** `/auth/me` *(Bearer Token)*
- **PUT** `/auth/profile` *(Bearer Token)*

## 3. URL & Hybrid Website Scanning
- **POST** `/scan/url` *(Optional Bearer Token)*
  ```json
  { "url": "https://www.google.com" }
  ```
- **POST** `/scan/website` *(Runs Static + Playwright Dynamic Analysis)*
  ```json
  { "url": "https://example.com" }
  ```
- **GET** `/scan/url/{id}` and **GET** `/scan/website/{id}`

## 4. Temporal Website Mutation Detection *(Bearer Token Required)*
1. Scan a URL twice via `POST /scan/website` (note `data.websiteSnapshotId`).
2. **GET** `/websites` — Lists tracked websites for the logged-in user.
3. **GET** `/websites/{websiteId}/scans` — Returns version timeline (`v1`, `v2`, ...) and change events.
4. **GET** `/websites/{websiteId}/compare` — Returns previous vs current snapshot, risk score delta, added/removed/modified elements, and explanation.
5. **POST** `/websites/{websiteId}/rescan` — Triggers a manual rescan and immediate comparison.

## 5. Multi-Modal Scanners
- **POST** `/scan/email`
  ```json
  {
    "senderAddress": "support@gmail.com",
    "emailContent": "URGENT: Verify your password at https://fake-login.example/auth within 24 hours."
  }
  ```
- **POST** `/scan/qr` (`multipart/form-data`, key `file` = PNG/JPG QR image, max 10MB)
- **POST** `/scan/image` (`multipart/form-data`, key `file` = logo image, optional `targetDomain`)

## 6. History, Reports & Admin *(Bearer Token Required)*
- **GET** `/scans` — Personal scan history (or all scans for `ROLE_ADMIN`).
- **GET** `/scans/{id}` & **DELETE** `/scans/{id}` — Enforces owner or `ROLE_ADMIN`.
- **GET** `/reports/{scanId}/pdf` — Downloads signed PDF report (`application/pdf`).
- **GET** `/dashboard/user` — Personal KPIs, distributions, and website mutation alerts.
- **GET** `/dashboard/admin` & **GET** `/admin/statistics` *(Admin Token)*
- **GET** `/admin/users`, **PUT** `/admin/users/{id}/status?active=false`, **PUT** `/admin/users/{id}/role?roleName=ROLE_ADMIN` *(Admin Token)*
