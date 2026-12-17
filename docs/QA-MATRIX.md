# QA matrix status (SPEC 16)

Legend: ✅ covered by automated tests in this repo · 🟡 partially
covered · ⏳ needs CI/server/browser environment.

| Area | Status | Where |
|---|---|---|
| Authorisation matrix (action x role) | ✅ | AuthTest RBAC + handler coverage test; per-owner narrowing in LabourFileTest |
| SQL injection | 🟡 | Schema rejects payloads (AuthTest); prepared-only + checker; sqlmap ⏳ CI/staging |
| XSS | 🟡 | textContent-only + ui-lint; Playwright payload screens ⏳ |
| RCE/path | 🟡 | UploadGuard corpus; exec disabled in configs; sidecar fixed argv |
| Upload corpus | 🟡 | Core corpus in LabourFileTest; full 16.2 list (EXIF, GIF polyglot, bomb, 1000-page PDF, RTL name) ⏳ with GD/ClamAV/qpdf |
| Crypto/transport | ✅ unit | WsTest + JS vectors; packet capture ⏳ staging |
| Session/auth | ✅ | AuthTest: lockout, TOTP replay, ticket single-use, generic failures |
| Functional | ✅ | LabourFileTest + PaymentCompanyTest (search partials, void, totals, dashboard) |
| Non-functional | ⏳ | 20 users / 50k rows / soak: staging load test |
| Backups | ⏳ | backup.sh + restore drill on clean VM before go-live |
| Static analysis | 🟡 | check-php-files + manifest local; PHPStan/Psalm/Semgrep/ESLint in CI |
| DAST / WS fuzz | ⏳ | ZAP + sqlmap + plaintext WS fuzz harness against staging |
| Pen test | ⏳ | Independent tester before go-live, retest findings |

Coverage targets (90% Crypto/Security/Validation, 80% overall) are
measured in CI with PHPUnit; the local suite is dependency-free.
