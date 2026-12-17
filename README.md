# Manpower Records System (MRS) v1.1

Source of truth: `SPEC.md` (saved 2026-12-17). Build only section 1 scope.

## Steps
1. M0 scaffold + static policy checker + deploy config templates
2. M1a crypto core + tests
3. M1b DB schema, auth+TOTP, sessions, RBAC, audit chain
4. M1c encrypted WS handshake/frames + browser crypto client
5. M2 labour CRUD + upload pipeline + encrypted files/viewer
6. M3 payments, exact search, company
7. M4 UI + dashboard (redesigned Step 13)
8. M5 hardening, QA matrix, backup/runbook, release gate
9. v1.1 installer, contacts, finance pages, document titles, dashboard
10. Shared-hosting packaging fix (root shim + .htaccess)
11. Shared-hosting subfolder mode: full system at public_html/mrs/
12. OpenSSL AES-256-GCM fallback when ext-sodium is missing (Hostinger)
13. Warm redesign + username/password-only sign-in

## Local check
```bash
php app/tools/check-php-files.php
php app/tools/manifest.php --check
```

## Shared hosting
Extract the package inside `public_html/mrs/`, create a MySQL database and user, then open `/mrs/` to run the installer. Keep SSL enabled and back up `app/config/secrets/master.key` offline.
