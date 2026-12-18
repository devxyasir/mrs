# Manpower Records System (MRS) v1.1

Source of truth: `SPEC.md` (saved 2026-12-17). Build only section 1 scope.
Rule for this build: after every step, re-read `SPEC.md`, verify the step
against it, and record the result in `docs/STEP-LOG.md` before starting
the next step.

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
13. Warm redesign (cream/forest/terracotta, no black/blue/navy/yellow)
    + username/password-only sign-in (no TOTP/recovery/enrolment)
14. Structural frontend rewrite (Dribbble HR-dashboard composition)
15. Versioned asset filenames (stale-cache/SRI blank-page fix)
16. Multi-company, document grids, dark/light theme switch
17. Obvious Add payment / Upload document entry points everywhere
18. Permanent delete labour / delete company (admin + re-auth)
19. Print reports: labour list, per-labour payment statement,
    combined and company reports (preview + print/save PDF)
20. Missing-file Re-upload + decrypted database SQL export
21. Database export/import (decrypted + encrypted, restorable)
22. PDF upload fix: structural active-content scan (normal
    Chrome/Word/scanner PDFs accepted), 25 MB documents,
    specific upload error messages
23. Button loading/anti-multi-click on every action, in-site
    PDF/image viewer (zoom, page navigation, download copy),
    UI stability (persistent shell, sequenced loaders)

## Local check (this workspace)
```bash
php app/tools/check-php-files.php
php app/tools/manifest.php --check
```

## Environment notes (checked 2026-12-17)
- PHP CLI present without ext-sodium (like Hostinger shared hosting):
  encryption uses the OpenSSL AES-256-GCM fallback (Aead version 2).
  With ext-sodium present, XChaCha20-Poly1305 (version 1) is used;
  both formats decrypt on either host given the extension.
- Not present here: Composer, MySQL, GD, intl. Those are production/CI
  requirements from SPEC sections 3 and 11; code must fail closed if a
  required extension/service is missing, never silently skip a control.
- No production server, Cloudflare Tunnel, or domain has been provided yet,
  so M0 server hardening/tunnel work is delivered as reviewed config
  templates in `docs/deploy/`, not applied to a live host.

## Status (2026-12-17)
Steps 0-9 built and verified locally (v1.1 on 2026-12-17): PHP tests,
JS crypto vectors, UI lint, static checker, manifest, frontend build
all green. See docs/STEP-LOG.md Step 9 for counts.
Production go-live still needs a server: see docs/RELEASE-GATE.md
(MySQL/GD/ClamAV/qpdf/Workerman run, CI static analysis, packet
capture, restore drill, independent pen test, owner sign-off).

## Deploy outline (v1.1 installer)
1. Upload/unpack on the server, point the web root at `public/`
   (nginx template in docs/deploy/, PHP 8.3 + extensions, MySQL 8).
2. Open `/install` immediately: requirements check, database
   settings (database is created automatically if you tick the box),
   admin username/password, site origin. No config files to edit.
   The installer generates keys, runs the schema, creates the admin,
   pins the server key into the frontend, and locks itself out.
   Sign-in is username + password only. Back up
   `app/config/secrets/master.key` offline.
3. CLI alternative: `php app/tools/install.php` (passwords via
   MRS_INSTALL_DB_PASS / MRS_INSTALL_ADMIN_PASS env vars).
4. Start the WS gateway (systemd unit in docs/deploy/), ClamAV and
   qpdf sidecar; Cloudflare Tunnel + Access per docs/deploy/cloudflare.md.
5. Upgrading a v1 database: run `app/migrations/002_v11.sql` manually.
6. Enable backup/monitor timers; restore drill; pen test;
   docs/RELEASE-GATE.md before real labour data.
Env-based configuration (MRS_* variables) still works and disables
the installer; see app/config/config.php.

## Shared hosting (Hostinger) - full system in a subfolder
One zip, extract inside `public_html/mrs/`, open `domain/mrs/`:
1. In hPanel > Databases, create a MySQL database and a database
   user, assign the user to the database, and note the database
   name, user, password and the MySQL hostname shown there.
2. In File Manager, create folder `public_html/mrs/`, upload the
   zip into it and extract it there, so `index.php` and `.htaccess`
   sit directly inside `mrs/` (zip contents are at the zip root,
   no wrapping folder). Any folder name works; root also works.
3. Open `https://your-domain/mrs/` - it redirects to the installer.
   Keep "Shared hosting" selected, enter the hPanel database values
   (host = MySQL hostname from hPanel; the installer also tries
   localhost/127.0.0.1), set the admin username/password, check the
   site address shows `https://your-domain/mrs`, and install.
   ext-sodium is NOT required (Hostinger does not provide it):
   the installer shows it as "not needed" and encryption uses
   OpenSSL AES-256-GCM. Shared hosting blocks automatic database
   creation, so the
   installer uses the hPanel database you created and says so.
4. Back up `app/config/secrets/master.key` offline, then sign in
   with the admin username/password at
   `https://your-domain/mrs/`. Login, labour, contacts, documents,
   finance, dashboard, users and audit all work there.
How: shared mode swaps the Workerman WebSocket gateway for an
HTTPS API (`POST /mrs/api`, session cookie + CSRF) reusing the same
dispatcher/handlers/RBAC/audit; file chunks travel base64 in JSON.
Security difference vs the VPS spec: no app-layer encrypted
WebSocket (HTTPS only), no ClamAV/qpdf (built-in PDF guard + GD
image re-encode instead; without GD image uploads are rejected),
secrets/storage live inside `mrs/` protected by `.htaccess` deny
rules. Keep SSL on. VPS mode is unchanged and remains the
higher-security option (OPEN-DECISIONS #18).

## Sign-in (Step 13, owner decision 2026-12-17)
Username + password only: no authenticator codes, no recovery
codes, no enrolment tokens. Admin creates staff accounts directly
with a password and sets new passwords from the Users screen.
Lockout, throttling, sessions, CSRF, RBAC and audit are unchanged.
Trade-off: a stolen password alone now signs in, so use long
unique passwords (min 12 enforced) and keep SSL on.
Upgrading an existing install: replace all files EXCEPT
`app/config/local.php`, `app/config/secrets/` and `storage/`
(keep your database too). Existing admins keep signing in with
the password they already set; no database change is needed.
Design: Dribbble HR-dashboard composition — app frame card, profile
sidebar with grouped icon nav, search-pill top bar, stat cards with
delta pills, donut rail, rounded-bar charts, avatar tables. Warm
cream, forest green, terracotta, sage/peach/plum; no black, blue,
navy or yellow in UI, charts, badges or dark mode. Preview
screenshots in docs/design-preview/.

## Multi-company + theme (Step 16, 2026-12-17)
Multiple companies: Companies page is a grid of company cards with an
"Add new company" tile opening a popup form; opening a company shows
its info, stats (labour, total paid, documents) and its documents as
a grid of box cards with a dashed "Add new document" tile opening an
upload popup (type, title, expiry, file, progress). Labour detail
documents use the same grid + popup. Every labour belongs to one
company (required select on add/edit); company filters on labour,
finance, dashboard and search are synced, and the dashboard shows a
per-company breakdown. Company create/edit/archive and company
documents are admin-only; archiving is blocked while active labour or
documents exist. Dark/light theme switch in the top bar, remembered
in the browser (localStorage key `mrs-theme` only), defaulting to the
device setting.
Upgrade: replace all files EXCEPT `app/config/local.php`,
`app/config/secrets/` and `storage/`, delete the zip, hard-refresh
(Ctrl+F5). The database upgrade to multi-company runs automatically
and idempotently on first boot (existing company becomes company 1,
existing labour and company documents are assigned to it);
`app/migrations/003_multi_company.sql` is the manual equivalent.

## Add payment / upload document entry points (Step 17, 2026-12-17)
Recording a payment no longer needs the person's finance page: an
"Add payment" button sits in the Finance page head, on every finance
row, on every labour row, in the labour detail Finance card and at
the top of the finance detail page. It opens one popup with a
searchable labour picker (name/contact/passport/site, respecting the
shared company filter; preselected when opened from a person's row),
amount, date (defaults to today), description and an optional proof
image with its document name. Labour rows also have a Documents
button that opens the profile scrolled to the highlighted Documents
card; that card's head has an "Upload document" button, and adding a
new labour lands on his profile with a prompt banner to upload his
passport, ID and picture right away. Roles unchanged: admin, manager
and accountant can record payments; labour documents are uploaded by
admin/manager (accountant does not see labour documents and now gets
a note instead of a broken profile page).
Upgrade: same as Step 16 — replace all files EXCEPT
`app/config/local.php`, `app/config/secrets/` and `storage/`, delete
the zip after extracting, Ctrl+F5 once. No database change.

## Building from the GitHub repo (devxyasir/mrs)
Future updates go to this repo. The repo holds the full source;
built frontend assets are regenerated, not committed as binaries
(fonts are binary and cannot snapshot-push, so font filenames are
stable and the build copies them from the pinned npm packages):
```bash
cd frontend && npm ci && npm run build && npm test
cd .. && php app/tests/run.php
php app/tools/check-php-files.php && php app/tools/manifest.php --check
```
Then deploy the tree (or the release zip) as above: extract at the
domain/subfolder root, keep `app/config/local.php`,
`app/config/secrets/` and `storage/` on upgrades, delete the zip
after extracting, Ctrl+F5 once.

## Fresh install, recovery, missing files, decrypted export (Step 20)
Fresh install is the default path: create a NEW empty database and
user in hPanel, assign the user, extract the zip in the domain root
(or subfolder), open the site immediately, keep Shared hosting,
enter the hPanel database values, admin username/password, a
database export password (min 8; only a secure hash is stored),
check the site address, and install. Then back up
`app/config/secrets/master.key` offline and sign in.

Recovery (optional, below fresh install on the setup page)
reconnects replaced code to an existing MRS database: it verifies
the required tables, at least one user, and that the ORIGINAL
`app/config/secrets/master.key` on the server decrypts existing
data, then writes only `app/config/local.php` +
`app/config/installed.lock` and creates storage/tmp/quarantine if
missing. It never creates tables/admin, generates keys, or deletes
anything. If the original master.key is missing/wrong, old
encrypted data cannot be read; restore the key from backup/trash
or fresh-install into a NEW empty database, leaving the old one
untouched. There is no reset/drop option.

Document records whose stored blob is missing show "Missing file"
with a Re-upload button (labour/company documents and payment
proofs); re-upload attaches the new file to the same record,
preserving owner, type, title and expiry.

Settings (admin only) > Database export: enter your admin
password AND the export password, then download either:
- **Decrypted SQL** — full plain readable database (companies,
  labour, payments with plain amounts, document metadata, users
  without password hashes, audit log). Sensitive plaintext; keep
  it private. Password hashes, session secrets, wrapped file
  keys and blind indexes are excluded.
- **Encrypted backup SQL** — raw database exactly as stored,
  restorable only with the SAME `master.key`. Sessions/tokens
  excluded. Document blobs stay in `storage/` in both cases.

Settings > Import database accepts either file (max 25 MB,
admin + export password, confirmation required): **Merge** keeps
current data and skips duplicates; **Replace all data** wipes
companies/labour/payments/documents first. Decrypted imports are
re-encrypted with the current master.key (blind indexes rebuilt),
so a plain export works in any MRS install. Uploaded SQL is
never executed directly — only whitelisted MRS tables/columns are
parsed and inserted, in one transaction with rollback. Users
from a decrypted file start disabled (no password hashes in the
file); reset their password in Users to enable them. Missing
document blobs show as Missing file with Re-upload. The export
password can be set/changed in Settings (admin password, plus
current export password when changing); it is stored only as a
secure verifier, never in code.
