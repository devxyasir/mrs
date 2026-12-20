# Step log

Rule: finish a step, re-read SPEC.md, verify against it, log here, then
start the next step.

## Step 0 — Save spec (2026-12-17) ✅
- `SPEC.md` saved in `workspace/manpower-records-system/` (688 lines,
  sections 0–18 all present, sha256
  c58fed01a067211c8e613ba9949fcdde1beac7191bd4e5e868d58778fba7fe80).
- Tracked item created: "Manpower Records System (MRS) v1 build".

## Step 1 — M0 scaffold (2026-12-17) ✅ (local part)
Done:
- Repo layout per SPEC section 5 (`app/src/{Http,Ws,Crypto,Handlers,
  Domain,Validation,Security}`, `public/`, `storage/`, `tmp/`,
  `quarantine/`, `frontend/src/...`, `docs/`).
- `app/tools/check-php-files.php` (SPEC 10.3): strict_types, banned
  constructs, banned superglobals, variable-variables, backticks,
  string-built SQL, variable include paths, PHP-under-public rule.
  Verified: passes on scaffold (3 files), fails (exit 1) on a planted
  bad file, passes again after removal.
- `app/tools/manifest.php` (SPEC 10.3.5): generate + `--check` drift
  detection. Verified OK.
- `public/index.php`: only `POST /auth/login|logout|ws-ticket` exist,
  everything else generic 404; fails closed (503 E_SERVER) until Step 3
  wires AuthController. No other PHP under `public/`.
- `app/composer.json`: PHP ^8.3, Workerman ^5, phpseclib ^3, required
  extensions declared (sodium, openssl, gd, intl, fileinfo...).
- `docs/OPEN-DECISIONS.md`: 14 spec gaps found on first read, each with
  the step that resolves it. None expands section 1 scope.
- `docs/deploy/README.md`: hardening/tunnel templates are Step 8 work;
  no live server has been provided, so nothing was applied anywhere.

Re-read check against SPEC (sections 1, 2, 5, 10, 17, 18):
- Scope untouched: no out-of-scope module started. ✅
- HTTP surface = 3 POST routes only. ✅
- Layout matches section 5 (shell.html deferred, decision #10). ✅
- Environment gap recorded honestly: this workspace has PHP 8.3 +
  sodium/openssl, but no Composer/MySQL/GD/intl. Production/CI must
  provide them; code will fail closed without them. ⚠️

Next: Step 2 (M1a) crypto core + tests.

## Step 2 — M1a crypto core (2026-12-17) ✅
Done:
- `Crypto/Kms.php`: HKDF-SHA256 purpose keys (field/index/wrap/audit/
  pepper), multi-version masters for rotation, key file load fails
  closed on wrong length or group/other-readable permissions.
- `Crypto/FieldCipher.php`: XChaCha20-Poly1305, version|nonce24|ct,
  AAD `table|column|row_public_id`.
- `Crypto/BlindIndex.php`: HMAC-SHA256 indexes, NFKC + trim/collapse/
  uppercase + Latin diacritic folding, ID dash/space stripping, name
  word tokens. Partial names do not match, by design.
- `Crypto/Password.php`: pepper pre-hash + Argon2id (64MiB/3/1), min 12,
  local breached-list check that fails closed if the configured list is
  unreadable, dummy hash for timing-equal unknown-user verifies.
- `Crypto/FileCipher.php`: per-file DEK, secretstream 64 KiB chunks,
  DEK wrapped with K_wrap and AAD = file public_id; truncation/tamper
  throws.
- `Crypto/PublicId.php`, `Bootstrap.php` (PSR-4 autoloader with strict
  path validation; checker exemption documented).
- Tests: `php app/tests/run.php` → 42 tests, 0 failures. Covers AAD
  row/column binding, bit flip, key rotation old/new version, search
  normalisation (case/whitespace/diacritics/partial-no-match), password
  policy + breached list, multi-chunk/empty/tampered/truncated files.
- `check-php-files.php` OK (13 files), manifest OK.

Re-read check against SPEC (sections 7, 10.3, 16.2 crypto):
- All section 7 algorithms/formats match. ✅
- AAD binding and rotation tests from 16.2 pass at unit level; the DB
  row-move and rewrap-script versions come with Steps 3/8. ✅/deferred
- Gaps recorded: ext-intl absent in this workspace (NFKC falls back to
  folding only; production requires intl per composer.json and must fail
  closed without it — wired in Step 3 bootstrap), and the top-100k
  breached list file itself is a deploy-time asset still to be supplied;
  the check exists and fails closed. ⚠️

Next: Step 3 (M1b) DB schema/migrations, auth+TOTP, sessions, RBAC,
audit chain.

## Step 3 — M1b DB, auth, RBAC, audit (2026-12-17) ✅
Done:
- `app/migrations/001_init.sql`: full SPEC section 6 schema plus
  documented additions (pending users + totp_last_step, session
  elevation, labour country/site blind indexes, payments paid_on index,
  audit_chain_head, auth_throttle, enrolment_tokens, staged files).
- `Security/Totp.php`: RFC 6238 (test vector passes), +/-1 step drift,
  replay rejected via last-used step.
- `Security/Rbac.php`: deny-by-default matrix for every action incl.
  auth.reauth (decision #2); file actions narrowed per owner in Step 5.
- `Validation/Schema.php`: SPEC section 10 types, unknown fields
  rejected, amount -> integer fils, ISO country allowlist.
- `Domain/AuthService.php`: generic login failures, dummy-hash timing
  for unknown users, IP+username and per-user lockout (5 -> 15 min,
  exponential), server-side sessions (30 min idle / 8 h absolute, only
  hashes stored), CSRF, single-use 30 s WS tickets, re-auth elevation,
  logout/disable revocation.
- `Domain/UserService.php`: admin creates pending user, one-time 24 h
  enrolment token, user sets own password+TOTP, 8 recovery codes shown
  once (decision #3).
- `Domain/Audit.php`: HMAC hash chain with locked chain head
  (decision #6), IP stored as HMAC (decision #14), verifyChain().
- `Http/AuthController.php` + `public/index.php` wired: only the three
  POST routes, __Host- cookie, CSRF header, CF IP only via local tunnel,
  fails closed (503 E_SERVER) when config/extensions are missing —
  verified locally.
- Tests: 81 total, 0 failures (39 new: TOTP/RBAC/schema/auth flow on
  SQLite with the same SQL, ticket single-use, audit tamper detection).
  Checker OK (23 files), manifest OK.

Re-read check against SPEC (sections 6, 9, 10, 14):
- Permission matrix matches; viewer-documents question (#11) still
  open for owner confirmation before Step 5. ⚠️
- MySQL itself is not available in this workspace, so the migration and
  MySQL-only paths (FOR UPDATE lock) are reviewed but not executed;
  service SQL is exercised on SQLite. CI/production must run the
  migration on MySQL 8 before go-live. ⚠️

Next: Step 4 (M1c) encrypted WS handshake/frames + browser crypto.

## Step 4 — M1c encrypted WebSocket (2026-12-17) ✅
Done:
- `docs/PROTOCOL.md`: concrete protocol resolving SPEC 8 gaps and
  OPEN-DECISIONS #1. Ticket = id + secret; secret never crosses the WS,
  client proves possession with HMAC over the transcript, so Cloudflare
  cannot race/replay it. Server signs its ephemeral key with the pinned
  signing key; client verifies before proving the ticket.
- `Ws/EcKey.php`: raw P-256 points, SPKI PEM conversion, ECDSA DER<->raw
  r||s conversions (SPEC 8.3 pitfalls), ECDH derive.
- `Ws/FrameCipher.php`: AES-256-GCM counter-nonce frames, strict +1
  sequence (replay/gap/tamper throw), HKDF directional + Finished keys,
  transcript-hash AAD binding.
- `Ws/Handshake.php`: server state machine (challenge, ClientHello
  proof + atomic ticket consume, ServerFinished, client Finished).
- `Ws/Dispatcher.php` + `Context.php` + `RateLimiter.php`: RBAC,
  re-auth gate, params depth/string limits, generic error codes only.
- `Handlers/AuthWhoami.php`, `AuthReauth.php` (handler template shape).
- `Ws/Gateway.php` + `app/tools/gateway.php`: Workerman single-worker
  gateway, exact Origin allowlist, 3 connections/user, idle 15 min,
  rekey age 30 min, session-death sweep, encrypted ping. Workerman is
  not installed in this workspace, so the gateway process itself is
  reviewed/linted but not executed here; handshake/frame/dispatcher
  logic it calls is fully unit-tested.
- `frontend/src/crypto/session.js`: WebCrypto client (non-extractable
  keys, pinned-key verify, ticket proof, Finished, request/response,
  file chunks, ping/pong).
- Cross-language vectors: PHP-generated vector.json; Node test proves
  JS derives identical keys and produces a byte-identical frame to PHP.
- Tests: 108 PHP tests, 0 failures; JS crypto tests all pass; checker
  OK, manifest OK.

Re-read check against SPEC (section 8, 16.2 crypto/transport):
- Bit flip, replay, gap, ticket reuse, cross-session frame injection,
  tampered signature: all covered at unit level. ✅
- Packet-capture plaintext check and live Workerman run need the
  production/CI environment (Step 8). ⚠️

Next: Step 5 (M2) labour CRUD + upload pipeline + encrypted files.

## Step 5 — M2 labour + files (2026-12-17) ✅
Done:
- `Domain/LabourService.php`: create/get/update/list/archive, encrypted
  fields + blind indexes (incl. country/site exact filters), duplicate
  passport/EID rejection (archived duplicates block too, decision #12),
  soft delete, exact search implementation (handler lands Step 6).
- `Security/UploadGuard.php`: filename/extension policy, finfo + magic
  byte detection, image dimension bomb guard, PDF active-content filter.
- `Security/{GdImageSanitizer,ClamdScanner,SidecarPdfChecker}.php`:
  real production implementations behind interfaces; app never spawns
  processes (decision #8); missing tools fail closed.
- `Domain/FileService.php`: chunked upload state (ordered, size-capped,
  one per session, hourly cap), full pipeline (detect -> sanitise/check
  -> scan -> encrypt -> store -> DB row -> audit), quarantine on malware,
  permission narrowing per owner type, download preparation, soft
  delete, staged payment-proof attach for Step 6.
- Handlers: labour.create/get/update/list/archive,
  file.upload.begin/end, file.list/download/delete; binary chunk frames
  via gateway; download streams as 0x15 chunks after metadata response.
- Tests: 150 total, 0 failures (42 new). Upload corpus subset: shell
  names, traversal, NUL, SVG, HTML/PHP renamed, polyglot PNG stripped,
  active PDF rejected, EICAR PDF quarantined, chunk order, viewer/
  accountant permission narrowing, temp cleanup.
- Checker OK (57 files), manifest OK, JS vectors still pass.

Re-read check against SPEC (sections 1, 6, 9, 11, 16.2 upload corpus):
- Pipeline steps 1-9 all present. GD/ClamAV/qpdf are absent in this
  workspace, so tests use doubles for those three external tools only;
  every other check runs for real. Production gateway requires gd/intl
  and both sockets, failing closed otherwise. ⚠️
- Viewer-can-view-labour-docs follows the matrix as written; owner
  confirmation still open (decision #11). ⚠️
- Document viewer UI itself is Step 7 (M4); download protocol is done.

Next: Step 6 (M3) payments, exact search handler, company, dashboard,
users/audit handlers.

## Step 6 — M3 payments/search/company/dashboard/users/audit (2026-12-17) ✅
Done:
- `Domain/PaymentService.php`: integer-fils encrypted amounts, staged
  proof attach in the same transaction, immutable posted payments,
  admin void with encrypted reason, month/12-month totals.
- Exact search handler (id/name/words) over Step 5 blind indexes;
  partial terms provably do not match.
- `Domain/CompanyService.php`: encrypted company info; company docs via
  FileService with title/doc-type search in file.list.
- `Domain/DashboardService.php`: total labour, month total, 12-month
  series, expiring company docs (60 days), missing-docs list, recent
  audit for admin only.
- User list/reset (reset = pending + sessions revoked + fresh enrolment
  token), audit list with date/actor/action filters.
- All 27 RBAC actions now have handlers (file.upload.chunk is the
  binary gateway path); coverage enforced by test.
- Found and fixed a real MySQL bug class: PDO native prepares reject
  reused named placeholders, which SQLite tests cannot catch. Fixed in
  Auth/User/Labour/Dashboard/Audit and added a static-checker rule.
- Tests: 179 total, 0 failures (29 new). Checker OK (73 files),
  manifest OK.

Re-read check against SPEC (sections 1, 6, 9, 12.3):
- Backend action list complete. Remaining: UI (Step 7) and hardening/
  QA/release gate (Step 8). MySQL execution still pending CI/server. ⚠️

Next: Step 7 (M4) neumorphic UI.

## Step 7 — M4 neumorphic UI (2026-12-17) ✅
Done:
- Pinned exact frontend deps installed and vendored locally (no CDN):
  Tailwind CSS 4.3.5 (compiled), Alpine CSP build 3.17.6, Chart.js
  4.6.3, PDF.js 6.5.438, Lucide static 1.94.0, Inter Fontsource 5.3.2.
  `frontend/build.mjs` emits public/assets/ with SRI hashes on
  script/style tags; shell at public/assets/shell.html (decision #10),
  served at GET / (nginx serves it directly in production).
- Screens: login (username/password/TOTP), dashboard cards + Chart.js
  payments-by-month + expiring docs + admin recent audit, labour list
  with exact country/site filters + pagination, labour form, labour
  detail with Passport/ID/Picture slots, payments with proof upload
  and admin void, exact search with mode toggle, company info + doc
  search/upload/expiry badges, users with enrolment-token display,
  audit with filters. Loading/empty/error states, confirm modals,
  toasts, disabled-while-submitting, re-auth modal on E_AUTH.
- Security: textContent-only rendering (ui-lint bans innerHTML/eval/
  web storage), blob-URL image viewer, PDF.js with scripting disabled
  and eval unsupported, username/time watermark, download warning,
  10-minute idle lock, autocomplete off on passport/EID/search.
- Accessibility: computed contrast 6.2-11.9:1 (all above 4.5:1),
  2px focus ring, input borders + inset shadow, badges not colour-only,
  prefers-reduced-motion, dark-mode tokens, responsive to 360px.
- Tests: PHP 179 green, JS crypto vectors green, ui-lint green,
  frontend build green. Browser click-through (Playwright) is Step 8;
  pinned server public key is set at deploy time in src/config.js and
  login fails closed while it is empty. ⚠️

Next: Step 8 (M5) hardening configs, QA matrix, backup/runbook,
release gate.
- Correction: `npm audit` could not run in this workspace (registry
  audit endpoint blocked); run it in CI before release (Step 8 gate).

## Step 8 — M5 hardening/QA/release gate (2026-12-17) ✅ (local scope)
Done:
- Deploy configs: nginx (CSP, rate limit, shell, WS proxy), PHP-FPM
  pool + CLI ini (exec disabled, open_basedir incl. secrets dir,
  decision #9), systemd units (gateway, qpdf sidecar, backup/monitor
  timers, sandboxing), host hardening script, Cloudflare Tunnel +
  Access guide.
- Tools: keygen (master + signing keys, pinned-key output, refuses
  overwrite; smoke-tested), create-admin, qpdf sidecar (only proc_open
  in the codebase, fixed argv, tmp-only paths), monitor (audit chain,
  manifest drift, login burst, disk, quarantine, backup freshness),
  nightly age-encrypted backup script with retention.
- CI workflow: checker, manifest, tests, composer/npm audit, PHPStan
  max, Psalm taint, MySQL 8 migration, frontend build.
- Docs: QA-MATRIX.md (honest ✅/🟡/⏳ per SPEC 16 area), RUNBOOK.md
  (key rotation, lockout, incident, restore), RELEASE-GATE.md.
- Authorisation matrix test (every action x role vs SPEC 9); it caught
  a UI nav mismatch (accountant may view labour basic data) — fixed.
- Final local verification: 181 PHP tests 0 failures, JS crypto
  vectors, UI lint, checker OK (78 files), manifest OK, build green.

Re-read check against SPEC (sections 13-18):
- Everything buildable without a server is built. Release gate items
  that remain are environment-bound: real MySQL/GD/ClamAV/qpdf/
  Workerman run, CI static analysis, ZAP/sqlmap/WS fuzz, packet
  capture, restore drill, independent pen test, owner sign-off on
  assumptions + decisions #11/#12. The system must not go live with
  real labour data until those pass. ⚠️

Build complete per the step plan. Next action is Yasir's: provide a
server/domain (or approve a staging setup) and confirm open decisions.

## Step 9 — v1.1 update (2026-12-17) ✅ (local scope)
Yasir's requests: installer with DB + admin config and automatic
database creation, labour contact numbers (one required, one
optional), finance tab with full labour list and per-person payment
history (add with date picker, view, edit, delete), proper document
names on upload, prominent per-person finance totals, richer
dashboard. Re-read SPEC 1, 5, 6, 9, 11, 12 before building.
Done:
- Installer: GET/POST /install only before installation (CSRF cookie,
  requirements check, generic errors, no secrets echoed), redirect
  from / when uninstalled, permanent 404 after lock. Creates the
  database automatically (validated identifier), runs schema
  (001 fresh; 002 only when upgrading), generates master/signing
  keys (0600), creates storage/tmp/quarantine, creates active admin
  with TOTP secret + 8 recovery codes shown once, writes
  app/config/local.php (0600), pins server pub key into built +
  source frontend config.js, writes install lock LAST. Any failure
  rolls back files/dirs/config.js edits and drops the created
  database (or only our tables in a pre-existing empty DB). CLI
  equivalent app/tools/install.php (passwords via env). Config
  loader reads local.php with MRS_* env override; env deploy still
  works and disables the installer. OPEN-DECISIONS #15.
- Contacts: contact1 required / contact2 optional in app validation,
  phone normalisation (+, spaces, dashes, 00 prefix), encrypted at
  rest, blind-indexed, exact search mode "contact", shown in list,
  detail, form, search results, finance list. Migration 002 +
  updated 001; DB nullable for old rows. OPEN-DECISIONS #17.
- Finance: tab lists all labour (search + pagination) with total
  paid per person, payment count, last payment date, grand total.
  Person page: total header, add payment (date picker default
  today, proof with document name), full history with view detail,
  edit, void (visible, reason) and delete (soft, admin + re-auth,
  excluded from lists/totals). New actions payment.get/update/
  delete/finance with RBAC + matrix tests. Labour detail shows
  total paid and links to the finance page. OPEN-DECISIONS #16
  (supersedes SPEC 6 void-only immutability at Yasir's request).
- Documents: title required on every upload (server-enforced,
  max 120), prefilled editable defaults ("Passport", "Ejari", ...),
  shown in lists and viewer, searchable on labour + company docs;
  missing-document badge on labour detail.
- Dashboard: month bars + trend line with values table, this vs
  last month delta card, grand total card, top-5 labour chart +
  table, payments by site/country doughnuts + tables, recent
  payments, expiring docs with status badges, missing-docs card.
  Finance visuals hidden from viewer role. Charts have aria labels
  and adjacent value tables (not colour-only).
- Fixed: 001 migration column amount_enc -> amount_fils_enc (code
  name; v1 was never deployed), FieldCipher AAD allows digits in
  column names (contact1_enc).
- Tests: 237 PHP tests 0 failures (56 new in V11Test: contacts,
  title, payment edit/delete/finance, dashboard extras, installer
  success/lock/rollback/validation on SQLite via injected factory),
  JS crypto + UI lint green, checker OK (85 files), manifest OK
  (85), frontend build green, installer page smoke-tested
  (form renders, / redirects when uninstalled, 404 after lock).
Honest limits: MySQL still not run locally (no server here), so
CREATE DATABASE / MySQL DDL / gateway paths are reviewed + unit
tested via SQLite doubles only; installer DB creation must be
verified on the real server (release gate). Browser click-through
still pending. ⚠️

## Step 10 — shared-hosting packaging fix (2026-12-17) ✅ (local scope)
Yasir extracted the v1.1 zip into Hostinger File Manager (shared
hosting domain root) and got 404: the zip root had no index.php or
.htaccess, and the entry point public/index.php assumes an nginx
web root at public/. Fix: root index.php shim (strict types,
strips the script-dir prefix from REQUEST_URI for subfolder
installs, requires public/index.php), root .htaccess (assets
mapped to public/assets/, app/storage/tmp/quarantine/backups/
logs/docs/frontend/dotfiles/*.md/manifest/config denied, all else
routed to index.php, directory listing off), public/.htaccess for
Apache with web root at public/. Installer CSS (/assets/app.css)
resolves through the assets rewrite. Static checker and manifest
now include the root shim. README gained a shared-hosting section:
installer/shell only there — Workerman gateway, ClamAV and qpdf
cannot run on shared hosting, so data screens will not connect;
VPS still required for the full system. Zip repackaged with
index.php + .htaccess at the package root.

## Step 11 - shared-hosting subfolder mode (2026-12-17) ✅ (local scope)
Yasir asked for one zip to extract directly in public_html/mrs/ on
Hostinger shared hosting with the FULL system working. Built:
- Base path everywhere: BasePath detection from script dir, shell
  assets relative, installer URLs/cookie/redirect base-prefixed,
  session cookie scoped to the subfolder (mrs_sid, Path=/mrs/),
  JS derives base from page URL. Root and any subfolder work.
- HTTP API transport (shared mode only): POST <base>/api, session
  cookie + CSRF, same Dispatcher/handlers/RBAC/validation/audit
  and error codes; upload/download chunks base64 in JSON at the
  same 64 KiB cap, session-bound download stash deleted on last
  chunk; file-backed rate limit. Login response selects transport
  ('http' shared / 'ws' VPS); WS mode unchanged.
- Persistent upload state on disk in shared mode (each HTTP
  request is a fresh process), session key stored hashed, hourly
  cap persisted. AppFactory builds services identically for
  gateway and API; shared swaps ClamAV/qpdf for built-in PDF guard
  + EICAR check, GD re-encode kept (no GD = image uploads reject).
- Installer: mode select (shared default in web form), DB host
  auto-try entered/localhost/127.0.0.1 storing the working host,
  CREATE DATABASE denied -> existing hPanel database fallback with
  clear message, gd/intl warn-not-block in shared mode, origin
  may include subfolder, completion warnings. Runtime Db::connect
  has the same host fallback.
- .htaccess relative rules work in subfolder; deny-all .htaccess
  added inside app/storage/tmp/quarantine/backups/logs.
- Tests: 274 PHP tests 0 failures (37 new SharedModeTest: base
  path, cookie scoping, API auth/CSRF/RBAC, multi-chunk upload +
  download roundtrip across fresh service instances, installer
  host fallback + create-denied fallback via fake-MySQL double,
  requirements modes); JS crypto + UI lint green; checker OK
  (92 files); manifest OK (92); frontend build green. Subfolder
  serving simulated locally (php built-in server + .htaccess
  router): /mrs/ 302 -> /mrs/install, installer 200 with
  /mrs/assets/app.css + action=/mrs/install, CSS 200, sensitive
  paths 403.
Honest limits: Apache/LiteSpeed rewrite behaviour and MySQL on
Hostinger still need the real first load; shared mode is lower
security than the VPS spec (OPEN-DECISIONS #18). ⚠️

## Step 12 - OpenSSL fallback for hosts without ext-sodium (2026-12-17)
Trigger: Yasir's real Hostinger install at mrs.devxyasir.com failed:
PHP 8.3.37, every requirement OK except ext-sodium missing, and
FieldCipher called sodium functions unconditionally.
- New Mrs\Crypto\Aead: version 1 XChaCha20-Poly1305 (sodium,
  preferred) and version 2 AES-256-GCM via OpenSSL (random 12-byte
  nonce, tag appended). Decrypt dispatches on version byte;
  sodium-format data on a sodium-less host fails closed with a
  clear error. Force-fallback hook for tests
  (Aead::$forceOpenSsl / MRS_FORCE_OPENSSL_CRYPTO=1).
- FieldCipher and DEK wrap/unwrap use Aead blobs (TOTP/recovery
  encryption rides on FieldCipher). FileCipher keeps legacy
  secretstream when sodium exists; otherwise MRS-FILE-V2 chunked
  AES-256-GCM (base nonce, chunk index in nonce+AAD, final-chunk
  flag in AAD; truncation/reorder/tamper/trailing data detected).
  Both formats decrypt on either host given the extension.
- Sodium no longer blocks anywhere: installer requirements show
  "not needed - OpenSSL AES-256-GCM will be used", public/index.php
  and gateway require openssl (sodium optional), composer.json
  ext-sodium moved to suggest.
- Installer failures now show a safe specific category (DB login
  rejected / permission denied / database not found / connection
  failed / schema error / missing PHP extension) with no
  credentials, paths or raw driver text.
- Tests: 303 PHP tests 0 failures (29 new OpenSslFallbackTest:
  forced-fallback field/file/DEK round trips, tamper/AAD/
  truncation/reorder/trailing, empty + exact-chunk files, full
  labour+payment+document flow, installer requirements without
  sodium, failure categories). Local PHP has no sodium, so the
  whole suite now also proves the sodium-less path end to end.
  JS crypto + UI lint green; checker OK (94 files); manifest OK.
Honest limits: Hostinger MySQL + LiteSpeed rewrites still need the
real reinstall to confirm; AES-256-GCM is equivalent-strength AEAD,
so this is not a security downgrade.

## Step 13 - Warm redesign + password-only sign-in (2026-12-17)
Owner direction: design not good; Dribbble HR/payroll dashboard
language; no black/blue/navy/yellow, no AI-looking colours; no
recovery codes or authenticator, username + password only.
- Palette: cream #F7F1E6 page, white cards, forest #3E5C3A
  primary, terracotta #A8481F accent, sage/peach/plum
  secondaries, dark brown-green text; warm olive-brown dark mode.
  Neumorphic shadows removed; soft card shadow, 18px radius.
  Contrast checked: body text 10.6:1, muted 4.8:1, white on
  primary 7.1:1 (AA). Chart colours from the same palette.
- All screens restyled: installer + completion, split-panel
  login, sidebar shell with brand mark + user chip, greeting
  dashboard with pastel stat cards + forest highlight card,
  labour/finance/search/users tables with avatar initials and
  status pills, forms, modals, toasts, viewer, empty/loading.
  Verified visually: headless-Chromium screenshots of login and
  a dashboard mock using the built CSS.
- Auth: login/reauth password only; user.create takes password
  (active immediately); user.reset sets password directly and
  revives legacy pending accounts; installer creates admin with
  username/password and shows no codes; create-admin CLI takes
  MRS_ADMIN_PASSWORD. Legacy columns kept (inert placeholders);
  existing installs upgrade by file replacement, no migration,
  existing admin password keeps working.
- Installer defaults prefilled at owner request (non-secret
  only): his Hostinger DB host/name/user, port 3306, site
  address. DB password field stays empty; no password in code.
- Tests: 303 PHP tests 0 failures (auth tests rewritten:
  password-only login, wrong password, reauth, admin reset);
  JS crypto + UI lint green; checker OK (94); manifest OK;
  frontend build green.

## Step 14 - Structural frontend rewrite, Dribbble composition (2026-12-17)
Owner rejected Step 13 as a recolor. Looked at Dribbble HR/payroll
dashboard shots and replicated one layout language across MRS
(inspired composition, no copied assets/text/branding): app frame
card on warm page, white sidebar with logo + profile card + grouped
nav (Main menu / General) with icon rows and solid forest active
pill + help card + logout, top bar with date, search pill (working
global search), bell and user chip, greeting header with action,
dashboard grid of 3 stat cards (icon chip, big number, delta pill,
note) + tall donut rail (centre total, legend list) + rounded-bar
chart card with legend/period pill + recent-payments table and
needs-attention request list. Labour/finance/users/audit: filter
cards, table cards with avatar+name+subtext rows and dot pills.
Labour/finance detail: profile header card, info grid, document
slots as file cards. Search: segmented mode control. Login: forest
panel with brand, headline and preview stat/bar cards. Installer:
brand header, same card/input/button language. app.css rewritten
from scratch; main.js render markup restructured (shell, dashboard,
lists, detail, finance, search, login); all actions/API unchanged.
Palette unchanged (cream/forest/terracotta/sage/peach/plum; no
black/blue/navy/yellow). Screenshots with mock data viewed and
iterated: docs/design-preview/{dashboard,labour,finance,login,
mobile}.png (excluded from zip).
Tests: 303 PHP tests 0 failures; JS crypto + UI lint green;
checker OK (94); manifest OK (94); frontend build green.

## Step 15 - Blank/unstyled live page fix: versioned assets (2026-12-17)
Yasir installed at mrs.devxyasir.com and saw a blank/unstyled page.
Diagnosis: live shell/CSS/JS all 200 and SRI hashes match the served
bytes; mirroring the exact live bytes locally renders the styled
login (250 CSS rules). Root cause: Hostinger/hcdn caches /assets/*
for 7 days (max-age=604800) while the shell is no-store and asset
filenames were unversioned, so browsers that saw an earlier release
kept the old app.css, which fails the new shell's SRI check and is
blocked entirely (reproduced in headless Chromium: Times New Roman,
0 stylesheets, integrity error in console). Fix: frontend build now
suffixes every asset filename with one build hash
(app.<hash>.css, main.<hash>.js, imports/worker/font URLs rewritten),
writes public/assets/asset-manifest.json; installer and front
controller resolve CSS/config paths from the manifest; .htaccess
marks hashed assets immutable. Each release is now a fresh URL, so
stale cache can never mix with a new shell.
Tests: 305 PHP tests 0 failures; JS crypto + UI lint green; checker
OK (94); manifest OK (94); build green; fixed package served
locally renders styled login in headless Chromium.

## Step 16 - Multi-company, document grids, theme switch (2026-12-17)
Owner request: multiple companies, labour belongs to a company,
company page + document sections as grid box cards with Add tile ->
popup (select type, title, expiry, upload), same for labour
documents, synced company filters, dark/light switch; push to
github.com/devxyasir/mrs (future updates only there) + updated zip.
Backend: company.list/create/archive + get/update by id (admin-only
writes, archive guarded by active labour/documents), labour
company_id required + company filters on list/search/finance/
dashboard, dashboard per-company breakdown, company documents keyed
by real company id (legacy '1' maps to first company), migration
003 + idempotent auto-upgrade on boot (SchemaUpgrade, MySQL
information_schema + SQLite PRAGMA, GET_LOCK serialised) assigning
existing labour/docs to company 1 with legacy AAD public_id.
Frontend: companies grid + add/edit popup, company detail with
document grid + upload popup (progress), labour document grid +
popup, company select/pills/filters synced via shared state,
dashboard company filter + breakdown, topbar dark/light toggle
(localStorage 'mrs-theme' only, ui-lint narrowed), charts recolour
live, font filenames stable/unhashed for repo snapshot pushes
(CSS/JS remain build-hash versioned).
Tests: 363 PHP tests 0 failures (MultiCompanyTest: CRUD/permissions,
archive guard, filters, doc isolation, old-schema migration
fixtures + idempotence); JS crypto + UI lint green; checker OK (99);
manifest OK; frontend build green; screenshots dashboard light/dark,
companies, company detail, labour documents in docs/design-preview/.

## Step 17 - Obvious Add payment / Upload document entry points (2026-12-17)
Owner feedback: adding a payment and uploading labour documents
were not obvious. One shared add-payment popup (searchable labour
picker via payment.finance respecting the shared company filter,
amount, date picker defaulting to today, description, optional
proof image + document name) now opens from: Finance page head,
every finance row, every labour row, labour detail Finance card,
finance detail top. Labour rows: Documents / Add payment / Open;
Documents (and adding a new labour) opens the profile scrolled to
the highlighted Documents card, which has an Upload document
button in its head; new labour also gets a prompt banner (upload
passport, ID, picture now). Roles: admin/manager/accountant record
payments; admin/manager upload labour documents.
Review fixes during verification: picker 1-character search no
longer fails backend validation (hint instead), typing a search
clears any preselected labour so a payment cannot silently go to
the previously selected person, out-of-order picker responses are
ignored, stale picker hint resets, empty description / bad amount
caught client-side with specific errors (backend requires both),
proof upload reused on retry instead of orphaning staged files,
payment date defaults/max use the local calendar date (UTC date
was yesterday in Dubai after midnight), documents-focus flag is
captured/cleared at detail load so it cannot leak onto a later
profile, accountant (who cannot view labour documents) gets a
note instead of the whole labour profile failing on file.list
403, PHP 8.5 deprecations removed (imagedestroy in
GdImageSanitizer - its warning corrupted the upload JSON response
when display_errors is on, so a saved upload looked failed;
openssl_pkey_derive key_length in EcKey).
Verified end to end in headless Chromium (Playwright) against the
real backend classes/handlers/shared-mode HTTP API on a seeded
SQLite database (no MySQL in workspace; only front-controller glue
replicated in a /tmp harness): 29/29 checks - company created via
popup, two labour created, new-labour banner + highlight, passport
uploaded via popup and shown as card with status pill, finance
head popup (focus on search, Dubai today default, 1-char hint,
search narrows picker, empty description blocked) recorded
AED 1,500.00 with proof, per-row popup preselected and recorded
AED 500.00, totals/history updated (grand total AED 2,000.00),
finance-detail top button + Escape close, Documents row button
scroll/highlight, accountant can pay but has no Upload document,
viewer has no Finance/Add payment/Upload. Screenshots viewed:
docs/design-preview/{finance-add,add-payment-popup,
labour-documents}.png (excluded from zip).
Tests: 365 PHP tests 0 failures; JS crypto + UI lint green;
checker OK (99); manifest OK (99); frontend build green
(version f5315a203bba).

## Step 18 - Delete labour / delete company (2026-12-17)
labour.delete + company.delete, admin-only + re-auth. Labour delete
is permanent (active or archived): row, name tokens, payments,
documents and payment proofs (rows + stored files) cascade; audit
remains; passport/EID freed. Confirm popup shows name, payment and
document counts (labour.get now carries counts). Company delete is
blocked while any labour (active or archived) belongs to it, with
counts in the popup; documents alone are deleted with the company.
Delete buttons: labour row + profile, company card + detail;
Archive kept as the separate hide option. Tests: 388 PHP tests
0 failures (23 new DeleteTest); JS + UI lint green; checker OK
(102); manifest OK (102); frontend build green (main c8bb6bc0db19); asset names now per-file content hashes so patch updates stay small.
Delivered as patch zip with only changed files.

## Step 19 - Print reports (2026-12-18)
Print buttons: Labour (Print labour list, respects company filter),
Finance (Print combined report), labour profile + finance detail
(Print statement), company detail (Print company report). Options
popup with optional payment date range, then a screen preview in the
dashboard design language (cream/forest/terracotta cards, pills,
avatar initials) with Print / Save PDF (window.print). Reports:
labour list table with all information + document status + total
paid; per-labour statement (profile, documents, every payment);
combined grouped by company then labour with per-person payment
details, company subtotals and grand total; company report with
company info/documents. Voided payments listed marked and excluded
from totals; deleted excluded. Backend report.generate returns one
payload, role-narrowed (viewer labour list without payment figures;
payment reports finance-roles only; accountant no labour documents),
audited, capped (5000 labour / 50000 payments, truncated flag).
Print CSS: only the report sheet prints, always light even in dark
mode, A4 margins + page-number footer, repeating table headers,
page-break control, print-color-adjust exact.
Verified: 412 PHP tests 0 failures (24 new ReportTest: grouping,
subtotals/grand total, voided/deleted, date range, RBAC, audit);
JS crypto + UI lint green; checker OK (104); manifest OK; frontend
build green. Browser check in headless Chromium against real
handlers/shared HTTP API on seeded SQLite: 17/17 (login, all print
buttons, options popup, combined + labour-list previews with correct
totals, print emulation hides app/toolbar and forces light sheet,
PDF produced 4 pages, no console errors). Screenshots:
docs/design-preview/{print-combined-report,print-labour-list}.png
(excluded from zip). Delivered as patch zip with only changed files;
no database/config/storage files touched.

## Step 20 - Fresh-install default, recovery, missing files, export (2026-12-18)
Setup page: Fresh install (new empty database) first/default,
Recover existing database optional below. Recovery verifies tables,
users and original master.key decryption, writes only local.php +
installed.lock (0600), creates storage/tmp/quarantine if missing,
never schema/admin/key generation or deletion; missing/wrong key
stops with new-empty-database guidance, no reset/drop option.
Missing document blobs flagged file_available/file_missing in
lists, payment proof and reports; download returns E_FILE_MISSING;
UI shows Missing file + Re-upload into the same record (owner,
type, title, expiry preserved, audited file.replace).
Settings (admin only): decrypted SQL export requiring admin
password + export password; installer asks for the export password
on fresh install and stores only an Argon2id verifier in
app_settings (never plaintext in source); Settings can set/change
it; failures throttled + audited; SQL excludes password hashes,
session/TOTP/recovery secrets, wrapped keys and blind indexes;
document blobs stay in storage, metadata only.
Verified: 443 PHP tests 0 failures (recovery, missing-file,
export suites included); JS crypto + UI lint green; frontend
build green (version 4f517e5b7088).

## Step 21 - Database export/import (2026-12-18)
Settings export now offers decrypted SQL (full plain data,
amount_aed column, MRS-FORMAT marker) and encrypted backup SQL
(raw schema rows, binary as X'hex', sessions/tokens excluded,
master.key warning). New Settings import (admin + export
password, confirm, 25 MiB cap, strict whitelist parser - uploaded
SQL never executed, one transaction/rollback): decrypted import
re-encrypts with current master.key, rebuilds blind indexes/name
tokens, Replace or Merge (duplicates skipped by public_id/
passport/company name), users created disabled with unusable
passwords, file metadata restored with Missing file/Re-upload;
encrypted import restores raw rows, audit chain + export-password
verifier on Replace, current admin/session always preserved.
HTTP API body cap raised only for settings.import.sql.
Verified: 469 PHP tests 0 failures (24 new ImportTest round-trips:
decrypted replace/merge, encrypted replace, wrong passwords,
malicious SQL rejected, search/totals after import); JS crypto +
UI lint green; checker OK; frontend build green.

## Step 22 - PDF upload fix (2026-12-18)
Live PDF uploads failed with generic E_VALIDATION. Root cause:
the PDF active-content guard substring-searched raw bytes, so
normal PDFs were rejected - Chrome print-to-PDF subset font
names (/AAAAAA+...) contain "/AA", Word/LibreOffice PDFs carry
a benign destination /OpenAction, and scanned-image stream
bytes randomly contain "/JS"/"/AA". Guard now scans dictionary
name tokens outside stream bodies plus decompressed object
streams (hex-escaped names decoded); destination-form
/OpenAction allowed, action-form and /JavaScript, /JS, /Launch,
/EmbeddedFile(s), /AA, /XFA, /RichMedia etc. still rejected;
password-protected PDFs rejected with a specific reason.
Also: PDF header offset/finfo variance tolerated, unicode/space/
dot filenames accepted, document cap raised to 25 MB (pictures/
proofs 10 MB), file chunks exempt from the general HTTP rate
bucket (400 chunks for 25 MB) with client E_RATE retry, and
every upload failure returns a specific E_UPLOAD_* code with a
plain-language UI message instead of generic E_VALIDATION.
Verified: 493 PHP tests 0 failures (24 new PdfUploadTest);
real Chrome/Word/scanner PDFs uploaded + downloaded byte-exact
via shared HTTP API on MariaDB E2E; active PDF rejected
E_UPLOAD_PDF_ACTIVE; JS/UI lint, checker, manifest, build green.

## Step 23 - Whole-UI mobile responsive (2026-12-18)
Every page responsive small to large (320/360/390/430/768/1024/
1280/1440 verified, no horizontal page scroll anywhere). Phones
(<=820px): sidebar becomes a fixed bottom nav (all pages + logout
reachable, safe-area padding), compact scaling (smaller paddings,
fonts, stat cards 2-col then 1-col at <=340px), topbar search
flexes with 16px inputs (no iOS zoom), tables become stacked cards
with field labels (<=900px; report tables keep contained scroll,
print unchanged), document/company grids 1-2 col, modals become
full-width bottom sheets, forms single column, login/installer
stack, tap targets >=40px, dark/light both work. Tablet keeps the
sidebar with tighter grids; contained tables get a sticky first
column at 901-1280px; desktop design unchanged.
Verified in headless Chromium against the real frontend with
seeded stub-API data: automated overflow check (scrollWidth <=
clientWidth, no element past the viewport outside intentional
scroll containers) passed on dashboard, labour list/detail/form,
finance list/detail, companies/detail, search, users, audit,
settings, login and installer at all widths above; screenshots in
docs/design-preview/mrs-*.png; no console errors. JS crypto + UI
lint + frontend build green. PHP suite not re-run this step (no
PHP runtime in the workspace; only PHP change is two data-label
attributes in the installer requirements table).

## Step 24 - Button loading, in-site PDF viewer, UI stability (2026-12-18)
Central guardClick wraps every button (button/icon/primary/add-tile/
nav/logout/upload submits): first click disables the button, shows
a spinner on the button itself after 120ms (no flicker on instant
actions), pins width, blocks repeat clicks + Enter resubmits,
disables sibling primary/danger actions in the same modal/form,
restores on settle; uploads show % progress on the button. API
layer de-dupes identical in-flight read actions; login de-duped.
Document View now opens an in-site viewer modal immediately
(loading state), PDF.js renders fit-to-width pages inside it with
zoom in/out, Prev/Next + scroll page indicator, watermark and
Download copy; images preview in-site too; worker/task cleaned up
on close. UI audit fixes: shell (sidebar/topbar) built once per
sign-in instead of rebuilt per navigation (flicker, lost search
text); render/search/filter/document loaders sequenced so stale
responses cannot overwrite newer ones; search auto-runs from the
topbar term and Enter submits; charts destroyed when their canvas
leaves the page; toasts de-duped and capped at 3; modal locks body
scroll and cannot be backdrop/Escape-dismissed mid-action; idle
lock listeners registered once; theme applied by a blocking
theme-init script before first paint (no light/dark flash);
attention rows keyboard-operable; error page has Try again.
Verified in headless Chromium with seeded stub API: 10 rapid
clicks on Sign in = 1 login call, 10 rapid clicks on Record
payment = 1 payment.create call with spinner visible mid-flight;
3-page PDF rendered in-site (3 canvases), zoom 125%, Next to
page 2, overflow checks pass at 320/390 on all pages, no console
errors. 493 PHP tests, JS crypto + UI lint, checker, manifest,
frontend build green. Screenshots: button-loading.png,
pdf-viewer-desktop.png, pdf-viewer-390.png.

## Step 25 - Header / navigation redesign all devices (2026-12-18)
Yasir reported the header going out of layout (nav pills in a row,
Log out dropped below). Root causes found: .nav-row had no base
style (only the phone bottom-bar rule), brand name/subtitle clipped
in the 208-238px sidebar, the help card pushed Log out below the
fold on shorter windows, and phones/tablets had no designed top
header. Fix: explicit nav-row column on desktop (scrolls inside
the sidebar, brand/profile/Log out always visible; help card hides
under 860px window height); brand/username/date truncate with
ellipsis; search pill flexes instead of fixed width. Tablet
821-1100px: sidebar becomes a top header (brand + Log out pill on
row one, nav pills in one scrollable row below). Phones <=820px:
designed top header card (brand + date, then search/theme/bell/
avatar) with the fixed bottom nav for pages + Log out. Verified
headless Chromium seeded stub API: overflow check on all 8 pages
at 320/360/390/430/640/768/820/900/1024/1280/1440, zero console
errors; screenshots header-360/768/1024/1440.png. 493 PHP tests,
JS crypto + UI lint, checker, manifest, frontend build green.

## Step 26 - Document upload/view fix + weekly plain backups + live word search (2026-12-20)
Yasir reported PDF viewer error "Failed to fetch dynamically imported
module .../pdf.<hash>.mjs", unable to upload PDF while saving a
record, unable to view PDF/image documents. Root causes verified:
(1) Hostinger serves .mjs as text/plain, browser refuses the ES
module; (2) a failed/abandoned chunked upload left session state
that blocked every later upload (E_UPLOAD_BUSY) up to 2 hours, no
abort, chunk retry after lost response rejected; (3) labour/company
save forms had no document inputs; (4) company name validation
rejected digits and owner_name was required while UI sends null.
Fixes: PDF.js emitted as pdf.js/pdf.worker.js (hashed), .htaccess
AddType for .js/.mjs, viewer Open-in-new-tab + Download fallback,
friendly error; file.upload.abort action, new upload supersedes
incomplete one, idempotent duplicate chunk, client retry + abort on
failure; Passport/ID/Picture inputs on labour form and Ejari/Trade
licence on company form uploading right after save; company
validation fixed.
Weekly plain backups (Yasir request, unencrypted): decrypted-v1 SQL
in backups/ (deny-all .htaccess, 0600, keep last 8), auto on admin
dashboard load when >7 days, Settings Backup now/list/download/
delete gated by admin+export passwords, optional hPanel cron via
app/tools/weekly-backup.php with secret token (hash only stored),
audit logged, no password hashes/tokens/master key inside.
Live word-by-word search (Yasir request): smart mode default,
results update as he types (debounced), each typed word must
prefix-match name/site/country/passport/EID/contact/company via
new labour_search_tokens blind prefix indexes (auto-upgrade +
lazy backfill, no plaintext), topbar live dropdown, finance/labour
filters live, highlight + count + empty state, race-safe.
Verified: 529 PHP tests, checker OK (124 files), frontend build
ff22e431a232, zero .mjs assets; seeded MariaDB E2E in Chromium
14/14 pass (install, company+Ejari in form, Ejari PDF view,
labour+passport/picture in form, passport PDF 2 canvases, picture
view, live search word/passport/empty, topbar dropdown, payment
proof, weekly backup auto + manual). Screenshots:
document-pdf-viewer.png, document-image-viewer.png,
live-word-search.png, topbar-live-search.png,
settings-weekly-backups.png.
