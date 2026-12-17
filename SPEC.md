# Manpower Records System (MRS) v1: Engineering Specification

Audience: the developer building v1. Read fully before writing code.
Rule: build only what is in section 1. Anything else is out of scope.
Saved: 2026-12-17 from Yasir. This file is the source of truth; re-read it after each step.

---

## 0. Read this first (honest ground rules)

1. Nobody can prove a system has "no bugs" or "cannot be hacked". This spec defines controls and a release gate (section 17) that make known classes of bugs (SQLi, XSS, RCE, upload abuse, IDOR, CSRF, path traversal) very hard to ship. The gate is: all tests green, zero open critical/high findings, independent review.
2. **bcrypt/Argon2 are one-way hashes. They are for passwords only.** You cannot "encrypt API data with bcrypt", because a hash cannot be decrypted by the client. API data uses authenticated encryption (AES-256-GCM) with per-session keys (section 8). Passwords use Argon2id (bcrypt is the fallback).
3. **Why app-layer encryption on top of TLS:** the app is shared through Cloudflare Tunnel. Cloudflare terminates TLS at its edge and can see plaintext. App-layer encryption between browser and our WS server means Cloudflare (or anyone on the path) only sees ciphertext.
4. **Limit of browser-side crypto:** the JS that does the encryption is served by our own server. If the server is compromised or XSS exists, the crypto can be bypassed. That is why XSS prevention (strict CSP, no inline JS, no `innerHTML`) is a hard requirement, not a nice-to-have.
5. "Encrypted IDs" are implemented as **random 128-bit opaque IDs** (not encrypted sequential numbers). Random IDs need no key, cannot be guessed, and leak nothing. Internal integer PKs never leave the server.

### Assumptions (confirm with the owner, change if wrong)
- One company, one server (Ubuntu 24.04 LTS), currency AED, up to ~50,000 labour records, fewer than 20 staff users.
- Shared via Cloudflare Tunnel (no inbound ports opened). Cloudflare Access (Zero Trust, email OTP) sits in front as an extra gate.
- EID is nullable (new arrivals may not have one yet). Passport is required.

---

## 1. Scope (v1 only)

### In scope
| Module | Requirement |
|---|---|
| Labour | Name, Country, Passport no., EID no., Site. Documents: Passport, ID, Picture |
| Finance | Payments to labour: Amount, Date, Description, optional proof image |
| Search | By passport/EID (exact). By name: exact full name, or exact whole-word match |
| Company | Name, owner name, other basic fields. Documents (Ejari, trade licence, etc.): upload, search, view |
| Documents | Upload, validate, view PDFs and images per labour and per company |
| Dashboard | Cards: counts, month payments total, expiring company docs, labour with missing docs |
| Users | Admin creates staff accounts with roles |
| Audit | Read-only log of who did what |

### Explicitly out of scope
Payroll, attendance, visa tracking, mobile app, email/SMS, OCR, public portal, multi-company, bulk import, reporting exports. Do not add them "just in case".

---

## 2. Architecture

```
Browser (SPA, WebCrypto)
   |  HTTPS (login, ws-ticket, static assets)        ← tiny HTTP surface
   |  WSS  (everything else, app-layer encrypted)    ← all data and files
Cloudflare (Access + Tunnel)  ← sees only ciphertext on /ws
   |
cloudflared (outbound only)
   |
Nginx 127.0.0.1  ──► PHP-FPM  (public/index.php: login, logout, ws-ticket only)
   |
   └─ /ws ──► Workerman WS gateway (PHP 8.3 CLI, 127.0.0.1:8081)
                 ├─ Handshake + crypto layer
                 ├─ Router → Handlers (authz, validation)
                 ├─ Domain services (Labour, Payment, Company, Files, Search)
                 └─ MySQL 8 (local socket)  +  /srv/mrs/storage (encrypted files)
```

Principles: deny by default, least privilege, one trust boundary (the gateway), validate on input, encode on output, encrypt at rest and in transit, log everything security-relevant, fail closed.

HTTP endpoints (complete list, nothing else may exist):
- `GET /` and static assets (read-only files)
- `POST /auth/login`, `POST /auth/logout`, `POST /auth/ws-ticket`

All business data, uploads and downloads go through the encrypted WebSocket.

---

## 3. Technology

| Layer | Choice | Notes |
|---|---|---|
| OS | Ubuntu 24.04 LTS, full-disk encryption (LUKS), unattended security upgrades | |
| Web | Nginx | Only front controller reachable |
| PHP | 8.3, `declare(strict_types=1)` everywhere | |
| WS server | Workerman 5 (PHP) | systemd service, runs as unprivileged user |
| DB | MySQL 8.0 (InnoDB, utf8mb4), listens on unix socket only | |
| Crypto (server) | libsodium (ext), OpenSSL (AES-GCM, ECDH, ECDSA), `phpseclib/phpseclib` v3 for EC key format conversion | |
| Crypto (browser) | WebCrypto API (ECDH P-256, HKDF, AES-256-GCM, ECDSA P-256 verify) | Non-extractable keys |
| Dependencies | Composer, lock file committed, `composer audit` in CI. Keep deps minimal | |
| Malware scan | ClamAV (`clamd` over unix socket) | |
| PDF handling | qpdf (structural check), PDF.js in browser (scripting disabled) | |
| Image handling | PHP GD (re-encode) | |

---

## 4. UI libraries and sites (frontend stack)

Goal: soft/neumorphism look, clean muted palette, not the generic "AI gradient" style.

| Need | Use | Why |
|---|---|---|
| CSS | **Tailwind CSS** (build step, output one static CSS file) | No runtime, works with strict CSP |
| Interactivity | **Alpine.js, CSP build** (`@alpinejs/csp`) | The standard Alpine build uses `Function()` and needs `unsafe-eval`. The CSP build does not. Docs: alpinejs.dev/advanced/csp |
| Icons | **Lucide** (self-hosted SVG sprite) | lucide.dev |
| Charts | **Chart.js** (self-hosted) | Dashboard only |
| PDF viewer | **PDF.js** (self-hosted, `enableScripting:false`, `isEvalSupported:false`) | Always use the latest release: past versions had a JS-execution CVE |
| Fonts | Inter via Fontsource (self-hosted) | No Google Fonts requests |

Sites to browse for design ideas and copy markup/CSS from (copy the idea or markup only; vendor everything locally, never link a CDN):
- neumorphism.io (shadow generator for the soft-UI tokens)
- uiverse.io (buttons, cards, inputs, animations)
- tailwindcss.com/plus is paid; free alternatives: flowbite.com, hyperui.dev, preline.co (layout and component markup)
- animista.net (CSS animations; keep them short and respect `prefers-reduced-motion`)

Rules: no CDN, no external fonts or scripts, all assets bundled and pinned by exact version, SRI hashes on every script/style tag, `npm audit` clean.

### Design tokens (starting point)
```css
:root{
  --bg:#E4E8EE; --surface:#E9EDF3;
  --shadow-light:#FFFFFF; --shadow-dark:#B9C1CD;
  --text:#27303B; --muted:#5B6674;
  --accent:#3A6B8C; --ok:#3E7D5A; --warn:#A97A22; --danger:#B0443B;
  --radius:16px;
  --raised: 6px 6px 14px var(--shadow-dark), -6px -6px 14px var(--shadow-light);
  --inset: inset 4px 4px 9px var(--shadow-dark), inset -4px -4px 9px var(--shadow-light);
}
```
Accessibility (neumorphism fails here by default, so enforce): text contrast at least 4.5:1, visible 2px focus ring on every control, inputs get a 1px border in addition to the inset shadow, state is never colour-only, `prefers-reduced-motion` honoured, `prefers-color-scheme` dark tokens provided.

---

## 5. Repository layout

```
/srv/mrs/
  app/                     # code, owned by root, read-only to runtime user
    src/
      Bootstrap.php
      Http/                # AuthController (login/logout/ticket) only
      Ws/                  # Gateway, Handshake, Frame, Session, RateLimiter
      Crypto/              # Kms, FieldCipher, BlindIndex, FileCipher, Password
      Handlers/            # one class per action (labour.create, ...)
      Domain/              # Labour, Payment, Company, FileStore, Search, Audit
      Validation/          # Schema, Rules, Normalizer
      Security/            # Rbac, UploadGuard, Totp
    config/                # no secrets here
    migrations/
    tools/                 # check-php-files.php, manifest.php
    tests/
    composer.json, composer.lock
  public/                  # nginx webroot, ONLY: index.php, assets/ (built JS/CSS/fonts)
  storage/                 # 0700, owner mrs, never under webroot
    labour/<aa>/<labour_id>/docs/<file_id>.bin
    labour/<aa>/<labour_id>/proofs/<file_id>.bin
    company/<file_id>.bin
  tmp/                     # 0700, upload staging
  quarantine/              # 0700, rejected uploads (auto-purge 7 days)
  backups/                 # encrypted dumps
  logs/                    # app and audit logs
/etc/mrs/secrets/          # 0400, owner mrs: master.key, server_sign.key, pepper.key
```

- `<labour_id>` is the 32-hex random public ID. `<aa>` is its first 2 hex chars (sharding).
- File names are random 128-bit hex plus `.bin`. The original name is never used on disk.
- The folder maps to the labour record through the DB. A folder name reveals nothing.

---

## 6. Data model (MySQL)

Every sensitive column is stored as an encrypted blob (`VARBINARY`). Searchable fields have a blind index (section 7.3). Internal `id` is never exposed; clients only see `public_id`.

```sql
CREATE TABLE users (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  public_id BINARY(16) NOT NULL UNIQUE,
  username VARCHAR(40) NOT NULL UNIQUE,
  pw_hash VARCHAR(255) NOT NULL,                -- Argon2id
  totp_secret_enc VARBINARY(128) NOT NULL,
  recovery_hashes_enc VARBINARY(1024) NOT NULL,
  role ENUM('admin','manager','accountant','viewer') NOT NULL,
  status ENUM('active','disabled') NOT NULL DEFAULT 'active',
  failed_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
  locked_until DATETIME NULL,
  created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL
) ENGINE=InnoDB;

CREATE TABLE sessions (
  token_hash BINARY(32) PRIMARY KEY,            -- SHA-256 of cookie token
  user_id BIGINT UNSIGNED NOT NULL,
  csrf_hash BINARY(32) NOT NULL,
  created_at DATETIME NOT NULL, last_seen DATETIME NOT NULL, expires_at DATETIME NOT NULL,
  ua_hash BINARY(32) NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE ws_tickets (
  ticket_hash BINARY(32) PRIMARY KEY,
  session_hash BINARY(32) NOT NULL,
  expires_at DATETIME NOT NULL,                 -- now + 30s
  used TINYINT(1) NOT NULL DEFAULT 0
) ENGINE=InnoDB;

CREATE TABLE labour (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  public_id BINARY(16) NOT NULL UNIQUE,
  full_name_enc VARBINARY(512) NOT NULL,
  name_full_idx BINARY(32) NOT NULL,            -- blind index of normalized full name
  country_enc VARBINARY(128) NOT NULL,
  passport_enc VARBINARY(128) NOT NULL,
  passport_idx BINARY(32) NOT NULL UNIQUE,
  eid_enc VARBINARY(128) NULL,
  eid_idx BINARY(32) NULL UNIQUE,
  site_enc VARBINARY(512) NOT NULL,
  key_version SMALLINT UNSIGNED NOT NULL,
  created_by BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL,
  deleted_at DATETIME NULL,                     -- soft delete only
  INDEX (name_full_idx)
) ENGINE=InnoDB;

CREATE TABLE labour_name_tokens (
  labour_id BIGINT UNSIGNED NOT NULL,
  token_idx BINARY(32) NOT NULL,                -- blind index of one normalized word
  PRIMARY KEY (labour_id, token_idx),
  INDEX (token_idx),
  FOREIGN KEY (labour_id) REFERENCES labour(id)
) ENGINE=InnoDB;

CREATE TABLE payments (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  public_id BINARY(16) NOT NULL UNIQUE,
  labour_id BIGINT UNSIGNED NOT NULL,
  amount_enc VARBINARY(64) NOT NULL,            -- integer fils, encrypted
  description_enc VARBINARY(1024) NOT NULL,
  paid_on DATE NOT NULL,                        -- plaintext on purpose (range queries); accepted trade-off
  proof_file_id BIGINT UNSIGNED NULL,
  status ENUM('posted','voided') NOT NULL DEFAULT 'posted',
  void_reason_enc VARBINARY(1024) NULL,
  key_version SMALLINT UNSIGNED NOT NULL,
  created_by BIGINT UNSIGNED NOT NULL, created_at DATETIME NOT NULL,
  FOREIGN KEY (labour_id) REFERENCES labour(id),
  INDEX (labour_id, paid_on)
) ENGINE=InnoDB;

CREATE TABLE company (
  id TINYINT UNSIGNED PRIMARY KEY,              -- always 1
  name_enc VARBINARY(512) NOT NULL,
  owner_name_enc VARBINARY(512) NOT NULL,
  extra_enc VARBINARY(4096) NULL,               -- encrypted JSON: phone, address, licence no. ...
  key_version SMALLINT UNSIGNED NOT NULL, updated_at DATETIME NOT NULL
) ENGINE=InnoDB;

CREATE TABLE files (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  public_id BINARY(16) NOT NULL UNIQUE,
  owner_type ENUM('labour','company','payment') NOT NULL,
  owner_id BIGINT UNSIGNED NOT NULL,
  doc_type ENUM('passport','id','picture','payment_proof','ejari','trade_licence','other') NOT NULL,
  title_enc VARBINARY(512) NOT NULL,            -- original filename / label, encrypted
  mime ENUM('application/pdf','image/jpeg','image/png','image/webp') NOT NULL,  -- detected, never client-supplied
  size_bytes INT UNSIGNED NOT NULL,
  rel_path VARCHAR(200) NOT NULL,               -- relative to storage root, generated only
  wrapped_dek VARBINARY(128) NOT NULL,
  key_version SMALLINT UNSIGNED NOT NULL,
  expires_on DATE NULL,                         -- company docs only
  created_by BIGINT UNSIGNED NOT NULL, created_at DATETIME NOT NULL,
  deleted_at DATETIME NULL,
  INDEX (owner_type, owner_id, doc_type)
) ENGINE=InnoDB;

CREATE TABLE audit_log (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  ts DATETIME(3) NOT NULL,
  actor_id BIGINT UNSIGNED NULL,
  action VARCHAR(48) NOT NULL,
  entity_type VARCHAR(24) NULL, entity_public_id BINARY(16) NULL,
  ip_hash BINARY(32) NOT NULL, outcome ENUM('ok','denied','error') NOT NULL,
  prev_hash BINARY(32) NOT NULL, row_hash BINARY(32) NOT NULL   -- HMAC chain
) ENGINE=InnoDB;
```

DB accounts:
- `mrs_app`: SELECT/INSERT/UPDATE/DELETE on app tables only. No DROP, ALTER, FILE, GRANT, SUPER. `audit_log` is INSERT + SELECT only (no UPDATE/DELETE).
- `mrs_migrate`: schema changes, used only by the deploy script, never by the running app.
- `local_infile=OFF`, `skip_symbolic_links`, bind to socket, no remote root.

Payments are **immutable**. No edit, no hard delete. Mistakes are fixed by voiding (reason required) and posting a new payment.

---

## 7. Cryptography at rest

### 7.1 Keys
- `master.key` (32 random bytes) in `/etc/mrs/secrets/`, mode 0400, never in git, never in DB, never in logs.
- Derive purpose keys with HKDF-SHA256 from the master key: `K_field`, `K_index`, `K_wrap`, `K_audit`, `K_pepper`. One key per purpose, never reused across purposes.
- `key_version` on every encrypted row supports rotation (rewrap script, tested).
- Back up `master.key` offline, separately from data backups. Losing it means losing all data.

### 7.2 Field encryption
- Algorithm: XChaCha20-Poly1305 (libsodium AEAD), random 24-byte nonce per value.
- Stored format: `version(1) | nonce(24) | ciphertext+tag`.
- **AAD = `table|column|row_public_id`**, so a ciphertext copied to another row or column fails to decrypt.
- Decrypt only in the handler that needs the value. Never log plaintext fields.

### 7.3 Blind indexes (search without storing plaintext)
- `idx = HMAC-SHA256(K_index, normalize(value))`, 32 bytes.
- Normalisation: Unicode NFKC, trim, collapse whitespace, uppercase. IDs also strip spaces and dashes.
- Names: `name_full_idx` for the whole normalised name, plus one row per word in `labour_name_tokens`.
- Consequence (by design): only **exact** matches work. No prefix, substring, or typo search. This matches the requirement ("exact window and word search").

### 7.4 Passwords
- Pre-hash `base64(HMAC-SHA256(K_pepper, password))`, then `password_hash(..., PASSWORD_ARGON2ID, ['memory_cost'=>65536,'time_cost'=>3,'threads'=>1])`. Tune to about 250 ms on the server. Rehash on login if parameters change.
- Minimum 12 characters, reject top-100k breached list shipped locally (no outbound calls).

### 7.5 Files
- Per file: random 32-byte DEK. Content encrypted with libsodium `secretstream` (XChaCha20-Poly1305) in 64 KiB chunks, so large files stream without loading into memory.
- DEK wrapped with `K_wrap` (AEAD, AAD = file public_id) and stored in `files.wrapped_dek`.
- Because stored bytes are ciphertext with no extension, even a script that somehow landed on disk is neither readable nor executable.

---

## 8. Encrypted transport (WebSocket protocol)

### 8.1 Why this design
Plain HTTPS+JSON would expose plaintext at Cloudflare. We use TLS (outer, via Cloudflare) plus our own end-to-end authenticated encryption (inner) between the browser and the WS gateway, with **forward secrecy** (ephemeral keys per connection).

### 8.2 Login and ticket (HTTPS)
1. `POST /auth/login` (username, password, TOTP). On success set cookie `__Host-mrs_sid` (HttpOnly, Secure, SameSite=Strict, Path=/). Rotate session ID at login.
2. `POST /auth/ws-ticket` (cookie + CSRF header). Returns a random 256-bit ticket, valid 30 s, single use, bound to the session.

### 8.3 Handshake (first WS frames)
1. Nginx and the gateway check `Origin` against an allowlist (exact match). Wrong origin: close.
2. Client generates an ephemeral ECDH P-256 key pair (non-extractable private key). Sends `ClientHello{ ticket, client_pub, client_random }`.
3. Server verifies the ticket (exists, unexpired, unused, session valid), marks it used, generates its ephemeral ECDH key, and replies `ServerHello{ server_pub, server_random, sig }` where `sig = ECDSA-P256(server_sign_key, hash(client_pub || client_random || server_pub || server_random))`.
4. Client verifies `sig` against the pinned server public key (baked into the built JS bundle with SRI, and also shown to admins in the UI for out-of-band comparison). Mismatch: abort.
5. Both derive keys: `HKDF-SHA256(ECDH_secret, salt=transcript_hash, info="mrs-v1")` produces `k_c2s` and `k_s2c` (two separate AES-256-GCM keys).
6. First encrypted frame is `Finished` (MAC over the transcript) in both directions. Only then are requests accepted.

**Pitfalls the developer must handle:** WebCrypto ECDSA signatures are raw `r||s` (IEEE P1363) while PHP OpenSSL uses DER, so convert. ECDH public keys cross the wire as raw uncompressed points (65 bytes); use phpseclib to convert to/from PEM. Write test vectors for both conversions first.

### 8.4 Frame format (binary frames only; text frames are rejected)
```
[ 1B version ][ 1B type ][ 8B counter (uint64, BE) ][ ciphertext || 16B GCM tag ]
```
- Nonce (96-bit) = `4B direction prefix || 8B counter`. Nonces are **counters, never random**, so they never repeat under a key.
- AAD = `version | type | counter | session_id | direction`.
- Each side keeps `last_counter`; a frame with `counter <= last` is a replay: close the connection. Gaps are also treated as an error (TCP-ordered).
- Any decrypt/tag failure: close immediately with a generic code. Do not reply with details.
- Max frame size 256 KiB. Rekey (new handshake) after 30 minutes or 2^20 frames, whichever first.
- Idle timeout 15 minutes, absolute session cap 8 hours, heartbeat via encrypted ping.

### 8.5 Application messages (inside the ciphertext)
Request: `{ "id": "<uuid>", "action": "labour.create", "params": { ... } }`
Response: `{ "id": "<same>", "ok": true, "data": { ... } }` or `{ "id": "...", "ok": false, "code": "E_VALIDATION" }`

Error codes are generic and stable (`E_AUTH`, `E_FORBIDDEN`, `E_VALIDATION`, `E_NOT_FOUND`, `E_RATE`, `E_SERVER`). Never return stack traces, SQL errors, or file paths.

Actions (complete v1 list; any other action returns `E_NOT_FOUND`):
`dashboard.stats`, `labour.create|get|update|list|archive`, `labour.search`, `payment.create|list|void`, `company.get|update`, `file.upload.begin|chunk|end`, `file.list`, `file.download`, `file.delete`, `user.create|list|disable|reset`, `audit.list`, `auth.whoami`.

### 8.6 File transfer over the same channel
- Upload: `file.upload.begin{owner, doc_type, size, declared_name}` returns an `upload_id`; then `file.upload.chunk` frames (64 KiB, ordered index, per-upload byte cap enforced server-side); then `file.upload.end` triggers the validation pipeline (section 11). One active upload per connection; total upload bytes per user per hour is capped.
- Download: `file.download{file_id}` streams decrypted-from-disk bytes re-encrypted with the session key in chunks. The browser decrypts into an in-memory `Blob` and renders it (images via `blob:` URL, PDFs via PDF.js from an ArrayBuffer). Plain file URLs do not exist.

### 8.7 Gateway limits
Per connection: token bucket (20 req/s burst 40), max 3 concurrent connections per user, max 1 in-flight upload, request timeout 30 s, max params depth 5, max string 10,000 chars (field-level limits are lower, section 10).

---

## 9. Authentication, sessions, RBAC

- Login: generic error for all failures. Rate limit by IP **and** by username (5 failures: lock 15 min, then exponential). Constant-time comparisons. Same response time for unknown users (dummy hash verify).
- TOTP mandatory for every user (secret stored encrypted); 8 single-use recovery codes stored hashed.
- Session: server-side, random 256-bit token (only its SHA-256 stored), idle 30 min, absolute 8 h, revoke on logout/password change/disable. CSRF token per session required on every HTTP POST (custom header) in addition to SameSite=Strict.
- Re-authentication (password + TOTP) required for: creating users, voiding payments, deleting files, changing company data.
- WebSocket bound to the session: when the session dies, the gateway closes the socket within 60 s (poll) or immediately on logout.

### Permission matrix (deny by default; enforced in one central `Rbac::assert()` called by every handler)
| Action | admin | manager | accountant | viewer |
|---|---|---|---|---|
| View labour basic data | yes | yes | yes | yes |
| Create/edit labour | yes | yes | no | no |
| View labour documents | yes | yes | no | yes |
| Upload/delete labour documents | yes | yes | no | no |
| Create payments / view payments | yes | yes | yes | no |
| Void payment | yes | no | no | no |
| View company info and docs | yes | yes | no | no |
| Edit company, upload company docs | yes | no | no | no |
| Manage users, view audit log | yes | no | no | no |

Every object access also checks the object exists and the ID format is valid (32 hex). IDs from the client are never used to build paths.

---

## 10. Input validation (every handler, every field)

Each handler declares a schema. The validator runs before any business logic and **rejects unknown fields** (no mass assignment), wrong types, over-length values, and bad formats.

| Field | Rule |
|---|---|
| Full name | string, 2–100, Unicode letters/marks, space, `'`, `-`, `.`. NFKC normalised. No control chars |
| Country | must be in the ISO 3166 allowlist (server-side list) |
| Passport no. | `^[A-Z0-9]{5,20}$` after normalisation |
| EID | nullable; `^784[0-9]{12}$` after stripping dashes |
| Site | string, 2–100, letters/digits/space and `- . , / & ( )` |
| Amount | decimal string `^\d{1,7}(\.\d{1,2})?$`, greater than 0, converted to integer fils, never float |
| Paid date | `YYYY-MM-DD`, valid calendar date, not more than 1 day in the future |
| Description | string, 1–500, no control chars (newline allowed) |
| Search term | 2–100 chars, max 5 words, same charset as names or ID regex |
| IDs | `^[0-9a-f]{32}$` |
| Enums | strict allowlist compare (`in_array(..., true)`) |

Rules: validate type first, then format, then business rule. Output encoding is separate (the browser renders with `textContent` only).

### "Validation on each PHP file" (enforced mechanically, not by trust)
1. **Only `public/index.php` is web-reachable.** Nginx executes PHP for exactly `/index.php`; everything else returns 404. There is no other PHP file under the webroot. CI fails if there is.
2. **Handler template** (every file in `src/Handlers/` follows this shape; CI checks it):
```php
<?php
declare(strict_types=1);
namespace Mrs\Handlers;

use Mrs\Ws\Context;
use Mrs\Validation\Schema;
use Mrs\Security\Rbac;

final class LabourCreate implements Handler
{
    public const ACTION = 'labour.create';

    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->user, self::ACTION);                 // 1. authorisation
        $in = Schema::make([                                    // 2. validation (unknown keys rejected)
            'full_name' => ['type'=>'name'],
            'country'   => ['type'=>'country'],
            'passport'  => ['type'=>'passport'],
            'eid'       => ['type'=>'eid','nullable'=>true],
            'site'      => ['type'=>'site'],
        ])->validate($raw);
        $id = $ctx->labour->create($in, $ctx->user);            // 3. prepared statements inside
        $ctx->audit->log(self::ACTION, 'labour', $id, 'ok');    // 4. audit
        return ['id' => $id];
    }
}
```
3. **Static policy check** `tools/check-php-files.php` (runs in CI and pre-commit) fails the build if any PHP file under `app/` or `public/`:
   - lacks `declare(strict_types=1)`;
   - contains banned constructs: `eval`, `assert` with strings, `exec`, `shell_exec`, `system`, `passthru`, `popen`, `proc_open` (allowed only inside `Security/ProcRunner.php` with array args and fixed binaries), backticks, `unserialize`, `create_function`, `extract`, `$$` variable-variables, `include/require` with a non-constant path, `preg_replace` with `/e`, `file_get_contents` on URLs, `move_uploaded_file`, `$_FILES`, `$_REQUEST`, `header("Location: ".$var)`;
   - builds SQL by concatenation or interpolation (regex check plus Psalm taint);
   - has top-level executable code other than class/const declarations (the front controller is the only exception).
4. **Handler coverage check**: every action in the allowlist has a handler, a schema, an RBAC entry, and tests; a handler without them fails CI.
5. **Integrity manifest**: deploy generates `manifest.sha256` of all PHP files; a systemd timer verifies it every 5 minutes and alerts on any drift (new, changed, or missing file). Code directories are root-owned and read-only to the runtime user.

---

## 11. Upload security (attacker must not get a script onto the server)

Threat: web shells, polyglot files (image+PHP, PDF+JS), double extensions, path traversal in names, decompression bombs, MIME spoofing, malicious PDFs.

### Policy
| Type | Extensions | Max size |
|---|---|---|
| Labour/company documents | `pdf`, `jpg`, `jpeg`, `png`, `webp` | 10 MB |
| Payment proof, labour picture | `jpg`, `jpeg`, `png`, `webp` | 5 MB |
No SVG, HTML, HEIC, Office, archives, or anything else. Max 20 files per labour per doc type.

### Pipeline (all steps mandatory; any failure rejects, deletes the temp file, writes audit `denied`)
1. Stream chunks to `tmp/<random>.part` (dir 0700, outside the webroot). Enforce declared size and a hard byte cap while receiving.
2. Reject if client-declared name is not in the extension allowlist (case-insensitive, last extension only, and the name must not contain `\0`, `/`, `\`, `..`, or control chars). The name is only kept as an encrypted display label.
3. Detect type from content with `finfo(FILEINFO_MIME_TYPE)` **and** check magic bytes (`%PDF-`, `FF D8 FF`, `89 50 4E 47 0D 0A 1A 0A`, `RIFF....WEBP`). Detected type must match the extension and be in the allowlist. The client MIME is ignored.
4. Images: check dimensions with `getimagesize` first (reject over 8000x8000 or 40 megapixels: decompression bomb), then **decode and re-encode** with GD to a fresh file (JPEG/PNG/WebP). This strips EXIF, appended payloads, and polyglot tails. Store the re-encoded output only.
5. PDFs: must start with `%PDF-`, pass `qpdf --check` (invoked through `ProcRunner` with fixed argv, timeout 10 s), page count under 100. Reject files containing `/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFile`, `/OpenAction`, `/AA`, `/RichMedia`, `/XFA` (cheap filter; not relied on alone, since obfuscation can bypass string matching). Real defence is that PDFs only render in PDF.js with scripting disabled, inside an ArrayBuffer, never by the browser's native viewer.
6. ClamAV scan via `clamd` socket (INSTREAM). Detected: reject and move to `quarantine/`.
7. Generate `file_id` (random 128-bit), compute final path from IDs only: `storage/labour/<aa>/<labour_id>/docs/<file_id>.bin`. Verify with `realpath` that the parent is inside the storage root. Create dirs 0700, files 0600.
8. Encrypt (section 7.5), write final file, insert DB row inside one transaction; on DB failure delete the file. Delete temp.
9. Audit `file.upload ok`.

Download hardening: authorise, resolve path from DB (never from input), decrypt, stream through the WS channel. Content type comes from the DB enum, never from the file.

Server-side backstops (so even a logic bug cannot execute uploads):
- `storage/` is outside the webroot and not reachable by Nginx at all.
- PHP-FPM pool: `file_uploads = Off` (HTTP uploads do not exist in this design).
- Storage files have no extension and are ciphertext.
- Nginx `location ~ \.php$ { return 404; }` except `= /index.php`.
- Runtime user has no write access to `app/` or `public/`.

---

## 12. Frontend design

### 12.1 Structure
```
frontend/
  src/
    main.js            # boot, router (hash-based), store
    crypto/session.js  # handshake, encrypt/decrypt frames (WebCrypto only)
    net/ws.js          # reconnect with backoff, request/response by id
    pages/             # login, dashboard, labour-list, labour-detail, labour-form,
                       # payments, search, company, users, audit
    components/        # card, button, input, table, modal, toast, file-drop, doc-viewer
    styles/            # tokens.css (section 4), neumorphic.css
  build/ -> public/assets/   (hashed filenames, SRI manifest)
```

### 12.2 Frontend security rules
- No inline `<script>`, no inline event handlers, no inline `style` attributes (CSP forbids them). Dynamic widths (progress bars) via CSSOM or classes.
- **Never use `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`.** Render user data only with `textContent` / Alpine `x-text`. ESLint rule bans them; CI fails.
- Data from the server is never used in `href`/`src` unless it is a `blob:` URL created by our code.
- Keys: `CryptoKey` objects created with `extractable:false`, held only in module scope. Nothing sensitive in `localStorage`/`sessionStorage`/IndexedDB. The sensitive state is lost on tab close by design.
- On logout or idle timeout: close socket, drop keys, revoke blob URLs, clear DOM.
- Idle lock after 10 minutes of no input (re-enter password).
- Inputs mirror server validation for UX only; the server is the authority.
- Disable autocomplete on passport/EID fields; set `autocomplete="off"` and `spellcheck="false"`.
- Document viewer: images as `<img src=blob:>` (CSP `img-src 'self' blob:`), PDFs via self-hosted PDF.js worker (`worker-src 'self'`). A "Download" button creates a Blob and saves it; add a visible note that downloaded copies are unencrypted.
- Optional on-screen watermark in the viewer: username + time (discourages screenshots leaking).

### 12.3 Screens
1. **Login**: username, password, TOTP.
2. **Dashboard**: cards (total labour, payments this month in AED, company docs expiring within 60 days, labour missing passport/ID/picture), recent audit activity (admin only), one Chart.js bar chart of payments by month.
3. **Labour list**: table with count, filters by site/country (exact), pagination (25/page).
4. **Labour detail**: info card, documents grid (Passport, ID, Picture slots with upload/view), payments table, "Add payment".
5. **Labour form**: create/edit.
6. **Payments**: add form (labour picker via search, amount, date, description, optional proof), list, void (admin).
7. **Search** (global bar): mode toggle: "ID (passport/EID)", "Exact name", "Name word(s)". Shows results as cards.
8. **Company**: info card, document list with expiry badges, upload and view.
9. **Users** (admin), **Audit** (admin, read-only, filter by date/actor/action).

UX states required on every screen: loading skeleton, empty state, error state (generic message), disabled-while-submitting buttons, confirm modal for destructive actions, toast on success. Keyboard-navigable; ARIA labels; works at 360 px width and up.

---

## 13. Server hardening

### Nginx (essentials)
```nginx
server_tokens off;
client_max_body_size 16k;                     # HTTP bodies are tiny; uploads go over WS
limit_req_zone $binary_remote_addr zone=auth:10m rate=5r/m;

location = /index.php {
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root/index.php;
    fastcgi_pass unix:/run/php/mrs.sock;
}
location /auth/ { limit_req zone=auth burst=5 nodelay; try_files /index.php =404; }
location /assets/ { try_files $uri =404; access_log off; add_header Cache-Control "public, max-age=31536000, immutable"; }
location /ws { proxy_pass http://127.0.0.1:8081; proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";
    proxy_read_timeout 1h; }
location ~ \.php$ { return 404; }
location ~ /\. { return 404; }
location / { try_files /shell.html =404; }

add_header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; font-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'" always;
add_header X-Content-Type-Options nosniff always;
add_header Referrer-Policy no-referrer always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;
add_header Cross-Origin-Opener-Policy same-origin always;
add_header Cross-Origin-Resource-Policy same-origin always;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
```

### PHP (FPM pool)
```ini
expose_php=Off
display_errors=Off
log_errors=On
file_uploads=Off
allow_url_fopen=Off
allow_url_include=Off
open_basedir=/srv/mrs:/tmp
disable_functions=exec,shell_exec,system,passthru,popen,proc_open,pcntl_exec,dl,putenv,mail,show_source,highlight_file,phpinfo
zend.assertions=-1
session.use_cookies=0          ; custom sessions only
opcache.validate_timestamps=0  ; code changes only by deploy + reload
```
The Workerman CLI process uses its own ini: same restrictions, except it needs `pcntl_*` and `posix_*`; `exec` family stays disabled (ClamAV and qpdf go through a tiny audited `ProcRunner` using a separate allowed function, or a sidecar unix-socket service).

### Host
- `ufw default deny incoming` (tunnel is outbound only). SSH key-only, no root login, or no public SSH at all (use Cloudflare Access SSH).
- Runtime user `mrs` has no shell, no sudo. systemd units with `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `ReadWritePaths=/srv/mrs/storage /srv/mrs/tmp /srv/mrs/logs`.
- fail2ban on auth failures; logs rotated; log files never contain plaintext fields, passwords, tokens, or full IPs (store IP hash).
- Time sync (chrony) is required: TOTP and ticket expiry depend on it.

---

## 14. Audit and monitoring

- Log: login ok/fail, lockout, every create/update/void/delete, every file upload/view/download, user changes, permission denials, handshake failures, replay/tamper detections, rate-limit hits.
- `audit_log` rows are hash-chained: `row_hash = HMAC(K_audit, prev_hash || canonical_row)`. A nightly job verifies the chain and alerts on a break.
- Alert (email or webhook to the owner): chain break, manifest drift, more than 10 failed logins in 5 minutes, ClamAV detection, disk over 80%, backup failure.
- Never include request bodies or decrypted values in logs.

---

## 15. Backup and recovery

- Nightly: `mysqldump --single-transaction` plus `rsync` of `storage/`, encrypted with `age` (or GPG) to a key held offline, copied to a second location (external disk or cloud bucket). Keep 7 daily, 4 weekly, 6 monthly.
- Backups hold ciphertext files, but the DB dump is also encrypted again.
- `master.key` backed up separately (offline, printed or hardware key), never in the same place as the data.
- **Restore drill** to a clean machine before go-live and every quarter; document the time it takes. A backup that was never restored does not count.

---

## 16. QA plan

### 16.1 Tooling (all run in CI; a failure blocks merge)
| Area | Tool |
|---|---|
| PHP static analysis | PHPStan level max + strict rules; Psalm with `--taint-analysis` (SQLi/XSS/path/command sinks) |
| Security patterns | Semgrep (PHP, JS rulesets) plus custom rules from section 10.3 |
| Dependencies | `composer audit`, `npm audit`, lock files committed |
| Unit/integration | PHPUnit, with a real MySQL test DB |
| JS | ESLint (+ `eslint-plugin-security`, ban `innerHTML` etc.), Vitest for crypto client |
| E2E | Playwright (Chromium + WebKit + Firefox) |
| DAST | OWASP ZAP baseline against the HTTP endpoints; sqlmap against `/auth/login` |
| WS fuzzing | Custom harness: performs the real handshake, then fuzzes **plaintext messages before encryption** (an encrypted channel cannot be fuzzed from outside) |

### 16.2 Test matrix (minimum)
**Authorisation (generated from the matrix in section 9):** for every action × every role × (own/other object), assert allowed or `E_FORBIDDEN`. Unauthenticated socket: every action fails. Expired/disabled session: socket closes.

**SQL injection:** feed classic and encoded payloads (`' OR 1=1--`, `"; DROP TABLE`, `\' UNION SELECT`, time-based, stacked queries, Unicode quote look-alikes, very long strings) into every string field and every search mode. Expect validation reject or harmless storage; assert row counts unchanged and zero SQL errors in logs. Also assert via static check that no query is built by concatenation.

**XSS:** store payloads (`<script>`, `<img onerror>`, `"><svg/onload>`, `javascript:` URLs, template injections `{{ }}`, `${}`) in every text field (name, site, description, document label, company fields, username). Playwright opens every screen that renders them and asserts: no script execution, no CSP violations, text shown literally.

**RCE / command / path:** names with `../`, `..\\`, `%00`, `;`, `|`, `$()`, backticks, absolute paths, symlinks; assert nothing outside `storage/` is touched and no process is spawned other than the allowlisted binaries.

**Upload attack corpus (each must be rejected, and nothing left in `storage/`/`tmp/`):**
`shell.php`, `shell.php.jpg`, `shell.jpg.php`, `shell.pHp`, `shell.php%00.jpg`, `.htaccess`, `shell.phtml`, `shell.phar`, image with PHP in EXIF/comment (must be stripped, not rejected, verify output contains no payload), GIF89a+PHP polyglot, JPEG+ZIP polyglot, PNG with trailing data, SVG with script, HTML renamed `.pdf`, PDF with `/JavaScript` and `/Launch`, PDF with embedded file, truncated PDF, zero-byte file, oversize file, 100,000x100,000 PNG (bomb), 1,000-page PDF, EICAR test string, filename with 5,000 chars, unicode RTL-override filename (`gpj.exe`), concurrent uploads, chunk reorder/duplicate/overrun, upload then abort mid-way (temp cleanup).

**Crypto/transport:**
- Flip any single bit in a frame: connection closes, no response.
- Replay a captured frame; reorder two frames; send counter gap: connection closes.
- Reuse a ticket; use an expired ticket; use a ticket from another session: handshake fails.
- Wrong `Origin`: rejected. Tampered ServerHello signature: client aborts.
- Frames from session A injected into session B: fail (different keys and AAD).
- Wireshark/mitmproxy capture of a full session shows no plaintext field values (automated grep for known test strings).
- Rekey at the threshold works without data loss. Key-derivation test vectors match between PHP and WebCrypto.
- Field AAD binding: move a ciphertext to another row/column in the DB and assert decrypt fails.
- Key rotation: rewrap script run on test data, all rows readable, old key version removed.

**Session/auth:** brute-force lockout, TOTP replay within the same time-step rejected, session fixation (ID changes at login), logout invalidates socket, concurrent-session cap, password policy, recovery-code single use, timing equality for unknown user vs wrong password.

**Functional:** create/edit/archive labour; duplicate passport/EID rejected; each search mode (positive, negative, partial must NOT match, diacritics/case/whitespace normalisation); payment create, void, immutability, totals correct in fils (no float drift); company edit and doc expiry badge; dashboard numbers equal direct DB counts; soft-deleted records never appear in search/lists.

**Non-functional:** 20 concurrent users and 50k labour rows: search under 300 ms p95, dashboard under 500 ms; 10 MB upload completes in under 10 s on LAN; memory of the WS process stays flat over a 1-hour soak (no leak); graceful behaviour on DB restart (reconnect, no crash); disk full and ClamAV down both fail closed (uploads refused, nothing corrupted).

**Backups:** full restore on a clean VM, then run the functional smoke suite against it.

### 16.3 Review and test-only rules
- Every PR needs a reviewer other than the author; security-sensitive folders (`Crypto/`, `Ws/`, `Security/`, `Handlers/` file-related) need two.
- Bug fix PRs must include a failing-first regression test.
- Coverage target: 90% lines in `Crypto/`, `Security/`, `Validation/`; 80% overall. Coverage is a floor, not proof.
- Before go-live: independent penetration test (external person, not the developer), with retest of all findings.

---

## 17. Delivery milestones and definition of done

| # | Milestone | Done when |
|---|---|---|
| M0 | Infra | Server hardened, tunnel + Access working, CI pipeline with all static checks, empty app deploys |
| M1 | Core security | Crypto lib, handshake, frames, login+TOTP, sessions, RBAC, audit chain; crypto and transport tests green |
| M2 | Labour + files | Labour CRUD, full upload pipeline, encrypted storage, viewer; upload corpus fully rejected |
| M3 | Finance, search, company | Payments, three search modes, company module |
| M4 | UI | All screens in section 12.3, responsive, accessible, neumorphic tokens applied, dashboard |
| M5 | Hardening and QA | Full test matrix, ZAP/sqlmap/WS fuzz clean, pen test done, backup restore drill passed |

### Release gate (all must be true)
- [ ] All tests in 16.2 green; CI green on PHPStan max, Psalm taint (zero findings), Semgrep, ESLint, audits
- [ ] `check-php-files.php` passes; no PHP file under `public/` except `index.php`
- [ ] Zero open critical/high findings from the penetration test; mediums have a written decision
- [ ] CSP has no `unsafe-inline` / `unsafe-eval`; no CDN requests (verify in browser network tab)
- [ ] A packet capture of a full session contains no plaintext data
- [ ] Upload corpus: 100% rejected or sanitised; nothing executable anywhere under `storage/` or `tmp/`
- [ ] Secrets are not in git history (run gitleaks); `master.key` backup verified
- [ ] Restore drill passed; monitoring alerts tested by triggering each one
- [ ] Runbook written: key rotation, user lockout recovery, incident response, restore
- [ ] Owner signs off on the assumptions at the top of this document

---

## 18. Non-negotiables summary (pin this to the wall)

1. Prepared statements only. No string-built SQL, ever.
2. No `innerHTML`; strict CSP with no inline/eval.
3. No upload ever reaches a path the web server executes; every file is validated, sanitised, scanned, encrypted, and stored under random IDs.
4. Every handler: authorise, validate (unknown fields rejected), act, audit.
5. All data and files travel only through the encrypted WebSocket; the HTTP surface is four endpoints.
6. Secrets live outside the repo and webroot; code is read-only to the runtime user.
7. Deny by default, fail closed, log without leaking.
