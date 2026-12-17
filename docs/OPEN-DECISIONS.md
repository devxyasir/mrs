# Open decisions / spec gaps found on first read (2026-12-17)

These do not block Step 1. Each must be resolved in the step named, in the
safest direction, and recorded here. Nothing here expands section 1 scope.

1. **WS ticket is sent in plaintext in ClientHello (sec 8.3).** Cloudflare
   terminates TLS, so it could see and race a single-use ticket within 30s.
   Fix in Step 4: server sends a nonce first; client proves ticket
   possession with HMAC(ticket, transcript) instead of sending the ticket.
2. **No re-auth action (sec 9 vs 8.5).** Creating users, voiding payments,
   deleting files, changing company data need password+TOTP re-auth, but the
   action list has no `auth.reauth`. Fix in Step 3/4: add that one action
   returning a short-lived, session-bound elevation, or require credentials
   inside those handlers. Owner to confirm adding the action.
3. **No user enrolment flow (sec 9).** `user.create` exists, but nothing sets
   the first password, enrols TOTP, or shows recovery codes once. Fix in
   Step 3: one-time enrolment token flow; admin never knows the password.
4. **Labour list filters by site/country (sec 12.3) but both are encrypted
   with no blind index (sec 6).** Fix in Step 5: add blind indexes for
   country/site (exact filter only), or drop the filters. Adding indexes is
   the smaller change; it leaks equality only, like name tokens.
5. **Payment proof upload order (sec 6/8.6).** A proof file's owner is the
   payment, which does not exist until `payment.create`. Fix in Step 6:
   upload as a staged file owned by the uploader, attach atomically at
   payment creation, expire unattached staged files.
6. **Audit hash-chain concurrency (sec 14).** Parallel Workerman workers can
   fork the chain. Fix in Step 3: single chain-head row locked
   `SELECT ... FOR UPDATE` inside the same transaction as the audited write.
7. **Shared state across Workerman workers (sec 8.7).** Rate limits,
   connections-per-user, and upload state are per-process in memory. Fix in
   Step 4: run one gateway worker (fine for <20 users) or add a shared
   store. Default: one worker, documented limit.
8. **ProcRunner vs disable_functions (sec 10/13).** `proc_open` is banned
   except in ProcRunner, yet the ini disables the exec family. Fix in
   Step 5/8: qpdf/ClamAV via a tiny sidecar unix-socket service; the app
   process itself never spawns processes.
9. **open_basedir excludes secrets (sec 13 vs 5).** `/srv/mrs:/tmp` cannot
   read `/etc/mrs/secrets`. Fix in Step 8 config: add the secrets dir
   read-only, or move secrets under `/srv/mrs/secrets` (0700, outside
   webroot). Prefer `/etc/mrs/secrets` + explicit open_basedir entry.
10. **shell.html location (sec 5 vs 13).** Layout says public/ holds only
    index.php + assets/, but nginx serves `/shell.html`. Fix in Step 7:
    serve the shell from `public/assets/shell.html` and adjust nginx, or
    allow shell.html in public/. Either way only index.php is executable.
11. **Viewer role can view labour documents (sec 9)** including passport/ID
    scans, but cannot see payments or company docs. Confirm this is intended
    before Step 5; default until confirmed: follow the matrix as written.
12. **Passport uniqueness is global (sec 6).** Same passport number from two
    countries, or a re-issued passport after archiving, will collide.
    Fix in Step 5: keep global uniqueness for v1 search simplicity, but
    archived records must not block re-creating the same person; decide
    restore-vs-new-record behaviour with the owner.
13. **Dashboard month total (sec 12.3)** must decrypt every payment amount in
    range (amounts are encrypted). Add `INDEX (paid_on, status)` in Step 3
    migration; acceptable at this scale, documented.
14. **IP hash (sec 6/14)** must be HMAC with K_audit, not plain SHA-256
    (IPv4 space is brute-forceable). Apply in Step 3.

## v1.1 additions (2026-12-17, Yasir's update request)
15. **Installer vs SPEC 2/5.** SPEC allows no HTTP surface beyond auth
    and no secrets in app/config. Yasir asked for an automatic
    installer, so v1.1 adds `GET/POST /install` reachable only before
    installation (permanent 404 after the lock) and stores config in
    `app/config/local.php` (0600, outside webroot) with keys in
    `app/config/secrets/` (0600). Env-based VPS deploy still works and
    also disables the installer. Risk: whoever reaches /install first
    claims the system — install immediately, restrict by IP/Access.
16. **Payments editable/deletable (supersedes SPEC 6 immutability).**
    Yasir asked for view/update/delete per payment. Edit is audited;
    delete is soft (admin + re-auth), excluded from lists/totals;
    void remains the visible accounting correction. Owner to confirm
    this replaces the void-only rule.
17. **Contact numbers.** contact1 required in app validation,
    contact2 optional; both encrypted + blind-indexed for exact
    search. DB columns nullable so pre-v1.1 rows migrate; editing an
    old record requires adding contact1.

18. **Shared-hosting mode (2026-12-17, Yasir's request).** One zip
    extracted in public_html/mrs/ runs the full system on Hostinger
    shared hosting. Deviations from SPEC, recorded in config as
    mode='shared' and warned at install: HTTP API over HTTPS
    instead of the app-layer encrypted WebSocket (no Workerman on
    shared hosting); no ClamAV/qpdf (built-in PDF active-content
    guard + GD image re-encode; image uploads rejected if GD is
    missing; intl optional with folding fallback); secrets,
    storage, tmp inside the web folder, protected by .htaccess
    deny rules instead of being outside the webroot; session
    cookie is mrs_sid scoped to the subfolder (no __Host- prefix).
    Same dispatcher/RBAC/validation/audit/encryption at rest.
    VPS mode remains the SPEC-faithful, higher-security option.

19. **Password-only sign-in + warm redesign (2026-12-17, Yasir).**
    TOTP, recovery codes and enrolment tokens removed by owner
    decision: login and re-auth are username/password only, admin
    creates users and resets passwords directly, installer shows
    no secret codes. Legacy totp/recovery DB columns kept with
    inert placeholders so existing installs upgrade by file
    replacement with no migration and no lockout (existing admin
    password keeps working; legacy pending users are revived by
    an admin password reset). Security trade-off recorded in
    README: password alone now signs in; lockout/throttle/
    session/CSRF/RBAC/audit unchanged. Design replaced:
    neumorphic blue-grey removed; cream/white/forest/terracotta/
    sage/peach/plum palette, no black/blue/navy/yellow anywhere
    including charts and warm dark mode.
