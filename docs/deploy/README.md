# Deploy templates (SPEC sections 2, 13; applied in Step 8)

These are templates only. No live server exists yet, so nothing here has
been applied. Final versions are written and reviewed in Step 8 (M5):

- `nginx.conf` — from SPEC 13, with the shell.html path decision
  (OPEN-DECISIONS #10) and `open_basedir` secrets fix (#9) applied.
- `php-fpm-pool.conf` / `php-cli.ini` — from SPEC 13; the gateway process
  keeps `pcntl_*`/`posix_*`, exec family stays disabled, qpdf/ClamAV go
  through a sidecar socket service (OPEN-DECISIONS #8).
- `mrs-gateway.service`, `mrs-manifest-check.timer`,
  `mrs-audit-verify.timer`, `mrs-backup.timer` — systemd units with
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `ReadWritePaths=/srv/mrs/storage /srv/mrs/tmp /srv/mrs/logs`.
- Cloudflare Tunnel + Access (email OTP) in front; no inbound ports;
  `ufw default deny incoming`; chrony time sync (TOTP/ticket expiry).
