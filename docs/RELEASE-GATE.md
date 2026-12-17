# Release gate (SPEC 17) — all must be true before go-live

- [ ] All tests in 16.2 green; CI green on PHPStan max, Psalm taint
      (zero findings), Semgrep, ESLint, composer/npm audits
- [x] check-php-files.php passes; no PHP under public/ except index.php
- [ ] Zero open critical/high pen-test findings; mediums decided in writing
- [ ] CSP has no unsafe-inline/unsafe-eval; no CDN requests (network tab)
- [ ] Packet capture of a full session contains no plaintext data
- [ ] Upload corpus 100% rejected/sanitised on the real stack
      (GD + ClamAV + qpdf), nothing executable under storage/ or tmp/
- [ ] Secrets not in git history (gitleaks); master.key backup verified
- [ ] Restore drill passed; monitoring alerts tested by triggering each
- [x] Runbook written (docs/RUNBOOK.md)
- [ ] Owner signs off assumptions: one company, AED, ~50k labour,
      <20 staff, Cloudflare Tunnel + Access, EID nullable,
      viewer-can-view-labour-docs (OPEN-DECISIONS #11),
      archived passport recreation (#12)
- [ ] Installer: fresh-server install via /install (and CLI) creates
      DB + schema + admin; /install returns 404 afterwards; a failed
      install leaves no lock/config/keys (rollback verified on staging)
- [ ] v1.1: contact search, finance totals, payment edit/delete,
      document titles verified on the real MySQL stack
- [ ] Shared mode: first real Hostinger load at domain/mrs/
      (installer, login, upload/download, finance) + verify
      .htaccess denies app/storage/tmp/config over HTTP and SSL on
