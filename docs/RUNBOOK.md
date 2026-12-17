# MRS runbook (SPEC 15, 17)

## Key rotation
1. Generate new master key file `master-v2.key` (32 bytes, 0400).
2. Deploy config with both key versions (Kms accepts a version map);
   new writes use the new version.
3. Run the rewrap job (re-encrypt fields/files to the new version),
   verify audit chain, then remove the old key and restart services.
4. Signing key rotation: generate new pair, update
   `PINNED_SERVER_PUB_HEX`, rebuild frontend, deploy shell + gateway
   together (old clients must reload).

## User lockout recovery
- Locked account: wait 15 min, or admin uses Users > Reset (new
  enrolment token; user sets new password + TOTP).
- Lost TOTP: recovery code at enrolment is single-use; otherwise
  admin Reset. Never edit the DB by hand.
- Lost admin: server access + `app/tools/create-admin.php` only works
  when no admin exists; otherwise reset via DB by the owner with an
  audit note in the incident log.

## Incident response
1. Revoke sessions: disable affected users (Users screen) or stop the
   gateway (`systemctl stop mrs-gateway`) to cut all sockets.
2. Preserve evidence: audit log export, nginx/Workerman logs, monitor
   output. Do not edit audit rows (chain will show it).
3. Rotate keys if key exposure is suspected (above), force password
   resets for all users, review Cloudflare Access logs.
4. Restore from backup if data integrity is in doubt (below).

## Restore
1. Clean Ubuntu 24.04, run host-hardening, install packages.
2. Restore `master.key` from offline backup to /etc/mrs/secrets (0400).
3. Decrypt backup: `age -d -i <offline-key> mrs-*.tar.age | tar -x`
4. Import DB dump, restore `storage/` (0700/0600), run migration check,
   start services, run functional smoke (login, search, download).
5. Record restore time. Drill quarterly.
