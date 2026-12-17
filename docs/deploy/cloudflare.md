# Cloudflare Tunnel + Access (SPEC 2, 13)

1. Create a tunnel: `cloudflared tunnel create mrs`, route the hostname
   to `http://127.0.0.1:8080` (nginx). No inbound ports on the host.
2. Cloudflare Access application for the hostname: email OTP policy,
   only named staff emails. This is the outer door; MRS login + TOTP
   is still required inside.
3. Set `MRS_ORIGIN=https://<hostname>` in `/etc/mrs/mrs.env` (exact
   Origin allowlist for the WebSocket handshake).
4. TLS is terminated by Cloudflare; the app-layer encrypted WebSocket
   means Cloudflare still cannot read business data or replay tickets.
5. Optional: Cloudflare Access SSH instead of public SSH.
