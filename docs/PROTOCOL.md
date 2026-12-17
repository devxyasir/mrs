# MRS encrypted WebSocket protocol (SPEC section 8, made concrete)

This resolves the details SPEC 8 leaves open and fixes OPEN-DECISIONS #1
(the ticket must never be usable by Cloudflare, which terminates TLS).

## Ticket
`POST /auth/ws-ticket` returns `ticket = <ticket_id_hex>.<secret>` where
ticket_id is 16 random bytes (lookup only) and secret is a 256-bit token.
The server stores `ticket_hash = SHA-256(secret)`, bound to the session,
30 s, single use. The secret itself is never sent over the WebSocket.

## Handshake (binary frames, 1-byte type prefix + JSON)
1. S→C `0x01 ServerChallenge {server_pub, server_random, sig}`
   - server_pub: ephemeral ECDH P-256 raw point (65 bytes, base64)
   - server_random: 32 bytes (base64)
   - sig: ECDSA P-256 (raw r||s, base64) by the pinned server signing key
     over `"mrs-v1 challenge" || server_pub || server_random`
     (WebCrypto hashes with SHA-256). Client aborts on mismatch.
2. C→S `0x02 ClientHello {ticket_id, client_pub, client_random, proof}`
   - proof = HMAC-SHA256(key = SHA-256(secret),
     msg = server_pub || server_random || client_pub || client_random)
   - A passive observer (Cloudflare) sees ticket_id and proof but cannot
     produce a proof for a different server_random, so it cannot race or
     replay the ticket on its own connection.
   - Server checks ticket exists/unused/unexpired, verifies proof with
     hash_equals, consumes the ticket atomically, validates the session.
3. Both compute:
   - secret = ECDH P-256 (32 bytes)
   - transcript_hash = SHA-256("mrs-v1 transcript" || server_pub ||
     server_random || client_pub || client_random)
   - k_c2s = HKDF-SHA256(secret, 32, info="mrs-v1 c2s", salt=transcript_hash)
   - k_s2c = HKDF-SHA256(secret, 32, info="mrs-v1 s2c", salt=transcript_hash)
   - finished_c = HMAC(HKDF(secret,32,"mrs-v1 finished c",transcript_hash),
     transcript_hash); finished_s likewise with "mrs-v1 finished s"
4. S→C `0x03 ServerFinished {finished: base64(finished_s)}`
5. C→S first encrypted frame, type `0x10`, plaintext JSON
   `{"finished": base64(finished_c)}`. Only then are requests accepted.

## Encrypted frames (SPEC 8.4)
`[1B version=1][1B type][8B counter BE][AES-256-GCM ct || 16B tag]`
- Types: 0x10 finished, 0x11 request, 0x12 response, 0x13 ping,
  0x14 pong, 0x15 file-chunk. File chunks are raw binary plaintext
  (upload_id 16B || index uint32 BE || up to 64 KiB data) so they stay
  under the frame cap without base64 and outside the JSON string limit;
  upload begin/end and download requests are normal JSON actions, and
  download chunks use the same 0x15 layout with the file public_id.
- Nonce = 4B direction prefix (c2s 00000001, s2c 00000002) || counter.
- AAD = version | type | counter | transcript_hash | direction byte
  (transcript_hash is the session binding; the cookie session id is
  never sent). Counter starts at 1 per direction, must increase by
  exactly 1; replay/gap/tamper closes the connection with no detail.
- Max frame 256 KiB. Rekey (new ticket + handshake) after 30 min or
  2^20 frames. Idle 15 min, heartbeat ping every 30 s.

## Application messages (SPEC 8.5)
Request JSON `{id, action, params}`, response `{id, ok, data|code}`.
Gateway limits (SPEC 8.7): 20 req/s burst 40 per connection, max 3
connections per user (single gateway worker, OPEN-DECISIONS #7),
params depth ≤ 5, strings ≤ 10,000 chars, unknown action → E_NOT_FOUND,
RBAC deny → E_FORBIDDEN, re-auth actions without elevation → E_AUTH.
