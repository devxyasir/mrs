// Cross-language test vectors: values in vector.json were produced by
// the PHP implementation (FrameCipher::deriveKeys + encrypt). The JS
// client must derive identical keys and decrypt the PHP frame.
// Run: node frontend/tests/crypto.test.mjs
import { readFileSync } from 'node:fs';
import { deriveKeys, FrameChannel, TYPE } from '../src/crypto/session.js';

const v = JSON.parse(readFileSync(new URL('./vector.json', import.meta.url)));
const hex = (s) => Uint8Array.from(s.match(/../g).map((h) => parseInt(h, 16)));
const toHex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

let failures = 0;
const check = (name, ok) => {
  if (!ok) { failures++; console.error('FAIL:', name); }
};

const keys = await deriveKeys(hex(v.secret), hex(v.transcript_hash));
check('k_c2s matches PHP', toHex(keys.kC2s) === v.k_c2s);
check('k_s2c matches PHP', toHex(keys.kS2c) === v.k_s2c);
check('finished_c matches PHP', toHex(keys.finishedC) === v.finished_c);
check('finished_s matches PHP', toHex(keys.finishedS) === v.finished_s);

// Server-side channel decrypts the PHP client frame, byte for byte.
const server = await new FrameChannel(
  keys.kS2c, keys.kC2s, hex(v.transcript_hash), true).init();
const { type, plaintext } = await server.decrypt(hex(v.frame_c2s_1));
check('frame type', type === TYPE.REQUEST);
check('frame plaintext', new TextDecoder().decode(plaintext)
  === '{"id":"1","action":"auth.whoami","params":{}}');

// JS client encrypts counter 1 identically to PHP (deterministic nonce).
const client = await new FrameChannel(
  keys.kC2s, keys.kS2c, hex(v.transcript_hash), false).init();
const frame = await client.encrypt(TYPE.REQUEST,
  new TextEncoder().encode('{"id":"1","action":"auth.whoami","params":{}}'));
check('JS frame identical to PHP frame', toHex(frame) === v.frame_c2s_1);

// Replay rejected.
let replayRejected = false;
try { await server.decrypt(hex(v.frame_c2s_1)); } catch { replayRejected = true; }
check('replay rejected', replayRejected);

console.log(`js crypto tests: ${failures === 0 ? 'all pass' : failures + ' failures'}`);
process.exit(failures === 0 ? 0 : 1);
