// MRS encrypted WebSocket client crypto (SPEC section 8, docs/PROTOCOL.md).
// WebCrypto only; private keys are non-extractable and held in module
// scope. Nothing sensitive is stored in web storage.

const VERSION = 1;
export const TYPE = {
  FINISHED: 0x10, REQUEST: 0x11, RESPONSE: 0x12,
  PING: 0x13, PONG: 0x14, FILE_CHUNK: 0x15,
};

const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}
export function unb64(text) {
  const s = atob(text);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
function concat(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}
async function hmac(keyBytes, message) {
  const key = await crypto.subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
}
async function hkdf(secret, salt, info) {
  const key = await crypto.subtle.importKey('raw', secret, 'HKDF', false,
    ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(info) },
    key, 256);
  return new Uint8Array(bits);
}

/** Derive directional keys + Finished MACs. Exported for test vectors. */
export async function deriveKeys(ecdhSecret, transcriptHash) {
  const [kC2s, kS2c, finCKey, finSKey] = await Promise.all([
    hkdf(ecdhSecret, transcriptHash, 'mrs-v1 c2s'),
    hkdf(ecdhSecret, transcriptHash, 'mrs-v1 s2c'),
    hkdf(ecdhSecret, transcriptHash, 'mrs-v1 finished c'),
    hkdf(ecdhSecret, transcriptHash, 'mrs-v1 finished s'),
  ]);
  return {
    kC2s, kS2c,
    finishedC: await hmac(finCKey, transcriptHash),
    finishedS: await hmac(finSKey, transcriptHash),
  };
}

export async function transcriptHash(serverPub, serverRandom, clientPub,
  clientRandom) {
  return sha256(concat(enc.encode('mrs-v1 transcript'),
    serverPub, serverRandom, clientPub, clientRandom));
}

function counterBytes(counter) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setUint32(4, counter, false);
  return out;
}
function aad(type, counter, transcriptHashBytes, direction) {
  return concat(new Uint8Array([VERSION, type]), counterBytes(counter),
    transcriptHashBytes, new Uint8Array([direction]));
}

/** One direction of the encrypted frame channel. Exported for tests. */
export class FrameChannel {
  constructor(sendKeyBytes, receiveKeyBytes, transcriptHashBytes, isServer) {
    this.sendKeyBytes = sendKeyBytes;
    this.receiveKeyBytes = receiveKeyBytes;
    this.transcriptHash = transcriptHashBytes;
    this.isServer = isServer;
    this.sendCounter = 0;
    this.receiveCounter = 0;
    this.sendKey = null;
    this.receiveKey = null;
  }
  async init() {
    const params = { name: 'AES-GCM', length: 256 };
    this.sendKey = await crypto.subtle.importKey(
      'raw', this.sendKeyBytes, params, false, ['encrypt']);
    this.receiveKey = await crypto.subtle.importKey(
      'raw', this.receiveKeyBytes, params, false, ['decrypt']);
    return this;
  }
  async encrypt(type, plaintext) {
    this.sendCounter += 1;
    const direction = this.isServer ? 2 : 1;
    const nonce = concat(
      new Uint8Array([0, 0, 0, direction]), counterBytes(this.sendCounter));
    const ct = new Uint8Array(await crypto.subtle.encrypt({
      name: 'AES-GCM', iv: nonce, tagLength: 128,
      additionalData: aad(type, this.sendCounter, this.transcriptHash,
        direction),
    }, this.sendKey, plaintext));
    return concat(new Uint8Array([VERSION, type]),
      counterBytes(this.sendCounter), ct);
  }
  async decrypt(frame) {
    const bytes = new Uint8Array(frame);
    if (bytes.length < 26 || bytes.length > 262144 || bytes[0] !== VERSION) {
      throw new Error('invalid frame');
    }
    const type = bytes[1];
    const counter = new DataView(
      bytes.buffer, bytes.byteOffset + 2, 8).getUint32(4, false);
    if (counter !== this.receiveCounter + 1) {
      throw new Error('frame counter error');
    }
    const direction = this.isServer ? 1 : 2;
    const nonce = concat(
      new Uint8Array([0, 0, 0, direction]), counterBytes(counter));
    const pt = await crypto.subtle.decrypt({
      name: 'AES-GCM', iv: nonce, tagLength: 128,
      additionalData: aad(type, counter, this.transcriptHash, direction),
    }, this.receiveKey, bytes.subarray(10));
    this.receiveCounter = counter;
    return { type, plaintext: new Uint8Array(pt) };
  }
}

/**
 * Full client handshake. `ticket` is "<ticket_id_hex>.<secret>" from
 * POST /auth/ws-ticket; `pinnedServerPub` is the raw 65-byte signing
 * public key baked into the bundle. Resolves with a Session once the
 * Finished exchange completes; rejects (and closes) on any mismatch.
 */
export async function connect(url, ticket, pinnedServerPub) {
  const [ticketId, secret] = ticket.split('.', 2);
  if (!ticketId || !secret) throw new Error('bad ticket');
  const ws = new WebSocket(url);
  ws.binaryType = 'arraybuffer';

  const queue = [];
  let waiter = null;
  ws.onmessage = (event) => {
    if (waiter) { const w = waiter; waiter = null; w(event.data); }
    else queue.push(event.data);
  };
  const nextMessage = () => queue.length
    ? Promise.resolve(queue.shift())
    : new Promise((resolve) => { waiter = resolve; });
  await new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = reject;
  });

  try {
    // 1. ServerChallenge
    const challenge = new Uint8Array(await nextMessage());
    if (challenge[0] !== 0x01) throw new Error('handshake failed');
    const hello = JSON.parse(dec.decode(challenge.subarray(1)));
    const serverPub = unb64(hello.server_pub);
    const serverRandom = unb64(hello.server_random);
    const sig = unb64(hello.sig);
    const pinnedKey = await crypto.subtle.importKey('raw', pinnedServerPub,
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const sigOk = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' }, pinnedKey, sig,
      concat(enc.encode('mrs-v1 challenge'), serverPub, serverRandom));
    if (!sigOk) throw new Error('server signature mismatch');

    // 2. ClientHello with ticket proof (secret never sent)
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const clientPub = new Uint8Array(
      await crypto.subtle.exportKey('raw', pair.publicKey));
    const clientRandom = crypto.getRandomValues(new Uint8Array(32));
    const transcript = concat(serverPub, serverRandom, clientPub,
      clientRandom);
    const proof = await hmac(await sha256(enc.encode(secret)), transcript);
    ws.send(concat(new Uint8Array([0x02]), enc.encode(JSON.stringify({
      ticket_id: ticketId,
      client_pub: b64(clientPub),
      client_random: b64(clientRandom),
      proof: b64(proof),
    }))));

    // 3. Derive keys, verify ServerFinished
    const serverEcdhKey = await crypto.subtle.importKey('raw', serverPub,
      { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'ECDH', public: serverEcdhKey }, pair.privateKey, 256));
    const th = await transcriptHash(serverPub, serverRandom, clientPub,
      clientRandom);
    const keys = await deriveKeys(ecdhSecret, th);
    const finishedMsg = new Uint8Array(await nextMessage());
    if (finishedMsg[0] !== 0x03) throw new Error('handshake failed');
    const serverFinished = unb64(
      JSON.parse(dec.decode(finishedMsg.subarray(1))).finished);
    if (b64(serverFinished) !== b64(keys.finishedS)) {
      throw new Error('server finished mismatch');
    }

    // 4. Client Finished as first encrypted frame
    const channel = await new FrameChannel(
      keys.kC2s, keys.kS2c, th, false).init();
    ws.send(await channel.encrypt(TYPE.FINISHED,
      enc.encode(JSON.stringify({ finished: b64(keys.finishedC) }))));

    return new Session(ws, channel, nextMessage);
  } catch (error) {
    ws.close();
    throw error;
  }
}

export class Session {
  constructor(ws, channel, nextMessage) {
    this.ws = ws;
    this.channel = channel;
    this.nextMessage = nextMessage;
    this.pending = new Map();
    this.chunkHandlers = [];
    this.pump();
  }
  async pump() {
    for (;;) {
      const raw = await this.nextMessage();
      const { type, plaintext } = await this.channel.decrypt(raw);
      if (type === TYPE.RESPONSE) {
        const msg = JSON.parse(dec.decode(plaintext));
        const resolve = this.pending.get(msg.id);
        if (resolve) { this.pending.delete(msg.id); resolve(msg); }
      } else if (type === TYPE.PING) {
        this.ws.send(await this.channel.encrypt(TYPE.PONG, plaintext));
      } else if (type === TYPE.FILE_CHUNK) {
        for (const handler of this.chunkHandlers) handler(plaintext);
      }
    }
  }
  async request(action, params = {}) {
    const id = crypto.randomUUID();
    const reply = new Promise((resolve) => this.pending.set(id, resolve));
    this.ws.send(await this.channel.encrypt(TYPE.REQUEST,
      enc.encode(JSON.stringify({ id, action, params }))));
    const msg = await reply;
    if (!msg.ok) throw new Error(msg.code || 'E_SERVER');
    return msg.data;
  }
  async sendFileChunk(uploadIdBytes, index, data) {
    const header = new Uint8Array(20);
    header.set(uploadIdBytes, 0);
    new DataView(header.buffer).setUint32(16, index, false);
    this.ws.send(await this.channel.encrypt(
      TYPE.FILE_CHUNK, concat(header, data)));
  }
  onFileChunk(handler) { this.chunkHandlers.push(handler); }
  close() { this.ws.close(); }
}
