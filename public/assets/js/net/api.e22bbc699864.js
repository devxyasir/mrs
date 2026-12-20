// HTTP auth + transport helpers (SPEC 2, 8, 11, 12.2).
// Two transports, chosen by the login response:
//  - 'ws'   VPS: app-layer encrypted WebSocket (pinned server key).
//  - 'http' shared hosting: POST <base>/api, session cookie + CSRF,
//           same actions/error codes, file chunks base64 in JSON.
// Base path is derived from the page URL, so the same build works
// at domain root and in any subfolder (e.g. /mrs/).
import { connect } from '../crypto/session.b4c90d711131.js';
import { PINNED_SERVER_PUB_HEX, WS_PATH } from '../config.885f4fc7ac28.js';

let csrfToken = null;
let session = null;
let currentUser = null;
let transport = 'ws';

// '/mrs/' -> '/mrs', '/' -> '', '/mrs/index.php' -> '/mrs'
export const BASE_PATH = location.pathname.replace(/\/[^/]*$/, '');

export function user() { return currentUser; }
export function ws() { return session; }

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return out;
}

function bytesToB64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return btoa(binary);
}

function b64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function postJson(path, body, withCsrf = false) {
  const headers = { 'Content-Type': 'application/json' };
  if (withCsrf && csrfToken) headers['X-CSRF-Token'] = csrfToken;
  const response = await fetch(BASE_PATH + path, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
    credentials: 'same-origin',
  });
  const data = await response.json().catch(() => ({ ok: false }));
  if (!response.ok || !data.ok) {
    throw new Error(data.code || 'E_SERVER');
  }
  return data;
}

async function httpRequest(action, params = {}) {
  const data = await postJson('/api', { action, params }, true);
  return data.data;
}

let loginInFlight = null;
export function login(username, password) {
  if (loginInFlight) return loginInFlight;
  loginInFlight = doLogin(username, password)
    .finally(() => { loginInFlight = null; });
  return loginInFlight;
}
async function doLogin(username, password) {
  const data = await postJson('/auth/login', { username, password });
  csrfToken = data.csrf_token;
  transport = data.transport === 'http' ? 'http' : 'ws';
  if (transport === 'ws') {
    if (!PINNED_SERVER_PUB_HEX) {
      throw new Error('Server key not configured. Contact the administrator.');
    }
    await openSocket();
  }
  currentUser = await request('auth.whoami');
  return currentUser;
}

async function openSocket() {
  const ticket = await postJson('/auth/ws-ticket', {}, true);
  const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
  session = await connect(
    scheme + '//' + location.host + BASE_PATH + WS_PATH,
    ticket.ticket,
    hexToBytes(PINNED_SERVER_PUB_HEX),
  );
}

export async function reconnect() {
  if (transport === 'http') {
    currentUser = await httpRequest('auth.whoami');
    return currentUser;
  }
  if (session) session.close();
  await openSocket();
  currentUser = await session.request('auth.whoami');
  return currentUser;
}

export async function logout() {
  try { await postJson('/auth/logout', {}, true); } catch { /* already out */ }
  if (session) session.close();
  session = null;
  csrfToken = null;
  currentUser = null;
}

// Read-only actions are de-duplicated while in flight: repeat
// clicks / double renders share one API call instead of flooding
// the server. Mutations are never merged (a second payment may be
// intentional); buttons guard those at the UI layer.
const READ_ACTIONS = new Set([
  'auth.whoami', 'dashboard.stats', 'labour.list', 'labour.get',
  'labour.search', 'payment.list', 'payment.get', 'payment.finance',
  'company.list', 'company.get', 'file.list', 'user.list',
  'audit.list', 'report.generate', 'settings.export.status',
]);
const inFlightReads = new Map();
export function request(action, params = {}) {
  const send = () => {
    if (transport === 'http') {
      if (!csrfToken) throw new Error('E_AUTH');
      return httpRequest(action, params);
    }
    if (!session) throw new Error('E_AUTH');
    return session.request(action, params);
  };
  if (!READ_ACTIONS.has(action)) return send();
  const key = action + '|' + JSON.stringify(params);
  const existing = inFlightReads.get(key);
  if (existing) return existing;
  const promise = Promise.resolve().then(send);
  inFlightReads.set(key, promise);
  const done = () => {
    if (inFlightReads.get(key) === promise) {
      inFlightReads.delete(key);
    }
  };
  promise.then(done, done);
  return promise;
}

/** Chunked upload (SPEC 11.1): WS binary frames or HTTP base64.
 * onProgress(fraction) is called after each chunk, 0..1. */
const UPLOAD_POLICY = {
  passport: [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 26214400],
  id: [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 26214400],
  picture: [['jpg', 'jpeg', 'png', 'webp'], 10485760],
  payment_proof: [['jpg', 'jpeg', 'png', 'webp'], 10485760],
  ejari: [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 26214400],
  trade_licence: [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 26214400],
  other: [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 26214400],
};

export async function uploadFile(ownerType, ownerId, docType, file,
  title, expiresOn = null, onProgress = null, replaceFileId = null) {
  // Client-side pre-checks mirror the server policy so the user
  // gets a specific reason immediately, not after uploading.
  const policy = UPLOAD_POLICY[docType];
  if (policy) {
    const ext = (file.name.split('.').pop() || '').toLowerCase();
    if (!policy[0].includes(ext)) throw new Error('E_UPLOAD_TYPE');
    if (!file.size) throw new Error('E_UPLOAD_INCOMPLETE');
    if (file.size > policy[1]) throw new Error('E_UPLOAD_TOO_LARGE');
  }
  const begin = await request('file.upload.begin', {
    owner_type: ownerType,
    owner_id: ownerId,
    doc_type: docType,
    size: file.size,
    declared_name: file.name,
    expires_on: expiresOn,
    title,
    replace_file_id: replaceFileId,
  });
  // Any failure after begin must abandon the server-side upload
  // state; otherwise it blocks the next upload from this session.
  const abort = async () => {
    try {
      await request('file.upload.abort',
        { upload_id: begin.upload_id });
    } catch { /* server also supersedes stale state on begin */ }
  };
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const totalChunks = Math.max(1, Math.ceil(bytes.length / 65536));
    let index = 0;
    for (let offset = 0; offset < bytes.length; offset += 65536) {
      const chunk = bytes.subarray(offset, offset + 65536);
      if (transport === 'http') {
        // Retry transient failures (rate limit, server hiccup,
        // dropped connection) with backoff. Chunk upload is
        // idempotent server-side, so retrying a chunk whose
        // response was lost is safe.
        for (let attempt = 0; ; attempt++) {
          try {
            await httpRequest('file.upload.chunk', {
              upload_id: begin.upload_id,
              index,
              data_b64: bytesToB64(chunk),
            });
            break;
          } catch (error) {
            const transient = error.message === 'E_RATE'
              || error.message === 'E_SERVER'
              || error instanceof TypeError;
            if (!transient || attempt >= 8) throw error;
            await new Promise((resolve) =>
              setTimeout(resolve, 300 * (attempt + 1)));
          }
        }
      } else {
        await session.sendFileChunk(
          hexToBytes(begin.upload_id), index, chunk);
      }
      index += 1;
      if (onProgress) onProgress(index / totalChunks);
    }
    if (onProgress && index === 0) onProgress(1);
    return await request('file.upload.end',
      { upload_id: begin.upload_id });
  } catch (error) {
    await abort();
    throw error;
  }
}

/** Download: WS encrypted chunks, or HTTP metadata + base64 chunks. */
export async function downloadFile(fileId) {
  if (transport === 'http') {
    const metadata = await httpRequest('file.download', { id: fileId });
    const parts = [];
    for (let index = 0; index < metadata.chunks; index++) {
      const chunk = await httpRequest('file.download.chunk', {
        download_id: metadata.download_id,
        index,
      });
      parts.push(b64ToBytes(chunk.data_b64));
    }
    return { metadata, blob: new Blob(parts, { type: metadata.mime }) };
  }
  return new Promise((resolve, reject) => {
    const chunks = new Map();
    let expected = null;
    let metadata = null;
    const timer = setTimeout(
      () => reject(new Error('download timed out')), 120000);
    const handler = (payload) => {
      const idHex = [...payload.subarray(0, 16)]
        .map((b) => b.toString(16).padStart(2, '0')).join('');
      if (idHex !== fileId) return;
      const index = new DataView(
        payload.buffer, payload.byteOffset + 16, 4).getUint32(0, false);
      chunks.set(index, payload.subarray(20));
      if (expected !== null && chunks.size >= expected) {
        clearTimeout(timer);
        const parts = [];
        for (let i = 0; i < expected; i++) parts.push(chunks.get(i));
        resolve({ metadata, blob: new Blob(parts, { type: metadata.mime }) });
      }
    };
    session.onFileChunk(handler);
    request('file.download', { id: fileId }).then((meta) => {
      metadata = meta;
      expected = meta.chunks;
      if (chunks.size >= expected) {
        clearTimeout(timer);
        const parts = [];
        for (let i = 0; i < expected; i++) parts.push(chunks.get(i));
        resolve({ metadata, blob: new Blob(parts, { type: meta.mime }) });
      }
    }).catch((error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}
