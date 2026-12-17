// Deploy-time configuration. PINNED_SERVER_PUB_HEX is the raw 65-byte
// P-256 server signing public key (hex), set by the deployment build
// from the server_sign public key. Empty means login fails closed.
export const PINNED_SERVER_PUB_HEX = '';
// Relative to the install base ('' at root, '/mrs' in a subfolder);
// api.js prefixes it. Shared-hosting mode does not use WS at all:
// the login response says transport 'http' and api.js uses /api.
export const WS_PATH = '/ws';
