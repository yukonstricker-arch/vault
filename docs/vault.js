// vault.js - the vault v1 file format in the browser.
// Byte-for-byte compatible with vault.py: files made here decrypt with the CLI and vice versa.
//   AES-256-GCM  -> WebCrypto (built into the browser)
//   HKDF-SHA256  -> WebCrypto
//   Argon2id     -> hash-wasm, run in a Web Worker so the page stays responsive

export const MAGIC = new Uint8Array([0x56, 0x4c, 0x54, 0x31]); // "VLT1"
export const HEADER_LEN = 44;
export const TAG_LEN = 16;
export const MODE_PASSWORD = 1;
export const MODE_KEYFILE = 2;
export const DEFAULTS = { t: 3, m: 256 * 1024, p: 4, chunkLog2: 20 };
const MAX_T = 64, MAX_M = 4 * 1024 * 1024, MAX_P = 64, MAX_COUNTER = 2 ** 32 - 1;
const utf8 = new TextEncoder();

export class VaultError extends Error {
  constructor(message, detail = {}) {
    super(message);
    this.name = 'VaultError';
    Object.assign(this, detail);
  }
}

// ------------------------------------------------------------------ Argon2id worker

let worker = null;
let nextId = 1;
const pending = new Map();

function getWorker() {
  if (worker) return worker;
  worker = new Worker(new URL('./kdf-worker.js', import.meta.url));
  worker.onmessage = (e) => {
    const { id, key, error } = e.data;
    const job = pending.get(id);
    if (!job) return;
    pending.delete(id);
    if (error) job.reject(new VaultError(error));
    else job.resolve(new Uint8Array(key));
  };
  worker.onerror = (e) => {
    for (const job of pending.values()) {
      job.reject(new VaultError('Argon2id stopped unexpectedly' + (e.message ? `: ${e.message}` : '') +
        '. Your device may be low on memory; try the Light setting.'));
    }
    pending.clear();
    worker.terminate();
    worker = null;
  };
  return worker;
}

export function argon2id(password, salt, t, m, p) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    getWorker().postMessage({ id, password, salt, t, m, p });
  });
}

// ------------------------------------------------------------------ keys

export async function deriveKey(mode, secret, salt, t, m, p) {
  if (mode === MODE_PASSWORD) {
    const raw = await argon2id(secret, salt, t, m, p);
    try {
      return await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    } finally {
      raw.fill(0);
    }
  }
  if (mode === MODE_KEYFILE) {
    const base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info: utf8.encode('vault v1 file key') },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  throw new VaultError('unknown key mode');
}

// Same rules as vault.py's load_keyfile: hex text (whitespace ignored) or 32 raw bytes.
export function parseKeyfile(bytes) {
  let key = bytes;
  if (bytes.every((b) => b < 128)) {
    const text = String.fromCharCode(...bytes).replace(/\s+/g, '');
    if (/^([0-9a-fA-F]{2})*$/.test(text)) {
      key = new Uint8Array(text.length / 2);
      for (let i = 0; i < key.length; i++) key[i] = parseInt(text.substr(i * 2, 2), 16);
    }
  }
  if (key.length !== 32) throw new VaultError('keyfile must contain exactly 32 bytes (raw or hex)');
  return key;
}

export function newKeyfileText() {
  const k = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(k, (b) => b.toString(16).padStart(2, '0')).join('') + '\n';
}

// ------------------------------------------------------------------ header

function checkArgonParams(t, m, p) {
  if (!(t >= 1 && t <= MAX_T && m >= 8 * p && m <= MAX_M && p >= 1 && p <= MAX_P)) {
    throw new VaultError('Argon2 parameters out of safe range (corrupted or hostile file)');
  }
}

export function buildHeader(mode, t, m, p, chunkLog2, salt, prefix) {
  const h = new Uint8Array(HEADER_LEN);
  const dv = new DataView(h.buffer);
  h.set(MAGIC, 0);
  h[4] = mode;
  dv.setUint32(5, t);
  dv.setUint32(9, m);
  h[13] = p;
  h[14] = chunkLog2;
  h.set(salt, 15);
  h.set(prefix, 31);
  return h; // bytes 38..43 stay zero (reserved)
}

export function parseHeader(bytes) {
  if (bytes.length < HEADER_LEN) throw new VaultError('not a vault file (too short)');
  const h = bytes.slice(0, HEADER_LEN);
  const dv = new DataView(h.buffer);
  for (let i = 0; i < 4; i++) {
    if (h[i] !== MAGIC[i]) throw new VaultError('not a vault file (bad magic)');
  }
  const mode = h[4], t = dv.getUint32(5), m = dv.getUint32(9), p = h[13], chunkLog2 = h[14];
  if (h.subarray(38, 44).some((b) => b !== 0) || chunkLog2 < 10 || chunkLog2 > 26) {
    throw new VaultError('unsupported or corrupted header');
  }
  if (mode === MODE_PASSWORD) checkArgonParams(t, m, p);
  else if (mode !== MODE_KEYFILE) throw new VaultError('unknown key mode');
  return { header: h, mode, t, m, p, chunkLog2, salt: h.slice(15, 31), prefix: h.slice(31, 38) };
}

export function nonce(prefix, counter, last) {
  if (counter > MAX_COUNTER) throw new VaultError('file too large for this chunk size');
  const n = new Uint8Array(12);
  n.set(prefix, 0);
  new DataView(n.buffer).setUint32(7, counter);
  n[11] = last ? 1 : 0;
  return n;
}

// ------------------------------------------------------------------ encrypt / decrypt

const tick = () => new Promise((r) => setTimeout(r, 0));

export async function encrypt(data, opts, onProgress = () => {}) {
  const mode = opts.mode;
  let t = 0, m = 0, p = 0;
  if (mode === MODE_PASSWORD) {
    t = opts.t ?? DEFAULTS.t; m = opts.m ?? DEFAULTS.m; p = opts.p ?? DEFAULTS.p;
    checkArgonParams(t, m, p); // never write a file the CLI would refuse
  } else if (mode !== MODE_KEYFILE) {
    throw new VaultError('unknown key mode');
  }
  const chunkLog2 = opts.chunkLog2 ?? DEFAULTS.chunkLog2;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prefix = crypto.getRandomValues(new Uint8Array(7));
  const header = buildHeader(mode, t, m, p, chunkLog2, salt, prefix);

  onProgress({ stage: 'kdf', mode, t, m, p });
  const key = await deriveKey(mode, opts.secret, salt, t, m, p);

  const chunk = 1 << chunkLog2;
  const n = data.length === 0 ? 1 : Math.ceil(data.length / chunk);
  if (n - 1 > MAX_COUNTER) throw new VaultError('file too large for this chunk size');
  const out = new Uint8Array(HEADER_LEN + data.length + n * TAG_LEN);
  out.set(header, 0);
  let off = HEADER_LEN;
  const chunks = [];
  for (let i = 0; i < n; i++) {
    const last = i === n - 1;
    const pt = data.subarray(i * chunk, Math.min((i + 1) * chunk, data.length));
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce(prefix, i, last), additionalData: header, tagLength: 128 }, key, pt));
    out.set(ct, off);
    chunks.push({ index: i, offset: off, length: ct.length, last });
    off += ct.length;
    onProgress({ stage: 'chunks', done: i + 1, total: n });
    if (i % 8 === 7) await tick();
  }
  return { bytes: out, info: { mode, t, m, p, chunkLog2, salt, prefix, header, chunks } };
}

export async function decrypt(bytes, getSecret, onProgress = () => {}) {
  const info = parseHeader(bytes);
  const secret = await getSecret(info.mode);
  onProgress({ stage: 'kdf', mode: info.mode, t: info.t, m: info.m, p: info.p });
  const key = await deriveKey(info.mode, secret, info.salt, info.t, info.m, info.p);

  const block = (1 << info.chunkLog2) + TAG_LEN;
  const body = bytes.subarray(HEADER_LEN);
  const n = Math.max(1, Math.ceil(body.length / block));
  const parts = [];
  const chunks = [];
  let total = 0;
  for (let i = 0; i < n; i++) {
    const piece = body.subarray(i * block, Math.min((i + 1) * block, body.length));
    if (piece.length < TAG_LEN) throw new VaultError('file is truncated', { chunk: i });
    const last = i === n - 1;
    let pt;
    try {
      pt = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonce(info.prefix, i, last), additionalData: info.header, tagLength: 128 },
        key, piece));
    } catch {
      if (i === 0) throw new VaultError('wrong password/key, or file has been tampered with', { chunk: 0 });
      throw new VaultError(`authentication failed at chunk ${i}: file is corrupted, truncated, or tampered with`,
        { chunk: i });
    }
    parts.push(pt);
    chunks.push({ index: i, offset: HEADER_LEN + i * block, length: piece.length, last });
    total += pt.length;
    onProgress({ stage: 'chunks', done: i + 1, total: n });
    if (i % 8 === 7) await tick();
  }
  const plain = new Uint8Array(total);
  let off = 0;
  for (const part of parts) { plain.set(part, off); off += part.length; }
  return { bytes: plain, info: { ...info, chunks } };
}
