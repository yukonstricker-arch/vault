// Cross-checks docs/vault.js (browser) against vault.py (CLI) in both directions.
// Run from the repo root:  node tests/compat.test.js
const { chromium } = require('playwright');
const { execFileSync, spawn } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-compat-'));
const PORT = 8765 + Math.floor(Math.random() * 1000);
let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok   ' + name); }
  catch (e) { failed++; console.log('  FAIL ' + name + '\n       ' + (e && e.message || e)); }
}
function assert(c, m) { if (!c) throw new Error(m); }
const py = (args, env = {}) => execFileSync('python3', [path.join(ROOT, 'vault.py'), ...args],
  { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });

(async () => {
  const server = spawn('python3', ['-m', 'http.server', String(PORT), '--bind', '127.0.0.1', '--directory', path.join(ROOT, 'docs')], { stdio: 'ignore' });
  await new Promise(r => setTimeout(r, 800));
  const browser = await chromium.launch();
  const page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${PORT}/index.html`).catch(() => page.goto(`http://127.0.0.1:${PORT}/`));
  await page.evaluate(async () => { window.V = await import('./vault.js'); });

  const bEnc = (b64data, opts) => page.evaluate(async ({ b64data, opts }) => {
    const data = Uint8Array.from(atob(b64data), c => c.charCodeAt(0));
    if (opts.secretB64) opts.secret = Uint8Array.from(atob(opts.secretB64), c => c.charCodeAt(0));
    else opts.secret = new TextEncoder().encode(opts.pw);
    const r = await V.encrypt(data, opts);
    let s = ''; for (let i = 0; i < r.bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, r.bytes.subarray(i, i + 0x8000));
    return btoa(s);
  }, { b64data, opts });
  const bDec = (b64file, secret) => page.evaluate(async ({ b64file, secret }) => {
    const bytes = Uint8Array.from(atob(b64file), c => c.charCodeAt(0));
    try {
      const r = await V.decrypt(bytes, async () => secret.key ? Uint8Array.from(atob(secret.key), c => c.charCodeAt(0)) : new TextEncoder().encode(secret.pw));
      let s = ''; for (let i = 0; i < r.bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, r.bytes.subarray(i, i + 0x8000));
      return { ok: btoa(s) };
    } catch (e) { return { err: e.message }; }
  }, { b64file, secret });

  const PW = 'purple elephant river candle';
  const LIGHT = { t: 1, m: 8 * 1024, p: 1 };

  for (const n of [0, 1, 1023, 1024, 1025, 3000]) {
    await check(`browser -> CLI, password, ${n} bytes, 1 KiB chunks`, async () => {
      const data = crypto.randomBytes(n);
      const out = Buffer.from(await bEnc(data.toString('base64'), { mode: 1, pw: PW, chunkLog2: 10, ...LIGHT }), 'base64');
      fs.writeFileSync(path.join(TMP, 'b.vault'), out);
      py(['decrypt', path.join(TMP, 'b.vault'), '-o', path.join(TMP, 'b.out'), '-f', '--password-env', 'P'], { P: PW });
      assert(fs.readFileSync(path.join(TMP, 'b.out')).equals(data), 'plaintext mismatch');
    });
  }

  for (const n of [1 << 20, (1 << 20) + 1]) {
    await check(`browser -> CLI, default Argon2id (256 MiB), ${n} bytes, 1 MiB chunks`, async () => {
      const data = crypto.randomBytes(n);
      const out = Buffer.from(await bEnc(data.toString('base64'), { mode: 1, pw: PW }), 'base64');
      fs.writeFileSync(path.join(TMP, 'c.vault'), out);
      py(['decrypt', path.join(TMP, 'c.vault'), '-o', path.join(TMP, 'c.out'), '-f', '--password-env', 'P'], { P: PW });
      assert(fs.readFileSync(path.join(TMP, 'c.out')).equals(data), 'plaintext mismatch');
    });
  }

  await check('CLI -> browser, password, default settings, 2.5 MiB', async () => {
    const data = crypto.randomBytes(2.5 * 1024 * 1024);
    fs.writeFileSync(path.join(TMP, 'd.bin'), data);
    py(['encrypt', path.join(TMP, 'd.bin'), '-o', path.join(TMP, 'd.vault'), '-f', '--password-env', 'P'], { P: PW });
    const r = await bDec(fs.readFileSync(path.join(TMP, 'd.vault')).toString('base64'), { pw: PW });
    assert(r.ok, r.err); assert(Buffer.from(r.ok, 'base64').equals(data), 'plaintext mismatch');
  });

  await check('CLI keyfile -> browser and browser keyfile -> CLI', async () => {
    py(['keygen', path.join(TMP, 'k.key'), '-f']);
    const keyHex = fs.readFileSync(path.join(TMP, 'k.key'), 'utf8').trim();
    const key = Buffer.from(keyHex, 'hex');
    const data = crypto.randomBytes(5000);
    fs.writeFileSync(path.join(TMP, 'e.bin'), data);
    py(['encrypt', path.join(TMP, 'e.bin'), '-o', path.join(TMP, 'e.vault'), '-f', '-k', path.join(TMP, 'k.key')]);
    const r = await bDec(fs.readFileSync(path.join(TMP, 'e.vault')).toString('base64'), { key: key.toString('base64') });
    assert(r.ok && Buffer.from(r.ok, 'base64').equals(data), r.err || 'mismatch');
    const out = Buffer.from(await bEnc(data.toString('base64'), { mode: 2, secretB64: key.toString('base64') }), 'base64');
    fs.writeFileSync(path.join(TMP, 'f.vault'), out);
    py(['decrypt', path.join(TMP, 'f.vault'), '-o', path.join(TMP, 'f.out'), '-f', '-k', path.join(TMP, 'k.key')]);
    assert(fs.readFileSync(path.join(TMP, 'f.out')).equals(data), 'mismatch');
  });

  await check('browser rejects a wrong password with the CLI\'s message', async () => {
    const out = await bEnc(Buffer.from('hi').toString('base64'), { mode: 1, pw: PW, ...LIGHT });
    const r = await bDec(out, { pw: 'nope' });
    assert(r.err === 'wrong password/key, or file has been tampered with', 'got: ' + JSON.stringify(r));
  });

  await check('browser rejects every single-bit flip, truncation and appended data', async () => {
    const out = Buffer.from(await bEnc(crypto.randomBytes(2500).toString('base64'), { mode: 1, pw: PW, chunkLog2: 10, ...LIGHT }), 'base64');
    for (let i = 0; i < out.length; i += 11) {
      const b = Buffer.from(out); b[i] ^= 1;
      const r = await bDec(b.toString('base64'), { pw: PW });
      assert(r.err, `flip at byte ${i} was not detected`);
    }
    for (const bad of [out.subarray(0, out.length - 16), out.subarray(0, 44 + 1040), Buffer.concat([out, Buffer.from('x')])]) {
      const r = await bDec(bad.toString('base64'), { pw: PW });
      assert(r.err, 'truncation/append not detected');
    }
  });

  await browser.close(); server.kill();
  fs.rmSync(TMP, { recursive: true, force: true });
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
