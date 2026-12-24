// Drives the website like a person would, in a real browser.
// Run from the repo root:  node tests/site.test.js   (screenshots go to $SHOTS if set)
const { chromium, devices } = require('playwright');
const { execFileSync, spawn } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path');

const ROOT = path.resolve(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-site-'));
const SHOTS = process.env.SHOTS;
const PORT = 9765 + Math.floor(Math.random() * 1000);
const URL = `http://127.0.0.1:${PORT}/`;
let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok   ' + name); }
  catch (e) { failed++; console.log('  FAIL ' + name + '\n       ' + String(e && e.message || e).split('\n')[0]); }
}
function assert(c, m) { if (!c) throw new Error(m); }

(async () => {
  const server = spawn('python3', ['-m', 'http.server', String(PORT), '--bind', '127.0.0.1', '--directory', path.join(ROOT, 'docs')], { stdio: 'ignore' });
  await new Promise(r => setTimeout(r, 800));
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ acceptDownloads: true, viewport: { width: 1280, height: 900 }, deviceScaleFactor: SHOTS ? 2 : 1 });
  const page = await ctx.newPage();
  const errors = [], foreign = [], cspViolations = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); if (/Content Security Policy/i.test(m.text())) cspViolations.push(m.text()); });
  page.on('request', r => { if (!r.url().startsWith(URL) && !r.url().startsWith('blob:') && !r.url().startsWith('data:')) foreign.push(r.url()); });

  await page.goto(URL);
  await page.waitForSelector('html[data-ready="1"]', { timeout: 20000 });

  await check('page loads with no errors and no CSP violations', async () => {
    assert(errors.length === 0, errors.join(' | '));
    assert(cspViolations.length === 0, cspViolations.join(' | '));
  });

  await check('hero shows real ciphertext', async () => {
    await page.waitForTimeout(2500);
    const t = await page.textContent('#scr-cipher');
    assert(/^[A-Za-z0-9+/=]{40,}$/.test(t), 'got ' + t);
  });

  await check('sample header and chunk map render', async () => {
    assert(await page.locator('#hdr-bytes .b').count() === 44, 'expected 44 header bytes');
    assert(await page.locator('#chunk-map .chunk').count() === 3, 'expected 3 chunks in the sample');
  });

  if (SHOTS) await page.screenshot({ path: path.join(SHOTS, 'hero.png') });

  const PW = 'violin harbor ember quartz tundra lotus';
  let b64;
  await check('encrypt text with a password (standard 256 MiB setting)', async () => {
    await page.fill('#enc-text', 'meet at the old oak tree at noon');
    await page.fill('#enc-pw', PW);
    await page.fill('#enc-pw2', PW);
    await page.click('#enc-go');
    await page.waitForSelector('#enc-result.ok', { timeout: 60000 });
    b64 = await page.inputValue('#enc-result textarea');
    assert(b64.length > 80, 'no output');
    assert((await page.textContent('#inside-src')).includes('you just encrypted'), 'inside view not updated');
  });

  await check('text encrypted on the page decrypts with vault.py', async () => {
    fs.writeFileSync(path.join(TMP, 'm.vault'), Buffer.from(b64, 'base64'));
    execFileSync('python3', [path.join(ROOT, 'vault.py'), 'decrypt', path.join(TMP, 'm.vault'), '-o', path.join(TMP, 'm.txt'), '--password-env', 'P'], { env: { ...process.env, P: PW } });
    assert(fs.readFileSync(path.join(TMP, 'm.txt'), 'utf8') === 'meet at the old oak tree at noon', 'mismatch');
  });

  if (SHOTS) { await page.locator('#try').screenshot({ path: path.join(SHOTS, 'encrypt.png') }); }

  await check('"Decrypt it now" round-trips in the page', async () => {
    await page.click('text=Decrypt it now');
    assert((await page.textContent('#dec-detect')).includes('locked with a password'), 'mode not detected');
    await page.fill('#dec-pw', PW);
    await page.click('#dec-go');
    await page.waitForSelector('#dec-result.ok', { timeout: 60000 });
    assert(await page.inputValue('#dec-result textarea') === 'meet at the old oak tree at noon', 'wrong text back');
  });

  await check('wrong password is refused with no output', async () => {
    await page.fill('#dec-pw', 'not it');
    await page.click('#dec-go');
    await page.waitForSelector('#dec-result.err', { timeout: 60000 });
    assert((await page.textContent('#dec-result')).includes('wrong password/key'), 'wrong message');
    assert(await page.locator('#dec-result textarea').count() === 0, 'output shown on failure');
  });

  await check('a .vault file made by vault.py decrypts on the page', async () => {
    fs.writeFileSync(path.join(TMP, 'photo.bin'), Buffer.from(Array.from({ length: 300000 }, (_, i) => i % 251)));
    execFileSync('python3', [path.join(ROOT, 'vault.py'), 'encrypt', path.join(TMP, 'photo.bin'), '--password-env', 'P', '-f'], { env: { ...process.env, P: PW } });
    await page.click('[data-seg="dec-input"] [data-val="file"]');
    await page.setInputFiles('#dec-file', path.join(TMP, 'photo.bin.vault'));
    await page.waitForFunction(() => document.querySelector('#dec-detect').textContent.includes('password'));
    await page.fill('#dec-pw', PW);
    const dl = page.waitForEvent('download');
    await page.click('#dec-go');
    const d = await dl;
    assert(d.suggestedFilename() === 'photo.bin', 'name ' + d.suggestedFilename());
    const p = path.join(TMP, 'dl.bin'); await d.saveAs(p);
    assert(fs.readFileSync(p).equals(fs.readFileSync(path.join(TMP, 'photo.bin'))), 'bytes differ');
  });

  await check('file + generated keyfile on the page decrypts with vault.py', async () => {
    await page.click('[data-seg="mode"] [data-val="enc"]');
    await page.click('[data-seg="enc-input"] [data-val="file"]');
    await page.setInputFiles('#enc-file', path.join(TMP, 'photo.bin'));
    await page.click('[data-seg="enc-key"] [data-val="keyfile"]');
    const kd = page.waitForEvent('download'); await page.click('#gen-key'); const k = await kd;
    await k.saveAs(path.join(TMP, 'vault.key'));
    const fd = page.waitForEvent('download'); await page.click('#enc-go'); const f = await fd;
    assert(f.suggestedFilename() === 'photo.bin.vault', 'name ' + f.suggestedFilename());
    await f.saveAs(path.join(TMP, 'k.vault'));
    execFileSync('python3', [path.join(ROOT, 'vault.py'), 'decrypt', path.join(TMP, 'k.vault'), '-o', path.join(TMP, 'k.out'), '-k', path.join(TMP, 'vault.key')]);
    assert(fs.readFileSync(path.join(TMP, 'k.out')).equals(fs.readFileSync(path.join(TMP, 'photo.bin'))), 'bytes differ');
  });

  await check('passphrase generator fills both boxes with 8 words, rated Strong', async () => {
    await page.click('[data-seg="enc-key"] [data-val="password"]');
    await page.click('#gen-pass');
    const a = await page.inputValue('#enc-pw'), b = await page.inputValue('#enc-pw2');
    assert(a === b && a.split(' ').length === 8, a);
    assert((await page.textContent('#enc-strength')).includes('Very strong') || (await page.textContent('#enc-strength')).includes('Strong'), 'meter');
  });

  await check('tamper lab: untouched sample decrypts', async () => {
    await page.click('#lab-reset'); await page.click('#lab-go');
    await page.waitForSelector('#lab-result.ok');
  });
  for (const [btn, expect] of [['#lab-flip', null], ['#lab-cut', 'authentication failed'], ['#lab-swap', 'wrong password/key'], ['#lab-append', 'authentication failed']]) {
    await check(`tamper lab: ${btn.slice(5)} is refused`, async () => {
      await page.click('#lab-reset'); await page.click(btn); await page.click('#lab-go');
      await page.waitForSelector('#lab-result.err');
      if (expect) assert((await page.textContent('#lab-result')).includes(expect), await page.textContent('#lab-result'));
    });
  }
  await check('tamper lab: clicking a byte twice puts it back', async () => {
    await page.click('#lab-reset');
    const cell = page.locator('#lab-grid i').nth(500);
    await cell.click(); await cell.click(); await page.click('#lab-go');
    await page.waitForSelector('#lab-result.ok');
  });
  await page.click('#lab-reset');
  await page.locator('#lab-grid i').nth(700).click();
  await page.click('#lab-go');
  await page.waitForSelector('#lab-result.err');
  if (SHOTS) { await page.locator('#tamper').screenshot({ path: path.join(SHOTS, 'tamper.png') }); await page.locator('#inside').screenshot({ path: path.join(SHOTS, 'inside.png') }); }

  await check('no request left this site (CSP blocks the network)', async () => {
    assert(foreign.length === 0, foreign.join(', '));
    const before = errors.length;
    const blocked = await page.evaluate(() => fetch('https://example.com').then(() => 'reached', () => 'blocked'));
    assert(blocked === 'blocked', 'fetch was not blocked');
    errors.splice(before); // drop the console errors caused by this deliberate, blocked request
  });

  await check('phone width: no horizontal scroll, demo usable', async () => {
    const m = await browser.newContext({ ...devices['iPhone 13'] });
    const mp = await m.newPage();
    await mp.goto(URL);
    await mp.waitForSelector('html[data-ready="1"]', { timeout: 20000 });
    const over = await mp.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert(over <= 0, `page is ${over}px wider than the screen`);
    await mp.fill('#enc-text', 'hi'); await mp.fill('#enc-pw', PW); await mp.fill('#enc-pw2', PW);
    await mp.selectOption('#enc-level', 'light');
    await mp.click('#enc-go');
    await mp.waitForSelector('#enc-result.ok', { timeout: 60000 });
    if (SHOTS) await mp.screenshot({ path: path.join(SHOTS, 'phone.png'), fullPage: false });
    await m.close();
  });

  await check('dark mode renders', async () => {
    const d = await browser.newContext({ colorScheme: 'dark', viewport: { width: 1280, height: 900 }, deviceScaleFactor: SHOTS ? 2 : 1 });
    const dp = await d.newPage();
    await dp.goto(URL);
    await dp.waitForSelector('html[data-ready="1"]');
    const bg = await dp.evaluate(() => getComputedStyle(document.body).backgroundColor);
    assert(bg === 'rgb(11, 16, 14)', bg);
    if (SHOTS) { await dp.waitForTimeout(2500); await dp.screenshot({ path: path.join(SHOTS, 'dark.png') }); }
    await d.close();
  });

  await check('no page errors during the whole run', async () => { assert(errors.length === 0, errors.join(' | ')); });

  await browser.close(); server.kill();
  fs.rmSync(TMP, { recursive: true, force: true });
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
