import * as V from './vault.js';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const utf8 = new TextEncoder();
const MAX_FILE = 256 * 1024 * 1024;
const LEVELS = { standard: 256 * 1024, light: 64 * 1024 };

// ------------------------------------------------------------------ small helpers

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
function toB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function fromB64(str) {
  const s = str.replace(/\s+/g, '');
  if (!s || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) {
    throw new V.VaultError("That doesn't look like vault text. Paste the whole block from the Encrypt tab.");
  }
  let bin;
  try { bin = atob(s); } catch { throw new V.VaultError("That text isn't complete. Make sure you copied all of it."); }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function fmtBytes(n) {
  if (n < 1024) return `${n} byte${n === 1 ? '' : 's'}`;
  const u = ['KiB', 'MiB', 'GiB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n < 10 ? n.toFixed(1).replace(/\.0$/, '') : Math.round(n)} ${u[i]}`;
}
const fmtMs = (ms) => (ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`);
function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) e.append(k);
  return e;
}
function download(bytes, name) {
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
  const a = el('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
let toastTimer;
function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 1800);
}
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied'); }
  catch { toast('Copy failed. Select the text and copy it yourself.'); }
}
function randInt(n) { // uniform integer in [0, n) without modulo bias
  const lim = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  do crypto.getRandomValues(buf); while (buf[0] >= lim);
  return buf[0] % n;
}

// ------------------------------------------------------------------ segmented controls

const segValue = (name) => $(`[data-seg="${name}"] [aria-pressed="true"]`).dataset.val;
function setSeg(name, val) {
  for (const b of $$(`[data-seg="${name}"] button`)) b.setAttribute('aria-pressed', String(b.dataset.val === val));
  for (const p of $$(`[data-pane^="${name}:"]`)) p.hidden = p.dataset.pane !== `${name}:${val}`;
}
for (const seg of $$('[data-seg]')) {
  seg.addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (b) setSeg(seg.dataset.seg, b.dataset.val);
  });
}
for (const b of $$('[data-eye]')) {
  b.addEventListener('click', () => {
    const inp = $('#' + b.dataset.eye);
    const show = inp.type === 'password';
    inp.type = show ? 'text' : 'password';
    if (b.dataset.eye === 'enc-pw') $('#enc-pw2').type = inp.type;
    b.textContent = show ? 'Hide' : 'Show';
    b.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  });
}
for (const b of $$('[data-copy]')) b.addEventListener('click', () => copyText(b.dataset.copy));

function setupDrop(zone, input, onFile) {
  input.addEventListener('change', () => input.files[0] && onFile(input.files[0]));
  zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('over');
    const f = e.dataTransfer.files[0];
    if (f) onFile(f);
  });
}

// ------------------------------------------------------------------ results & progress

function showResult(box, kind, title, ...body) {
  box.className = 'result ' + kind;
  box.replaceChildren(el('p', { class: 'title', text: title }), ...body);
}
function progressUI(box, verb) {
  const title = el('p', { class: 'title' }, el('span', { class: 'spinner' }), el('span', { text: 'Working…' }));
  const detail = el('p', { class: 'stats', text: '' });
  const bar = el('div', { class: 'bar indet' }, el('span'));
  box.className = 'result';
  box.replaceChildren(title, detail, bar);
  const start = performance.now();
  let stage = null;
  const timer = setInterval(() => {
    if (stage === 'kdf') detail.textContent = `${fmtMs(performance.now() - start)} so far`;
  }, 100);
  return {
    update(p) {
      stage = p.stage;
      if (p.stage === 'kdf') {
        title.lastChild.textContent = p.mode === V.MODE_PASSWORD
          ? `Stretching the password with Argon2id (${fmtBytes(p.m * 1024)}, ${p.t} passes)…`
          : 'Deriving the file key from the keyfile…';
      } else if (p.stage === 'chunks') {
        title.lastChild.textContent = `${verb} chunk ${p.done} of ${p.total}…`;
        bar.classList.remove('indet');
        bar.firstChild.style.width = `${(100 * p.done) / p.total}%`;
        detail.textContent = '';
      }
    },
    done() { clearInterval(timer); return performance.now() - start; },
  };
}
function busy(btn, on, label) {
  btn.disabled = on;
  if (on) { btn.dataset.label = btn.textContent; btn.textContent = label; }
  else if (btn.dataset.label) btn.textContent = btn.dataset.label;
}

// ------------------------------------------------------------------ password strength

const WORDS = ('acid acorn actor agent alarm album alien alley amber angle ankle apple apron arena armor arrow ' +
  'atlas attic audio award bacon badge bagel baker bamboo banjo barn basil beach beard bench berry bison blade ' +
  'blank blaze bloom board boat bonus boost booth brain brave bread brick bride brook brush bucket buddy bugle ' +
  'cabin cable cactus camel candle canoe canyon cargo carpet castle cedar chalk charm cherry chess chief chili ' +
  'cider cinema circus civic cliff clock cloud clover coach cobra cocoa comet coral couch cove crane crater ' +
  'crayon creek crown crumb crystal cube cupid curve daisy dance delta denim depot desert diary disco dolphin ' +
  'donut dragon drift drum eagle earth easel echo eclipse elbow ember empire engine epic falcon fable fancy ' +
  'feast fern ferry fiber field flame flute focus forest fossil frost fudge galaxy garden garlic gecko genie ' +
  'ghost giant ginger glacier glove gnome goose grape gravel guitar habit hammer harbor hazel helmet hero hippo ' +
  'honey hornet hotel husky igloo index ink island ivory jacket jaguar jelly jewel jigsaw joker jolly juice ' +
  'jungle kayak kernel kettle kiwi koala ladder lagoon lantern laser lemon lilac lizard llama lobster locket ' +
  'lotus lunar magnet mango maple marble meadow melon mentor meteor mimic mint mirror mocha model monkey mosaic ' +
  'motor muffin museum nectar needle noble noodle nova oasis ocean olive omega onion opera orbit orchid otter ' +
  'oyster paddle panda papaya parade parrot pasta peach pebble pepper piano pickle pilot pixel planet plaza ' +
  'pocket polar pony poppy prism puzzle quartz quill rabbit radar raven recipe reef relic rhino ribbon rocket ' +
  'rodeo royal ruby saddle safari salad salmon satin scarf scout shadow shark shell sierra silver siren sketch ' +
  'sled smoke snack sonic spark spice spider sprout squid stable stamp storm sugar summit sunset swan tango ' +
  'temple thunder tiger timber toast tomato topaz torch tower tulip tundra turtle tuxedo umbra unicorn urban ' +
  'valley velvet venus violin visor vortex waffle walnut walrus wander whale whisk willow window wizard yacht ' +
  'yogurt zebra zenith zigzag zipper').split(' ');
const WORDS_SET = new Set(WORDS);
const PASS_WORDS = 8;
let generated = null;

function estimateBits(pw) {
  if (!pw) return 0;
  const parts = pw.trim().split(/[\s-]+/);
  if (parts.length >= 2 && parts.every((w) => WORDS_SET.has(w))) return parts.length * Math.log2(WORDS.length);
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  let bits = pw.length * Math.log2(pool || 1);
  if (/^(.)\1+$/.test(pw)) bits = Math.log2(pool || 1) + Math.log2(pw.length);
  return bits;
}
function updateMeter() {
  const pw = $('#enc-pw').value;
  const bits = estimateBits(pw);
  const meter = $('#enc-meter'), msg = $('#enc-strength');
  const pct = Math.min(100, (bits / 90) * 100);
  meter.style.width = pct + '%';
  let color = 'var(--danger)', text;
  if (!pw) text = 'A passphrase of 5 or more random words is best.';
  else if (bits < 40) text = 'Weak: this could be guessed.';
  else if (bits < 60) { color = 'var(--c-t)'; text = 'Fair: OK for low-stakes data.'; }
  else if (bits < 80) { color = 'var(--accent)'; text = 'Strong.'; }
  else { color = 'var(--accent)'; text = 'Very strong.'; }
  if (pw && pw.length < 12) text += ' Under 12 characters; a longer passphrase is much safer.';
  if (pw) text += ` (about ${Math.round(bits)} bits, rough estimate)`;
  meter.style.background = color;
  msg.textContent = text;
}
$('#enc-pw').addEventListener('input', updateMeter);
$('#gen-pass').addEventListener('click', () => {
  const words = Array.from({ length: PASS_WORDS }, () => WORDS[randInt(WORDS.length)]);
  generated = words.join(' ');
  for (const id of ['enc-pw', 'enc-pw2']) { $('#' + id).value = generated; $('#' + id).type = 'text'; }
  const eye = $('[data-eye="enc-pw"]');
  eye.textContent = 'Hide';
  eye.setAttribute('aria-label', 'Hide password');
  updateMeter();
  toast('Passphrase made. Write it down somewhere safe.');
});

// ------------------------------------------------------------------ encrypt

const state = { encFile: null, decFile: null, encKey: null, decKey: null };

setupDrop($('#enc-drop'), $('#enc-file'), (f) => {
  state.encFile = f;
  $('#enc-file-name').textContent = f.size > MAX_FILE
    ? `${f.name} is ${fmtBytes(f.size)}, over the 256 MB limit. Use the command line for this one.`
    : `${f.name} · ${fmtBytes(f.size)}`;
});
async function readKeyfile(file, nameEl, slot) {
  try {
    if (file.size > 4096) throw new V.VaultError('That file is too big to be a keyfile.');
    state[slot] = V.parseKeyfile(new Uint8Array(await file.arrayBuffer()));
    nameEl.textContent = `Using ${file.name}`;
    nameEl.style.color = '';
  } catch (e) {
    state[slot] = null;
    nameEl.textContent = e.message;
    nameEl.style.color = 'var(--danger)';
  }
}
$('#enc-keyfile').addEventListener('change', (e) => e.target.files[0] && readKeyfile(e.target.files[0], $('#enc-keyfile-name'), 'encKey'));
$('#dec-keyfile').addEventListener('change', (e) => e.target.files[0] && readKeyfile(e.target.files[0], $('#dec-keyfile-name'), 'decKey'));
$('#gen-key').addEventListener('click', () => {
  const text = V.newKeyfileText();
  state.encKey = V.parseKeyfile(utf8.encode(text));
  download(utf8.encode(text), 'vault.key');
  $('#enc-keyfile-name').textContent = 'Using the new vault.key you just downloaded. Keep it safe and backed up.';
  $('#enc-keyfile-name').style.color = '';
});

$('#enc-go').addEventListener('click', async () => {
  const btn = $('#enc-go'), box = $('#enc-result');
  let data, name;
  const isText = segValue('enc-input') === 'text';
  if (isText) {
    const t = $('#enc-text').value;
    if (!t) return showResult(box, 'err', 'Nothing to encrypt', el('p', { text: 'Type some text first.' }));
    data = utf8.encode(t);
    name = 'message.txt';
  } else {
    if (!state.encFile) return showResult(box, 'err', 'No file chosen', el('p', { text: 'Choose or drop a file first.' }));
    if (state.encFile.size > MAX_FILE) return showResult(box, 'err', 'File too big', el('p', { text: 'This page handles files up to 256 MB. Use vault.py for bigger ones.' }));
    name = state.encFile.name;
  }
  let opts;
  if (segValue('enc-key') === 'password') {
    const pw = $('#enc-pw').value;
    if (!pw) return showResult(box, 'err', 'No password', el('p', { text: 'Enter a password or make a passphrase.' }));
    if (pw !== $('#enc-pw2').value) return showResult(box, 'err', "Passwords don't match", el('p', { text: 'Type the same password in both boxes.' }));
    opts = { mode: V.MODE_PASSWORD, secret: utf8.encode(pw), t: 3, m: LEVELS[$('#enc-level').value], p: 4 };
  } else {
    if (!state.encKey) return showResult(box, 'err', 'No keyfile', el('p', { text: 'Choose a keyfile or generate one.' }));
    opts = { mode: V.MODE_KEYFILE, secret: state.encKey };
  }

  busy(btn, true, 'Encrypting…');
  const prog = progressUI(box, 'Sealing');
  try {
    if (!isText) data = new Uint8Array(await state.encFile.arrayBuffer());
    const r = await V.encrypt(data, opts, prog.update);
    const ms = prog.done();
    const outName = name + '.vault';
    const kids = [el('p', { class: 'stats', text: `${fmtBytes(data.length)} in, ${fmtBytes(r.bytes.length)} out, ${fmtMs(ms)}` })];
    if (isText) {
      const b64 = toB64(r.bytes);
      kids.push(el('p', { text: 'Copy this text anywhere. Only someone with the password can read it.' }),
        el('textarea', { class: 'out-text', readonly: '', 'aria-label': 'Encrypted text', rows: '5' }),
        el('div', { class: 'btn-row' },
          el('button', { type: 'button', class: 'btn small primary', text: 'Copy text', onclick: () => copyText(b64) }),
          el('button', { type: 'button', class: 'btn small ghost', text: `Download ${outName}`, onclick: () => download(r.bytes, outName) }),
          el('button', { type: 'button', class: 'btn small ghost', text: 'Decrypt it now', onclick: () => {
            setSeg('mode', 'dec'); setSeg('dec-input', 'text');
            $('#dec-text').value = b64; detectText();
            $('#dec-pw').focus();
          } })));
      kids[2].value = b64;
    } else {
      kids.push(el('div', { class: 'btn-row' },
        el('button', { type: 'button', class: 'btn small primary', text: `Download ${outName}`, onclick: () => download(r.bytes, outName) })));
      download(r.bytes, outName);
    }
    kids.push(el('p', { class: 'hint', text: `The command line opens it too: python3 vault.py decrypt ${outName}` }));
    showResult(box, 'ok', 'Encrypted', ...kids);
    renderInside(r.bytes, r.info, `This is the file you just encrypted (${fmtBytes(r.bytes.length)}).`);
  } catch (e) {
    prog.done();
    showResult(box, 'err', 'Encryption failed', el('p', { text: e.message }));
  } finally {
    busy(btn, false);
  }
});

// ------------------------------------------------------------------ decrypt

function detect(bytes) {
  const d = $('#dec-detect');
  if (!bytes) { d.textContent = ''; d.className = 'detect'; return; }
  try {
    const h = V.parseHeader(bytes);
    d.className = 'detect good';
    if (h.mode === V.MODE_PASSWORD) {
      d.textContent = `✓ vault file, locked with a password (Argon2id, ${fmtBytes(h.m * 1024)}, ${h.t} passes).`;
      setSeg('dec-key', 'password');
    } else {
      d.textContent = '✓ vault file, locked with a keyfile.';
      setSeg('dec-key', 'keyfile');
    }
  } catch (e) {
    d.className = 'detect bad';
    d.textContent = e.message;
  }
}
function detectText() {
  const v = $('#dec-text').value.trim();
  if (!v) return detect(null);
  try { detect(fromB64(v)); } catch (e) { $('#dec-detect').className = 'detect bad'; $('#dec-detect').textContent = e.message; }
}
$('#dec-text').addEventListener('input', detectText);
setupDrop($('#dec-drop'), $('#dec-file'), async (f) => {
  state.decFile = f;
  $('#dec-file-name').textContent = `${f.name} · ${fmtBytes(f.size)}`;
  detect(new Uint8Array(await f.slice(0, V.HEADER_LEN).arrayBuffer()));
});

$('#dec-go').addEventListener('click', async () => {
  const btn = $('#dec-go'), box = $('#dec-result');
  const isText = segValue('dec-input') === 'text';
  let bytes, outName;
  try {
    if (isText) {
      bytes = fromB64($('#dec-text').value);
      outName = 'message.txt';
    } else {
      if (!state.decFile) throw new V.VaultError('Choose or drop a .vault file first.');
      if (state.decFile.size > MAX_FILE + 1e6) throw new V.VaultError('This page handles files up to 256 MB. Use vault.py for bigger ones.');
      bytes = new Uint8Array(await state.decFile.arrayBuffer());
      const n = state.decFile.name;
      outName = n.endsWith('.vault') ? n.slice(0, -6) : n + '.decrypted';
    }
  } catch (e) {
    return showResult(box, 'err', "Can't decrypt that", el('p', { text: e.message }));
  }
  const getSecret = async (mode) => {
    if (mode === V.MODE_KEYFILE) {
      if (!state.decKey) throw new V.VaultError('This file was locked with a keyfile. Choose the keyfile first.');
      return state.decKey;
    }
    const pw = $('#dec-pw').value;
    if (!pw) throw new V.VaultError('This file was locked with a password. Enter it first.');
    return utf8.encode(pw);
  };
  busy(btn, true, 'Decrypting…');
  const prog = progressUI(box, 'Checking and opening');
  try {
    const r = await V.decrypt(bytes, getSecret, prog.update);
    const ms = prog.done();
    const kids = [el('p', { class: 'stats', text: `${r.info.chunks.length} chunk${r.info.chunks.length === 1 ? '' : 's'} checked, ${fmtBytes(r.bytes.length)} out, ${fmtMs(ms)}` })];
    let text = null;
    if (r.bytes.length <= 200_000) {
      try { text = new TextDecoder('utf-8', { fatal: true }).decode(r.bytes); } catch { text = null; }
    }
    if (text !== null && (isText || /\.(txt|md|csv|json)$/i.test(outName))) {
      const ta = el('textarea', { class: 'out-text', readonly: '', 'aria-label': 'Decrypted text', rows: '5' });
      ta.value = text;
      kids.push(ta, el('div', { class: 'btn-row' },
        el('button', { type: 'button', class: 'btn small primary', text: 'Copy text', onclick: () => copyText(text) }),
        el('button', { type: 'button', class: 'btn small ghost', text: `Download ${outName}`, onclick: () => download(r.bytes, outName) })));
    } else {
      kids.push(el('div', { class: 'btn-row' },
        el('button', { type: 'button', class: 'btn small primary', text: `Download ${outName}`, onclick: () => download(r.bytes, outName) })));
      download(r.bytes, outName);
    }
    showResult(box, 'ok', 'Decrypted, and every chunk checked out', ...kids);
    renderInside(bytes, r.info, `This is the file you just decrypted (${fmtBytes(bytes.length)}).`);
  } catch (e) {
    prog.done();
    showResult(box, 'err', "Couldn't decrypt", el('p', { text: e.message }),
      el('p', { class: 'hint', text: 'Nothing was output. vault never hands back data that failed its check.' }));
  } finally {
    busy(btn, false);
  }
});

// ------------------------------------------------------------------ inside a file

function headerFields(info) {
  const pw = info.mode === V.MODE_PASSWORD;
  return [
    { name: 'Magic', at: 0, len: 4, color: '--c-magic', value: 'VLT1', desc: 'Marks this as a vault version 1 file.' },
    { name: 'Mode', at: 4, len: 1, color: '--c-mode', value: pw ? 'password' : 'keyfile', desc: 'How the key is made: from a password (Argon2id) or a keyfile (HKDF).' },
    { name: 'Passes', at: 5, len: 4, color: '--c-t', value: pw ? String(info.t) : 'unused', desc: 'How many times Argon2id runs over its memory.' },
    { name: 'Memory', at: 9, len: 4, color: '--c-m', value: pw ? fmtBytes(info.m * 1024) : 'unused', desc: 'Memory each password guess costs.' },
    { name: 'Lanes', at: 13, len: 1, color: '--c-p', value: pw ? String(info.p) : 'unused', desc: 'Argon2id parallelism.' },
    { name: 'Chunk size', at: 14, len: 1, color: '--c-chunk', value: fmtBytes(1 << info.chunkLog2), desc: 'Data is sealed in pieces this big, so memory use stays flat.' },
    { name: 'Salt', at: 15, len: 16, color: '--c-salt', value: hex(info.salt), desc: 'Random for every file, so the same password gives a different key each time.' },
    { name: 'Nonce prefix', at: 31, len: 7, color: '--c-nonce', value: hex(info.prefix), desc: 'Random start of every chunk\'s nonce. The chunk number and a "last" flag fill in the rest.' },
    { name: 'Reserved', at: 38, len: 6, color: '--c-res', value: 'zeros', desc: 'Kept for future versions. Must be zero.' },
  ];
}
function renderInside(bytes, info, label) {
  $('#inside-src').textContent = label;
  const fields = headerFields(info);
  const strip = $('#hdr-bytes');
  strip.replaceChildren();
  for (const f of fields) {
    for (let i = f.at; i < f.at + f.len; i++) {
      const b = el('span', { class: 'b', text: bytes[i].toString(16).padStart(2, '0'), title: `${f.name}, byte ${i}` });
      b.style.background = `var(${f.color})`;
      strip.append(b);
    }
  }
  $('#hdr-legend').replaceChildren(...fields.map((f) => {
    const sw = el('span', { class: 'sw' });
    sw.style.background = `var(${f.color})`;
    return el('li', {}, sw,
      el('span', { class: 'nm' }, `${f.name} `, el('code', { text: `${f.len} B · ${f.value}` })),
      el('span', { class: 'ds', text: f.desc }));
  }));
  const map = $('#chunk-map');
  map.replaceChildren();
  const show = info.chunks.length > 8 ? [...info.chunks.slice(0, 6), null, info.chunks[info.chunks.length - 1]] : info.chunks;
  const maxCt = Math.max(...info.chunks.map((c) => c.length - V.TAG_LEN), 1);
  for (const c of show) {
    if (!c) { map.append(el('p', { class: 'chunk-note', text: `… ${info.chunks.length - 7} more chunks …` })); continue; }
    const ctLen = c.length - V.TAG_LEN;
    const ct = el('span', { class: 'cct', text: ctLen ? `${fmtBytes(ctLen)} encrypted` : 'empty' });
    ct.style.flex = `0 1 ${Math.max(4, (ctLen / maxCt) * 100)}%`;
    const bar = el('div', { class: 'cbar' }, ct, el('span', { class: 'ctag', text: 'tag 16 B' }));
    map.append(el('div', { class: 'chunk' }, el('span', { class: 'cn', text: `chunk ${c.index}` }),
      el('div', {}, bar, el('span', { class: 'chunk-note', text: `nonce ${hex(info.prefix)}·${c.index.toString(16).padStart(8, '0')}·${c.last ? '01' : '00'}` },
        c.last ? el('span', { class: 'clast', text: '← last' }) : null))));
  }
}

// ------------------------------------------------------------------ tamper lab

const LAB_PW = utf8.encode('tamper-lab demo password');
const LAB_OPTS = { mode: V.MODE_PASSWORD, secret: LAB_PW, t: 1, m: 8 * 1024, p: 1, chunkLog2: 10 };
const LAB_TEXT = ('The quick brown fox jumps over the lazy dog. This sample is encrypted for the tamper lab. ' +
  'Change any byte and the matching tag stops matching. ').repeat(16); // ~2.3 KB = 3 chunks of 1 KiB
const lab = { orig: null, cur: null, info: null, changes: [], cells: [] };
const BLOCK = (1 << LAB_OPTS.chunkLog2) + V.TAG_LEN;

function region(i) {
  if (i < V.HEADER_LEN) {
    const f = headerFields(lab.info).find((x) => i >= x.at && i < x.at + x.len);
    return { kind: 'header', field: f.name, label: `byte ${i}: header, ${f.name.toLowerCase()}` };
  }
  const rel = i - V.HEADER_LEN, chunk = Math.floor(rel / BLOCK);
  const end = Math.min(V.HEADER_LEN + (chunk + 1) * BLOCK, lab.cur.length);
  if (i >= end - V.TAG_LEN) return { kind: 'tag', chunk, label: `byte ${i}: chunk ${chunk}, tag` };
  return { kind: 'data', chunk, label: `byte ${i}: chunk ${chunk}, encrypted data` };
}
function drawLab() {
  const grid = $('#lab-grid');
  const flipped = new Set(lab.changes.filter((c) => c.type === 'flip').map((c) => c.at));
  const swapped = lab.changes.some((c) => c.type === 'swap');
  const frag = document.createDocumentFragment();
  for (let i = 0; i < lab.cur.length; i++) {
    const r = region(i);
    let cls = r.kind === 'header' ? 'h' : r.kind === 'tag' ? 't' : r.chunk % 2 ? 'c1' : '';
    if (flipped.has(i)) cls = 'x';
    else if (swapped && r.kind !== 'header' && r.chunk < 2) cls += ' s';
    const cell = document.createElement('i');
    if (cls) cell.className = cls.trim();
    cell.dataset.i = i;
    frag.append(cell);
  }
  grid.replaceChildren(frag);
  $('#lab-changes').replaceChildren(...lab.changes.map((c) => el('li', { text: c.text })));
  $('#lab-swap').disabled = lab.changes.some((c) => c.type === 'cut') || swapped;
}
function labReset() {
  lab.cur = lab.orig.slice();
  lab.changes = [];
  $('#lab-result').replaceChildren();
  $('#lab-result').className = 'result';
  drawLab();
}
function labFlip(i) {
  lab.cur[i] ^= 1;
  const prev = lab.changes.findIndex((c) => c.type === 'flip' && c.at === i);
  if (prev >= 0) lab.changes.splice(prev, 1); // flipping twice puts it back
  else lab.changes.push({ type: 'flip', at: i, text: `Flipped one bit in ${region(i).label}.`, region: region(i) });
  drawLab();
}
$('#lab-grid').addEventListener('click', (e) => { const i = e.target.dataset.i; if (i !== undefined) labFlip(+i); });
$('#lab-grid').addEventListener('mouseover', (e) => {
  const i = e.target.dataset.i;
  if (i !== undefined) $('#lab-hover').textContent = `${region(+i).label} · value 0x${lab.cur[+i].toString(16).padStart(2, '0')}`;
});
$('#lab-flip').addEventListener('click', () => labFlip(randInt(lab.cur.length)));
$('#lab-cut').addEventListener('click', () => {
  lab.cur = lab.cur.slice(0, lab.cur.length - 40);
  lab.changes.push({ type: 'cut', text: 'Cut 40 bytes off the end.' });
  drawLab();
});
$('#lab-swap').addEventListener('click', () => {
  const a = lab.cur.slice(V.HEADER_LEN, V.HEADER_LEN + BLOCK), b = lab.cur.slice(V.HEADER_LEN + BLOCK, V.HEADER_LEN + 2 * BLOCK);
  lab.cur.set(b, V.HEADER_LEN);
  lab.cur.set(a, V.HEADER_LEN + BLOCK);
  lab.changes.push({ type: 'swap', text: 'Swapped chunk 0 and chunk 1.' });
  drawLab();
});
$('#lab-append').addEventListener('click', () => {
  const n = new Uint8Array(lab.cur.length + 1);
  n.set(lab.cur);
  n[lab.cur.length] = randInt(256);
  lab.cur = n;
  lab.changes.push({ type: 'append', text: 'Added one byte at the end.' });
  drawLab();
});
$('#lab-reset').addEventListener('click', labReset);

function explain(c) {
  if (!c) return '';
  switch (c.type) {
    case 'flip':
      if (c.region.kind === 'header') {
        if (['Salt', 'Passes', 'Memory', 'Lanes', 'Mode'].includes(c.region.field)) {
          return `You changed the header's ${c.region.field.toLowerCase()}. That changes how the key is made, and the header is also checked as part of every tag, so chunk 0 already fails.`;
        }
        return `You changed the header's ${c.region.field.toLowerCase()}. The header is checked as part of every chunk's tag, so it can't be edited without being caught.`;
      }
      if (c.region.kind === 'tag') return `You changed chunk ${c.region.chunk}'s tag, the 16-byte seal itself. It no longer matches the data.`;
      return `You flipped one bit of chunk ${c.region.chunk}'s encrypted data. Its 16-byte tag no longer matches, and with AES-GCM a forger has no realistic way to make a matching one.`;
    case 'cut': return 'You cut the end off. The chunk that is now last was never marked "last", so its tag fails and vault knows the file is incomplete.';
    case 'swap': return "Each chunk's nonce includes its position, so chunk 1 can't pass itself off as chunk 0.";
    case 'append': return 'Extra bytes at the end turn the real last chunk into a middle chunk. Its "last" flag no longer matches, so its tag fails.';
    default: return '';
  }
}
$('#lab-go').addEventListener('click', async () => {
  const box = $('#lab-result');
  try {
    const r = await V.decrypt(lab.cur, async () => LAB_PW);
    const text = new TextDecoder().decode(r.bytes);
    showResult(box, 'ok', lab.changes.length ? 'Decrypted: your changes cancelled out' : 'Decrypted fine: nothing was changed',
      el('p', { text: `All ${r.info.chunks.length} tags matched. It starts with: “${text.slice(0, 70)}…”` }),
      el('p', { class: 'hint', text: 'Now change something and try again.' }));
  } catch (e) {
    const first = lab.changes[0];
    showResult(box, 'err', 'Refused', el('p', { class: 'stats', text: `vault says: ${e.message}` }),
      el('p', { text: explain(first) }),
      el('p', { class: 'hint', text: 'Nothing was output. A file that fails any check is rejected as a whole.' }));
  }
});

// ------------------------------------------------------------------ hero animation

async function hero() {
  const phrase = 'meet at the old oak tree at noon';
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, utf8.encode(phrase)));
  const target = toB64(ct);
  const out = $('#scr-cipher');
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) { out.textContent = target; return; }
  const glyphs = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let frame = 0;
  const total = 40;
  const step = () => {
    const done = Math.floor((frame / total) * target.length);
    let s = target.slice(0, done);
    for (let i = done; i < target.length; i++) s += glyphs[randInt(glyphs.length)];
    out.textContent = s;
    if (frame++ < total) requestAnimationFrame(() => setTimeout(step, 30));
    else out.textContent = target;
  };
  step();
}

// ------------------------------------------------------------------ start

(async () => {
  hero().catch(() => { $('#scr-cipher').textContent = '(your browser blocked WebCrypto)'; });
  try {
    const r = await V.encrypt(utf8.encode(LAB_TEXT), LAB_OPTS);
    lab.orig = r.bytes;
    lab.info = r.info;
    labReset();
    renderInside(r.bytes, r.info, 'This is a sample. Encrypt something above to see your own.');
  } catch (e) {
    $('#lab-result').className = 'result err';
    $('#lab-result').textContent = 'Could not set up the sample: ' + e.message;
  }
  document.documentElement.dataset.ready = '1';
})();
