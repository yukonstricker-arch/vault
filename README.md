# vault

A small tool that encrypts and decrypts files with a password or a keyfile. It comes as a command-line program (`vault.py`) and a website that runs in your browser. Both use the same file format.

**Website:** https://yukonstricker-arch.github.io/vault/ (works once GitHub Pages is turned on; see [The website](#the-website))

It uses standard, well-reviewed building blocks from Python's `cryptography` library (OpenSSL underneath). It does not invent its own cipher.

- **AES-256-GCM** encrypts the data and detects any tampering.
- **Argon2id** (256 MiB, 3 passes) turns your password into a key, so guessing passwords is slow even on GPUs.
- **1 MiB chunks** keep memory use flat for files of any size. Chunks are numbered, and the last one is marked, so reordering, cutting off or adding data is detected.
- **Safe output:** decrypted data goes to a temporary file that is only renamed into place once every chunk checks out. A wrong password never leaves a half-written file behind.

![vault encrypting, decrypting and rejecting a wrong password](docs/screenshot.png)

The screenshot is rendered from a real run of the commands shown. The demo passes the password through `--password-env` so it could be scripted. Normally you leave that out and vault asks for the password without showing it.

## Requirements

- Python 3
- The `cryptography` package, in a version that includes Argon2id (tested with 50.0.1)

```bash
pip install cryptography
```

## How to run it

Encrypt a file with a password. This writes `secret.pdf.vault`:

```bash
python3 vault.py encrypt secret.pdf
```

Decrypt it. This writes `secret.pdf` back:

```bash
python3 vault.py decrypt secret.pdf.vault
```

Use a random 256-bit keyfile instead of a password:

```bash
python3 vault.py keygen my.key
```

```bash
python3 vault.py encrypt data.db -k my.key
```

```bash
python3 vault.py decrypt data.db.vault -k my.key
```

Other options:

- `-o FILE` picks the output file. `-` means stdin/stdout, so vault works in pipes.
- `-f` overwrites an existing output file.
- `--password-env VAR` reads the password from an environment variable, for scripts.
- `--m-cost`, `--t-cost` and `--lanes` tune Argon2id when encrypting.
- `python3 vault.py --help` lists everything.

## Run the tests

```bash
python3 test_vault.py
```

There are 10 tests. They cover many file sizes (including empty files), flipped bits, cut-off files, appended data, swapped chunks, wrong passwords and keyfiles, hostile settings in a file header, and a speed check. On the last run all 10 passed, with Python 3.13 and cryptography 50.0.1.

The website has two more test suites. They need Node.js and [Playwright](https://playwright.dev) with Chromium:

```bash
node tests/compat.test.js
```

```bash
node tests/site.test.js
```

`compat.test.js` (12 tests) checks that files made in the browser decrypt with `vault.py` and the other way round, at the full 256 MiB setting too, and that the browser catches every flipped bit, cut and addition. `site.test.js` (20 tests) clicks through the real page: encrypting, decrypting, keyfiles, the passphrase maker, the tamper lab, phone layout, dark mode, and a check that the page cannot reach the network. On the last run all 32 passed.

## The website

`docs/` is a static site for GitHub Pages. It has:

- **Try it:** encrypt and decrypt text or files with a password or keyfile. It can also make a random passphrase or keyfile for you.
- **Inside a .vault file:** shows the 44 header bytes of a real file, color-coded, and explains each field and chunk.
- **Tamper lab:** a real encrypted file drawn one square per byte. Flip bits, cut it short, swap chunks or add bytes, then watch vault refuse it and explain why.

Everything runs in your browser. The page's Content-Security-Policy blocks all network requests, so nothing you type or drop on it can be sent anywhere. AES-256-GCM and HKDF come from the browser's built-in WebCrypto. Argon2id comes from [hash-wasm](https://github.com/Daninet/hash-wasm) 4.12.0 (MIT), vendored unmodified in `docs/vendor/` and run in a Web Worker. The page holds whole files in memory, so it caps them at 256 MB; use `vault.py` for bigger ones.

**Turn it on:** in the repo, go to **Settings → Pages**. Under *Build and deployment*, set *Source* to **Deploy from a branch**, the branch to **main** and the folder to **/docs**, then click **Save**. After a minute or two the site is live at the address above.

**Preview it locally:**

```bash
python3 -m http.server 8000 --directory docs
```

Then open http://localhost:8000. Opening `index.html` straight from disk won't work, because browsers block Web Workers on `file://` pages.

## Keep in mind

- **Your password is the weak point.** Use a passphrase of 5 or more random words. vault warns about passwords under 12 characters.
- **There is no recovery.** If you lose the password or keyfile, the data is gone.
- vault doesn't protect against malware already on your computer, and it doesn't wipe the original file after encrypting.
- No outside expert has reviewed this code. For high-stakes data, an established, audited tool such as [age](https://github.com/FiloSottile/age) is the safer choice.

## How this repo was rebuilt

The original files were lost when the cloud container they lived in was replaced before they were saved anywhere. They were restored from the conversation where they were written. No web page was ever published for this project, so the conversation was the only source.

- **Copied exactly:** `vault.py` and `test_vault.py`, character for character, nothing changed.
- **New, not in the original:** this README, `docs/screenshot.png` and `.gitignore`. None of them existed before, so they were written fresh. The website (`docs/`) and its tests (`tests/`) were added later, also new.
- **Rewritten because they couldn't be found:** nothing.
- **Known nit, left as is:** a comment in `test_vault.py` says a 4096-byte file becomes "4 full chunks + empty final chunk". In fact it's 4 full chunks, with the 4th marked as last; an empty final chunk only happens for an empty file. The test is still correct. The comment is kept as originally written, so the file stays an exact copy.
