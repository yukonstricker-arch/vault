# vault

A small command-line tool that encrypts and decrypts files with a password or a keyfile.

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

## Keep in mind

- **Your password is the weak point.** Use a passphrase of 5 or more random words. vault warns about passwords under 12 characters.
- **There is no recovery.** If you lose the password or keyfile, the data is gone.
- vault doesn't protect against malware already on your computer, and it doesn't wipe the original file after encrypting.
- No outside expert has reviewed this code. For high-stakes data, an established, audited tool such as [age](https://github.com/FiloSottile/age) is the safer choice.

## How this repo was rebuilt

The original files were lost when the cloud container they lived in was replaced before they were saved anywhere. They were restored from the conversation where they were written. No web page was ever published for this project, so the conversation was the only source.

- **Copied exactly:** `vault.py` and `test_vault.py`, character for character, nothing changed.
- **New, not in the original:** this README, `docs/screenshot.png` and `.gitignore`. None of them existed before, so they were written fresh.
- **Rewritten because they couldn't be found:** nothing.
