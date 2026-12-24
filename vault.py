#!/usr/bin/env python3
"""
vault.py - fast, authenticated file encryption.

Cryptography (all standard, vetted primitives - nothing home-made):
  * AES-256-GCM            authenticated encryption (AES-NI accelerated via OpenSSL)
  * Argon2id               memory-hard password -> key derivation (RFC 9106)
  * HKDF-SHA256            per-file subkey derivation (keyfile mode)
  * Chunked STREAM layout  constant memory, detects reordering / truncation / extension

File format (version 1):
  header (44 bytes, authenticated as AAD of every chunk):
    magic       4  b"VLT1"
    mode        1  1 = password (Argon2id), 2 = keyfile
    t_cost      4  Argon2 iterations        (u32 BE)
    m_cost      4  Argon2 memory in KiB     (u32 BE)
    lanes       1  Argon2 parallelism
    chunk_log2  1  plaintext chunk size = 2**chunk_log2
    salt       16  random
    nonce_pfx   7  random
    reserved    6  zero
  chunks:
    each = AES-GCM(key, nonce, plaintext_chunk, aad=header) -> ciphertext || 16-byte tag
    nonce = nonce_pfx(7) || counter(4, BE) || last_flag(1)
    every chunk is full size except the final one (which may be empty);
    the final chunk is the only one with last_flag = 1.
"""

import argparse
import getpass
import os
import secrets
import struct
import sys
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"VLT1"
HEADER_FMT = ">4sBIIBB16s7s6s"
HEADER_LEN = struct.calcsize(HEADER_FMT)  # 44
TAG_LEN = 16
MODE_PASSWORD = 1
MODE_KEYFILE = 2

# Argon2id defaults: 256 MiB, 3 passes, 4 lanes (~0.5-1s on a modern CPU).
DEFAULT_T, DEFAULT_M, DEFAULT_P = 3, 256 * 1024, 4
# Limits enforced on decrypt so a malicious header can't make us burn the machine.
MAX_T, MAX_M, MAX_P = 64, 4 * 1024 * 1024, 64
DEFAULT_CHUNK_LOG2 = 20  # 1 MiB
MAX_COUNTER = 2**32 - 1


class VaultError(Exception):
    pass


# --------------------------------------------------------------------------- keys

def _derive_key(mode, secret, salt, t, m, p):
    if mode == MODE_PASSWORD:
        return Argon2id(salt=salt, length=32, iterations=t, lanes=p,
                        memory_cost=m).derive(secret)
    if mode == MODE_KEYFILE:
        # Per-file subkey: even if a keyfile is reused forever, each file gets a fresh key.
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                    info=b"vault v1 file key").derive(secret)
    raise VaultError("unknown key mode")


def load_keyfile(path):
    with open(path, "rb") as f:
        data = f.read()
    try:
        key = bytes.fromhex(data.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError):
        key = data
    if len(key) != 32:
        raise VaultError("keyfile must contain exactly 32 bytes (raw or hex)")
    return key


# --------------------------------------------------------------------------- core

def _nonce(prefix, counter, last):
    if counter > MAX_COUNTER:
        raise VaultError("file too large for this chunk size")
    return prefix + counter.to_bytes(4, "big") + (b"\x01" if last else b"\x00")


def _read_full(f, n):
    """Read exactly n bytes unless EOF is reached."""
    buf = bytearray(n)
    view = memoryview(buf)
    got = 0
    while got < n:
        r = f.readinto(view[got:])
        if not r:
            break
        got += r
    del view
    if got < n:
        del buf[got:]
    return bytes(buf)


def encrypt_stream(fin, fout, mode, secret, t=DEFAULT_T, m=DEFAULT_M, p=DEFAULT_P,
                   chunk_log2=DEFAULT_CHUNK_LOG2):
    salt = secrets.token_bytes(16)
    prefix = secrets.token_bytes(7)
    if mode == MODE_KEYFILE:
        t, m, p = 0, 0, 0
    header = struct.pack(HEADER_FMT, MAGIC, mode, t, m, p, chunk_log2, salt, prefix, b"\0" * 6)
    aead = AESGCM(_derive_key(mode, secret, salt, t, m, p))
    chunk = 1 << chunk_log2

    fout.write(header)
    counter = 0
    cur = _read_full(fin, chunk)
    while True:
        # One chunk of lookahead tells us whether `cur` is the final chunk.
        nxt = _read_full(fin, chunk) if len(cur) == chunk else b""
        last = not nxt
        fout.write(aead.encrypt(_nonce(prefix, counter, last), cur, header))
        if last:
            break
        cur = nxt
        counter += 1


def decrypt_stream(fin, fout, secret_provider):
    header = _read_full(fin, HEADER_LEN)
    if len(header) != HEADER_LEN:
        raise VaultError("not a vault file (too short)")
    magic, mode, t, m, p, chunk_log2, salt, prefix, reserved = struct.unpack(HEADER_FMT, header)
    if magic != MAGIC:
        raise VaultError("not a vault file (bad magic)")
    if reserved != b"\0" * 6 or not (10 <= chunk_log2 <= 26):
        raise VaultError("unsupported or corrupted header")
    if mode == MODE_PASSWORD:
        if not (1 <= t <= MAX_T and 8 * p <= m <= MAX_M and 1 <= p <= MAX_P):
            raise VaultError("Argon2 parameters out of safe range (corrupted or hostile file)")
    elif mode != MODE_KEYFILE:
        raise VaultError("unknown key mode")

    aead = AESGCM(_derive_key(mode, secret_provider(mode), salt, t, m, p))
    block = (1 << chunk_log2) + TAG_LEN
    counter = 0
    cur = _read_full(fin, block)
    while True:
        if len(cur) < TAG_LEN:
            raise VaultError("file is truncated")
        nxt = _read_full(fin, block) if len(cur) == block else b""
        last = not nxt
        try:
            pt = aead.decrypt(_nonce(prefix, counter, last), cur, header)
        except InvalidTag:
            if counter == 0:
                raise VaultError("wrong password/key, or file has been tampered with") from None
            raise VaultError(f"authentication failed at chunk {counter}: "
                             "file is corrupted, truncated, or tampered with") from None
        fout.write(pt)
        if last:
            break
        cur = nxt
        counter += 1


# --------------------------------------------------------------------------- I/O helpers

def _open_in(path):
    return sys.stdin.buffer if path == "-" else open(path, "rb")


def _run_to_output(out_path, force, fn):
    """Run fn(fout). For real files, write to a temp file and atomically rename on success,
    so unauthenticated plaintext never appears at the destination."""
    if out_path == "-":
        fn(sys.stdout.buffer)
        sys.stdout.buffer.flush()
        return
    if os.path.exists(out_path) and not force:
        raise VaultError(f"{out_path} exists (use --force to overwrite)")
    d = os.path.dirname(os.path.abspath(out_path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".vault-tmp-")
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "wb", buffering=1 << 20) as fout:
            fn(fout)
            fout.flush()
            os.fsync(fout.fileno())
        os.replace(tmp, out_path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _password(args, confirm):
    if args.password_env:
        pw = os.environ.get(args.password_env)
        if pw is None:
            raise VaultError(f"environment variable {args.password_env} is not set")
    else:
        pw = getpass.getpass("Password: ")
        if confirm and pw != getpass.getpass("Confirm password: "):
            raise VaultError("passwords do not match")
    if not pw:
        raise VaultError("empty password")
    if confirm and len(pw) < 12:
        print("warning: password is shorter than 12 characters; "
              "a long passphrase is MUCH safer", file=sys.stderr)
    return pw.encode("utf-8")


# --------------------------------------------------------------------------- commands

def cmd_encrypt(args):
    if args.keyfile:
        mode, secret = MODE_KEYFILE, load_keyfile(args.keyfile)
    else:
        mode, secret = MODE_PASSWORD, _password(args, confirm=True)
    out = args.output or ("-" if args.input == "-" else args.input + ".vault")
    with _open_in(args.input) as fin:
        _run_to_output(out, args.force, lambda fout: encrypt_stream(
            fin, fout, mode, secret, t=args.t_cost, m=args.m_cost * 1024, p=args.lanes))
    if out != "-":
        print(f"encrypted -> {out}", file=sys.stderr)


def cmd_decrypt(args):
    def provider(mode):
        if mode == MODE_KEYFILE:
            if not args.keyfile:
                raise VaultError("this file was encrypted with a keyfile; pass --keyfile")
            return load_keyfile(args.keyfile)
        if args.keyfile:
            raise VaultError("this file was encrypted with a password, not a keyfile")
        return _password(args, confirm=False)

    if args.output:
        out = args.output
    elif args.input == "-":
        out = "-"
    elif args.input.endswith(".vault"):
        out = args.input[:-6]
    else:
        out = args.input + ".decrypted"
    with _open_in(args.input) as fin:
        _run_to_output(out, args.force, lambda fout: decrypt_stream(fin, fout, provider))
    if out != "-":
        print(f"decrypted -> {out}", file=sys.stderr)


def cmd_keygen(args):
    def write(fout):
        fout.write((secrets.token_bytes(32).hex() + "\n").encode())
    _run_to_output(args.output, args.force, write)
    print(f"256-bit key written to {args.output} (keep it secret, keep it backed up)",
          file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="vault", description="AES-256-GCM + Argon2id file encryption")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("input", help="input file, or - for stdin")
        sp.add_argument("-o", "--output", help="output file, or - for stdout")
        sp.add_argument("-k", "--keyfile", help="use a 32-byte keyfile instead of a password")
        sp.add_argument("--password-env", metavar="VAR",
                        help="read password from an environment variable (for scripts)")
        sp.add_argument("-f", "--force", action="store_true", help="overwrite output")

    e = sub.add_parser("encrypt", help="encrypt a file")
    common(e)
    e.add_argument("--t-cost", type=int, default=DEFAULT_T, help="Argon2 passes (default 3)")
    e.add_argument("--m-cost", type=int, default=DEFAULT_M // 1024,
                   help="Argon2 memory in MiB (default 256)")
    e.add_argument("--lanes", type=int, default=DEFAULT_P, help="Argon2 lanes (default 4)")
    e.set_defaults(fn=cmd_encrypt)

    d = sub.add_parser("decrypt", help="decrypt a file")
    common(d)
    d.set_defaults(fn=cmd_decrypt)

    g = sub.add_parser("keygen", help="generate a random 256-bit keyfile")
    g.add_argument("output")
    g.add_argument("-f", "--force", action="store_true")
    g.set_defaults(fn=cmd_keygen)

    args = ap.parse_args(argv)
    try:
        args.fn(args)
    except VaultError as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
