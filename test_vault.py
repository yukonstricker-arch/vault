import io
import os
import time
import unittest

import vault

FAST = dict(t=1, m=8 * 1024, p=1)  # cheap Argon2 for tests only
PW = b"correct horse battery staple"


def enc(data, mode=vault.MODE_PASSWORD, secret=PW, chunk_log2=10):
    out = io.BytesIO()
    vault.encrypt_stream(io.BytesIO(data), out, mode, secret, chunk_log2=chunk_log2, **FAST)
    return out.getvalue()


def dec(blob, secret=PW):
    out = io.BytesIO()
    vault.decrypt_stream(io.BytesIO(blob), out, lambda mode: secret)
    return out.getvalue()


class TestVault(unittest.TestCase):
    def test_roundtrip_sizes(self):
        for n in [0, 1, 1023, 1024, 1025, 2048, 5000, 100_000]:
            data = os.urandom(n)
            self.assertEqual(dec(enc(data)), data, n)

    def test_keyfile_mode(self):
        key = os.urandom(32)
        data = os.urandom(3000)
        self.assertEqual(dec(enc(data, vault.MODE_KEYFILE, key), key), data)
        with self.assertRaises(vault.VaultError):
            dec(enc(data, vault.MODE_KEYFILE, key), os.urandom(32))

    def test_same_input_different_output(self):
        self.assertNotEqual(enc(b"hello"), enc(b"hello"))

    def test_wrong_password(self):
        with self.assertRaises(vault.VaultError):
            dec(enc(b"secret"), b"wrong")

    def test_every_bit_flip_detected(self):
        blob = bytearray(enc(os.urandom(2500)))
        for i in range(0, len(blob), 7):
            b = bytearray(blob)
            b[i] ^= 0x01
            with self.assertRaises(vault.VaultError, msg=f"byte {i}"):
                dec(bytes(b))

    def test_truncation_at_chunk_boundary(self):
        blob = enc(os.urandom(4096))  # 4 full chunks + empty final chunk
        block = 1024 + 16
        for cut in [len(blob) - 16, vault.HEADER_LEN + block * 2, vault.HEADER_LEN + block]:
            with self.assertRaises(vault.VaultError):
                dec(blob[:cut])

    def test_appended_data(self):
        with self.assertRaises(vault.VaultError):
            dec(enc(os.urandom(2000)) + b"extra")

    def test_chunk_swap(self):
        blob = enc(os.urandom(3000))
        h, block = vault.HEADER_LEN, 1024 + 16
        c0, c1 = blob[h:h + block], blob[h + block:h + 2 * block]
        with self.assertRaises(vault.VaultError):
            dec(blob[:h] + c1 + c0 + blob[h + 2 * block:])

    def test_hostile_kdf_params_rejected(self):
        blob = bytearray(enc(b"x"))
        blob[9:13] = (2**31).to_bytes(4, "big")  # m_cost = 2 TiB
        with self.assertRaises(vault.VaultError):
            dec(bytes(blob))

    def test_throughput(self):
        data = os.urandom(256 * 1024 * 1024)
        key = os.urandom(32)
        t0 = time.perf_counter()
        blob = enc(data, vault.MODE_KEYFILE, key, chunk_log2=20)
        t1 = time.perf_counter()
        self.assertEqual(dec(blob, key), data)
        t2 = time.perf_counter()
        print(f"\n  encrypt {256 / (t1 - t0):.0f} MiB/s, decrypt {256 / (t2 - t1):.0f} MiB/s")


if __name__ == "__main__":
    unittest.main(verbosity=2)
