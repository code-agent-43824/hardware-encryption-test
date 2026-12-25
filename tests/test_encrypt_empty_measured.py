"""Regression tests: encrypt_file must mirror the pinned sign_file contract
for the empty-measured path (count == 0 via a programmatic prompt bypass).

History: test_sign_empty_measured.py pins for sign_file that with count == 0
the FULL warmup sequence (including a mid-sequence CKR_BUFFER_TOO_SMALL
retry) runs BEFORE the "Нет ни одной операции" guard fires, warmup retry
buffers are wiped exactly once and no self-check runs. encrypt_file had only
the warmup == 0 variant pinned (tests/test_encrypt_token_mode_guards.py):
the warmup-then-guard ordering, the exactly-once wipe of a warmup retry
buffer and the absence of a self-check on this path were unpinned. Diverging
pinned contracts of the mirror functions are the historical defect class of
this series (2c45d37/a989316/110e3d1).

Contract (count == 0, warmup >= 1):
- every warmup operation runs, including the retry C_Encrypt after
  CKR_BUFFER_TOO_SMALL;
- the guard raises PKCS11Error "Нет ни одной операции шифрования" AFTER the
  warmup;
- C_DecryptInit/C_Decrypt are never called (no self-check attempt);
- C_DestroyObject is called exactly once with the secret key handle;
- the warmup retry buffer is wiped exactly once (single-wipe contract);
- the input (plaintext) buffer and the main ciphertext buffer are wiped.
"""
import ctypes
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_file_input_errors import _to_int, encrypt_funcs


class EncryptFileEmptyMeasuredTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_encrypt_file(self, warmup_count, encrypt_steps):
        """Run encrypt_file with count=0 (prompt bypassed). Returns a tuple
        (calls, decrypt_inits, decrypts, destroyed, memsets, data_addrs,
        output, error)."""
        calls = []
        state = {}
        decrypt_inits = []
        decrypts = []
        destroyed = []
        funcs, memsets = encrypt_funcs(calls, encrypt_steps, state)

        real_destroy = funcs["C_DestroyObject"]

        def logging_destroy(session, handle):
            destroyed.append(_to_int(handle))
            return real_destroy(session, handle)

        funcs["C_DestroyObject"] = logging_destroy

        real_decrypt_init = funcs["C_DecryptInit"]

        def logging_decrypt_init(*args):
            decrypt_inits.append(args)
            return real_decrypt_init(*args)

        funcs["C_DecryptInit"] = logging_decrypt_init

        real_decrypt = funcs["C_Decrypt"]

        def logging_decrypt(*args):
            decrypts.append(args)
            return real_decrypt(*args)

        funcs["C_Decrypt"] = logging_decrypt

        data_addrs = []
        real_read = app.read_file_into_wipeable_buffer

        def spy_read(file_path):
            data_buffer, file_size = real_read(file_path)
            data_addrs.append(ctypes.cast(data_buffer, ctypes.c_void_p).value)
            return data_buffer, file_size

        inputs = iter([str(self.file_path), "0", "0"])  # path, mode, algorithm
        out = io.StringIO()
        error = None
        orig_memset = ctypes.memset

        def logging_memset(addr, value, size):
            memsets.append(
                (ctypes.cast(addr, ctypes.c_void_p).value if not isinstance(addr, int) else addr, size)
            )
            return orig_memset(addr, value, size)

        with mock.patch("builtins.input", lambda *a: next(inputs)), \
             mock.patch.object(app, "prompt_operation_count", lambda action: 0), \
             mock.patch.object(app, "prompt_warmup_count", lambda: warmup_count), \
             mock.patch.object(app, "read_file_into_wipeable_buffer", spy_read), \
             mock.patch.object(ctypes, "memset", logging_memset), \
             redirect_stdout(out):
            try:
                app.encrypt_file(1, funcs, 1)
            except BaseException as exc:  # noqa: BLE001 - recorded, asserted by callers
                error = exc
        return calls, decrypt_inits, decrypts, destroyed, memsets, data_addrs, out.getvalue(), error

    def encrypt_call_addrs(self, calls):
        return [entry[1] for entry in calls if entry[0] == "encrypt"]

    def assert_common_cleanup(self, destroyed, memsets, data_addrs):
        self.assertEqual(destroyed, [1], "the secret key must be destroyed exactly once")
        wiped = {entry[0] for entry in memsets}
        for addr in data_addrs:
            self.assertIn(addr, wiped, f"plaintext buffer at {addr} was never wiped")

    def test_warmup_completes_then_empty_measured_guard_raises(self):
        # warmup=1: the warmup encryption runs, then the empty measured list
        # must raise the diagnostic error instead of a silent zero-operation
        # "success"; no self-check (C_DecryptInit/C_Decrypt) may run.
        calls, decrypt_inits, decrypts, destroyed, memsets, data_addrs, output, error = \
            self.run_encrypt_file(1, [("ok", 0)])
        self.assertIsInstance(error, app.PKCS11Error)
        self.assertIn("Нет ни одной операции шифрования", str(error))
        self.assertEqual(len(self.encrypt_call_addrs(calls)), 1, "only the warmup encryption must run")
        self.assertEqual(decrypt_inits, [], "self-check must not run with an empty measured list")
        self.assertEqual(decrypts, [])
        self.assert_common_cleanup(destroyed, memsets, data_addrs)

    def test_warmup_retry_buffer_wiped_exactly_once_then_guard(self):
        # warmup=2 with a mid-sequence CKR_BUFFER_TOO_SMALL retry: the whole
        # warmup sequence must complete (3 C_Encrypt calls total), the retry
        # buffer must be wiped EXACTLY ONCE (single-wipe contract), the main
        # ciphertext buffer and plaintext must be wiped, and the guard must
        # fire afterwards without any self-check attempt.
        # Plaintext is 140 bytes, fake ciphertext is 148 bytes; the fake
        # reports "too small" with needed=148 and succeeds on the retry with
        # an exact-fit buffer.
        calls, decrypt_inits, decrypts, destroyed, memsets, data_addrs, output, error = \
            self.run_encrypt_file(2, [("ok", 0), ("too_small", 148), ("ok", 0)])
        self.assertIsInstance(error, app.PKCS11Error)
        self.assertIn("Нет ни одной операции шифрования", str(error))
        addrs = self.encrypt_call_addrs(calls)
        self.assertEqual(len(addrs), 3, "warmup sequence including the retry must complete")
        main_addr, retry_addr = addrs[0], addrs[2]
        self.assertNotEqual(retry_addr, main_addr, "the retry C_Encrypt must target a separate retry buffer")
        wipe_counts = {}
        for addr, _size in memsets:
            wipe_counts[addr] = wipe_counts.get(addr, 0) + 1
        self.assertEqual(wipe_counts.get(retry_addr), 1, "warmup retry buffer must be wiped exactly once")
        self.assertEqual(wipe_counts.get(main_addr), 1, "main ciphertext buffer must be wiped exactly once")
        self.assertEqual(decrypt_inits, [])
        self.assertEqual(decrypts, [])
        self.assert_common_cleanup(destroyed, memsets, data_addrs)

    def test_multiple_warmup_operations_without_retry_then_guard(self):
        # warmup=2 without any retry: exactly two C_Encrypt calls, then the
        # guard; cleanup identical (key destroyed once, buffers wiped).
        calls, decrypt_inits, decrypts, destroyed, memsets, data_addrs, output, error = \
            self.run_encrypt_file(2, [("ok", 0), ("ok", 0)])
        self.assertIsInstance(error, app.PKCS11Error)
        self.assertIn("Нет ни одной операции шифрования", str(error))
        self.assertEqual(len(self.encrypt_call_addrs(calls)), 2)
        self.assertEqual(decrypt_inits, [])
        self.assertEqual(decrypts, [])
        self.assert_common_cleanup(destroyed, memsets, data_addrs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
