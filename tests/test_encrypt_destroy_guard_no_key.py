"""Red-check regression: the `if key_handle:` guard in encrypt_file's finally.

encrypt_file initializes key_handle = None and assigns it only after a
successful C_GenerateKey. The finally-block must call C_DestroyObject ONLY
when a key handle was actually obtained (PKCS#11 handle 0 is invalid, so a
falsy handle means "no key exists"). This negative branch was previously
uncovered by the whole suite, so losing the guard would go unnoticed:

- a C_GenerateKey failure would trigger C_DestroyObject(session, None) —
  an extra call with an invalid handle — and, because the fake rv would be
  nonzero (or the real module's rv would be), a spurious
  "Предупреждение при очистке после исходной ошибки" on stderr, misleading
  the user into believing the cleanup itself failed;
- on a broken module that reports CKR_OK with handle 0 for the whole
  sequence (keygen + warmup + measured + self-check), the success output
  would be replaced by PKCS11Error("C_DestroyObject(...)").

Contract (covered here for every no-key path):
- C_DestroyObject is attempted exactly 0 times when no valid key handle
  exists;
- every sensitive buffer allocated so far (plaintext data buffer, main
  ciphertext buffer) is still wiped;
- the ORIGINAL error (C_GenerateKey / C_EncryptInit) propagates unchanged;
- no spurious cleanup warning is printed;
- holds on multi-step sequences (keygen + encrypt attempts), not only on
  the single-call failure.
"""
import ctypes
import io
import pathlib
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import app
from test_encrypt_retry_wipe_order import encrypt_funcs

FILE_SIZE = 140  # b"PLAINTEXT-DATA" * 10
CIPHERTEXT_CAPACITY = FILE_SIZE + app.MAX_CIPHERTEXT_OVERHEAD


class EncryptDestroyGuardNoKeyTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = pathlib.Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make_funcs(self, generate_key=None, steps=(("ok", 0),), init_results=None):
        events = []
        state = {}
        funcs = encrypt_funcs(events, list(steps), state, init_results=init_results)
        state["destroys"] = 0
        if generate_key is not None:
            funcs["C_GenerateKey"] = generate_key
        memsets = []
        orig_memset = ctypes.memset

        def logging_memset(addr, value, size):
            memsets.append(
                (ctypes.cast(addr, ctypes.c_void_p).value if not isinstance(addr, int) else addr, size)
            )
            return orig_memset(addr, value, size)

        return funcs, state, memsets, logging_memset

    def _run(self, funcs, logging_memset):
        seq = iter([str(self.file_path), "2", "1", "0", "0"])  # count=2, warmup=1
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("builtins.input", lambda *a: next(seq)), \
             mock.patch.object(ctypes, "memset", logging_memset), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.encrypt_file(1, funcs, 1)
                error = None
            except BaseException as raised:
                error = raised
        return error, out.getvalue(), err.getvalue()

    def test_failed_keygen_skips_destroy_and_wipes_buffers(self):
        # C_GenerateKey fails: no key exists, nothing to destroy.
        def failing_keygen(session, mechanism, template, tlen, phandle):
            return 0x00000002  # CKR_GENERAL_ERROR

        funcs, state, memsets, logging_memset = self._make_funcs(generate_key=failing_keygen)
        error, out, err = self._run(funcs, logging_memset)

        # No C_DestroyObject attempt at all: the guard must skip it.
        self.assertEqual(state["destroys"], 0)
        # The ORIGINAL error propagates with its own diagnostics.
        self.assertIsNotNone(error)
        self.assertIn("C_GenerateKey", str(error))
        self.assertNotIn("C_DestroyObject", str(error))
        # Sensitive buffers allocated before the failure are wiped.
        sizes = [size for _, size in memsets]
        self.assertIn(FILE_SIZE, sizes, "plaintext data buffer was not wiped")
        self.assertIn(CIPHERTEXT_CAPACITY, sizes, "ciphertext buffer was not wiped")
        # No spurious cleanup warning: there was nothing to clean up.
        self.assertNotIn("Предупреждение при очистке", err)
        self.assertNotIn("успешно", out)

    def test_zero_handle_keygen_encrypt_failure_skips_destroy(self):
        # Broken module: C_GenerateKey returns CKR_OK with invalid handle 0;
        # the following C_EncryptInit fails. Multi-step sequence: keygen then
        # a failed encryption attempt — still no key to destroy.
        def zero_handle_keygen(session, mechanism, template, tlen, phandle):
            handle = ctypes.cast(phandle, ctypes.POINTER(app.CK_OBJECT_HANDLE))
            handle[0] = app.CK_OBJECT_HANDLE(0)
            return app.CKR_OK

        funcs, state, memsets, logging_memset = self._make_funcs(
            generate_key=zero_handle_keygen,
            init_results=[app.CKR_SESSION_HANDLE_INVALID],
        )
        error, out, err = self._run(funcs, logging_memset)

        self.assertEqual(state["destroys"], 0)
        # The sequence really reached the encrypt attempt.
        self.assertIn("C_EncryptInit", str(error))
        self.assertNotIn("C_DestroyObject", str(error))
        sizes = [size for _, size in memsets]
        self.assertIn(FILE_SIZE, sizes, "plaintext data buffer was not wiped")
        self.assertIn(CIPHERTEXT_CAPACITY, sizes, "ciphertext buffer was not wiped")
        self.assertNotIn("Предупреждение при очистке", err)

    def test_zero_handle_broken_module_success_path_skips_destroy(self):
        # Broken module: CKR_OK with handle 0 for the WHOLE sequence
        # (keygen + warmup + 2 measured + decrypt self-check). The operation
        # completes; the guard must not turn the success into a
        # C_DestroyObject error, and no destroy attempt may happen.
        def zero_handle_keygen(session, mechanism, template, tlen, phandle):
            handle = ctypes.cast(phandle, ctypes.POINTER(app.CK_OBJECT_HANDLE))
            handle[0] = app.CK_OBJECT_HANDLE(0)
            return app.CKR_OK

        funcs, state, memsets, logging_memset = self._make_funcs(
            generate_key=zero_handle_keygen,
        )
        error, out, err = self._run(funcs, logging_memset)

        self.assertIsNone(error)
        self.assertEqual(state["destroys"], 0)
        self.assertIn("Самопроверка расшифрованием: успешно", out)
        self.assertNotIn("Предупреждение при очистке", err)
        # All buffers wiped exactly once at teardown of the function.
        sizes = [size for _, size in memsets]
        self.assertIn(FILE_SIZE, sizes)
        self.assertIn(CIPHERTEXT_CAPACITY, sizes)


if __name__ == "__main__":
    unittest.main()
