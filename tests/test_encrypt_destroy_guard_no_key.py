"""Key generation errors stop the benchmark without destroying an invalid handle."""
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

    def test_zero_handle_stops_before_encryption_and_skips_destroy(self):
        # C_GenerateKey returns CKR_OK but leaves the handle at CK_INVALID_HANDLE.
        funcs, state, memsets, logging_memset = self._make_funcs(
            generate_key=lambda *_: app.CKR_OK,
        )
        funcs["C_EncryptInit"] = mock.Mock(return_value=app.CKR_OK)
        error, out, err = self._run(funcs, logging_memset)
        self.assertIsInstance(error, app.PKCS11Error)
        self.assertIn("C_GenerateKey", str(error))
        funcs["C_EncryptInit"].assert_not_called()
        self.assertEqual(state["destroys"], 0)
        self.assertNotIn("успешно", out)
        self.assertNotIn("Предупреждение при очистке", err)
        sizes = [size for _, size in memsets]
        self.assertIn(FILE_SIZE, sizes)
        self.assertIn(CIPHERTEXT_CAPACITY, sizes)


if __name__ == "__main__":
    unittest.main()
