"""Regression tests: sign_file must NOT re-wrap InvalidModuleLengthError.

Contract (v2.12): an invalid result length reported by the untrusted PKCS#11
module is a separate error class (InvalidModuleLengthError) and must never be
masked as a routine self-check failure (SelfCheckError). In sign_file the
self-check region therefore re-raises InvalidModuleLengthError before the
generic `except PKCS11Error` handler, which would otherwise re-wrap it into
SelfCheckError with a misleading stderr message ("Самопроверка подписи не
выполнена"). The guard looks redundant on a casual read (InvalidModuleLengthError
IS a PKCS11Error subclass) and is a deletion trap for future cleanups; the
mirrored guard in encrypt_file is already covered (bfdf400), the sign_file one
was not (coverage: line 1889) — the exact mirrored-divergence class that
produced the 2c45d37/a989316 defect series.

Behavior pinned here:
- an InvalidModuleLengthError raised in the self-check region propagates
  unchanged (not SelfCheckError), with no result output and no
  "Самопроверка подписи" stderr diagnostics;
- every sensitive buffer (file data, signature, signature copy, retry buffer)
  is wiped exactly once on that error path;
- the distinction is preserved: a genuine PKCS11Error from C_VerifyInit is
  still re-wrapped into SelfCheckError;
- multi-operation sequences (warmup + measured with a retry) keep the contract.
"""
import builtins
import ctypes
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_file_input_errors import sign_pair_funcs
from test_sign_print_after_wipe import make_print_recorder


class SignModuleLengthNotMaskedTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)
        self.events = []

    def tearDown(self):
        self.tmpdir.cleanup()

    def _logging_memset(self):
        orig_memset = ctypes.memset

        def logging_memset(addr, value, size):
            self.events.append(("memset", ctypes.cast(addr, ctypes.c_void_p).value))
            return orig_memset(addr, value, size)

        return logging_memset

    def _run(self, funcs, warmup_count, count, expect_error=False):
        recorder = make_print_recorder(self.events)
        inputs = iter([str(self.file_path), ""])
        out, err = io.StringIO(), io.StringIO()
        error = None
        with mock.patch.object(ctypes, "memset", self._logging_memset()), \
             mock.patch("builtins.print", recorder), \
             mock.patch("builtins.input", lambda *a: next(inputs)), \
             mock.patch.object(app, "prompt_operation_count", lambda action: count), \
             mock.patch.object(app, "prompt_warmup_count", lambda: warmup_count), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.sign_file(1, funcs, 1)
            except app.PKCS11Error as exc:
                error = exc
                if not expect_error:
                    raise
        self.stderr = err.getvalue()
        return error

    def _print_texts(self):
        return [text for kind, text in self.events if kind == "print"]

    def _wipes(self):
        counts = {}
        for kind, addr in self.events:
            if kind == "memset":
                counts[addr] = counts.get(addr, 0) + 1
        return counts

    def test_module_length_error_not_rewrapped_as_selfcheck(self):
        # Negative case: the self-check region raises InvalidModuleLengthError.
        # It must propagate as-is (the guard at the old line 1889): no re-wrap
        # into SelfCheckError, no "Самопроверка подписи" stderr diagnostics and
        # no result output on the error path.
        calls, verify_out = [], []
        funcs = sign_pair_funcs([("ok", b"W" * 256), ("ok", b"S" * 256)], calls, verify_out)
        injected = app.InvalidModuleLengthError(
            "Модуль вернул некорректную длину подписи для самопроверки: 0"
        )
        with mock.patch.object(app, "verify_signature", side_effect=injected):
            error = self._run(funcs, 1, 1, expect_error=True)
        self.assertIsNotNone(error, "InvalidModuleLengthError must propagate")
        self.assertIs(error, injected, "the original exception instance must propagate")
        self.assertIsInstance(error, app.InvalidModuleLengthError)
        self.assertNotIsInstance(error, app.SelfCheckError)
        self.assertEqual(verify_out, [], "real C_Verify must not be called")
        texts = self._print_texts()
        self.assertFalse(
            any("Самопроверка подписи" in text for text in texts),
            "self-check failure diagnostics printed for a module-length error",
        )
        self.assertNotIn("Самопроверка подписи: успешно", texts)
        self.assertFalse(
            any("Подпись (Base64)" in text for text in texts),
            "result Base64 was printed on the module-length error path",
        )
        # Cleanup: data (140), signature (256) and the signature copy (256)
        # are wiped exactly once each despite the exception.
        wipes = self._wipes()
        self.assertEqual(len(wipes), 3)
        for addr, n in wipes.items():
            self.assertEqual(n, 1, f"buffer at {addr} was wiped {n} times")

    def test_genuine_pkcs11_error_still_becomes_selfcheck(self):
        # Contrast case: a regular PKCS11Error from C_VerifyInit must still be
        # re-wrapped into SelfCheckError — the routing distinguishes the two
        # classes, it does not bypass the self-check handling entirely.
        calls, verify_out = [], []
        funcs = sign_pair_funcs([("ok", b"W" * 256), ("ok", b"S" * 256)], calls, verify_out)
        funcs["C_VerifyInit"] = lambda *_: 5  # CKR_GENERAL_ERROR
        error = self._run(funcs, 1, 1, expect_error=True)
        self.assertIsNotNone(error)
        self.assertIsInstance(error, app.SelfCheckError)
        self.assertNotIsInstance(error, app.InvalidModuleLengthError)
        self.assertTrue(
            any("Самопроверка подписи не выполнена" in text for text in self._print_texts()),
            "regular PKCS11Error must still be re-wrapped with self-check diagnostics",
        )
        # Cleanup: the same three buffers, wiped exactly once each.
        wipes = self._wipes()
        self.assertEqual(len(wipes), 3)
        for addr, n in wipes.items():
            self.assertEqual(n, 1, f"buffer at {addr} was wiped {n} times")

    def test_module_length_error_after_retry_sequence(self):
        # Multi-operation sequence (warmup 1 + measured 2, first measured op
        # goes through CKR_BUFFER_TOO_SMALL retry): the module-length error is
        # raised only at the self-check stage, so the sequence exercises the
        # retry lifecycle (proactive wipe before the second operation) and the
        # error routing together.
        calls, verify_out = [], []
        funcs = sign_pair_funcs(
            [
                ("ok", b"W" * 256),                      # warmup
                ("too_small", 300), ("ok", b"A" * 300),  # measured op 1 (retry)
                ("ok", b"B" * 256),                      # measured op 2
            ],
            calls,
            verify_out,
        )
        injected = app.InvalidModuleLengthError(
            "Модуль вернул некорректную длину подписи для самопроверки: 0"
        )
        with mock.patch.object(app, "verify_signature", side_effect=injected):
            error = self._run(funcs, 1, 2, expect_error=True)
        self.assertIs(error, injected)
        self.assertIsInstance(error, app.InvalidModuleLengthError)
        self.assertNotIsInstance(error, app.SelfCheckError)
        self.assertEqual(verify_out, [])
        # Cleanup: data (140), signature (256), signature copy (256) and the
        # retry buffer (300) — 4 distinct addresses, each wiped exactly once.
        # The retry buffer must have been wiped (proactively, before the
        # second operation), not leaked on the error path.
        wipes = self._wipes()
        retry_addr = calls[2][1]
        main_buffer = calls[0][1]
        self.assertNotEqual(retry_addr, main_buffer)
        self.assertIn(retry_addr, wipes, "retry buffer was never wiped")
        self.assertEqual(len(wipes), 4)
        for addr, n in wipes.items():
            self.assertEqual(n, 1, f"buffer at {addr} was wiped {n} times")
        texts = self._print_texts()
        self.assertNotIn("Самопроверка подписи: успешно", texts)


if __name__ == "__main__":
    unittest.main()
