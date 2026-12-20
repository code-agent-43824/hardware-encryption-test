"""Regression tests: dead result initializations in sign_file/encrypt_file
must stay removed.

Contract:
- sign_file assigned `last_signature_length = 0` and `last_signature_source =
  signature` before the measured loop, and encrypt_file assigned `last_params
  = b""`, `last_output_length = 0`, `last_output_preview_base64 = ""` before
  its try-block. Every one of these variables is assigned before its first use
  on the only path that reaches the post-finally output (the measured loop is
  guaranteed non-empty by the "Нет ни одной операции" guard, itself covered
  behaviorally via a patched prompt_operation_count), so the initializations
  were dead code. Per the series contract (HANDOFF.md, precedents
  a111f43/71298c5/07cf183) dead code must be removed: a stale initial value
  surviving a future refactor (loop made skippable, early return inserted)
  would silently print a wrong result (e.g. a zero-length "last signature"
  or another operation's parameters) instead of failing loudly with NameError.
  The mirror-image duplication of these initializations in the
  encrypt_file/sign_file pair was the historical source of divergent fixes
  (2c45d37/a989316/bd53428), so both sides are removed consistently.

Tests:
- static red-check: the dead initializations are absent from both sources
  (behavior is identical with and without them, so the source contract is the
  regression detector);
- behavioral, full success sequences (warmup + measured + retry) for BOTH
  functions: the printed last-result values match the LAST measured
  operation, proving the removal did not change the output contract;
- negative case for both functions: count=0 (patched prompt, programmatic
  call) raises the diagnostic PKCS11Error before any output section, without
  NameError from the removed initializations;
- cleanup: on every path all output buffers seen by C_Sign/C_Encrypt are
  wiped exactly via the finally-block path.
"""
import base64
import ctypes
import inspect
import io
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_encrypt_output_contract import _to_int, encrypt_funcs
from test_file_input_errors import sign_pair_funcs

_real_memset = ctypes.memset


class DeadResultInitSourceTests(unittest.TestCase):
    def test_dead_inits_absent_from_sign_file_source(self):
        source = inspect.getsource(app.sign_file)
        self.assertNotIn(
            "last_signature_length = 0",
            source,
            "sign_file contains the dead `last_signature_length = 0` "
            "initialization: the measured loop always overwrites it before "
            "first use (series contract: dead code must be removed, "
            "precedents a111f43/71298c5/07cf183)",
        )
        # Exact-indentation match: the loop's legitimate `else:` branch
        # (deeper indent) keeps assigning last_signature_source; only the
        # loop-level dead initialization is forbidden.
        self.assertIsNone(
            re.search(r"^ {8}last_signature_source = signature$", source, flags=re.M),
            "sign_file contains the dead loop-level `last_signature_source = "
            "signature` initialization: the measured loop always overwrites "
            "it before first use (series contract: dead code must be "
            "removed, precedents a111f43/71298c5/07cf183)",
        )

    def test_dead_inits_absent_from_encrypt_file_source(self):
        source = inspect.getsource(app.encrypt_file)
        self.assertNotIn(
            "last_params = b\"\"",
            source,
            "encrypt_file contains the dead `last_params = b\"\"` "
            "initialization: it is always assigned before first use on the "
            "success path",
        )
        self.assertNotIn(
            "last_output_length = 0",
            source,
            "encrypt_file contains the dead `last_output_length = 0` "
            "initialization",
        )
        self.assertNotIn(
            "last_output_preview_base64 = \"\"",
            source,
            "encrypt_file contains the dead `last_output_preview_base64 = "
            "\"\"` initialization",
        )


class SignFileDeadInitBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_sign_file(self, warmup_count, count, sign_steps):
        calls = []
        verify_out = []
        funcs = sign_pair_funcs(sign_steps, calls, verify_out)
        memsets = []

        def logging_memset(addr, value, size):
            memsets.append(ctypes.cast(addr, ctypes.c_void_p).value)
            return _real_memset(addr, value, size)

        inputs = iter([str(self.file_path), str(warmup_count), ""])
        out = io.StringIO()
        error = None
        with mock.patch.object(ctypes, "memset", logging_memset), \
             mock.patch("builtins.input", lambda *a: next(inputs)), \
             mock.patch.object(app, "prompt_operation_count", lambda action: count), \
             redirect_stdout(out):
            try:
                app.sign_file(1, funcs, 1)
            except BaseException as exc:  # noqa: BLE001
                error = exc
        return calls, memsets, out.getvalue(), error

    def test_success_sequence_prints_last_measured_signature(self):
        # Multi-operation sequence (warmup + measured with retry): the
        # printed size and Base64 must come from the LAST measured operation.
        steps = [
            ("ok", b"A" * 256),
            ("too_small", 300), ("ok", b"B" * 300),
            ("too_small", 300), ("ok", b"C" * 300),
        ]
        calls, memsets, output, error = self.run_sign_file(1, 2, steps)
        self.assertIsNone(error)
        self.assertIn("Самопроверка подписи: успешно", output)
        self.assertIn("Размер последней подписи: 300 байт", output)
        printed = output.split("Подпись (Base64):")[1]
        self.assertEqual(printed.replace("\n", "").strip(), base64.b64encode(b"C" * 300).decode("ascii"))
        # Cleanup: every signature buffer seen by C_Sign is wiped.
        for kind, addr in calls:
            if kind == "sign":
                self.assertIn(addr, memsets, f"signature buffer at {addr} was never wiped")

    def test_zero_count_raises_clear_error_without_name_error(self):
        # Negative case: the empty-measured guard must still produce the
        # diagnostic PKCS11Error (not a NameError from the removed
        # initializations), print no result section, and leave no unwiped
        # signature buffer.
        calls, memsets, output, error = self.run_sign_file(1, 0, [("ok", b"S" * 256)])
        self.assertIsInstance(error, app.PKCS11Error)
        self.assertIn("Нет ни одной операции подписания", str(error))
        self.assertNotIn("Подпись (Base64):", output)
        self.assertNotIn("Размер последней подписи:", output)
        for kind, addr in calls:
            if kind == "sign":
                self.assertIn(addr, memsets, f"signature buffer at {addr} was never wiped")


class EncryptFileDeadInitBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.path = Path(self.tmpdir.name) / "data.bin"
        self.path.write_bytes(b"PLAINTEXT-DATA" * 10)
        self.plaintext_len = 140

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_encrypt_file(self, count, warmup_count, encrypt_steps):
        calls = []
        state = {}
        funcs = encrypt_funcs(calls, encrypt_steps, state)
        memsets = []

        def logging_memset(addr, value, size):
            memsets.append(ctypes.cast(addr, ctypes.c_void_p).value)
            return _real_memset(addr, value, size)

        # count is provided via the prompt_operation_count mock; input() only
        # serves path, warmup, mode, algorithm.
        inputs = iter([str(self.path), str(warmup_count), "0", "0"])
        out = io.StringIO()
        error = None
        with mock.patch.object(ctypes, "memset", logging_memset), \
             mock.patch("builtins.input", lambda *a: next(inputs)), \
             mock.patch.object(app, "prompt_operation_count", lambda action: count), \
             redirect_stdout(out):
            try:
                app.encrypt_file(1, funcs, 1)
            except BaseException as exc:  # noqa: BLE001
                error = exc
        return calls, state, memsets, out.getvalue(), error

    def test_success_sequence_prints_last_measured_operation_results(self):
        # Multi-operation sequence (warmup + measured with retry): the
        # printed ciphertext size and preview must come from the LAST
        # measured operation, matching the last C_Encrypt output.
        calls, state, memsets, output, error = self.run_encrypt_file(
            2, 1, [("ok", 0), ("too_small", 4096), ("ok", 0)]
        )
        self.assertIsNone(error)
        self.assertIn("Самопроверка расшифрованием: успешно", output)
        self.assertIn("Количество шифрований: 2", output)
        cipher_len = self.plaintext_len + 8
        self.assertIn(f"Размер последнего шифротекста: {cipher_len} байт", output)
        expected_preview = base64.b64encode(b"\xC1" * min(cipher_len, app.PREVIEW_CIPHERTEXT_BYTES)).decode("ascii")[:256]
        printed = output.split("Последний шифротекст (Base64, первые 256 символов):")[1].strip()
        self.assertEqual(printed, expected_preview)
        # Cleanup: every output buffer seen by C_Encrypt is wiped.
        for kind, addr in calls:
            if kind == "encrypt":
                self.assertIn(addr, memsets, f"ciphertext buffer at {addr} was never wiped")

    def test_zero_count_raises_clear_error_without_name_error(self):
        # Negative case: the empty-measured guard must still produce the
        # diagnostic PKCS11Error (not a NameError from the removed
        # initializations); no output section, no C_Encrypt, buffers wiped.
        calls, state, memsets, output, error = self.run_encrypt_file(0, 0, [])
        self.assertIsInstance(error, app.PKCS11Error)
        self.assertIn("Нет ни одной операции шифрования", str(error))
        self.assertNotIn("Последний шифротекст (Base64", output)
        self.assertNotIn("Размер последнего шифротекста:", output)
        self.assertEqual([c for c in calls if c[0] == "encrypt"], [])
        for kind, addr in calls:
            if kind == "encrypt":
                self.assertIn(addr, memsets, f"ciphertext buffer at {addr} was never wiped")


if __name__ == "__main__":
    unittest.main(verbosity=2)
