"""Regression tests: the `else ""` branch of the signature_base64 expression
in sign_file was unreachable and must stay removed.

Contract:
- sign_file always computes signature_base64 unconditionally from the wipeable
  ctypes buffer last_signature_bytes. The former conditional
  `... if last_signature_length else ""` was unreachable dead code:
  `last_signature_length` is assigned only after the measured-loop guard
  `if signature_length == 0: raise InvalidModuleLengthError(...)` and the
  empty-measured guard guarantees at least one measured iteration, so at the
  conditional site `last_signature_length >= 1` always holds. Per the series
  contract (HANDOFF.md, precedents a111f43/71298c5) a branch that no test can
  ever cover must be removed.

Tests:
- static red-check: the dead conditional `if last_signature_length` is absent
  from the sign_file source (behavioral output is identical with and without
  the dead branch, so the source contract is the regression detector);
- behavioral, full success sequence (warmup + measured + retry + self-check):
  the Base64 section is printed and matches the last measured signature;
- negative case: a zero-length signature from the (untrusted) module is
  rejected with InvalidModuleLengthError before any Base64 computation, with
  no Base64 section in the output;
- cleanup: on both paths every signature buffer seen by C_Sign and the Base64
  source buffer handed to C_Verify are wiped (no leftover unwiped buffers).
"""
import base64
import ctypes
import inspect
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_file_input_errors import sign_pair_funcs


class SignBase64DeadBranchTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_sign_file(self, warmup_count, count, sign_steps, verify_rv=app.CKR_OK):
        """Run sign_file. Returns (calls, verify_addrs, memsets, output,
        stderr, error)."""
        calls = []
        verify_addrs = []
        verify_data = []
        funcs = sign_pair_funcs(sign_steps, calls, verify_data)

        def verify(session, data, data_len, sig, sig_len):
            verify_addrs.append(ctypes.cast(sig, ctypes.c_void_p).value)
            if verify_rv != app.CKR_OK:
                return verify_rv
            return orig_verify(session, data, data_len, sig, sig_len)

        orig_verify = funcs["C_Verify"]
        funcs["C_Verify"] = verify

        orig_memset = ctypes.memset
        memsets = []

        def logging_memset(addr, value, size):
            memsets.append(ctypes.cast(addr, ctypes.c_void_p).value)
            return orig_memset(addr, value, size)

        inputs = iter([str(self.file_path), str(warmup_count), ""])
        out, err = io.StringIO(), io.StringIO()
        error = None
        with mock.patch.object(ctypes, "memset", logging_memset), \
             mock.patch("builtins.input", lambda *a: next(inputs)), \
             mock.patch.object(app, "prompt_operation_count", lambda action: count), \
             mock.patch.object(app, "prompt_warmup_count", lambda: warmup_count), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.sign_file(1, funcs, 1)
            except app.PKCS11Error as exc:
                error = exc
        return calls, verify_addrs, memsets, out.getvalue(), err.getvalue(), error

    def test_dead_conditional_is_absent_from_source(self):
        # Red-check: the removed else-branch is unreachable, so behavior is
        # identical with and without it; the only possible regression is the
        # dead conditional reappearing in the source.
        source = inspect.getsource(app.sign_file)
        self.assertNotIn(
            "if last_signature_length",
            source,
            "sign_file contains the unreachable `if last_signature_length` "
            "conditional: per the series contract an uncoverable branch must "
            "be removed, not guarded (precedents a111f43/71298c5)",
        )

    def test_success_sequence_prints_base64_of_last_measured_signature(self):
        # Warmup(1) + measured(2) with retry iterations: the success path must
        # print the Base64 of the LAST measured signature (multi-operation
        # sequence, not a single call).
        steps = [
            ("ok", b"A" * 256),
            ("too_small", 300), ("ok", b"B" * 300),
            ("too_small", 300), ("ok", b"C" * 300),
        ]
        calls, verify_addrs, memsets, output, err, error = self.run_sign_file(1, 2, steps)
        self.assertIsNone(error)
        self.assertIn("Самопроверка подписи: успешно", output)
        printed = output.split("Подпись (Base64):")[1]
        expected = base64.b64encode(b"C" * 300).decode("ascii")
        self.assertEqual(printed.replace("\n", "").strip(), expected)

    def test_zero_length_signature_rejected_before_base64(self):
        # Negative case: the untrusted module reports a zero-length signature
        # with CKR_OK. The measured-loop guard must raise
        # InvalidModuleLengthError before any Base64 computation, so the user
        # sees the diagnostic and no Base64 section is printed.
        steps = [("ok", b"S" * 256), ("ok", b"")]
        calls, verify_addrs, memsets, output, err, error = self.run_sign_file(1, 2, steps)
        self.assertIsNotNone(error)
        self.assertIsInstance(error, app.InvalidModuleLengthError)
        self.assertIn("некорректную длину подписи: 0", str(error))
        self.assertNotIn("Подпись (Base64):", output)
        # No C_Verify call: the zero-length signature is rejected before the
        # self-check is attempted.
        self.assertEqual(verify_addrs, [])
        # Cleanup: buffers that did receive a signature are still wiped.
        sign_addrs = {addr for kind, addr in calls if kind == "sign"}
        self.assertTrue(sign_addrs)
        for addr in sign_addrs:
            self.assertIn(addr, memsets, f"signature buffer at {addr} was never wiped")

    def test_success_sequence_wipes_all_signature_buffers(self):
        # Cleanup on the success path of the same multi-operation sequence:
        # every C_Sign output buffer and the Base64 source buffer handed to
        # C_Verify must be wiped exactly once via finally.
        steps = [
            ("ok", b"A" * 256),
            ("too_small", 300), ("ok", b"B" * 300),
            ("too_small", 300), ("ok", b"C" * 300),
        ]
        calls, verify_addrs, memsets, output, err, error = self.run_sign_file(1, 2, steps)
        self.assertIsNone(error)
        sign_addrs = {addr for kind, addr in calls if kind == "sign"}
        for addr in sign_addrs:
            self.assertIn(addr, memsets, f"signature buffer at {addr} was never wiped")
        self.assertEqual(len(verify_addrs), 1)
        self.assertIn(verify_addrs[0], memsets, "Base64 source buffer was never wiped")


if __name__ == "__main__":
    unittest.main(verbosity=2)
