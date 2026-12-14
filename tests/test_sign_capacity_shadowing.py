"""Regression tests: the measured sign loop of sign_file must not rebind the
preflight `signature_capacity`.

Contract:
- sign_file computes the signature buffer capacity ONCE in preflight
  (signature_buffer_length, validated against the untrusted CKA_MODULUS_BITS)
  and allocates the main signature buffer and every output_lengths entry from
  it. The per-iteration validation of the untrusted ulSignatureLen must use
  the capacity of the buffer that actually received THIS signature (main
  buffer or CKR_BUFFER_TOO_SMALL retry buffer) under a DISTINCT name
  (effective_capacity): rebinding `signature_capacity` inside the measured
  loop shadows the preflight value. The shadowing was behavior-preserving at
  the time of the fix (the value is always assigned before use within the
  same iteration), but any future edit reading `signature_capacity` after the
  loop would silently get the last iteration's value instead of the
  preflight-validated main-buffer capacity — the mirror-divergence defect
  class of 2c45d37/a989316/110e3d1 documented in HANDOFF.md.

Tests:
- static: sign_file assigns `signature_capacity` exactly once (the preflight
  line); this is the red-check for the shadowing regression;
- behavioral, multi-operation sequence with a retry iteration followed by a
  non-retry iteration (success path): verification uses the LAST signature,
  and each sensitive buffer (data, main signature, retry) is wiped exactly
  once ("ровно одно затирание");
- behavioral, error path: an inflated ulSignatureLen reported on the
  non-retry iteration AFTER a retry iteration is rejected against the MAIN
  buffer capacity (256 for RSA), not any stale retry capacity; C_Verify is
  not called and all sensitive buffers are wiped exactly once.
"""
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
from test_file_input_errors import _to_int, sign_pair_funcs

RSA_CAPACITY = app.RSA_MODULUS_BITS // 8
DATA_SIZE = len(b"PLAINTEXT-DATA" * 10)


def inflate_last_sign_only(base_funcs, extra, call_index):
    """Wrap C_Sign so only the `call_index`-th successful call reports a
    length inflated by `extra` bytes (simulating a faulty module on one
    specific operation of a multi-operation sequence)."""
    orig_sign = base_funcs["C_Sign"]
    state = {"n": 0}

    def selective_inflating_sign(session, data, size, output, output_length):
        index = state["n"]
        state["n"] += 1
        rv = orig_sign(session, data, size, output, output_length)
        if rv == app.CKR_OK and index == call_index:
            ol = ctypes.cast(output_length, ctypes.POINTER(app.CK_ULONG))
            ol[0] = app.CK_ULONG(_to_int(ol[0]) + extra)
        return rv

    base_funcs["C_Sign"] = selective_inflating_sign
    return base_funcs


class SignCapacityShadowingTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_sign_file_capacity_assigned_exactly_once(self):
        # Red-check: with the pre-fix code the measured loop rebound
        # `signature_capacity` to the per-iteration receiving-buffer size,
        # shadowing the preflight-validated capacity.
        source = inspect.getsource(app.sign_file)
        assignments = [
            line.strip()
            for line in source.splitlines()
            if re.match(r"signature_capacity\s*=", line.strip())
        ]
        self.assertEqual(
            len(assignments),
            1,
            "sign_file must assign signature_capacity exactly once "
            f"(preflight); found: {assignments}",
        )
        self.assertIn("signature_buffer_length", assignments[0])

    def run_sign_file(self, warmup_count, count, sign_steps, wrap=None):
        calls = []
        verify_out = []
        funcs = sign_pair_funcs(sign_steps, calls, verify_out)
        if wrap is not None:
            wrap(funcs)

        orig_memset = ctypes.memset
        memsets = []

        def logging_memset(addr, value, size):
            memsets.append(_to_int(size))
            return orig_memset(addr, value, size)

        inputs = iter([str(self.file_path), ""])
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
        return verify_out, memsets, out.getvalue(), err.getvalue(), error

    def test_mixed_sequence_retry_then_plain_succeeds_and_wipes_once(self):
        # Warmup: plain 256. Measured op 1 retries into a 300-byte buffer,
        # measured op 2 is plain: the last (plain) signature must be the one
        # verified and printed, and every sensitive buffer must be wiped
        # exactly once.
        steps = [
            ("ok", b"W" * RSA_CAPACITY),                                # warmup
            ("too_small", 300), ("ok", b"B" * 300),                     # measured op 1 (retry)
            ("ok", b"C" * RSA_CAPACITY),                                # measured op 2
        ]
        verify_out, memsets, output, err, error = self.run_sign_file(1, 2, steps)
        self.assertIsNone(error)
        self.assertEqual(verify_out, [b"C" * RSA_CAPACITY])
        self.assertIn("Самопроверка подписи: успешно", output)
        self.assertIn(str(RSA_CAPACITY), output)  # "Размер последней подписи"
        # "ровно одно затирание": data buffer и retry buffer — по одному
        # разу; размер 256 затирается дважды (главный буфер подписи и
        # затираемая копия last_signature_bytes — по контракту обе в
        # sensitive_buffers).
        self.assertEqual(memsets.count(DATA_SIZE), 1, "data buffer wiped once")
        self.assertEqual(memsets.count(RSA_CAPACITY), 2,
                         "main signature buffer + copy wiped once each")
        self.assertEqual(memsets.count(300), 1, "retry buffer wiped once")

    def test_inflated_length_on_plain_iteration_after_retry_rejects_and_wipes_once(self):
        # After a retry iteration, a plain iteration reports RSA_CAPACITY+16.
        # The validation must compare against the MAIN buffer capacity (256),
        # not a stale retry capacity (300): C_Verify must not run, and data,
        # main signature and retry buffers must each be wiped exactly once.
        steps = [
            ("ok", b"W" * RSA_CAPACITY),                                # warmup
            ("too_small", 300), ("ok", b"B" * 300),                     # measured op 1 (retry)
            ("ok", b"E" * RSA_CAPACITY),                                # measured op 2 (inflated)
        ]
        verify_out, memsets, output, err, error = self.run_sign_file(
            1, 2, steps,
            wrap=lambda f: inflate_last_sign_only(f, 16, call_index=3),
        )
        self.assertIsInstance(error, app.InvalidModuleLengthError)
        self.assertNotIsInstance(error, app.SelfCheckError)
        self.assertIn(
            f"{RSA_CAPACITY + 16} > ёмкости буфера {RSA_CAPACITY}", str(error)
        )
        self.assertEqual(verify_out, [], "C_Verify must not be called")
        self.assertEqual(memsets.count(DATA_SIZE), 1, "data buffer wiped once")
        self.assertEqual(memsets.count(RSA_CAPACITY), 1, "main signature buffer wiped once")
        self.assertEqual(memsets.count(300), 1, "retry buffer wiped once")


if __name__ == "__main__":
    unittest.main()
