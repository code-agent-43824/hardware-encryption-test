"""Regression tests: sign_once must validate ulSignatureLen of the retry
C_Sign call itself (uniform contract with encrypt_with_generated_key).

Before the fix the CKR_BUFFER_TOO_SMALL retry path of sign_once returned the
length reported by the untrusted module without validation and without wiping
the retry buffer on failure; only the caller (sign_file) checked the length
before use. A direct or future caller of sign_once could receive a zero or
oversized length together with an unwiped retry buffer holding a signature.

Now sign_once rejects 0 and > needed inside its own try (wiping the retry
buffer before propagating) and never returns an unvalidated length or an
unwiped buffer. A length exactly equal to the retry capacity stays valid, and
multi-operation sequences through sign_file keep working.
"""
import ctypes
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_file_input_errors import _to_int, sign_pair_funcs


def scripted_funcs(script):
    """Fake PKCS#11 for direct sign_once calls: C_SignInit always OK; C_Sign
    follows `script` entries: ('too_small', needed) — report CKR_BUFFER_TOO_SMALL
    with the given size; ('ok', payload[, reported_len]) — write `payload`
    into the output buffer and report `reported_len` (default: len(payload)).
    A hostile module can LIE about the length, but this fake never writes
    past the caller-provided buffer. Records the output buffer address of
    every C_Sign call."""
    state = {"n": 0}
    calls = []

    def sign_init(session, mechanism, key):
        return app.CKR_OK

    def sign(session, data, size, output, output_length):
        calls.append(ctypes.cast(output, ctypes.c_void_p).value)
        step = script[min(state["n"], len(script) - 1)]
        state["n"] += 1
        ol = ctypes.cast(output_length, ctypes.POINTER(app.CK_ULONG))
        if step[0] == "too_small":
            ol[0] = app.CK_ULONG(step[1])
            return app.CKR_BUFFER_TOO_SMALL
        payload = step[1]
        ctypes.memmove(output, payload, len(payload))
        reported = step[2] if len(step) > 2 else len(payload)
        ol[0] = app.CK_ULONG(reported)
        return app.CKR_OK

    return {"C_SignInit": sign_init, "C_Sign": sign}, calls


class SignOnceRetryValidationTests(unittest.TestCase):
    CAPACITY = 256

    def run_sign_once(self, script):
        funcs, calls = scripted_funcs(script)
        data = (app.CK_BYTE * 16)(*b"0123456789abcdef")
        signature = (app.CK_BYTE * self.CAPACITY)()
        mechanism = app.CK_MECHANISM(0, None, app.CK_ULONG(0))
        memsets = []
        orig_memset = ctypes.memset

        def logging_memset(addr, value, size):
            memsets.append((ctypes.cast(addr, ctypes.c_void_p).value, _to_int(size)))
            return orig_memset(addr, value, size)

        result, error = None, None
        with mock.patch.object(ctypes, "memset", logging_memset):
            try:
                result = app.sign_once(
                    1, funcs, 7, mechanism,
                    ctypes.cast(data, app.CK_BYTE_PTR), app.CK_ULONG(16),
                    ctypes.cast(signature, app.CK_BYTE_PTR),
                    app.CK_ULONG(self.CAPACITY),
                )
            except app.PKCS11Error as exc:
                error = exc
        # calls[0] — основной буфер, calls[1] — retry-буфер (если был retry).
        return result, error, calls, memsets

    def test_zero_length_on_retry_raises_and_wipes_retry_buffer(self):
        # The retry C_Sign returns CKR_OK with length 0: sign_once itself must
        # raise InvalidModuleLengthError and wipe the retry buffer.
        result, error, calls, memsets = self.run_sign_once(
            [("too_small", 300), ("ok", b"")]
        )
        self.assertIsNone(result)
        self.assertIsInstance(error, app.InvalidModuleLengthError)
        self.assertNotIsInstance(error, app.SelfCheckError)
        self.assertIn("некорректную длину подписи: 0", str(error))
        self.assertIn("300", str(error))
        self.assertIn((calls[1], 300), memsets, "retry buffer must be wiped by sign_once")

    def test_inflated_length_on_retry_raises_and_wipes_retry_buffer(self):
        # The retry C_Sign returns CKR_OK but LIES about the length (316 while
        # only 300 bytes were written into the 300-byte retry buffer):
        # sign_once must raise before returning and wipe the retry buffer.
        result, error, calls, memsets = self.run_sign_once(
            [("too_small", 300), ("ok", b"B" * 300, 316)]
        )
        self.assertIsNone(result)
        self.assertIsInstance(error, app.InvalidModuleLengthError)
        self.assertIn("316 > ёмкости буфера 300", str(error))
        self.assertIn((calls[1], 300), memsets, "retry buffer must be wiped by sign_once")

    def test_valid_retry_returns_buffer_without_wipe(self):
        # A length exactly equal to the retry capacity is valid: sign_once
        # returns the retry buffer and must NOT wipe it (the caller owns it).
        result, error, calls, memsets = self.run_sign_once(
            [("too_small", 300), ("ok", b"B" * 300)]
        )
        self.assertIsNone(error)
        elapsed, length, retry_buffer = result
        self.assertEqual(length, 300)
        self.assertEqual(ctypes.cast(retry_buffer, ctypes.c_void_p).value, calls[1])
        self.assertEqual(ctypes.string_at(retry_buffer, 300), b"B" * 300)
        self.assertEqual(memsets, [], "valid retry buffer must not be wiped")

    def test_main_buffer_length_checked_even_when_result_is_discarded(self):
        for length in (0, self.CAPACITY + 1):
            with self.subTest(length=length):
                result, error, calls, memsets = self.run_sign_once([("ok", b"A", length)])
                self.assertIsNone(result)
                self.assertIsInstance(error, app.InvalidModuleLengthError)
                self.assertEqual(len(calls), 1)

    def test_main_path_accepts_exact_capacity(self):
        result, error, calls, memsets = self.run_sign_once([("ok", b"A" * 256)])
        self.assertIsNone(error)
        elapsed, length, retry_buffer = result
        self.assertEqual(length, 256)
        self.assertIsNone(retry_buffer)
        self.assertEqual(memsets, [])


class SignFileSequenceWithBrokenRetryTests(unittest.TestCase):
    """Multi-operation sequence through sign_file: a broken retry in a later
    measured operation must fail with InvalidModuleLengthError, leave
    C_Verify uncalled and wipe every allocated buffer."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_broken_retry_in_second_measured_op_fails_and_wipes_all(self):
        # warmup(1) + measured(2): op1 ok; op2 retries into 300 bytes, then
        # reports length 0. sign_once must raise; sign_file must not call
        # C_Verify and must wipe data (140), signature (256) buffers; the
        # retry buffer (300) is wiped by sign_once itself.
        calls, verify_out = [], []
        funcs = sign_pair_funcs(
            [
                ("ok", b"W" * 256),                      # warmup
                ("ok", b"A" * 256),                      # measured op 1
                ("too_small", 300), ("ok", b""),         # measured op 2 (broken retry)
            ],
            calls,
            verify_out,
        )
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
             mock.patch.object(app, "prompt_operation_count", lambda action: 2), \
             mock.patch.object(app, "prompt_warmup_count", lambda: 1), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.sign_file(1, funcs, 1)
            except app.PKCS11Error as exc:
                error = exc
        self.assertIsInstance(error, app.InvalidModuleLengthError)
        self.assertNotIsInstance(error, app.SelfCheckError)
        self.assertIn("некорректную длину подписи: 0", str(error))
        self.assertEqual(verify_out, [], "C_Verify must not be called")
        # data, signature and retry buffers all wiped; the retry buffer (300)
        # is wiped by sign_once before the error reaches sign_file.
        self.assertIn(140, memsets)
        self.assertIn(256, memsets)
        self.assertIn(300, memsets)


if __name__ == "__main__":
    unittest.main()
