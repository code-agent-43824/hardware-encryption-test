"""Regression tests: the retry buffer of the LAST measured operation must be
wiped as soon as its content is consumed, not only in the finally-block.

All intermediate retry buffers are wiped before the next operation starts.
The last one, however, held the most sensitive artifact of the run (the final
signature in sign_file / the final ciphertext in encrypt_file) un-wiped until
the finally-block: two sensitive copies coexisted through the whole self-check
and, for sign_file, through the entire output phase. Now the final retry
buffer is wiped exactly once right after its content is consumed:

- sign_file: after the copy into last_signature_bytes, before C_Verify;
- encrypt_file: after a successful decrypt_and_check.

On any failure the single finally-wipe still covers the buffer (exactly once
on both paths), and multi-operation sequences keep working.
"""
import base64
import ctypes
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_file_input_errors import encrypt_funcs, sign_pair_funcs


def logging_memset_factory(events):
    orig_memset = ctypes.memset

    def logging_memset(addr, value, size):
        addr_value = addr if isinstance(addr, int) else ctypes.cast(addr, ctypes.c_void_p).value
        events.append(("memset", addr_value, size))
        return orig_memset(addr, value, size)

    return logging_memset


class SignFinalRetryEarlyWipeTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.path = Path(self.tmpdir.name) / "data.bin"
        self.path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _run_sign(self, funcs, warmup, count, events):
        inputs = iter([str(self.path), str(warmup), ""])
        out, err = io.StringIO(), io.StringIO()
        error = None
        with mock.patch.object(ctypes, "memset", logging_memset_factory(events)), \
             mock.patch("builtins.input", lambda *a: next(inputs)), \
             mock.patch.object(app, "prompt_operation_count", lambda action: count), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.sign_file(1, funcs, 1)
            except app.PKCS11Error as exc:
                error = exc
        return out.getvalue(), err.getvalue(), error

    def test_final_retry_buffer_wiped_before_selfcheck_exactly_once(self):
        # warmup(1) + measured(1) with retry on the LAST measured operation:
        # the signature lives in the retry buffer; after the copy into
        # last_signature_bytes the retry buffer must be wiped BEFORE C_Verify
        # and exactly once. The verified and printed signature must be intact.
        events = []
        calls, verify_out = [], []
        funcs = sign_pair_funcs(
            [("ok", b"W" * 256), ("too_small", 300), ("ok", b"A" * 300)],
            calls, verify_out,
        )
        orig_verify = funcs["C_Verify"]

        def verify(session, data, data_len, sig, sig_len):
            events.append(("verify", ctypes.cast(sig, ctypes.c_void_p).value))
            return orig_verify(session, data, data_len, sig, sig_len)

        funcs["C_Verify"] = verify
        out, err, error = self._run_sign(funcs, 1, 1, events)

        self.assertIsNone(error)
        retry_addr = calls[2][1]
        retry_wipes = [e for e in events if e[0] == "memset" and e[1] == retry_addr]
        self.assertEqual(
            len(retry_wipes), 1,
            f"final retry buffer must be wiped exactly once; retry_addr={retry_addr}, "
            f"calls={calls}, events={events}",
        )
        self.assertEqual(retry_wipes[0][2], 300)
        wipe_index = events.index(retry_wipes[0])
        verify_index = next(i for i, e in enumerate(events) if e[0] == "verify")
        self.assertLess(
            wipe_index, verify_index,
            "final retry buffer must be wiped before the self-check (C_Verify)",
        )
        self.assertEqual(verify_out, [b"A" * 300])
        self.assertIn("Самопроверка подписи: успешно", out)
        b64_block = out.split("Подпись (Base64):\n", 1)[1].replace("\n", "")
        self.assertEqual(base64.b64decode(b64_block), b"A" * 300)

    def test_selfcheck_failure_still_wipes_final_retry_exactly_once(self):
        # Negative case: same retry-on-last-op sequence, but C_Verify reports
        # CKR_SIGNATURE_INVALID. The error must surface as SelfCheckError with
        # a stderr message, and the retry buffer must still be wiped exactly
        # once by the finally-block (the early-wipe branch is not reached).
        events = []
        calls, verify_out = [], []
        funcs = sign_pair_funcs(
            [("ok", b"W" * 256), ("too_small", 300), ("ok", b"A" * 300)],
            calls, verify_out,
        )

        def verify_invalid(session, data, data_len, sig, sig_len):
            return app.CKR_SIGNATURE_INVALID

        funcs["C_Verify"] = verify_invalid
        out, err, error = self._run_sign(funcs, 1, 1, events)

        self.assertIsInstance(error, app.SelfCheckError)
        self.assertIn("НЕ УСПЕШНО", err)
        self.assertNotIn("Самопроверка подписи: успешно", out)
        retry_addr = calls[2][1]
        retry_wipes = [e for e in events if e[0] == "memset" and e[1] == retry_addr]
        self.assertEqual(len(retry_wipes), 1, "on failure the finally-wipe must run exactly once")
        self.assertEqual(events[-1][0], "memset", "cleanup must complete before the error propagates")

    def test_mid_sequence_retry_still_wiped_before_next_sign_exactly_once(self):
        # Multi-operation sequence: warmup(1) + measured(2), retry on measured
        # op 1, plain success on op 2. The op-1 retry buffer must be wiped
        # before op 2 starts, exactly once, and the LAST (non-retry) signature
        # is verified and printed.
        events = []
        calls, verify_out = [], []
        funcs = sign_pair_funcs(
            [
                ("ok", b"W" * 256),
                ("too_small", 300), ("ok", b"A" * 300),
                ("ok", b"B" * 256),
            ],
            calls, verify_out,
        )
        orig_sign = funcs["C_Sign"]

        def sign(session, data, size, output, output_length):
            events.append(("sign", ctypes.cast(output, ctypes.c_void_p).value))
            return orig_sign(session, data, size, output, output_length)

        funcs["C_Sign"] = sign
        out, err, error = self._run_sign(funcs, 1, 2, events)

        self.assertIsNone(error)
        retry1_addr = calls[2][1]
        retry_wipes = [e for e in events if e[0] == "memset" and e[1] == retry1_addr]
        self.assertEqual(len(retry_wipes), 1, "mid-sequence retry buffer must be wiped exactly once")
        wipe_index = events.index(retry_wipes[0])
        last_sign_index = max(i for i, e in enumerate(events) if e[0] == "sign")
        self.assertLess(wipe_index, last_sign_index, "retry buffer must be wiped before op 2 starts")
        self.assertEqual(verify_out, [b"B" * 256])
        self.assertIn("Самопроверка подписи: успешно", out)


class EncryptFinalRetryEarlyWipeTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.path = Path(self.tmpdir.name) / "data.bin"
        self.path.write_bytes(b"PLAINTEXT-DATA" * 10)
        self.plaintext_len = 140
        self.cipher_len = self.plaintext_len + 8

    def tearDown(self):
        self.tmpdir.cleanup()

    def _run_encrypt(self, funcs, count, warmup, events):
        inputs = iter([str(self.path), str(count), str(warmup), "0", "0"])
        out, err = io.StringIO(), io.StringIO()
        error = None
        with mock.patch.object(ctypes, "memset", logging_memset_factory(events)), \
             mock.patch("builtins.input", lambda *a: next(inputs)), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.encrypt_file(1, funcs, 1)
            except app.PKCS11Error as exc:
                error = exc
        return out.getvalue(), err.getvalue(), error

    def test_final_retry_buffer_wiped_after_selfcheck_exactly_once(self):
        # warmup(1) + measured(1) with retry on the LAST measured operation:
        # the ciphertext lives in the retry buffer; decrypt_and_check must use
        # it first, and only then the buffer is wiped, exactly once. The
        # printed preview must show the retry-buffer ciphertext.
        events = []
        calls = []
        state = {}
        funcs, _ = encrypt_funcs(calls, [("ok", 0), ("too_small", 4096), ("ok", 0)], state)
        orig_decrypt = funcs["C_Decrypt"]

        def decrypt(session, ct, ct_len, pt, pt_len):
            events.append(("decrypt",))
            return orig_decrypt(session, ct, ct_len, pt, pt_len)

        funcs["C_Decrypt"] = decrypt
        out, err, error = self._run_encrypt(funcs, 1, 1, events)

        self.assertIsNone(error)
        self.assertIn("Самопроверка расшифрованием: успешно", out)
        retry_addr = calls[2][1]
        retry_wipes = [e for e in events if e[0] == "memset" and e[1] == retry_addr]
        self.assertEqual(len(retry_wipes), 1, "final retry buffer must be wiped exactly once")
        wipe_index = events.index(retry_wipes[0])
        decrypt_index = events.index(("decrypt",))
        self.assertGreater(
            wipe_index, decrypt_index,
            "final retry buffer must be wiped only after the self-check used it",
        )
        preview_line = out.split("Последний шифротекст (Base64, первые 256 символов):\n")[1].split("\n")[0]
        self.assertEqual(base64.b64decode(preview_line), b"\xC1" * self.cipher_len)

    def test_selfcheck_failure_still_wipes_final_retry_exactly_once(self):
        # Negative case: retry on the last measured operation, then the
        # decrypt self-check fails. The error must surface as SelfCheckError,
        # and the retry buffer must still be wiped exactly once (finally).
        events = []
        calls = []
        state = {}
        funcs, _ = encrypt_funcs(calls, [("ok", 0), ("too_small", 4096), ("ok", 0)], state)

        def decrypt_failure(session, ct, ct_len, pt, pt_len):
            ctypes.memmove(pt, b"\xFF" * self.cipher_len, self.cipher_len)
            pl = ctypes.cast(pt_len, ctypes.POINTER(app.CK_ULONG))
            pl[0] = app.CK_ULONG(self.cipher_len)
            return app.CKR_OK

        funcs["C_Decrypt"] = decrypt_failure
        out, err, error = self._run_encrypt(funcs, 1, 1, events)

        self.assertIsInstance(error, app.SelfCheckError)
        self.assertIn("Самопроверка расшифрования: НЕ УСПЕШНО", err)
        self.assertNotIn("Самопроверка расшифрованием: успешно", out)
        retry_addr = calls[2][1]
        retry_wipes = [e for e in events if e[0] == "memset" and e[1] == retry_addr]
        self.assertEqual(len(retry_wipes), 1, "on failure the finally-wipe must run exactly once")
        self.assertEqual(events[-1][0], "memset", "cleanup must complete before the error propagates")


if __name__ == "__main__":
    unittest.main()
