"""Regression tests: sign_file prints results only AFTER the final wipe.

sign_file must print the user-facing output (key pair, metrics, Base64 of the
signature) only after the finally-block has wiped every sensitive buffer
(plaintext of the file, signature buffer, retry buffers). Previously the
whole print block ran inside the try — before the wipe — so an exception
raised by the output block itself (BrokenPipeError from '| head',
UnicodeEncodeError, KeyboardInterrupt) was processed while the plaintext and
the signature were still present in memory. encrypt_file already implements
the contract "print after wipe" (see the comment above its preview: the
Base64 line is printed after finally); the print block in sign_file must
match (mirrored-function divergence: the source of the 2c45d37/a989316
defect series).
"""
import base64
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


def make_print_recorder(events):
    """Replace builtins.print with a recorder logging ("print", first_arg)
    into `events` (so print events can be compared chronologically with
    memset events); the real output is redirected into a sink StringIO."""
    sink = io.StringIO()
    real_print = builtins.print

    def recording_print(*args, **kwargs):
        first = args[0] if args and isinstance(args[0], str) else ""
        events.append(("print", first))
        kwargs.pop("file", None)
        real_print(*args, file=sink, **kwargs)

    return recording_print


class SignPrintAfterWipeTests(unittest.TestCase):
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
        return error

    def _wipes(self):
        counts = {}
        for kind, addr in self.events:
            if kind == "memset":
                counts[addr] = counts.get(addr, 0) + 1
        return counts

    def _print_texts(self):
        return [text for kind, text in self.events if kind == "print"]

    def _assert_print_after_final_wipe(self, target, prefix=False):
        """The given result print must run after the LAST memset: by that
        moment all sensitive buffers are already wiped."""
        wipe_indices = [i for i, e in enumerate(self.events) if e[0] == "memset"]
        print_indices = [
            i for i, e in enumerate(self.events)
            if e[0] == "print" and (e[1].startswith(target) if prefix else e[1] == target)
        ]
        self.assertTrue(print_indices, f"print {target!r} not found in output")
        self.assertGreater(
            min(print_indices), max(wipe_indices),
            f"result print {target!r} ran before the final wipe: sensitive "
            "buffers were still unzeroed while printing",
        )

    def test_success_prints_only_after_all_buffers_wiped(self):
        # warmup(1) + measured(1): ok. Every print (pair, metrics, Base64)
        # must come after the LAST memset: by that moment data and signature
        # buffers are already wiped, so an exception in the print block can
        # no longer be processed with sensitive data in memory.
        calls, verify_out = [], []
        funcs = sign_pair_funcs([("ok", b"W" * 256), ("ok", b"S" * 256)], calls, verify_out)
        self._run(funcs, 1, 1)
        # The result output (self-check verdict, signature size, metrics,
        # Base64) must come after the LAST memset: by that moment data and
        # signature buffers are already wiped, so an exception in the print
        # block can no longer be processed with sensitive data in memory.
        self._assert_print_after_final_wipe("Самопроверка подписи: успешно")
        self._assert_print_after_final_wipe("Размер последней подписи: 256 байт")
        self._assert_print_after_final_wipe("Подпись (Base64):")
        self._assert_print_after_final_wipe("Throughput PKCS#11 operation:", prefix=True)
        # The signature payload must be intact in the printed Base64: the
        # copy needed for output is taken before the wipe (last_signature_bytes).
        texts = self._print_texts()
        self.assertIn("Самопроверка подписи: успешно", texts)
        self.assertIn("Размер последней подписи: 256 байт", texts)
        base64_lines = []
        started = False
        for text in texts:
            if text == "Подпись (Base64):":
                started = True
                continue
            if started:
                base64_lines.append(text)
        self.assertEqual(base64.b64decode("".join(base64_lines)), b"S" * 256)
        # Cleanup: data (140), signature (256) and the signature copy for
        # output (256) buffers, each wiped exactly once in the finally-block
        # (3 distinct addresses).
        wipes = self._wipes()
        self.assertEqual(len(wipes), 3)
        for addr, n in wipes.items():
            self.assertEqual(n, 1, f"buffer at {addr} was wiped {n} times")

    def test_selfcheck_failure_prints_no_results_and_wipes_buffers(self):
        # C_VerifyInit fails → SelfCheckError. No result output (key pair,
        # metrics, Base64) may be printed; data and signature buffers must
        # still be wiped (negative case: cleanup runs on the error path).
        calls, verify_out = [], []
        funcs = sign_pair_funcs([("ok", b"W" * 256), ("ok", b"S" * 256)], calls, verify_out)
        funcs["C_VerifyInit"] = lambda *_: 5  # CKR_GENERAL_ERROR
        error = self._run(funcs, 1, 1, expect_error=True)
        self.assertIsNotNone(error, "C_VerifyInit failure must raise")
        self.assertIsInstance(error, app.SelfCheckError)
        self.assertNotIsInstance(error, app.InvalidModuleLengthError)
        self.assertIn("Самопроверка подписи не выполнена", str(error))
        self.assertEqual(verify_out, [], "C_Verify must not be called")
        texts = self._print_texts()
        self.assertNotIn("Самопроверка подписи: успешно", texts)
        self.assertFalse(
            any("Подпись (Base64)" in text for text in texts),
            "result Base64 was printed after a failed self-check",
        )
        # Negative case: data (140), signature (256) and the signature copy
        # (256) buffers are wiped exactly once each despite the exception.
        wipes = self._wipes()
        self.assertEqual(len(wipes), 3)
        for addr, n in wipes.items():
            self.assertEqual(n, 1, f"buffer at {addr} was wiped {n} times")

    def test_multi_operation_sequence_prints_after_intermediate_retry_wipes(self):
        # warmup(1) + measured(2): ok; retry->ok; ok. The retry buffer of the
        # first measured operation must be wiped before the second operation,
        # and ALL output (including Base64 of the final signature) must come
        # after the final wipe (sequence of several operations, not a single
        # call).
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
        self._run(funcs, 1, 2)
        # All result output (including Base64 of the final signature) must
        # come after the final wipe in a multi-operation sequence.
        self._assert_print_after_final_wipe("Самопроверка подписи: успешно")
        self._assert_print_after_final_wipe("Подпись (Base64):")
        self.assertEqual(verify_out, [b"B" * 256])
        texts = self._print_texts()
        self.assertIn("Самопроверка подписи: успешно", texts)
        base64_lines = []
        started = False
        for text in texts:
            if text == "Подпись (Base64):":
                started = True
                continue
            if started:
                base64_lines.append(text)
        self.assertEqual(base64.b64decode("".join(base64_lines)), b"B" * 256)
        # Cleanup: data (140), signature (256), signature copy (256) and
        # retry (300) buffers — 4 distinct addresses. The retry buffer must
        # be wiped exactly once: proactively BEFORE the second operation
        # (single wipe path of RetryBufferSlot; adopt(None) after op 2).
        wipes = self._wipes()
        self.assertEqual(len(wipes), 4)
        main_buffer = calls[0][1]
        retry_addr = calls[2][1]
        self.assertNotEqual(retry_addr, main_buffer)
        for addr, n in wipes.items():
            self.assertEqual(n, 1, f"buffer at {addr} was wiped {n} times")
        self.assertIn(retry_addr, wipes, "retry buffer was never wiped")


if __name__ == "__main__":
    unittest.main()
