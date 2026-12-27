"""Lengths and cleanup for warmup, measured and retried signatures."""
import base64
import ctypes
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_file_input_errors import _to_int, sign_pair_funcs


class SignLengthValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_sign_file(self, warmup_count, count, sign_steps, *, init_result=app.CKR_OK):
        calls = []
        verify_out = []
        funcs = sign_pair_funcs(sign_steps, calls, verify_out)
        funcs["C_SignInit"] = lambda *_: init_result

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
        return calls, verify_out, memsets, out.getvalue(), error

    def test_invalid_length_stops_on_the_exact_failing_call(self):
        # The fake writes a safe payload and reports an independent length.
        good = ("ok", b"A" * 256)
        retry = ("too_small", 300)
        cases = [
            ("warmup", [], 256),
            ("first measured", [good], 256),
            ("last measured", [good, good], 256),
            ("retry", [good, retry], 300),
            ("after retry", [good, retry, ("ok", b"B" * 300)], 256),
        ]
        for stage, prefix, capacity in cases:
            for length in (0, capacity + 1):
                with self.subTest(stage=stage, length=length):
                    steps = [*prefix, ("ok", b"X", length)]
                    calls, verified, wiped, output, error = self.run_sign_file(1, 2, steps)
                    self.assertIsInstance(error, app.InvalidModuleLengthError)
                    self.assertIn(f"некорректную длину подписи: {length}", str(error))
                    self.assertIn(str(capacity), str(error))
                    self.assertEqual(len(calls), len(steps))
                    self.assertEqual(verified, [])
                    self.assertNotIn("Подпись (Base64)", output)
                    self.assertCountEqual(wiped, [140, 256] + ([300] if retry in prefix else []))

    def test_after_retry_only_last_measured_signature_is_verified_and_printed(self):
        steps = [
            ("ok", b"A" * 256),
            ("too_small", 300), ("ok", b"B" * 300),
            ("ok", b"C" * 256),
        ]
        calls, verified, wiped, output, error = self.run_sign_file(1, 2, steps)
        self.assertIsNone(error)
        self.assertEqual(len(calls), 4)
        self.assertCountEqual(wiped, [140, 256, 300, 256])
        self.assertIn("Самопроверка подписи: успешно", output)
        self.assertIn("Размер последней подписи: 256 байт", output)
        self.assertEqual(verified, [b"C" * 256])
        printed = output.split("Подпись (Base64):")[1]
        self.assertEqual(base64.b64decode(printed), verified[0])

    def test_first_sign_init_failure_wipes_input_and_signature_buffers(self):
        calls, verified, wiped, output, error = self.run_sign_file(1, 2, [], init_result=5)
        self.assertIsInstance(error, app.PKCS11Error)
        self.assertIn("C_SignInit", str(error))
        self.assertEqual(calls, [])
        self.assertEqual(verified, [])
        self.assertNotIn("успешно", output)
        self.assertCountEqual(wiped, [140, 256])


if __name__ == "__main__":
    unittest.main()
