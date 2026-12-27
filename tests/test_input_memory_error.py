"""Regression tests: a MemoryError from the plaintext buffer allocation must
produce a diagnosable user-facing message, not a raw traceback.

History: read_file_into_wipeable_buffer allocates (CK_BYTE * file_size)()
with file_size up to MAX_INPUT_FILE_BYTES (1 GiB). The v2.12 hardening
converted UNTRUSTED sizes (retry buffers, CKA_MODULUS_BITS capacity, module
list counts) into diagnosable errors before allocation, but the user-chosen
file path kept a raw MemoryError path: encrypt_file/sign_file caught only
(OSError, PKCS11Error), so an allocation failure at a legal file size
(fragmented memory, container limits) surfaced as an unexpected-exception
traceback through the generic run_menu handler. The fix adds MemoryError to
both handlers — the mirror pair is edited together (defect class
2c45d37/a989316).

Contract (encrypt_file AND sign_file, mirror pair):
- MemoryError from the reader is caught: the function prints
  "Не удалось прочитать файл: ..." and returns (no exception escapes,
  no traceback, no "Неожиданная ошибка" banner);
- no crypto calls happen (C_Encrypt/C_Sign/C_GenerateKey are never reached);
- nothing sensitive is wiped or leaked: no buffer was allocated for the
  failed call, so ctypes.memset is never invoked on this path;
- the operation is recoverable: a subsequent run on the same session/module
  executes the full warmup + measured + self-check sequence successfully
  (multi-operation sequence, not just a single call).
"""
import ctypes
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_file_input_errors import encrypt_funcs, sign_pair_funcs


def run_with_reader_side_effect(action, inputs, side_effect, memsets, runs=1):
    """Run action() (encrypt_file/sign_file) with the reader patched.

    side_effect: exception instance (raised on the call) or a callable
    (called with the file path, its result returned). memsets receives
    (addr, size) of every ctypes.memset call. Returns (stdout, stderr).
    """
    real_memset = ctypes.memset

    def logging_memset(addr, value, size):
        memsets.append(
            (ctypes.cast(addr, ctypes.c_void_p).value if not isinstance(addr, int) else addr, int(size))
        )
        return real_memset(addr, value, size)

    out, err = io.StringIO(), io.StringIO()
    with mock.patch("builtins.input", lambda *a: next(inputs)), \
            mock.patch("app.read_file_into_wipeable_buffer", side_effect=side_effect), \
            mock.patch("ctypes.memset", logging_memset), \
            redirect_stdout(out), redirect_stderr(err):
        for _ in range(runs):
            action()
    return out.getvalue(), err.getvalue()


class InputMemoryErrorTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_memory_error_without_message_explains_the_failure(self):
        funcs, memsets = encrypt_funcs([], [], {})
        out, _ = run_with_reader_side_effect(
            lambda: app.encrypt_file(1, funcs, 1),
            iter([str(self.file_path), "1", "0", "0", "0"]),
            MemoryError(), memsets,
        )
        self.assertIn("недостаточно памяти", out.lower())

    def test_encrypt_memory_error_prints_clean_message_without_traceback(self):
        calls = []
        funcs, memsets = encrypt_funcs(calls, [("ok", 0)], {})
        inputs = iter([str(self.file_path), "2", "1", "0", "0"])
        out, err = run_with_reader_side_effect(
            lambda: app.encrypt_file(1, funcs, 1),
            inputs,
            [MemoryError("simulated allocation failure")],
            memsets,
        )
        # Diagnosable message, no traceback, no unexpected-error banner.
        self.assertIn("Не удалось прочитать файл", out)
        self.assertIn("simulated allocation failure", out)
        self.assertNotIn("Traceback", out + err)
        self.assertNotIn("Неожиданная ошибка", out + err)
        # Token untouched: no key generation, no encryption, no self-check.
        self.assertEqual(calls, [])
        # Nothing sensitive entered memory: no buffer was allocated for the
        # failed call, so there is nothing to wipe (and nothing to leak).
        self.assertEqual(memsets, [])

    def test_sign_memory_error_prints_clean_message_without_traceback(self):
        calls, verify_out = [], []
        funcs = sign_pair_funcs([("ok", b"S" * 256)], calls, verify_out)
        inputs = iter([str(self.file_path), "2", "1", ""])
        memsets = []
        out, err = run_with_reader_side_effect(
            lambda: app.sign_file(1, funcs, 1),
            inputs,
            [MemoryError("simulated allocation failure")],
            memsets,
        )
        self.assertIn("Не удалось прочитать файл", out)
        self.assertIn("simulated allocation failure", out)
        self.assertNotIn("Traceback", out + err)
        self.assertNotIn("Неожиданная ошибка", out + err)
        self.assertEqual([c for c in calls if c[0] == "sign"], [])
        self.assertEqual(verify_out, [])
        self.assertEqual(memsets, [])

    def test_encrypt_memory_error_then_full_successful_sequence(self):
        # Multi-operation sequence: the failed call must not poison the
        # session/module — the next run performs warmup + measured + retryable
        # self-check end to end, reading the file through the REAL reader.
        real_reader = app.read_file_into_wipeable_buffer
        calls = []
        # 140-byte payload -> ciphertext length 140 + 8 = 148; the retry C_Encrypt
        # must report a size the fake accepts as the final ciphertext length.
        encrypt_steps = [("ok", 0), ("too_small", 148), ("ok", 0)]
        funcs, memsets = encrypt_funcs(calls, encrypt_steps, {})
        inputs = iter(
            [
                str(self.file_path), "2", "1", "0", "0",  # failing call
                str(self.file_path), "2", "1", "0", "0",  # recovery call
            ]
        )

        reader_calls = []

        def reader_first_call_fails(file_path):
            reader_calls.append(file_path)
            if len(reader_calls) == 1:
                raise MemoryError("simulated allocation failure")
            return real_reader(file_path)

        out, err = run_with_reader_side_effect(
            lambda: app.encrypt_file(1, funcs, 1),
            inputs,
            reader_first_call_fails,
            memsets,
            runs=2,
        )
        self.assertIn("Не удалось прочитать файл", out)
        self.assertIn("Самопроверка расшифрованием: успешно", out)
        self.assertNotIn("Traceback", out + err)
        # Recovery run executed all four encryption attempts
        # (warmup, measured+CKR_BUFFER_TOO_SMALL, retry C_Encrypt, measured).
        self.assertEqual(len([c for c in calls if c[0] == "encrypt"]), 4)

    def test_sign_memory_error_then_full_successful_sequence(self):
        real_reader = app.read_file_into_wipeable_buffer
        calls, verify_out = [], []
        sign_steps = [("ok", b"S" * 256), ("too_small", 512), ("ok", b"T" * 512)]
        funcs = sign_pair_funcs(sign_steps, calls, verify_out)
        inputs = iter(
            [
                str(self.file_path), "2", "1", "",  # failing call
                str(self.file_path), "2", "1", "",  # recovery call
            ]
        )
        memsets = []

        reader_calls = []

        def reader_first_call_fails(file_path):
            reader_calls.append(file_path)
            if len(reader_calls) == 1:
                raise MemoryError("simulated allocation failure")
            return real_reader(file_path)

        out, err = run_with_reader_side_effect(
            lambda: app.sign_file(1, funcs, 1),
            inputs,
            reader_first_call_fails,
            memsets,
            runs=2,
        )
        self.assertIn("Не удалось прочитать файл", out)
        self.assertIn("Самопроверка подписи: успешно", out)
        self.assertNotIn("Traceback", out + err)
        # Recovery run executed all four signing attempts
        # (warmup, measured+CKR_BUFFER_TOO_SMALL, retry C_Sign, measured).
        self.assertEqual(len([c for c in calls if c[0] == "sign"]), 4)
        # The last measured signature (main buffer, fake default step) was verified.
        self.assertEqual(verify_out, [b"X" * 256])


if __name__ == "__main__":
    unittest.main()
