"""Regression tests: sign_file must validate the signature buffer capacity
(CKA_MODULUS_BITS reported by the untrusted module, via signature_buffer_length)
BEFORE reading the input file into the sensitive buffer — the same pre-flight
contract that the signing-mechanism check already implements (346851b).

Contract:
- If the module reports an absurd CKA_MODULUS_BITS (capacity 0 after integer
  division, or capacity > MAX_RETRY_OUTPUT_BYTES), sign_file must raise
  InvalidModuleLengthError with the "Модуль вернул некорректный размер модуля
  подписи" diagnostic BEFORE opening the input file and BEFORE any
  C_SignInit/C_Sign/C_Verify call.
- Nothing sensitive may be allocated on this failure path: the input file is
  never read (no open() call, read_file_into_wipeable_buffer not invoked), no
  key objects are created, no C_DestroyObject needed.
- A valid CKA_MODULUS_BITS (e.g. 2048 bits -> 256-byte capacity) does not
  change the flow: multi-operation sequences (warmup + measured + retry)
  complete as before, with self-verification.
"""
import ctypes
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_file_input_errors import _to_int, sign_pair_funcs, ulong_bytes

# Реальный open, захваченный до патча builtins.open: tracking_open вызывает
# именно его — вызов open() внутри трекера при патченом builtins.open дал бы
# бесконечную рекурсию, как только до открытия файла дошло бы выполнение.
_real_open = open

# «Абсурдное» значение в битах: ёмкость (MAX_RETRY_OUTPUT_BYTES + 1) байт
# больше лимита. Помещается только в 64-битный CK_ULONG (Linux/macOS); на
# Windows CK_ULONG = c_ulong 32-битный, модуль физически не может сообщить
# такое значение — ветка недостижима, тест пропускается (конвенция
# test_signature_capacity_validation).
HUGE_MODULUS_BITS = (app.MAX_RETRY_OUTPUT_BYTES + 1) * 8


def with_modulus_bits(funcs, bits):
    """Add a CKA_MODULUS_BITS attribute for both key handles of the fake."""
    orig = funcs["C_GetAttributeValue"]

    def get_attr_value(session, handle, template, count):
        for i in range(_to_int(count)):
            t = template[i]
            if _to_int(t.type) == app.CKA_MODULUS_BITS:
                v = ulong_bytes(bits)
                t.ulValueLen = app.CK_ULONG(len(v))
                if t.pValue:
                    ctypes.memmove(t.pValue, v, len(v))
                return app.CKR_OK
        return orig(session, handle, template, count)

    funcs["C_GetAttributeValue"] = get_attr_value
    return funcs


class SignCapacityPreflightTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_sign_file(self, funcs):
        inputs = iter([str(self.file_path), "2", "1", ""])
        out, err = io.StringIO(), io.StringIO()
        error = None
        with mock.patch("builtins.input", lambda *a: next(inputs)), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.sign_file(1, funcs, 7)
            except app.PKCS11Error as exc:
                error = exc
        return out.getvalue(), err.getvalue(), error

    @unittest.skipIf(
        ctypes.sizeof(app.CK_ULONG) < 8,
        "32-битный CK_ULONG не позволяет модулю сообщить ёмкость выше порога",
    )
    def test_absurd_modulus_bits_raises_before_file_read(self):
        # Negative case: capacity = modulus_bits // 8 exceeds
        # MAX_RETRY_OUTPUT_BYTES. The error must be raised BEFORE the input
        # file is opened and before any signing call.
        calls = []
        verify_out = []
        opened = []

        def tracking_open(*args, **kwargs):
            opened.append(args)
            return _real_open(*args, **kwargs)

        funcs = sign_pair_funcs([("ok", b"S" * 256)], calls, verify_out)
        absurd_bits = HUGE_MODULUS_BITS
        with_modulus_bits(funcs, absurd_bits)

        with mock.patch("builtins.open", tracking_open):
            out, err, error = self.run_sign_file(funcs)

        self.assertIsInstance(error, app.InvalidModuleLengthError)
        self.assertIn("Модуль вернул некорректный размер модуля подписи", str(error))
        self.assertIn(str(absurd_bits), str(error))
        self.assertEqual(opened, [], "the input file must not be opened")
        self.assertEqual(
            [name for name, _ in calls if name in ("sign", "verify")],
            [],
            "C_Sign/C_Verify must not be called",
        )

    def test_zero_capacity_modulus_bits_raises_before_file_read(self):
        # Negative case: modulus_bits = 7 -> capacity = 0. The untrusted
        # attribute must be rejected before the file is read.
        calls = []
        verify_out = []
        opened = []

        def tracking_open(*args, **kwargs):
            opened.append(args)
            return _real_open(*args, **kwargs)

        funcs = sign_pair_funcs([("ok", b"S" * 256)], calls, verify_out)
        with_modulus_bits(funcs, 7)

        with mock.patch("builtins.open", tracking_open):
            out, err, error = self.run_sign_file(funcs)

        self.assertIsInstance(error, app.InvalidModuleLengthError)
        self.assertIn("Модуль вернул некорректный размер модуля подписи", str(error))
        self.assertEqual(opened, [], "the input file must not be opened")
        self.assertEqual([name for name, _ in calls if name in ("sign", "verify")], [])

    def test_preflight_failure_leaves_no_cleanup_trace(self):
        # Resource cleanup: nothing sensitive is allocated on the preflight
        # failure path — no key generation/destroy calls, and no exception is
        # masked: InvalidModuleLengthError propagates unmodified (run_menu
        # turns it into exit code 1).
        calls = []
        verify_out = []
        funcs = sign_pair_funcs([("ok", b"S" * 256)], calls, verify_out)
        with_modulus_bits(funcs, 7)

        destroy_calls = []
        funcs["C_DestroyObject"] = lambda *a: destroy_calls.append(a) or app.CKR_OK

        def failing_sign_init(*_args):
            raise AssertionError("C_SignInit must not be called")

        funcs["C_SignInit"] = failing_sign_init

        out, err, error = self.run_sign_file(funcs)
        self.assertIsInstance(error, app.InvalidModuleLengthError)
        self.assertNotIsInstance(error, app.SelfCheckError)
        self.assertEqual(destroy_calls, [])

    def test_valid_modulus_bits_keeps_multi_operation_flow(self):
        # Control: a valid CKA_MODULUS_BITS (2048 bits -> 256-byte capacity)
        # does not change behavior. Multi-operation sequence: 1 warmup +
        # 2 measured operations, first measured one triggers a
        # CKR_BUFFER_TOO_SMALL retry; the run completes with self-verification.
        calls = []
        verify_out = []
        funcs = sign_pair_funcs(
            [("too_small", 300), ("ok", b"S" * 256), ("ok", b"S" * 256), ("ok", b"S" * 256)],
            calls,
            verify_out,
        )
        with_modulus_bits(funcs, 2048)

        out, err, error = self.run_sign_file(funcs)
        self.assertIsNone(error, err)
        printed = out
        self.assertIn("Подпись выполнена ключом", printed)
        self.assertIn("Самопроверка подписи: успешно", printed)
        self.assertEqual(len([c for c in calls if c[0] == "sign"]), 4)
        self.assertEqual(len(verify_out), 1)
        self.assertEqual(verify_out[0], b"S" * 256)


if __name__ == "__main__":
    unittest.main()
