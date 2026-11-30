"""Tests for the shared wipe_and_release helper (single-wipe contract).

encrypt_file and sign_file previously duplicated the memset+remove protocol
for retry buffers in four places; the helper is now the single point of the
«ровно одно затирание» contract. Tests cover:
- unit behavior of the helper (wipe + release, negative case: unknown buffer);
- a multi-operation encrypt_file sequence (retry, ok, retry) where every
  sensitive buffer is memset exactly once — no double wipes, no missed wipes,
  and each retry buffer is wiped before the next encrypt operation starts.
"""
import ctypes
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_file_input_errors import encrypt_funcs


class WipeAndReleaseUnitTests(unittest.TestCase):
    def test_wipes_buffer_content_and_removes_from_list(self):
        buffer = (app.CK_BYTE * 8)(*range(8))
        buffers = [buffer]
        app.wipe_and_release(buffer, buffers)
        self.assertEqual(bytes(buffer), b"\x00" * 8)
        self.assertEqual(buffers, [])

    def test_unknown_buffer_raises_value_error_and_still_wipes(self):
        buffer = (app.CK_BYTE * 4)(1, 2, 3, 4)
        buffers = []
        with self.assertRaises(ValueError):
            app.wipe_and_release(buffer, buffers)
        # Очистка выполнена даже при ошибке снятия с учёта: memset идёт первым.
        self.assertEqual(bytes(buffer), b"\x00" * 4)

    def test_removes_only_the_target_buffer(self):
        target = (app.CK_BYTE * 4)()
        other = (app.CK_BYTE * 4)(9, 9, 9, 9)
        buffers = [other, target, other]
        app.wipe_and_release(target, buffers)
        self.assertEqual(buffers, [other, other])
        self.assertEqual(bytes(other), b"\x09\x09\x09\x09")


class EncryptMultiOperationSingleWipeTests(unittest.TestCase):
    """3 measured operations (retry, ok, retry): every buffer wiped exactly once."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.path = Path(self.tmpdir.name) / "data.bin"
        self.path.write_bytes(b"PLAINTEXT-DATA" * 10)
        self.plaintext_len = 140

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_every_buffer_wiped_exactly_once_in_multiop_sequence(self):
        calls = []
        state = {"step": 0}
        # 5 вызовов C_Encrypt: операция 1 (retry, ok), операция 2 (ok),
        # операция 3 (retry, ok). Скрипт применяется на каждый вызов.
        steps = [("too_small", 4096), ("ok", 0), ("ok", 0), ("too_small", 4096), ("ok", 0)]
        funcs, _ = encrypt_funcs(calls, steps, state)
        memsets = []
        orig_memset = ctypes.memset

        def tracking_memset(addr, value, size):
            addr_value = addr if isinstance(addr, int) else ctypes.cast(addr, ctypes.c_void_p).value
            memsets.append((addr_value, size))
            return orig_memset(addr, value, size)

        inputs = iter([str(self.path), "3", "0", "0", "0"])
        out, err = io.StringIO(), io.StringIO()
        error = None
        with mock.patch.object(ctypes, "memset", tracking_memset), \
             mock.patch("builtins.input", lambda *a: next(inputs)), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.encrypt_file(1, funcs, 1)
            except BaseException as exc:  # noqa: BLE001
                error = exc

        self.assertIsNone(error, f"encrypt_file failed: {error!r}")
        self.assertIn("Самопроверка расшифрованием: успешно", out.getvalue())

        # encrypt(172) = данные + MAX_CIPHERTEXT_OVERHEAD; два retry-буфера
        # по 4096; данные 140; превью min(148, 192) = 148; decrypt_and_check
        # затирает свою копию шифротекста и plaintext (по 148).
        sizes = sorted(size for _, size in memsets)
        self.assertEqual(sizes, [140, 148, 148, 148, 172, 4096, 4096])

        # Каждая пара (адрес, размер) встречается ровно один раз: ни одного
        # двойного затирания и ни одного пропущенного.
        self.assertEqual(len(memsets), len(set(memsets)), f"double wipe: {memsets}")

        # Оба retry-буфера (адреса выходных буферов C_Encrypt) затёрты, и
        # каждый — ровно один раз. Retry-буфер — выход СЛЕДУЮЩЕГО вызова после
        # вызова с CKR_BUFFER_TOO_SMALL (тот, что вернул TOO_SMALL, писал в
        # основной буфер и не записал данных).
        retry_calls = [addr for idx, (_, addr) in enumerate(calls)
                       if 0 < idx < len(steps) and steps[idx - 1][0] == "too_small"]
        wiped_retry_addrs = {addr for addr, size in memsets if size == 4096}
        self.assertEqual(len(retry_calls), 2, f"expected 2 retry encrypt calls, calls={calls}")
        for addr in retry_calls:
            self.assertIn(addr, wiped_retry_addrs, f"retry buffer at {addr} never wiped")

    def test_retry_buffer_wiped_before_next_operation_starts(self):
        # Хронология: memset retry-буфера операции 1 должен произойти ДО
        # первого C_Encrypt операции 2 (тот же контракт порядка, что уже
        # проверен для одиночного retry в test_encrypt_retry_wipe_order).
        calls = []
        steps = [("too_small", 4096), ("ok", 0)]
        state = {"step": 0}
        funcs, _ = encrypt_funcs(calls, steps, state)
        timeline = []
        orig_memset = ctypes.memset
        orig_encrypt = funcs["C_Encrypt"]

        def tracking_memset(addr, value, size):
            timeline.append(("wipe", size))
            return orig_memset(addr, value, size)

        def encrypt(session, data, size, output, output_length):
            timeline.append(("encrypt",))
            return orig_encrypt(session, data, size, output, output_length)

        funcs = dict(funcs)
        funcs["C_Encrypt"] = encrypt

        inputs = iter([str(self.path), "2", "0", "0", "0"])
        with mock.patch.object(ctypes, "memset", tracking_memset), \
             mock.patch("builtins.input", lambda *a: next(inputs)), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            app.encrypt_file(1, funcs, 1)

        first_wipe = timeline.index(("wipe", 4096))
        # encrypt-события: (1) начальный вызов оп.1, (2) retry-вызов оп.1,
        # (3) начальный вызов оп.2 — затирание должно быть раньше него.
        encrypt_events = [i for i, event in enumerate(timeline) if event == ("encrypt",)]
        second_op_encrypt = encrypt_events[2]
        self.assertLess(first_wipe, second_op_encrypt,
                        f"retry buffer wiped after next operation started: {timeline}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
