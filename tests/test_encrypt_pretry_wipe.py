"""Regression: исключение в pre-try зазоре encrypt_file обязано затирать открытый текст.

Контракт: с момента регистрации data_buffer в sensitive_buffers зона finally
уже активна. Ранее между `sensitive_buffers.append(data_buffer)` и входом в
`try` выполнялись `ctypes.cast(data_buffer, CK_BYTE_PTR)` и
`CK_ULONG(file_size)` — исключение в любом из них оставляло открытый текст
файла в памяти незатёртым и вне контроля finally (зеркальное расхождение
с sign_file, где эти строки всегда были внутри try).

Закрепляется на трёх уровнях:
- негативный кейс CK_ULONG: отказ в pre-try зазоре, открытый текст затёрт,
  исходная ошибка пробрасывается без изменений;
- негативный кейс ctypes.cast: первая же операция над буфером отказывает,
  открытый текст затёрт;
- многошаговая последовательность: два подряд вызова encrypt_file с отказом —
  после КАЖДОГО вызова свой буфер затёрт, ничего не накапливается между
  операциями; ключ при этом не уничтожается (его не существует),
  spurious-ворнинг cleanup не печатается.
"""
import ctypes
import io
import pathlib
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import app
from test_encrypt_retry_wipe_order import encrypt_funcs

FILE_SIZE = 140  # b"PLAINTEXT-DATA" * 10
PLAINTEXT = b"PLAINTEXT-DATA" * 10


def buffer_bytes(buffer):
    """Содержимое ctypes-буфера как bytes (для проверки затирания)."""
    return bytes(memoryview(buffer).cast("B"))


class EncryptPreTryGapWipeTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = pathlib.Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(PLAINTEXT)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make_funcs(self):
        events = []
        state = {}
        funcs = encrypt_funcs(events, [("ok", 0)], state)
        state["destroys"] = 0
        return funcs, state

    def _patch_mechanisms(self):
        # get_mechanism_list использует CK_ULONG/ctypes, поэтому при инжекции
        # отказов в pre-try зазоре его подменяем допустимым списком: список
        # должен содержать required-механизмы ЛЮБОГО выбранного алгоритма.
        required = set()
        for algorithm in app.ENCRYPTION_ALGORITHMS:
            required.add(algorithm["key_gen_mechanism"])
            required.add(algorithm["encrypt_mechanism"])
        return mock.patch.object(app, "get_mechanism_list", lambda session, slot_id: list(required))

    def _recorded_read(self, recorded):
        original = app.read_file_into_wipeable_buffer

        def wrapper(file_path):
            buffer, size = original(file_path)
            recorded.append(buffer)
            return buffer, size

        return wrapper

    def _run(self, funcs):
        seq = iter([str(self.file_path), "2", "1", "0", "0"])  # count=2, warmup=1
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("builtins.input", lambda *a: next(seq)), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.encrypt_file(1, funcs, 1)
                error = None
            except BaseException as raised:
                error = raised
        return error, out.getvalue(), err.getvalue()

    def test_ck_ulong_failure_in_gap_wipes_plaintext(self):
        # CK_ULONG(file_size) был в pre-try зазоре: отказ означает, что
        # открытый текст прочитан, зарегистрирован в sensitive_buffers,
        # но finally ещё не активен — буфер оставался незатёртым.
        funcs, state = self._make_funcs()
        recorded = []
        error, out, err = None, None, None
        with self._patch_mechanisms(), \
             mock.patch.object(app, "CK_ULONG", side_effect=RuntimeError("injected CK_ULONG failure")), \
             mock.patch.object(app, "read_file_into_wipeable_buffer", self._recorded_read(recorded)):
            error, out, err = self._run(funcs)

        # Исходная ошибка пробрасывается без переклейки в cleanup-ошибку.
        self.assertIsInstance(error, RuntimeError)
        self.assertIn("injected CK_ULONG failure", str(error))
        # Открытый текст затёрт: в буфере нет ни одного байта плейнтекста.
        self.assertEqual(len(recorded), 1)
        self.assertEqual(buffer_bytes(recorded[0]), b"\x00" * FILE_SIZE,
                         "plaintext was left unwiped after pre-try failure")
        # Ключа не существует — уничтожение не attempted, без spurious-ворнинга.
        self.assertEqual(state["destroys"], 0)
        self.assertNotIn("Предупреждение при очистке", err)
        self.assertNotIn("успешно", out)

    def test_cast_failure_in_gap_wipes_plaintext(self):
        # ctypes.cast(data_buffer, CK_BYTE_PTR) был первой падающей операцией
        # над уже зарегистрированным буфером: аналогичный контракт.
        funcs, state = self._make_funcs()
        recorded = []
        error, out, err = None, None, None
        with self._patch_mechanisms(), \
             mock.patch.object(ctypes, "cast", side_effect=TypeError("injected cast failure")), \
             mock.patch.object(app, "read_file_into_wipeable_buffer", self._recorded_read(recorded)):
            error, out, err = self._run(funcs)

        self.assertIsInstance(error, TypeError)
        self.assertIn("injected cast failure", str(error))
        self.assertEqual(len(recorded), 1)
        self.assertEqual(buffer_bytes(recorded[0]), b"\x00" * FILE_SIZE,
                         "plaintext was left unwiped after pre-try failure")
        self.assertEqual(state["destroys"], 0)
        self.assertNotIn("Предупреждение при очистке", err)
        self.assertNotIn("успешно", out)

    def test_two_consecutive_failures_wipe_each_buffer(self):
        # Многошаговая последовательность: два подряд вызова encrypt_file
        # с отказом в pre-try зазоре — каждый вызов затирает СВОЙ буфер,
        # между операциями ничего не накапливается.
        funcs, state = self._make_funcs()
        recorded = []
        errors = []
        with self._patch_mechanisms(), \
             mock.patch.object(app, "CK_ULONG", side_effect=RuntimeError("injected CK_ULONG failure")), \
             mock.patch.object(app, "read_file_into_wipeable_buffer", self._recorded_read(recorded)):
            for _ in range(2):
                error, out, err = self._run(funcs)
                errors.append(error)

        self.assertEqual(len(recorded), 2)
        for index, buffer in enumerate(recorded):
            self.assertEqual(buffer_bytes(buffer), b"\x00" * FILE_SIZE,
                             f"buffer {index} was left unwiped")
        for error in errors:
            self.assertIsInstance(error, RuntimeError)
        # Ни при одном из вызовов ключ не создавался — destroy не attempted.
        self.assertEqual(state["destroys"], 0)


if __name__ == "__main__":
    unittest.main()
