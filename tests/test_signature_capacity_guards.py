"""Unsupported types and missing handles must not trigger attribute reads."""
import unittest
from unittest import mock

import app
from test_file_input_errors import _to_int


def tracking_funcs():
    """Fake-модуль, который считает ВСЕ вызовы C_GetAttributeValue и на любой
    запрос отвечает CKR_ATTRIBUTE_TYPE_INVALID (attr_ulong -> None)."""
    calls = []

    def get_attr_value(session, handle, template, count):
        calls.append(("get_attr_value", _to_int(handle)))
        return app.CKR_ATTRIBUTE_TYPE_INVALID

    return {"C_GetAttributeValue": get_attr_value}, calls


class UnsupportedKeyTypeGuardTests(unittest.TestCase):
    def test_unknown_algorithm_raises_without_token_access(self):
        # Негативный кейс: тип ключа, отсутствующий в KEY_TYPES, даёт
        # диагностируемую PKCS11Error; токен не опрашивается вообще.
        funcs, calls = tracking_funcs()
        with self.assertRaises(app.PKCS11Error) as ctx:
            app.signature_buffer_length(0, funcs, {"algorithm": 0xDEAD})
        self.assertIn("Неподдерживаемый тип ключа", str(ctx.exception))
        self.assertEqual(calls, [], "чтение атрибута до проверки типа ключа")

    def test_entry_without_signature_size_raises_without_token_access(self):
        # Негативный кейс: запись таблицы с sign_mechanism, но без
        # signature_size, тоже отвергается guard'ом (проверяется именно
        # наличие signature_size, а не только сам факт записи).
        funcs, calls = tracking_funcs()
        with mock.patch.dict(
            app.KEY_TYPES,
            {0xBEEF: {"name": "Test", "sign_mechanism": app.CKM_SHA256_RSA_PKCS}},
        ):
            with self.assertRaises(app.PKCS11Error) as ctx:
                app.signature_buffer_length(0, funcs, {"algorithm": 0xBEEF})
        self.assertIn("Неподдерживаемый тип ключа", str(ctx.exception))
        self.assertEqual(calls, [], "чтение атрибута до проверки таблицы")


class RsaMissingHandlesGuardTests(unittest.TestCase):
    def test_rsa_pair_without_handles_returns_table_size_without_token_access(self):
        # CKK_RSA-пара без обоих handle: детерминированный fallback на
        # табличный signature_size, ноль обращений к токену (regression:
        # attr_ulong по handle None/0 = недиагностируемое поведение модуля).
        funcs, calls = tracking_funcs()
        capacity = app.signature_buffer_length(0, funcs, {"algorithm": app.CKK_RSA})
        self.assertEqual(capacity, app.KEY_TYPES[app.CKK_RSA]["signature_size"])
        self.assertEqual(calls, [], "обращение к токену по отсутствующему handle")


class ConsecutiveCallsSequenceTests(unittest.TestCase):
    def test_sequence_valid_handleless_invalid_valid_again(self):
        # Многошаговая последовательность на одном общем fake-модуле с точным
        # учётом вызовов: префлайт не накапливает состояние и после отказа
        # продолжает работать детерминированно.
        funcs, calls = tracking_funcs()
        full_pair = {"algorithm": app.CKK_RSA, "public": 1, "private": 2}

        # 1) Полная пара: модуль отвечает CKR_ATTRIBUTE_TYPE_INVALID ->
        #    attr_ulong -> None -> fallback на табличную ёмкость; опрошены
        #    оба handle (public, затем private — fallback не прерывает цикл).
        capacity = app.signature_buffer_length(0, funcs, full_pair)
        self.assertEqual(capacity, app.KEY_TYPES[app.CKK_RSA]["signature_size"])
        self.assertEqual(calls, [("get_attr_value", 1), ("get_attr_value", 2)])

        # 2) Пара без handle: ни одного нового вызова.
        capacity = app.signature_buffer_length(0, funcs, {"algorithm": app.CKK_RSA})
        self.assertEqual(capacity, app.KEY_TYPES[app.CKK_RSA]["signature_size"])
        self.assertEqual(calls, [("get_attr_value", 1), ("get_attr_value", 2)])

        # 3) Неизвестный тип ключа: отказ без обращений к токену.
        with self.assertRaises(app.PKCS11Error):
            app.signature_buffer_length(0, funcs, {"algorithm": 0xDEAD})
        self.assertEqual(calls, [("get_attr_value", 1), ("get_attr_value", 2)])

        # 4) Повтор валидной пары после отказа: поведение не изменилось.
        capacity = app.signature_buffer_length(0, funcs, full_pair)
        self.assertEqual(capacity, app.KEY_TYPES[app.CKK_RSA]["signature_size"])
        self.assertEqual(
            calls,
            [
                ("get_attr_value", 1),
                ("get_attr_value", 2),
                ("get_attr_value", 1),
                ("get_attr_value", 2),
            ],
        )


if __name__ == "__main__":
    unittest.main()
