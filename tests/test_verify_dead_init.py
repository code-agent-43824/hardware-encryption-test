"""Regression tests: verify_signature must keep exactly ONE initialization
of the local variable `signature` (before the try block).

Contract (precedent 223a528):
- The redundant `signature = None` inside the in-place branch of
  verify_signature is dead code (the variable is already None at that point).
  Dead initializations are removed per the series contract: a stale value at
  a future edit would mask the forgotten assignment with a silent wrong
  behavior instead of a loud NameError/UnboundLocalError.
- Source red-check: the function body must contain the initializer exactly
  once, and the in-place branch must NOT re-assign it.
- Behavioral: all previously covered behavior is unchanged —
  * in-place ctypes buffer: verified at the caller's address, caller's buffer
    untouched (including on C_VerifyInit failure — no NameError raised);
  * raw bytes input: a copy is created and wiped exactly once in finally;
  * multi-operation sequence: repeated verifications (in-place and bytes)
    keep working with correct cleanup.
"""
import ctypes
import inspect
import re
import unittest
from unittest import mock

import app


def read_app_source():
    return inspect.getsource(app.verify_signature)


class VerifySignatureSingleInitSourceTests(unittest.TestCase):
    def test_signature_initialized_exactly_once(self):
        # Red-check: exactly one `signature = None` initialization in the
        # whole function — the one before the try block.
        source = read_app_source()
        occurrences = re.findall(r"^\s*signature\s*=\s*None\s*$", source, flags=re.MULTILINE)
        self.assertEqual(
            len(occurrences),
            1,
            "verify_signature должен инициализировать signature ровно один раз "
            "(мёртвое повторное присваивание удалено по контракту серии 223a528)",
        )

    def test_in_place_branch_does_not_reassign_signature(self):
        # The in-place branch (verify_buffer = signature_bytes) must not
        # contain a `signature = None` assignment anymore.
        source = read_app_source()
        isinstance_match = re.search(r"isinstance\(signature_bytes, ctypes\.Array\)", source)
        self.assertIsNotNone(isinstance_match, "ветка in-place не найдена в исходнике")
        branch_match = re.search(r"verify_buffer\s*=\s*signature_bytes", source)
        self.assertIsNotNone(branch_match, "присваивание verify_buffer не найдено")
        block = source[isinstance_match.start(): branch_match.end()]
        # Комментарии не учитываем: в app.py присутствует пояснительный
        # комментарий об удалённой строке, литерал в нём не является кодом.
        code_lines = [
            line for line in block.splitlines()
            if not line.lstrip().startswith("#")
        ]
        self.assertNotIn(
            "signature = None",
            "\n".join(code_lines),
            "ветка in-place не должна повторно присваивать signature = None",
        )


class VerifySignatureBehaviorAfterDeadInitRemovalTests(unittest.TestCase):
    """Поведение verify_signature не изменилось: копия/на месте/ошибки/серии."""

    def _rsa_pair(self):
        return {"algorithm": app.CKK_RSA, "public": 7}

    def _verify_funcs(self, captured=None, verify_result=app.CKR_OK):
        def verify(_session, _data, _data_len, sig, sig_len):
            if captured is not None:
                captured["sig_addr"] = ctypes.cast(sig, ctypes.c_void_p).value
                captured["sig_len"] = app.native_int(sig_len)
            return verify_result

        return {
            "C_VerifyInit": lambda *_args: app.CKR_OK,
            "C_Verify": verify,
        }

    def test_in_place_error_path_no_name_error_and_caller_buffer_intact(self):
        # Negative case: C_VerifyInit fails on the in-place path. Before the
        # removal the dead `signature = None` masked a future mistake; the
        # guarantee here is that the cleanup logic does not depend on the
        # removed line: no NameError/UnboundLocalError may surface, the
        # caller's buffer stays untouched.
        calls = []

        def fail_verify_init(_session, _mech, _key):
            calls.append("verify_init")
            return 5

        funcs = {
            "C_VerifyInit": fail_verify_init,
            "C_Verify": lambda *_args: calls.append("verify"),
        }
        signature = (app.CK_BYTE * 64).from_buffer_copy(b"\x5A" * 64)
        with self.assertRaises(app.PKCS11Error):
            app.verify_signature(
                1, funcs, self._rsa_pair(),
                (app.CK_BYTE * 4)(*b"data"), 4, signature,
            )
        self.assertEqual(calls, ["verify_init"])
        self.assertEqual(bytes(signature), b"\x5A" * 64, "буфер вызывающего кода не должен затираться")

    def test_bytes_copy_wiped_exactly_once_and_passed_to_verify(self):
        # Cleanup contract: raw bytes input goes through a wipeable copy,
        # the copy is wiped exactly once in finally (single membership).
        captured = {}
        funcs = self._verify_funcs(captured=captured)
        with mock.patch("ctypes.memset", wraps=ctypes.memset) as memset_mock:
            app.verify_signature(
                1, funcs, self._rsa_pair(),
                (app.CK_BYTE * 4)(*b"data"), 4, b"\xA5" * 256,
            )
        # Exactly one memset with a 256-byte destination: the copy of the
        # signature. (No other internal buffer of that size is wiped.)
        # memset(dst, value, length) — length is args[2].
        lengths = [
            call.args[2]
            for call in memset_mock.call_args_list
            if call.args and len(call.args) == 3 and call.args[2] == 256
        ]
        self.assertEqual(lengths, [256])
        self.assertEqual(captured["sig_len"], 256)
        # The buffer passed to C_Verify is a fresh wipeable copy, not the
        # caller's immutable bytes object: its address must be valid (non-NULL)
        # and the copy semantics are covered by the single-wipe check above.
        self.assertTrue(captured["sig_addr"])

    def test_sequence_in_place_then_bytes_then_in_place(self):
        # Multi-operation sequence: alternating in-place and copy-path calls
        # keep correct semantics and cleanup across calls (no stale state
        # from the removed initialization).
        captured = {}
        funcs = self._verify_funcs(captured=captured)
        signature = (app.CK_BYTE * 128).from_buffer_copy(b"\xC3" * 128)
        data = (app.CK_BYTE * 8)(*b"01234567")
        # 1) in-place
        app.verify_signature(1, funcs, self._rsa_pair(), data, 8, signature)
        self.assertEqual(captured["sig_addr"], ctypes.addressof(signature))
        self.assertEqual(bytes(signature), b"\xC3" * 128)
        # 2) copy path
        app.verify_signature(1, funcs, self._rsa_pair(), data, 8, b"\xA5" * 128)
        self.assertEqual(captured["sig_len"], 128)
        self.assertEqual(bytes(signature), b"\xC3" * 128, "предыдущий вызов не должен трогать буфер")
        # 3) in-place again — same address, buffer still intact
        app.verify_signature(1, funcs, self._rsa_pair(), data, 8, signature)
        self.assertEqual(captured["sig_addr"], ctypes.addressof(signature))
        self.assertEqual(bytes(signature), b"\xC3" * 128)


if __name__ == "__main__":
    unittest.main(verbosity=2)
