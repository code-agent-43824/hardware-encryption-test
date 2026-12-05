"""Regression tests: the three guard branches of encrypt_file that had no
coverage (v2.13 review). The mirror-image branches of sign_file already had
dedicated tests (test_sign_mechanism_support_check and friends); without the
same coverage for encrypt_file a future refactor could silently drop:

1. the stale-temporary-key cleanup in token mode (CKA_TOKEN=TRUE): temporary
   encryption keys left by an aborted run (TEMP_KEY_LABEL_PREFIX) must be
   destroyed before the benchmark, while user objects without the prefix
   must stay untouched;
2. the mechanism-support check: a token missing the key generation or
   encryption mechanism must fail with a PKCS11Error naming the mechanism
   BEFORE the file is read, buffers are allocated and the key is generated;
3. the empty-measured-operations guard: if no measured operation remains
   (defensive check — the CLI prompts cannot produce this combination), the
   function must raise a diagnostic PKCS11Error and still destroy the
   generated key and wipe every sensitive buffer.
"""
import ctypes
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_encrypt_output_contract import _to_int, encrypt_funcs

_real_memset = ctypes.memset

STALE_HANDLE = 7
USER_HANDLE = 9
STALE_LABEL = (app.TEMP_KEY_LABEL_PREFIX + "aborted-run").encode("ascii")
USER_LABEL = b"user-object"


class EncryptTokenModeGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.path = Path(self.tmpdir.name) / "data.bin"
        self.path.write_bytes(b"PLAINTEXT-DATA" * 10)
        self.plaintext_len = 140

    def tearDown(self):
        self.tmpdir.cleanup()

    def add_find_and_attribute_support(self, funcs):
        """Teach the minimal fake token the C_FindObjects*/C_GetAttributeValue
        protocol needed by cleanup_stale_temp_keys in token mode."""

        def find_init(session, template, tlen):
            return app.CKR_OK

        find_rounds = {"n": 0}

        def find(session, batch, max_count, found_ptr):
            find_rounds["n"] += 1
            handles = [STALE_HANDLE, USER_HANDLE] if find_rounds["n"] == 1 else []
            if handles:
                arr = ctypes.cast(
                    batch, ctypes.POINTER(app.CK_OBJECT_HANDLE * len(handles))
                ).contents
                for i, handle in enumerate(handles):
                    arr[i] = app.CK_OBJECT_HANDLE(handle)
            found = ctypes.cast(found_ptr, ctypes.POINTER(app.CK_ULONG))
            found[0] = app.CK_ULONG(len(handles))
            return app.CKR_OK

        def find_final(session):
            return app.CKR_OK

        def get_attribute_value(session, obj, template, count):
            label = STALE_LABEL if _to_int(obj) == STALE_HANDLE else USER_LABEL
            attr = template[0]
            if attr.pValue:
                ctypes.memmove(attr.pValue, label, len(label))
            else:
                attr.ulValueLen = len(label)
            return app.CKR_OK

        funcs["C_FindObjectsInit"] = find_init
        funcs["C_FindObjects"] = find
        funcs["C_FindObjectsFinal"] = find_final
        funcs["C_GetAttributeValue"] = get_attribute_value

    def spy_on_destroy(self, funcs, destroyed):
        real_destroy = funcs["C_DestroyObject"]

        def destroy(session, handle):
            destroyed.append(_to_int(handle))
            return real_destroy(session, handle)

        funcs["C_DestroyObject"] = destroy

    def run_encrypt_file(self, funcs, inputs):
        out, err = io.StringIO(), io.StringIO()
        input_iter = iter(inputs)
        with mock.patch("builtins.input", lambda *a: next(input_iter)), \
                redirect_stdout(out), redirect_stderr(err):
            app.encrypt_file(1, funcs, 1)
        return out.getvalue(), err.getvalue()

    def test_token_mode_cleans_stale_temp_keys_and_preserves_user_keys(self):
        # Full successful benchmark in token mode (count=1, warmup=0): the
        # stale temporary key from an aborted run must be destroyed before
        # the measured operation, the user object must survive, and the
        # generated session key must be destroyed exactly once in the
        # finally-block after the successful self-check.
        calls = []
        state = {}
        destroyed = []
        funcs = encrypt_funcs(calls, [("ok", 0)], state)
        self.add_find_and_attribute_support(funcs)
        self.spy_on_destroy(funcs, destroyed)

        inputs = [str(self.path), "1", "0", "1", "0"]  # path, count, warmup, mode=token, algorithm
        out, err = self.run_encrypt_file(funcs, inputs)

        self.assertIn("Удалены временные ключи после предыдущего аварийного запуска: 1", out)
        self.assertIn("CKA_TOKEN=TRUE", out)
        self.assertIn("Самопроверка расшифрованием: успешно", out)
        self.assertIn("Количество шифрований: 1", out)
        # Stale temporary key destroyed first, generated key destroyed in
        # finally after the successful sequence; the user object survives.
        self.assertEqual(destroyed, [STALE_HANDLE, 1])
        self.assertNotIn(USER_HANDLE, destroyed)
        # The measured operation really ran (multi-step sequence: cleanup ->
        # generate -> encrypt -> decrypt self-check -> destroy).
        self.assertEqual(len([c for c in calls if c[0] == "encrypt"]), 1)

    def test_missing_mechanism_fails_before_file_read_and_key_generation(self):
        # The token is missing one of the required mechanisms: encrypt_file
        # must raise a diagnostic PKCS11Error BEFORE reading the file,
        # allocating buffers or generating a key — nothing on the token side
        # may happen (no C_GenerateKey, no C_Encrypt, no C_DestroyObject).
        cases = [
            ("encrypt mechanism", [app.CKM_MAGMA_KEY_GEN], app.CKM_MAGMA_CTR_ACPKM),
            ("key generation mechanism", [app.CKM_MAGMA_CTR_ACPKM], app.CKM_MAGMA_KEY_GEN),
        ]
        for label, present, missing in cases:
            with self.subTest(case=label):
                calls = []
                state = {}
                destroyed = []
                funcs = encrypt_funcs(calls, [("ok", 0)], state)

                def mechanism_list(slot, ptr, pcount, mechs=present):
                    pc = ctypes.cast(pcount, ctypes.POINTER(app.CK_ULONG))
                    if ptr:
                        arr = ctypes.cast(
                            ptr, ctypes.POINTER(app.CK_MECHANISM_TYPE * len(mechs))
                        ).contents
                        for i, mechanism in enumerate(mechs):
                            arr[i] = app.CK_MECHANISM_TYPE(mechanism)
                    pc[0] = app.CK_ULONG(len(mechs))
                    return app.CKR_OK

                funcs["C_GetMechanismList"] = mechanism_list
                self.spy_on_destroy(funcs, destroyed)
                generate_calls = []
                real_generate = funcs["C_GenerateKey"]

                def generate(*args):
                    generate_calls.append(args)
                    return real_generate(*args)

                funcs["C_GenerateKey"] = generate

                inputs = [str(self.path), "1", "0", "0", "0"]  # software mode, Мagma
                out, err = io.StringIO(), io.StringIO()
                input_iter = iter(inputs)
                with mock.patch("builtins.input", lambda *a: next(input_iter)), \
                        redirect_stdout(out), redirect_stderr(err):
                    with self.assertRaises(app.PKCS11Error) as ctx:
                        app.encrypt_file(1, funcs, 1)

                message = str(ctx.exception)
                self.assertIn("Токен не поддерживает механизм", message)
                self.assertIn("Магма", message)
                self.assertIn(f"0x{missing:08X}", message)
                # The guard fired before any key generation, encryption or
                # cleanup: the token was not touched beyond the mechanism list.
                self.assertEqual(generate_calls, [])
                self.assertEqual([c for c in calls if c[0] == "encrypt"], [])
                self.assertEqual(destroyed, [])

    def test_empty_measured_operations_guard_raises_and_cleans_up(self):
        # Defensive branch: zero measured operations (unreachable through the
        # CLI prompts, which enforce count >= 1). The function must raise a
        # diagnostic error AND still run the full cleanup: the generated key
        # is destroyed and the input buffer is wiped (no plaintext residue).
        calls = []
        state = {}
        destroyed = []
        funcs = encrypt_funcs(calls, [("ok", 0)], state)
        self.spy_on_destroy(funcs, destroyed)

        data_addrs = []
        real_read = app.read_file_into_wipeable_buffer

        def spy_read(file_path):
            data_buffer, file_size = real_read(file_path)
            data_addrs.append(ctypes.cast(data_buffer, ctypes.c_void_p).value)
            return data_buffer, file_size

        memsets = []

        def logging_memset(addr, value, size):
            memsets.append(ctypes.cast(addr, ctypes.c_void_p).value)
            return _real_memset(addr, value, size)

        out, err = io.StringIO(), io.StringIO()
        input_iter = iter([str(self.path), "0", "0"])
        with mock.patch("builtins.input", lambda *a: next(input_iter)), \
                mock.patch.object(app, "prompt_operation_count", return_value=0), \
                mock.patch.object(app, "prompt_warmup_count", return_value=0), \
                mock.patch.object(app, "read_file_into_wipeable_buffer", spy_read), \
                mock.patch.object(ctypes, "memset", logging_memset), \
                redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(app.PKCS11Error) as ctx:
                app.encrypt_file(1, funcs, 1)

        self.assertIn("Нет ни одной операции шифрования", str(ctx.exception))
        # The key was generated before the guard and destroyed in finally.
        self.assertEqual(destroyed, [1])
        # No encryption ran and the plaintext buffer was wiped.
        self.assertEqual([c for c in calls if c[0] == "encrypt"], [])
        wiped = set(memsets)
        for addr in data_addrs:
            self.assertIn(addr, wiped, f"data buffer {addr} was never wiped")


if __name__ == "__main__":
    unittest.main()
