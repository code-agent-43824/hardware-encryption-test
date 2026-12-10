"""Regression tests: the MAIN output buffers must be wiped EXACTLY ONCE.

Contract: the primary output buffer of each benchmark (``encrypted_buffer``
in encrypt_file, ``signature`` in sign_file) must NEVER enter the
RetryBufferSlot lifecycle. The warmup loops and the measured loops keep the
main buffer out of the retry-slot via the guards
``output_buffer is not encrypted_buffer`` (encrypt_file) and
``retry_buffer is not None`` (sign_file, where the helper returns None on the
main path). If such a guard is lost or altered in a future edit of the
mirrored pair (the divergence class that produced the 2c45d37/a989316/110e3d1
defect series), the main buffer gets registered twice in sensitive_buffers
and wiped by every warmup retry_slot.release() — multi-wipe of the file-sized
buffer per warmup iteration plus duplicate registration, with no functional
failure and therefore no other test noticing.

Test strategy (deterministic): fake PKCS#11 with scripted
CKR_BUFFER_TOO_SMALL retries and a logging memset; the main buffer address is
the output address of the FIRST C_Encrypt/C_Sign call. Assertions:
- the main buffer is memset EXACTLY ONCE over the whole run (success AND
  failure paths, including mid-sequence C_EncryptInit failure and
  C_Verify CKR_SIGNATURE_INVALID failure);
- on success its only wipe happens AFTER the last crypto call (never during
  warmup or between measured operations);
- every retry buffer is still wiped exactly once (existing single-wipe
  contract, re-pinned here together with the main-buffer guard);
- error handling: exceptions propagate unmasked, the key is destroyed,
  the input data buffer is wiped, no C_Verify after failure.
"""
import ctypes
import io
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import app
from test_encrypt_retry_wipe_order import encrypt_funcs
from test_file_input_errors import sign_pair_funcs


def _to_int(v):
    if isinstance(v, int):
        return v
    if hasattr(v, "value"):
        return int(v.value)
    return int.from_bytes(bytes(v), "little")


def _logging_memset(events):
    orig = ctypes.memset

    def wrapper(addr, value, size):
        events.append(
            ("memset", ctypes.cast(addr, ctypes.c_void_p).value, _to_int(size))
        )
        return orig(addr, value, size)

    return wrapper


def _wipes(events, addr):
    return [e for e in events if e[0] == "memset" and e[1] == addr]


class MainBufferSingleWipeTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.tmpdir.name) / "data.bin"
        self.path.write_bytes(b"PLAINTEXT-DATA" * 10)
        self.plaintext_len = 140

    def tearDown(self):
        self.tmpdir.cleanup()

    # ---------- encrypt_file ----------

    def test_encrypt_main_buffer_wiped_exactly_once_on_success(self):
        # Mixed sequence: warmup (retry, no-retry) + measured (retry, no-retry).
        events = []
        state = {}
        funcs = encrypt_funcs(
            events,
            [
                ("too_small", 4096), ("ok", 0),  # warmup op 1 (retry)
                ("ok", 0),                        # warmup op 2 (no retry)
                ("too_small", 2048), ("ok", 0),   # measured op 1 (retry)
                ("ok", 0),                        # measured op 2 (no retry)
            ],
            state,
        )
        seq = iter([str(self.path), "2", "2", "0", "0"])
        out = io.StringIO()
        with mock.patch.object(ctypes, "memset", _logging_memset(events)), \
             mock.patch("builtins.input", lambda *a: next(seq)), \
             redirect_stdout(out):
            app.encrypt_file(1, funcs, 1)

        self.assertIn("Самопроверка расшифрованием: успешно", out.getvalue())
        # 6 C_Encrypt calls: w1(retry+ok), w2(ok), m1(retry+ok), m2(ok).
        encrypt_indices = [i for i, e in enumerate(events) if e[0] == "encrypt"]
        self.assertEqual(len(encrypt_indices), 6)
        main_addr = state["addrs"][0]
        retry_addrs = {a for a in state["addrs"] if a != main_addr}
        self.assertTrue(retry_addrs, "no retry buffers were produced by the scenario")
        # MAIN buffer: exactly one wipe over the whole run.
        main_wipes = _wipes(events, main_addr)
        self.assertEqual(
            len(main_wipes), 1,
            f"main encrypted buffer wiped {len(main_wipes)} times "
            "(main buffer must never enter the retry-slot lifecycle)",
        )
        # Its only wipe happens AFTER the last crypto call (never during
        # warmup or between measured operations).
        last_encrypt_index = encrypt_indices[-1]
        wipe_index = events.index(main_wipes[0])
        self.assertGreater(
            wipe_index, last_encrypt_index,
            "main buffer was wiped before the measured cycle ended",
        )
        # Retry buffers: still exactly one wipe each.
        for addr in retry_addrs:
            self.assertEqual(len(_wipes(events, addr)), 1)

    def test_encrypt_main_buffer_single_wipe_on_mid_sequence_failure(self):
        # Negative case: warmup(1, ok) + measured(2); the C_EncryptInit of
        # measured op 2 fails. The exception propagates unmasked, the key is
        # destroyed, and BOTH the data buffer and the main encrypted buffer
        # are wiped EXACTLY ONCE (no extra wipes from the retry-slot path).
        events = []
        state = {}
        funcs = encrypt_funcs(
            events,
            [("ok", 0), ("ok", 0)],
            state,
            init_results=[app.CKR_OK, app.CKR_OK, 0x00000006],
        )
        seq = iter([str(self.path), "2", "1", "0", "0"])
        out, err = io.StringIO(), io.StringIO()
        from contextlib import redirect_stderr
        error = None
        with mock.patch.object(ctypes, "memset", _logging_memset(events)), \
             mock.patch("builtins.input", lambda *a: next(seq)), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.encrypt_file(1, funcs, 1)
            except app.PKCS11Error as exc:
                error = exc
        self.assertIsNotNone(error, "C_EncryptInit failure was swallowed")
        main_addr = state["addrs"][0]
        self.assertEqual(
            len(_wipes(events, main_addr)), 1,
            "main encrypted buffer must be wiped exactly once on the "
            "mid-sequence failure path",
        )
        # The input data buffer was wiped too (nothing leaks).
        data_wipes = [e for e in events if e[0] == "memset" and e[2] == self.plaintext_len]
        self.assertTrue(data_wipes, "input data buffer was never wiped")
        self.assertEqual(state.get("destroys"), 1, "key not destroyed after failure")
        self.assertNotIn("Самопроверка", out.getvalue())

    # ---------- sign_file ----------

    def test_sign_main_signature_buffer_wiped_exactly_once_on_success(self):
        # Mixed sequence: warmup(1, retry) + measured(2: retry, no-retry).
        verify_out = []
        funcs = sign_pair_funcs(
            [
                ("too_small", 300), ("ok", b"S" * 300),  # warmup (retry)
                ("too_small", 200), ("ok", b"S" * 200),  # measured op 1 (retry)
                ("ok", b"S" * 256),                       # measured op 2
            ],
            events := [],
            verify_out,
        )
        seq = iter([str(self.path), "2", "1", "0"])
        out = io.StringIO()
        with mock.patch.object(ctypes, "memset", _logging_memset(events)), \
             mock.patch("builtins.input", lambda *a: next(seq)), \
             redirect_stdout(out):
            app.sign_file(1, funcs, 1)

        self.assertIn("Самопроверка подписи: успешно", out.getvalue())
        self.assertEqual(len(verify_out), 1, "self-check must run exactly once")
        # 5 C_Sign calls: warmup(retry+ok), m1(retry+ok), m2(ok).
        sign_indices = [i for i, e in enumerate(events) if e[0] == "sign"]
        self.assertEqual(len(sign_indices), 5)
        main_addr = events[0][1]
        sign_entries = [e for e in events if e[0] == "sign"]
        retry_addrs = {a for _, a in sign_entries[1:] if a != main_addr}
        self.assertTrue(retry_addrs, "no retry buffers were produced by the scenario")
        main_wipes = _wipes(events, main_addr)
        self.assertEqual(
            len(main_wipes), 1,
            f"main signature buffer wiped {len(main_wipes)} times "
            "(main buffer must never enter the retry-slot lifecycle)",
        )
        last_sign_index = sign_indices[-1]
        wipe_index = events.index(main_wipes[0])
        self.assertGreater(
            wipe_index, last_sign_index,
            "main signature buffer was wiped before the measured cycle ended",
        )
        for addr in retry_addrs:
            self.assertEqual(len(_wipes(events, addr)), 1)

    def test_sign_main_buffer_single_wipe_on_verify_failure(self):
        # Negative case: C_Verify rejects the signature (CKR_SIGNATURE_INVALID).
        # SelfCheckError propagates unmasked; the data buffer, the main
        # signature buffer and the copy are each wiped EXACTLY ONCE; no
        # result output is printed.
        verify_out = []
        funcs = sign_pair_funcs(
            [("ok", b"S" * 256), ("ok", b"S" * 256), ("ok", b"S" * 256)],
            events := [],
            verify_out,
        )

        def failing_verify(session, data, data_len, sig, sig_len):
            verify_out.append(ctypes.string_at(sig, _to_int(sig_len)))
            return app.CKR_SIGNATURE_INVALID

        funcs["C_Verify"] = failing_verify
        seq = iter([str(self.path), "2", "0", "0"])
        out, err = io.StringIO(), io.StringIO()
        from contextlib import redirect_stderr
        error = None
        with mock.patch.object(ctypes, "memset", _logging_memset(events)), \
             mock.patch("builtins.input", lambda *a: next(seq)), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.sign_file(1, funcs, 1)
            except app.SelfCheckError as exc:
                error = exc
        self.assertIsNotNone(error, "verify failure was not converted to SelfCheckError")
        main_addr = events[0][1]
        self.assertEqual(
            len(_wipes(events, main_addr)), 1,
            "main signature buffer must be wiped exactly once on the "
            "self-check failure path",
        )
        data_wipes = [e for e in events if e[0] == "memset" and e[2] == self.plaintext_len]
        self.assertTrue(data_wipes, "input data buffer was never wiped")
        self.assertEqual(len(verify_out), 1, "C_Verify must be called exactly once")
        self.assertNotIn("Самопроверка подписи: успешно", out.getvalue())
