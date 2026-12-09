"""Regression tests: retry buffers of WARMUP loops must be tracked in
sensitive_buffers before being wiped.

Contract: both warmup loops (encrypt_file and sign_file) must register a
retry buffer in sensitive_buffers immediately after the sign/encrypt helper
returns it (the same RetryBufferSlot.adopt contract as the measured loops),
BEFORE the immediate memset. Previously the warmup loops used the raw pattern
"memset right after return" without registration: an exception delivered
between the helper returning and the memset (e.g., KeyboardInterrupt during a
long benchmark warmup) left the retry buffer holding a sensitive signature or
ciphertext unwiped and invisible to the finally-block.

Test strategy (deterministic, no timing races): a one-shot failing memset is
injected for the retry-buffer size. With the old code the buffer was not
tracked, so the failed memset was never retried and the buffer stayed
unwiped; with the fixed code the buffer is registered, the finally-block
retries the wipe, and the buffer ends up zeroed.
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
from test_file_input_errors import sign_pair_funcs


def _to_int(v):
    if isinstance(v, int):
        return v
    if hasattr(v, "value"):
        return int(v.value)
    return int.from_bytes(bytes(v), "little")


class OneShotFailingMemset:
    """Fails the FIRST memset with the given size once, then passes through.

    Records every call as ("memset", addr, size) into `events` (the same
    format as the ordering tests) and failed addresses into `failed_addrs`,
    so tests can assert that a wipe eventually succeeded (not merely
    attempted).
    """

    def __init__(self, events, fail_size):
        self.events = events
        self.fail_size = fail_size
        self.orig = ctypes.memset
        self.consumed = False
        self.failed_addrs = set()
        self.succeeded_addrs = set()

    def __call__(self, addr, value, size):
        address = ctypes.cast(addr, ctypes.c_void_p).value
        size_int = _to_int(size)
        if not self.consumed and size_int == self.fail_size:
            self.consumed = True
            self.failed_addrs.add(address)
            self.events.append(("memset", address, size_int))
            raise KeyboardInterrupt("injected during warmup wipe")
        self.succeeded_addrs.add(address)
        self.events.append(("memset", address, size_int))
        return self.orig(addr, value, size)


class WarmupRetryTrackingTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.tmpdir.name) / "data.bin"
        self.path.write_bytes(b"PLAINTEXT-DATA" * 10)
        self.plaintext_len = 140

    def tearDown(self):
        self.tmpdir.cleanup()

    # ---------- encrypt_file ----------

    def test_encrypt_warmup_retry_buffer_wiped_after_injected_exception(self):
        # Negative case: warmup(1) produces a retry buffer (4096 bytes); the
        # first memset on it raises (simulating an exception delivered between
        # the helper returning and the wipe). The buffer must STILL be wiped:
        # with the fix it is registered in sensitive_buffers before the
        # memset, so the finally-block retries and succeeds.
        events = []
        state = {}
        funcs = encrypt_funcs(
            events,
            [("too_small", 4096), ("ok", 0), ("ok", 0)],
            state,
        )
        failing_memset = OneShotFailingMemset(events, fail_size=4096)
        seq = iter([str(self.path), "1", "1", "0", "0"])
        out, err = io.StringIO(), io.StringIO()
        error = None
        with mock.patch.object(ctypes, "memset", failing_memset), \
             mock.patch("builtins.input", lambda *a: next(seq)), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.encrypt_file(1, funcs, 1)
            except KeyboardInterrupt as exc:
                error = exc
        # The injected failure actually fired during the warmup wipe.
        self.assertTrue(failing_memset.consumed, "memset failure was never injected")
        # The exception is not swallowed as a routine PKCS11Error.
        self.assertIsInstance(error, KeyboardInterrupt)
        # Resource cleanup: the warmup retry buffer was wiped successfully
        # (the retrying memset in the finally-block), the encryption key was
        # destroyed even though the failure happened during warmup.
        memset_events = [e for e in events if e[0] == "memset"]
        retry_addrs = {addr for _, addr, size in memset_events if size == 4096}
        self.assertTrue(retry_addrs, "retry buffer was never memset")
        successful_wipes = failing_memset.succeeded_addrs
        self.assertTrue(
            retry_addrs & successful_wipes,
            "warmup retry buffer was never successfully wiped (leaked sensitive ciphertext)",
        )
        self.assertEqual(state.get("destroys"), 1, "key not destroyed after warmup failure")

    def test_encrypt_warmup_multi_retry_sequence_wipes_each_buffer_before_next_op(self):
        # Multi-operation sequence: warmup(2), both warmup operations retry,
        # then measured(1) with a retry too. Every warmup retry buffer must be
        # wiped exactly once BEFORE the next operation starts, and the run
        # completes normally with self-verification.
        events = []
        state = {}
        funcs = encrypt_funcs(
            events,
            [
                ("too_small", 4096), ("ok", 0),   # warmup op 1 (retry)
                ("too_small", 2048), ("ok", 0),   # warmup op 2 (retry)
                ("too_small", 1024), ("ok", 0),   # measured op 1 (retry)
                ("ok", 0),                        # measured op 2
            ],
            state,
        )
        orig_memset = ctypes.memset

        def logging_memset(addr, value, size):
            events.append(("memset", ctypes.cast(addr, ctypes.c_void_p).value, _to_int(size)))
            return orig_memset(addr, value, size)

        seq = iter([str(self.path), "2", "2", "0", "0"])
        out = io.StringIO()
        with mock.patch.object(ctypes, "memset", logging_memset), \
             mock.patch("builtins.input", lambda *a: next(seq)), \
             redirect_stdout(out):
            app.encrypt_file(1, funcs, 1)

        encrypt_indices = [i for i, e in enumerate(events) if e[0] == "encrypt"]
        # 7 encrypt calls: w1(retry+ok), w2(retry+ok), m1(retry+ok), m2(ok).
        self.assertEqual(len(encrypt_indices), 7)
        retry_w1 = state["addrs"][1]
        retry_w2 = state["addrs"][3]
        self.assertNotEqual(retry_w1, state["addrs"][0])
        self.assertNotEqual(retry_w2, state["addrs"][0])
        # Warmup retry buffer 1 wiped before warmup op 2 starts (its first
        # C_Encrypt call is encrypt_indices[2]).
        wipe_w1_index = next(
            i for i, e in enumerate(events)
            if e[0] == "memset" and e[1] == retry_w1
        )
        self.assertLess(wipe_w1_index, encrypt_indices[2])
        # Warmup retry buffer 2 wiped before measured op 1 starts.
        wipe_w2_index = next(
            i for i, e in enumerate(events)
            if e[0] == "memset" and e[1] == retry_w2
        )
        self.assertLess(wipe_w2_index, encrypt_indices[4])
        # Exactly-once wipe per warmup retry buffer (single-wipe contract).
        for addr in (retry_w1, retry_w2):
            count = sum(1 for e in events if e[0] == "memset" and e[1] == addr)
            self.assertEqual(count, 1, f"retry buffer at {addr} wiped {count} times")
        self.assertIn("Самопроверка расшифрованием: успешно", out.getvalue())

    # ---------- sign_file ----------

    def test_sign_warmup_retry_buffer_wiped_after_injected_exception(self):
        # Negative case: warmup(1) produces a 300-byte retry buffer; the first
        # memset on it raises. With the fix the buffer is registered before
        # the wipe, so the finally-block retries and the signature does not
        # leak; C_Verify is never called; the exception is not masked.
        events = []
        calls, verify_out = [], []
        funcs = sign_pair_funcs(
            [("too_small", 300), ("ok", b"S" * 300)],
            calls,
            verify_out,
        )
        failing_memset = OneShotFailingMemset(events, fail_size=300)
        seq = iter([str(self.path), "1", "1", "0"])
        out, err = io.StringIO(), io.StringIO()
        error = None
        with mock.patch.object(ctypes, "memset", failing_memset), \
             mock.patch("builtins.input", lambda *a: next(seq)), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.sign_file(1, funcs, 1)
            except KeyboardInterrupt as exc:
                error = exc
        self.assertTrue(failing_memset.consumed, "memset failure was never injected")
        self.assertIsInstance(error, KeyboardInterrupt)
        self.assertEqual(verify_out, [], "C_Verify must not be called after warmup failure")
        # Resource cleanup: the warmup retry buffer (300 bytes) was wiped
        # successfully by the finally-block retry.
        memset_events = [e for e in events if e[0] == "memset"]
        retry_addrs = {addr for _, addr, size in memset_events if size == 300}
        self.assertTrue(retry_addrs, "retry buffer was never memset")
        successful_wipes = failing_memset.succeeded_addrs
        self.assertTrue(
            retry_addrs & successful_wipes,
            "warmup retry buffer was never successfully wiped (leaked sensitive signature)",
        )
        # The input data buffer (140 bytes) and the signature buffer (256
        # bytes) were also wiped on this failure path.
        wiped_sizes = {size for _, _, size in memset_events}
        self.assertIn(self.plaintext_len, wiped_sizes)
        self.assertIn(256, wiped_sizes)

    def test_sign_warmup_multi_retry_sequence_wipes_each_buffer_before_next_op(self):
        # Multi-operation sequence: warmup(2), both warmup operations retry,
        # then measured(1) without retry. Every warmup retry buffer must be
        # wiped exactly once BEFORE the next sign operation starts; the run
        # completes normally with self-verification of the measured signature.
        events = []
        calls, verify_out = [], []
        funcs = sign_pair_funcs(
            [
                ("too_small", 300), ("ok", b"W" * 300),  # warmup op 1 (retry)
                ("too_small", 200), ("ok", b"V" * 200),  # warmup op 2 (retry)
                ("ok", b"A" * 256),                      # measured op 1
            ],
            calls,
            verify_out,
        )
        orig_memset = ctypes.memset
        out = io.StringIO()

        def logging_memset(addr, value, size):
            events.append(("memset", ctypes.cast(addr, ctypes.c_void_p).value, _to_int(size)))
            return orig_memset(addr, value, size)

        # Log C_Sign calls into the same timeline as memsets for ordering.
        orig_sign = funcs["C_Sign"]

        def logging_sign(session, data, size, output, output_length):
            events.append(("sign", ctypes.cast(output, ctypes.c_void_p).value))
            return orig_sign(session, data, size, output, output_length)

        funcs["C_Sign"] = logging_sign

        seq = iter([str(self.path), "1", "2", "0"])
        with mock.patch.object(ctypes, "memset", logging_memset), \
             mock.patch("builtins.input", lambda *a: next(seq)), \
             redirect_stdout(out):
            app.sign_file(1, funcs, 1)

        sign_indices = [i for i, e in enumerate(events) if e[0] == "sign"]
        # 5 sign calls: w1(retry+ok), w2(retry+ok), m1(ok).
        self.assertEqual(len(sign_indices), 5)
        addrs = [addr for _, addr in calls]
        retry_w1, retry_w2 = addrs[1], addrs[3]
        self.assertNotEqual(retry_w1, addrs[0])
        self.assertNotEqual(retry_w2, addrs[0])
        # Warmup retry buffer 1 wiped before warmup op 2 starts.
        wipe_w1_index = next(i for i, e in enumerate(events) if e[0] == "memset" and e[1] == retry_w1)
        self.assertLess(wipe_w1_index, sign_indices[2])
        # Warmup retry buffer 2 wiped before measured op 1 starts.
        wipe_w2_index = next(i for i, e in enumerate(events) if e[0] == "memset" and e[1] == retry_w2)
        self.assertLess(wipe_w2_index, sign_indices[4])
        # Exactly-once wipe per warmup retry buffer (single-wipe contract).
        for addr in (retry_w1, retry_w2):
            count = sum(1 for e in events if e[0] == "memset" and e[1] == addr)
            self.assertEqual(count, 1, f"retry buffer at {addr} wiped {count} times")
        # The measured signature (not a warmup one) is verified and shown.
        self.assertEqual(verify_out, [b"A" * 256])
        self.assertIn("Самопроверка подписи: успешно", out.getvalue())


if __name__ == "__main__":
    unittest.main()
