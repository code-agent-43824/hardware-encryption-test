"""Regression tests: sign_file's `if not pair` guard after choose_pair was
unreachable dead code.

Contract:
- choose_pair NEVER returns a falsy value for a non-empty pairs list: empty
  input selects the default pair, a valid index selects that pair, any other
  input re-prompts (ValueError and out-of-range included). It returns None
  ONLY for an empty list — and sign_file already returns earlier in that
  case ("Пары не найдены").
- Therefore sign_file must not carry an unreachable `if not pair` guard: it
  could never be covered by a red-check regression test (the series contract
  requires every branch to be red-checkable) and would silently mask a future
  contract drift of choose_pair instead of failing diagnosably.
- Removing the guard does not change any observable behavior: normal
  multi-operation flows (warmup + measured + CKR_BUFFER_TOO_SMALL retry +
  self-verification) complete as before, error paths still propagate
  PKCS11Error, and every sensitive buffer is still wiped exactly once.
"""
import ast
import ctypes
import io
import pathlib
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import app
from test_file_input_errors import sign_pair_funcs


def _to_int(v):
    if isinstance(v, int):
        return v
    if hasattr(v, "value"):
        return int(v.value)
    return int.from_bytes(bytes(v), "little")


class ChoosePairContractTests(unittest.TestCase):
    """Documents WHY the guard is dead: exhaustive contract of choose_pair."""

    PAIRS = [
        {
            "id": b"\x01",
            "label": b"K",
            "algorithm": app.CKK_RSA,
            "private": 2,
            "public": 1,
        },
        {
            "id": b"\x02",
            "label": b"K",
            "algorithm": app.CKK_RSA,
            "private": 4,
            "public": 3,
        },
    ]

    def test_nonempty_pairs_always_return_a_pair(self):
        # Positive + negative inputs: empty (default), valid indices,
        # ValueError garbage and out-of-range numbers all re-prompt until a
        # valid pair is chosen. choose_pair never returns a falsy value here,
        # so a `if not pair` guard in a caller that already checked for an
        # empty list is unreachable.
        cases = [
            ([""], 0),
            (["0"], 0),
            (["1"], 1),
            (["abc", "nope", "1"], 1),
            (["5", "-1", "0"], 0),
        ]
        for raw_inputs, expected_index in cases:
            with self.subTest(inputs=raw_inputs):
                seq = iter(raw_inputs)
                with mock.patch("builtins.input", lambda *a: next(seq)), \
                     redirect_stdout(io.StringIO()):
                    pair = app.choose_pair(self.PAIRS)
                self.assertIsNotNone(pair)
                self.assertIs(pair, self.PAIRS[expected_index])

    def test_none_only_for_empty_pairs(self):
        # The ONLY falsy return happens for an empty list — the case sign_file
        # handles (and returns from) before calling choose_pair.
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertIsNone(app.choose_pair([]))
        self.assertIn("Пары не найдены", out.getvalue())


def sign_file_function_def():
    tree = ast.parse(pathlib.Path(app.__file__).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "sign_file":
            return node
    raise AssertionError("sign_file not found in app.py")


class SignFileNoUnreachablePairGuardTests(unittest.TestCase):
    def test_sign_file_has_no_if_not_pair_guard(self):
        # Static red-check: before the fix sign_file contained the unreachable
        # `if not pair: return` guard right after choose_pair. The guard must
        # be gone: it is unreachable (see ChoosePairContractTests) and could
        # never be covered by a behavioral red-check test.
        for node in ast.walk(sign_file_function_def()):
            if isinstance(node, ast.If):
                test = node.test
                if (
                    isinstance(test, ast.UnaryOp)
                    and isinstance(test.op, ast.Not)
                    and isinstance(test.operand, ast.Name)
                    and test.operand.id == "pair"
                ):
                    self.fail(
                        "sign_file still contains the unreachable `if not pair` guard "
                        f"(line {node.lineno})"
                    )


class SignFileBehaviorAfterGuardRemovalTests(unittest.TestCase):
    """Behavioral tests: guard removal must not change any observable path."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.tmpdir.name) / "data.bin"
        self.path.write_bytes(b"PLAINTEXT-DATA" * 10)
        self.plaintext_len = 140

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_sign_file(self, funcs, raw_inputs):
        inputs = iter(raw_inputs)
        out, err = io.StringIO(), io.StringIO()
        error = None
        with mock.patch("builtins.input", lambda *a: next(inputs)), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.sign_file(1, funcs, 7)
            except app.PKCS11Error as exc:
                error = exc
        return out.getvalue(), err.getvalue(), error

    def test_multi_op_flow_with_retry_completes_and_wipes_each_buffer_once(self):
        # Multi-operation sequence (warmup=1, measured=2): warmup op succeeds,
        # first measured op hits CKR_BUFFER_TOO_SMALL (retry buffer), retry
        # and second measured op succeed, self-verification passes. Every
        # sensitive buffer (file data, main signature buffer, retry buffer,
        # last-signature copy) is wiped exactly once: all memset addresses
        # are unique.
        events = []
        real_memset = ctypes.memset

        def logging_memset(addr, value, size):
            events.append(
                ("memset", ctypes.cast(addr, ctypes.c_void_p).value, _to_int(size))
            )
            return real_memset(addr, value, size)

        calls, verify_out = [], []
        funcs = sign_pair_funcs(
            [
                ("ok", b"S" * 256),          # warmup op
                ("too_small", 4096),          # measured op 1: first C_Sign
                ("ok", b"S" * 256),           # measured op 1: retry C_Sign
                ("ok", b"S" * 256),           # measured op 2
            ],
            calls,
            verify_out,
        )
        raw_inputs = [str(self.path), "2", "1", ""]
        with mock.patch.object(ctypes, "memset", logging_memset):
            out, err, error = self.run_sign_file(funcs, raw_inputs)

        self.assertIsNone(error)
        self.assertIn("Самопроверка подписи: успешно", out)
        self.assertIn("Размер последней подписи: 256 байт", out)
        # 4 C_Sign calls (warmup, too_small, retry, measured 2).
        self.assertEqual(len([c for c in calls if c[0] == "sign"]), 4)
        # Self-verification consumed the last signature.
        self.assertEqual(len(verify_out), 1)
        self.assertEqual(len(verify_out[0]), 256)
        # Resource cleanup: exactly one wipe per sensitive buffer
        # (data + main signature + retry + last-signature copy).
        memset_events = [e for e in events if e[0] == "memset"]
        addrs = [addr for _, addr, _ in memset_events]
        self.assertEqual(len(addrs), 4, f"expected 4 wipes, got {memset_events}")
        self.assertEqual(len(set(addrs)), 4, "a buffer was wiped more than once")
        retry_wipes = [size for _, _, size in memset_events if size == 4096]
        self.assertEqual(retry_wipes, [4096], "retry buffer not wiped exactly once")

    def test_sign_init_failure_still_propagates_and_wipes_all_buffers(self):
        # Negative case: C_SignInit fails on the very first operation. The
        # PKCS11Error must propagate (run_menu prints it), and both sensitive
        # buffers existing at that point (file data, signature buffer) must be
        # wiped exactly once by the finally-block.
        events = []
        real_memset = ctypes.memset

        def logging_memset(addr, value, size):
            events.append(
                ("memset", ctypes.cast(addr, ctypes.c_void_p).value, _to_int(size))
            )
            return real_memset(addr, value, size)

        calls, verify_out = [], []
        funcs = sign_pair_funcs([], calls, verify_out)

        def failing_sign_init(*_args):
            raise app.PKCS11Error("injected C_SignInit failure")

        funcs["C_SignInit"] = failing_sign_init
        raw_inputs = [str(self.path), "2", "1", ""]
        with mock.patch.object(ctypes, "memset", logging_memset):
            out, err, error = self.run_sign_file(funcs, raw_inputs)

        self.assertIsInstance(error, app.PKCS11Error)
        self.assertIn("injected C_SignInit failure", str(error))
        self.assertNotIn("Самопроверка подписи: успешно", out)
        self.assertEqual(verify_out, [], "C_Verify must not run after C_SignInit failure")
        # Resource cleanup: data buffer + signature buffer, each wiped once.
        memset_events = [e for e in events if e[0] == "memset"]
        addrs = [addr for _, addr, _ in memset_events]
        self.assertEqual(len(addrs), 2, f"expected 2 wipes, got {memset_events}")
        self.assertEqual(len(set(addrs)), 2, "a buffer was wiped more than once")


if __name__ == "__main__":
    unittest.main()
