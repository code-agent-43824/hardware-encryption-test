"""Regression tests: the "Параметры не используются" branch of encrypt_file
was unreachable and must stay removed.

Contract:
- encrypt_file always prints the last encryption parameters as hex. The
  former else-branch printing "Параметры последнего шифрования: не
  использовались" was unreachable dead code: every algorithm in
  ENCRYPTION_ALGORITHMS yields non-empty parameters (CTR-ACPKM — period+IV,
  ГОСТ 28147-89 — IV of the block size), so `last_params` is never empty on
  the success path. Per the series contract (HANDOFF.md, precedent a111f43)
  a branch that no test can ever cover must be removed.

Tests:
- static red-check: the "не используются" variant is absent from the
  encrypt_file source (behavioral output is identical with and without the
  dead branch, so the source contract is the regression detector);
- table invariant: build_encryption_params yields non-empty parameters for
  every ENCRYPTION_ALGORITHMS entry — the invariant that made the branch
  unreachable. Adding a parameterless encryption algorithm must force the
  output contract to be revisited instead of silently resurrecting the
  uncovered else-branch;
- behavioral, full success sequence (warmup + measured + retry + self-check):
  the parameters line is printed as non-empty uppercase hex and the "не
  используются" wording never appears.
"""
import base64  # noqa: F401  (kept for parity with sibling contract tests)
import inspect
import io
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import app
from test_encrypt_output_contract import encrypt_funcs


class EncryptParamsUnreachableBranchTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = pathlib.Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_unreachable_params_branch_is_absent_from_source(self):
        # Red-check: the removed else-branch is unreachable, so behavior is
        # identical with and without it; the only possible regression is the
        # branch itself reappearing in the source.
        source = inspect.getsource(app.encrypt_file)
        self.assertNotIn(
            "не используются",
            source,
            "encrypt_file contains the unreachable 'Параметры не используются' "
            "branch: per the series contract an uncoverable branch must be "
            "removed, not guarded (precedent a111f43)",
        )

    def test_every_encryption_algorithm_yields_non_empty_params(self):
        # The invariant that made the else-branch unreachable.
        for algorithm in app.ENCRYPTION_ALGORITHMS:
            with self.subTest(algorithm=algorithm["name"]):
                params = app.build_encryption_params(algorithm)
                self.assertTrue(
                    params,
                    f"{algorithm['name']}: пустые параметры шифрования — "
                    "ветка вывода «не используются» снова достижима",
                )

    def test_success_sequence_prints_hex_params_without_unreachable_variant(self):
        # Warmup(1) + measured(2) with a retry iteration: the success path
        # must print the parameters line as non-empty uppercase hex and must
        # never print the removed wording.
        calls = []
        state = {}
        funcs = encrypt_funcs(calls, [("ok", 0), ("too_small", 4096), ("ok", 0)], state)

        inputs = iter([str(self.file_path), "2", "1", "0", "0"])  # path, count, warmup, mode, algorithm
        out = io.StringIO()
        with mock.patch("builtins.input", lambda *a: next(inputs)), \
             redirect_stdout(out):
            app.encrypt_file(1, funcs, 1)

        text = out.getvalue()
        params_lines = [
            line for line in text.splitlines()
            if line.startswith("Параметры последнего шифрования:")
        ]
        self.assertEqual(len(params_lines), 1, params_lines)
        self.assertRegex(
            params_lines[0],
            r"^Параметры последнего шифрования: [0-9A-F]+$",
        )
        self.assertNotIn("не используются", text)
        # The multi-operation sequence itself stayed intact: 4 C_Encrypt calls
        # (warmup, retry probe, retry, last measured op) and a passed
        # self-check.
        self.assertEqual(len([c for c in calls if c[0] == "encrypt"]), 4)
        self.assertIn("Самопроверка расшифрованием: успешно", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
