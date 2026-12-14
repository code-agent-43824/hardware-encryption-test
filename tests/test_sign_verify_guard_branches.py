"""Regression tests: uncovered defensive guards of sign_file/verify_signature.

Per the repository's red-check regression convention (HANDOFF.md), every
defensive branch must be pinned by a test: untested branches were the source
of the historical defect series (2c45d37, a989316).

Contracts:
- verify_signature must reject a pair without a public key with a
  diagnosable PKCS11Error BEFORE any C_VerifyInit/C_Verify call and before
  allocating any buffer; with a public key present it must proceed to the
  full single verify call sequence.
- sign_file must return cleanly (diagnostic print, no exception, no crypto
  call, no input-file read, nothing opened) when:
  * no pairs are found on the token;
  * the selected pair has no private key;
  * the selected pair has no public key (mandatory self-check impossible).
- Positive control: with a complete pair the full multi-operation flow
  (warmup + measured + self-check) completes as usual.
"""
import ctypes
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import app
from test_file_input_errors import _to_int, sign_pair_funcs


def find_factory(sides):
    """Fake C_FindObjectsInit/C_FindObjects yielding per-class handle lists.

    sides: {CKO_PUBLIC_KEY: handle or None, CKO_PRIVATE_KEY: handle or None}.
    A side mapped to None reports no objects, producing a pair record with
    the other side only (pair_key_records keeps it with None handle).
    """
    state = {"class": None, "batch": 0}

    def find_init(session, template, count):
        state["class"] = None
        for i in range(_to_int(count)):
            if _to_int(template[i].type) == 0 and template[i].pValue:  # CKA_CLASS
                state["class"] = ctypes.cast(
                    template[i].pValue, ctypes.POINTER(app.CK_ULONG)
                ).contents.value
        state["batch"] = 0
        return app.CKR_OK

    def find(session, phObject, max_count, pulCount):
        pul = ctypes.cast(pulCount, ctypes.POINTER(app.CK_ULONG))
        state["batch"] += 1
        handle = sides.get(state["class"])
        if state["batch"] == 1 and handle is not None:
            handles = (app.CK_OBJECT_HANDLE * 1)(handle)
            ctypes.memmove(phObject, handles, ctypes.sizeof(handles))
            pul[0] = app.CK_ULONG(1)
        else:
            pul[0] = app.CK_ULONG(0)
        return app.CKR_OK

    return find_init, find


class SignGuardBranchTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.tmpdir.name) / "data.bin"
        self.file_path.write_bytes(b"PLAINTEXT-DATA" * 10)

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_sign_file(self, funcs, input_count):
        inputs = iter([str(self.file_path)] + ["1", ""] + [""] * input_count)
        opened = []
        out, err = io.StringIO(), io.StringIO()
        error = None
        real_open = open

        def tracking_open(*args, **kwargs):
            opened.append(args)
            return real_open(*args, **kwargs)

        with mock.patch("builtins.input", lambda *a: next(inputs)), \
             mock.patch("builtins.open", tracking_open), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                app.sign_file(1, funcs, 7)
            except app.PKCS11Error as exc:
                error = exc
        return out.getvalue(), err.getvalue(), error, opened

    def test_no_pairs_found_returns_without_crypto_or_file_read(self):
        # Negative case: the token reports no key objects at all. sign_file
        # must print the diagnostic and return cleanly BEFORE reading the
        # input file or calling C_SignInit/C_Sign/C_Verify.
        calls, verify_out = [], []
        funcs = sign_pair_funcs([], calls, verify_out)
        find_init, find = find_factory({app.CKO_PUBLIC_KEY: None, app.CKO_PRIVATE_KEY: None})
        funcs["C_FindObjectsInit"] = find_init
        funcs["C_FindObjects"] = find

        out, err, error, opened = self.run_sign_file(funcs, input_count=1)
        self.assertIsNone(error)
        self.assertIn("Пары не найдены", out)
        self.assertEqual(
            [name for name, _ in calls if name in ("sign", "verify")],
            [],
            "no crypto calls expected when no pairs are found",
        )
        self.assertEqual(verify_out, [])
        self.assertEqual(
            opened,
            [],
            "the input file must not be opened when no pairs are found",
        )

    def test_pair_without_private_key_returns_without_crypto_or_file_read(self):
        # Negative case: the selected pair has a public key but no private
        # key. sign_file must print the diagnostic and return cleanly BEFORE
        # the mechanism preflight, the input-file read and any crypto call.
        calls, verify_out = [], []
        funcs = sign_pair_funcs([], calls, verify_out)
        find_init, find = find_factory({app.CKO_PUBLIC_KEY: 1, app.CKO_PRIVATE_KEY: None})
        funcs["C_FindObjectsInit"] = find_init
        funcs["C_FindObjects"] = find

        out, err, error, opened = self.run_sign_file(funcs, input_count=2)
        self.assertIsNone(error)
        self.assertIn("У найденной пары нет приватного ключа", out)
        self.assertEqual(
            [name for name, _ in calls if name in ("sign", "verify")],
            [],
            "no crypto calls expected when the private key is missing",
        )
        self.assertEqual(verify_out, [])
        self.assertEqual(
            opened,
            [],
            "the input file must not be opened when the private key is missing",
        )

    def test_pair_without_public_key_returns_without_crypto_or_file_read(self):
        # Negative case: the selected pair has a private key but no public
        # key, so the mandatory signature self-check is impossible. sign_file
        # must print the diagnostic and return cleanly BEFORE the mechanism
        # preflight, the input-file read and any crypto call.
        calls, verify_out = [], []
        funcs = sign_pair_funcs([], calls, verify_out)
        find_init, find = find_factory({app.CKO_PUBLIC_KEY: None, app.CKO_PRIVATE_KEY: 2})
        funcs["C_FindObjectsInit"] = find_init
        funcs["C_FindObjects"] = find

        out, err, error, opened = self.run_sign_file(funcs, input_count=2)
        self.assertIsNone(error)
        self.assertIn("У найденной пары нет открытого ключа", out)
        self.assertIn("самопроверка", out)
        self.assertEqual(
            [name for name, _ in calls if name in ("sign", "verify")],
            [],
            "no crypto calls expected when the public key is missing",
        )
        self.assertEqual(verify_out, [])
        self.assertEqual(
            opened,
            [],
            "the input file must not be opened when the public key is missing",
        )

    def test_full_flow_proceeds_with_complete_pair(self):
        # Positive control: with a complete pair the same inputs drive the
        # full multi-operation sequence (warmup + measured + self-check) and
        # the diagnostic summary is printed.
        calls, verify_out = [], []
        sign_steps = [("ok", b"S" * 256), ("ok", b"S" * 256), ("ok", b"S" * 256)]
        funcs = sign_pair_funcs(sign_steps, calls, verify_out)

        out, err, error, opened = self.run_sign_file(funcs, input_count=2)
        self.assertIsNone(error)
        self.assertIn("Самопроверка подписи: успешно", out)
        self.assertEqual(
            [name for name, _ in calls if name == "sign"],
            ["sign"] * 4,
            "3 warmup (default) + 1 measured operation expected",
        )
        self.assertEqual(len(verify_out), 1)
        self.assertTrue(opened, "the input file must be read in the full flow")


class VerifySignatureGuardTests(unittest.TestCase):
    def make_tracking_funcs(self):
        calls = []

        def verify_init(session, mechanism, key):
            calls.append(("verify_init", key))
            return app.CKR_OK

        def verify(session, data, data_len, sig, sig_len):
            calls.append(("verify", _to_int(sig_len)))
            return app.CKR_OK

        return {"C_VerifyInit": verify_init, "C_Verify": verify}, calls

    def test_missing_public_key_raises_before_any_verify_call(self):
        # Negative case: the pair has no public key. verify_signature must
        # raise the diagnosable PKCS11Error BEFORE C_VerifyInit/C_Verify and
        # before allocating any buffer (nothing to clean up afterwards).
        funcs, calls = self.make_tracking_funcs()
        pair = {"public": None, "private": 2, "algorithm": app.CKK_RSA}
        with self.assertRaises(app.PKCS11Error) as cm:
            app.verify_signature(1, funcs, pair, b"DATA", 4, b"S" * 256)
        self.assertIn("нет открытого ключа", str(cm.exception))
        self.assertEqual(
            [name for name, _ in calls],
            [],
            "no verify calls expected when the public key is missing",
        )

    def test_guard_passes_for_valid_pair_and_verifies_in_sequence(self):
        # Positive control: with a public key present the same inputs proceed
        # through C_VerifyInit -> C_Verify (multi-call sequence) and return
        # without raising.
        funcs, calls = self.make_tracking_funcs()
        pair = {"public": 1, "private": 2, "algorithm": app.CKK_RSA}
        app.verify_signature(1, funcs, pair, b"DATA", 4, b"S" * 256)
        self.assertEqual([name for name, _ in calls], ["verify_init", "verify"])
        self.assertEqual(calls[1][1], 256, "C_Verify must receive the full signature length")


if __name__ == "__main__":
    unittest.main()
