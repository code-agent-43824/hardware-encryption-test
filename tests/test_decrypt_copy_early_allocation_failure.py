"""Regression tests: decrypt_and_check must wipe its private ciphertext copy
even when buffer allocation fails before C_Decrypt runs.

Contract:
- The ciphertext copy (ciphertext_buffer) is created under the try/finally
  together with the plaintext buffer. If any allocation between creating the
  copy and calling C_Decrypt raises (e.g. MemoryError while allocating the
  plaintext buffer for a ciphertext up to MAX_INPUT_FILE_BYTES), the private
  copy must still be wiped: otherwise an unwiped secret remains reachable in
  the heap, violating the project-wide "every sensitive buffer is wiped
  exactly once on every outcome" invariant. Observable via a ctypes.memset
  spy: on the fixed code exactly one zero-fill of the copy happens; on the
  old code (copy created before try) no wipe happens at all.
- Existing error paths keep their behavior: when C_Decrypt runs and fails,
  both the private ciphertext copy and the plaintext buffer are wiped
  (regression guard for 2c45d37).
- Normal flows are unaffected: a multi-step sequence of successful self-checks
  keeps working and returns the mechanism keepalive; the caller's payload is
  never modified (wiping is the caller's own responsibility, and bytes inputs
  are immutable anyway).
"""
import ctypes
import unittest

import app

CIPHERTEXT = b"CIPHERTEXT-SECRET-1234567890ABCDEF"
N = len(CIPHERTEXT)


def spy_memset(recorded):
    """Patch ctypes.memset to record (buffer, value, count) calls."""
    real_memset = ctypes.memset

    def wrapper(dst, value, count):
        recorded.append((dst, value, count))
        return real_memset(dst, value, count)

    ctypes.memset = wrapper
    return real_memset


class DecryptCopyWipeTests(unittest.TestCase):
    def tearDown(self):
        # Safety net in case a test forgets to restore the spy (ctypes
        # C functions have no __name__, hence the getattr sentinel).
        if getattr(ctypes.memset, "__name__", "") == "wrapper":
            raise AssertionError("ctypes.memset spy was not restored")

    def test_ciphertext_copy_wiped_when_plaintext_allocation_fails(self):
        # Negative case: allocating the plaintext buffer raises MemoryError
        # AFTER the private ciphertext copy was created (huge-ciphertext
        # path). Simulated by patching app.CK_BYTE: from_buffer_copy (the
        # ciphertext copy) succeeds, the plain call () (the plaintext
        # allocation, inside try) raises MemoryError.
        real_byte = app.CK_BYTE

        class FailingArrayType:
            def __init__(self, array_type):
                self._array_type = array_type

            def from_buffer_copy(self, source):
                # Ciphertext copy: must succeed.
                return self._array_type.from_buffer_copy(source)

            def __call__(self, *_args):
                raise MemoryError("simulated out-of-memory for plaintext buffer")

        class FailingByteType:
            def __init__(self):
                self._real = real_byte

            def __mul__(self, count):
                return FailingArrayType(self._real * count)

        recorded = []
        real_memset = spy_memset(recorded)
        app.CK_BYTE = FailingByteType()
        try:
            funcs = {
                "C_DecryptInit": lambda *_args: app.CKR_OK,
            }
            with self.assertRaises(MemoryError):
                app.decrypt_and_check(
                    1, funcs, 1,
                    {"name": "test", "encrypt_mechanism": 1},
                    CIPHERTEXT, b"", b"PLAIN",
                )
        finally:
            app.CK_BYTE = real_byte
            ctypes.memset = real_memset
        wipes = [
            (dst, count)
            for dst, value, count in recorded
            if value == 0 and count == N and isinstance(dst, ctypes.Array)
        ]
        self.assertEqual(
            len(wipes), 1,
            "private ciphertext copy must be wiped exactly once on the "
            f"allocation-failure path (recorded memsets: {recorded})",
        )
        # The caller's payload is never modified by decrypt_and_check.
        self.assertEqual(CIPHERTEXT, b"CIPHERTEXT-SECRET-1234567890ABCDEF")

    def test_ciphertext_copy_wiped_on_decrypt_error(self):
        # Error path: C_Decrypt fails; both the private copy and the
        # plaintext buffer are wiped (regression guard for 2c45d37).
        captured = {}

        def decrypt(_session, ct, _size, _plaintext, _length):
            captured["ct"] = ctypes.cast(
                ct, ctypes.POINTER(app.CK_BYTE * N)
            ).contents
            # CKR_GENERAL_ERROR (0x05): any non-OK rv makes rv_ok raise.
            return 0x00000005

        funcs = {
            "C_DecryptInit": lambda *_args: app.CKR_OK,
            "C_Decrypt": decrypt,
        }
        with self.assertRaises(app.PKCS11Error):
            app.decrypt_and_check(
                1, funcs, 1,
                {"name": "test", "encrypt_mechanism": 1},
                CIPHERTEXT, b"", b"PLAIN",
            )
        self.assertEqual(bytes(captured["ct"]), b"\0" * N)

    def test_multi_step_sequence_wipes_copy_once_per_operation(self):
        # Sequence: success, then device error, then success again. The
        # private copy must be wiped exactly once per operation (not zero,
        # not twice), and the sequence must keep the mechanism keepalive
        # contract on successes.
        recorded = []
        real_memset = spy_memset(recorded)
        try:
            captured = {}

            def decrypt_ok(_session, ct, _size, plaintext, length):
                captured["ct"] = ctypes.cast(
                    ct, ctypes.POINTER(app.CK_BYTE * N)
                ).contents
                ctypes.memmove(plaintext, b"PLAIN", 5)
                ctypes.cast(length, ctypes.POINTER(app.CK_ULONG))[0] = app.CK_ULONG(5)
                return app.CKR_OK

            def decrypt_fail(_session, ct, _size, _plaintext, _length):
                captured["ct"] = ctypes.cast(
                    ct, ctypes.POINTER(app.CK_BYTE * N)
                ).contents
                # CKR_GENERAL_ERROR (0x05): any non-OK rv makes rv_ok raise.
                return 0x00000005

            funcs_ok = {
                "C_DecryptInit": lambda *_args: app.CKR_OK,
                "C_Decrypt": decrypt_ok,
            }
            funcs_fail = {
                "C_DecryptInit": lambda *_args: app.CKR_OK,
                "C_Decrypt": decrypt_fail,
            }
            # Non-empty params so the returned mechanism keepalive is a real buffer
            # (not None), as with real CTR-ACPKM/ГОСТ mechanisms.
            algorithm = {"name": "test", "encrypt_mechanism": 1}
            params = b"\x01\x02\x03"
            # Step 1: success; keepalive is the mechanism param buffer.
            keepalive = app.decrypt_and_check(1, funcs_ok, 1, algorithm, CIPHERTEXT, params, b"PLAIN")
            self.assertIsNotNone(keepalive)
            # Step 2: device error, buffers still wiped.
            with self.assertRaises(app.PKCS11Error):
                app.decrypt_and_check(1, funcs_fail, 1, algorithm, CIPHERTEXT, params, b"PLAIN")
            self.assertEqual(bytes(captured["ct"]), b"\0" * N)
            # Step 3: success again after a failure.
            self.assertIsNotNone(
                app.decrypt_and_check(1, funcs_ok, 1, algorithm, CIPHERTEXT, params, b"PLAIN")
            )
            # Exactly two zero-fills of size N per operation: the plaintext
            # buffer and the private ciphertext copy.
            wipes = sum(
                1
                for _dst, value, count in recorded
                if value == 0 and count == N and isinstance(_dst, ctypes.Array)
            )
            self.assertEqual(wipes, 2 * 3)
        finally:
            ctypes.memset = real_memset


if __name__ == "__main__":
    unittest.main()
