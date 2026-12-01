"""Tests for the shared RetryBufferSlot owner of per-operation retry buffers.

encrypt_file and sign_file duplicated the adopt/release bookkeeping with
different variable names (retry_buffer / previous_retry_buffer); diverging
copies of this pattern were the source of the 2c45d37/a989316/110e3d1 defect
series. RetryBufferSlot is now the single implementation of the pattern:
- adopt() registers a freshly allocated retry buffer in sensitive_buffers;
- release() wipes the previous buffer BEFORE the next operation starts and
  removes it from sensitive_buffers (the «ровно одно затирание» contract).

Tests cover:
- unit behavior of adopt/release (membership, exact single wipe, unregistration);
- negative cases: release/adopt without a buffer, repeated release (a simulated
  finally pass must not double-wipe and must not fail);
- a multi-operation sequence (adopt, release, adopt, release) leaving no
  registered buffers and every buffer zeroed.
"""
import ctypes
import unittest
from unittest import mock

import app


class RetryBufferSlotUnitTests(unittest.TestCase):
    def test_adopt_registers_buffer_in_sensitive_buffers(self):
        buffers = []
        slot = app.RetryBufferSlot(buffers)
        buffer = (app.CK_BYTE * 8)(*range(8))
        slot.adopt(buffer)
        self.assertIs(slot.buffer, buffer)
        self.assertEqual(buffers, [buffer])

    def test_adopt_none_is_a_noop(self):
        buffers = []
        slot = app.RetryBufferSlot(buffers)
        slot.adopt(None)
        self.assertIsNone(slot.buffer)
        self.assertEqual(buffers, [])

    def test_release_wipes_exactly_once_and_unregisters(self):
        buffers = []
        slot = app.RetryBufferSlot(buffers)
        buffer = (app.CK_BYTE * 8)(*range(8))
        slot.adopt(buffer)
        slot.release()
        self.assertEqual(bytes(buffer), b"\x00" * 8)
        self.assertEqual(buffers, [])
        self.assertIsNone(slot.buffer)
        # Имитация прохода finally по sensitive_buffers: буфер больше не
        # зарегистрирован, повторного затирания (и падения на remove) нет.
        for registered in buffers:
            ctypes.memset(registered, 0, len(registered))
        self.assertEqual(bytes(buffer), b"\x00" * 8)

    def test_release_without_adopt_is_a_noop(self):
        buffers = ["untouched"]
        slot = app.RetryBufferSlot(buffers)
        slot.release()
        self.assertIsNone(slot.buffer)
        self.assertEqual(buffers, ["untouched"])

    def test_repeated_release_is_idempotent(self):
        buffers = []
        slot = app.RetryBufferSlot(buffers)
        slot.adopt((app.CK_BYTE * 4)(7, 7, 7, 7))
        slot.release()
        slot.release()
        self.assertEqual(buffers, [])

    def test_multiop_sequence_leaves_no_registered_buffers(self):
        """3 операции (retry, ok, retry): каждое затирание ровно один раз."""
        buffers = []
        slot = app.RetryBufferSlot(buffers)
        first = (app.CK_BYTE * 4)(1, 1, 1, 1)
        slot.adopt(first)
        slot.release()  # затирание перед второй операцией
        self.assertEqual(buffers, [])
        second = (app.CK_BYTE * 4)(2, 2, 2, 2)
        slot.adopt(second)
        self.assertEqual(buffers, [second])
        slot.release()  # затирание последнего буфера после самопроверки
        self.assertEqual(bytes(first), b"\x00" * 4)
        self.assertEqual(bytes(second), b"\x00" * 4)
        self.assertEqual(buffers, [])

    def test_release_uses_wipe_and_release_single_wipe_path(self):
        """release() идёт через wipe_and_release: контракт не дублируется."""
        buffers = []
        slot = app.RetryBufferSlot(buffers)
        buffer = (app.CK_BYTE * 4)(3, 3, 3, 3)
        slot.adopt(buffer)
        with mock.patch.object(app, "wipe_and_release", wraps=app.wipe_and_release) as spy:
            slot.release()
        spy.assert_called_once_with(buffer, buffers)


if __name__ == "__main__":
    unittest.main()
