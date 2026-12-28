"""Tests for write_frame(): partial-write looping, no tcdrain."""

import importlib.util
import os
import select as _select
import time
import unittest
from pathlib import Path
from unittest.mock import call, patch, MagicMock

SOURCE = Path(__file__).resolve().parents[3] / "tools/bridge/lwip-acm-bridge.py"
spec = importlib.util.spec_from_file_location("acm_bridge", SOURCE)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


FRAME = b"\xff\xff\xff\xff\xff\xff" + b"\xaa" * 6 + b"\x08\x00" + b"X" * 20


class WriteFrameTest(unittest.TestCase):

    def _wire(self, frame=FRAME):
        return bridge.frame_wire(frame)

    def test_single_write_sends_whole_wire(self):
        wire = self._wire()
        with patch.object(bridge.os, "write", return_value=len(wire)) as w:
            bridge.write_frame(99, FRAME)
        w.assert_called_once_with(99, wire)

    def test_partial_write_loops_until_complete(self):
        wire = self._wire()
        half = len(wire) // 2
        # First call writes half, second call writes the rest
        with patch.object(bridge.os, "write", side_effect=[half, len(wire) - half]) as w:
            bridge.write_frame(99, FRAME)
        self.assertEqual(w.call_count, 2)
        self.assertEqual(w.call_args_list[0], call(99, wire))
        self.assertEqual(w.call_args_list[1], call(99, wire[half:]))

    def test_blocking_io_error_waits_then_retries(self):
        wire = self._wire()
        # First call raises BlockingIOError; second succeeds
        side_effects = [BlockingIOError, len(wire)]
        with patch.object(bridge.os, "write", side_effect=side_effects) as w, \
                patch.object(bridge.select, "select", return_value=([], [99], [])):
            bridge.write_frame(99, FRAME)
        self.assertEqual(w.call_count, 2)

    def test_timeout_raises_serial_frame_write_error(self):
        # Always BlockingIOError; deadline passes
        with patch.object(bridge.os, "write", side_effect=BlockingIOError), \
                patch.object(bridge.select, "select", return_value=([], [], [])), \
                patch.object(bridge.time, "monotonic",
                             side_effect=[0.0, 0.0, 3.0]):  # start, deadline check, over
            with self.assertRaises(bridge.SerialFrameWriteError):
                bridge.write_frame(99, FRAME)

    def test_tcdrain_is_never_called(self):
        wire = self._wire()
        with patch.object(bridge.os, "write", return_value=len(wire)), \
                patch.object(bridge.termios, "tcdrain") as tcdrain:
            bridge.write_frame(99, FRAME)
        tcdrain.assert_not_called()

    def test_frame_wire_adds_two_byte_big_endian_prefix(self):
        frame = b"A" * 60
        wire = bridge.frame_wire(frame)
        self.assertEqual(wire[:2], (60).to_bytes(2, "big"))
        self.assertEqual(wire[2:], frame)

    def test_frame_wire_pads_to_avoid_zlp(self):
        # Find a frame length whose wire (prefix+frame) is a multiple of 64
        for n in range(14, 1519):
            wire_no_pad = (2 + n)
            if wire_no_pad % 64 == 0:
                frame = b"B" * n
                wire = bridge.frame_wire(frame)
                # Wire should be one byte longer (the pad byte)
                self.assertEqual(len(wire), wire_no_pad + 1)
                self.assertEqual(wire[-1], 0)
                return
        self.fail("no test frame found")

    def test_frame_wire_no_pad_when_not_needed(self):
        frame = b"C" * 60  # 2+60=62, not a multiple of 64 → no pad
        wire = bridge.frame_wire(frame)
        self.assertEqual(len(wire), 62)


class FrameWireFormatTest(unittest.TestCase):
    """frame_wire output matches what ecm_device_rx on the calc expects."""

    def test_max_mtu_frame_fits_in_rx_frame_buf(self):
        # ECM_RX_SIZE is 1536; the calc's rx_frame_buf must hold the frame
        frame = b"D" * 1500  # max IP payload in an Ethernet frame
        wire = bridge.frame_wire(frame)
        frame_len = (wire[0] << 8) | wire[1]
        self.assertEqual(frame_len, 1500)
        # rx_frame_buf is ECM_RX_SIZE=1536 bytes; frame must fit
        self.assertLessEqual(frame_len, 1536)


if __name__ == "__main__":
    unittest.main()
