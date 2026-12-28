"""Tests that MSS clamping has been removed from the bridge.

clamp_tcp_mss() was a workaround for the old "each USB transfer = one
Ethernet frame" assumption.  Since the calculator now reassembles frames
from the byte stream using a 2-byte length prefix, large TCP frames are
delivered correctly regardless of how the USB driver chops the write, and
MSS clamping is no longer needed.
"""

import importlib.util
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[3] / "tools/bridge/lwip-acm-bridge.py"
spec = importlib.util.spec_from_file_location("acm_bridge", SOURCE)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


def _tcp_syn_frame(mss: int) -> bytes:
    """Minimal Ethernet/IPv4/TCP SYN frame with the given MSS option."""
    # TCP options: MSS (kind=2, len=4, value=mss)
    tcp_opts = struct.pack(">BBH", 2, 4, mss)
    tcp_header_len = 20 + len(tcp_opts)
    data_offset = (tcp_header_len // 4) << 4

    tcp = struct.pack(
        ">HHIIHHHH",
        12345,          # src port
        80,             # dst port
        0,              # seq
        0,              # ack
        data_offset,    # data offset + flags (SYN=0x002)
        0x002,          # flags: SYN
        65535,          # window
        0,              # checksum (not validated here)
    ) + tcp_opts

    ip_len = 20 + len(tcp)
    ip = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0,        # version+IHL, DSCP
        ip_len,         # total length
        0, 0,           # id, flags+fragment
        64, 6,          # TTL, protocol (TCP)
        0,              # checksum
        b"\xc0\xa8\x00\x01",  # src 192.168.0.1
        b"\xc0\xa8\x00\x02",  # dst 192.168.0.2
    ) + tcp

    eth = b"\xff" * 6 + b"\xaa" * 6 + b"\x08\x00"
    return eth + ip


class MssClampingRemovedTest(unittest.TestCase):

    def test_clamp_tcp_mss_does_not_exist(self):
        self.assertFalse(
            hasattr(bridge, "clamp_tcp_mss"),
            "clamp_tcp_mss should have been removed from the bridge"
        )

    def test_acm_safe_mss_constant_does_not_exist(self):
        self.assertFalse(
            hasattr(bridge, "ACM_SAFE_MSS"),
            "ACM_SAFE_MSS should have been removed with clamp_tcp_mss"
        )

    def test_large_mss_syn_passes_through_run_bridge_unmodified(self):
        """run_bridge must forward large-MSS SYN frames without modification."""
        frame = _tcp_syn_frame(mss=1460)
        wire = len(frame).to_bytes(2, "big") + frame

        sent_frames = []

        class Link:
            def __init__(self):
                self._first = True

            def read(self):
                if self._first:
                    self._first = False
                    return wire
                return b""

            def write_frame(self, f):
                pass

        class Host:
            forwards = (0x0800,)

            def send(self, f):
                sent_frames.append(f)

            def recv(self):
                return None

        bridge.run_bridge(Link(), bridge.MiniNet(), Host(), 0.01, quiet=True)
        self.assertEqual(len(sent_frames), 1)
        self.assertEqual(sent_frames[0], frame,
                         "frame must be forwarded byte-for-byte without MSS modification")


if __name__ == "__main__":
    unittest.main()
