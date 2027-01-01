"""Exercise the macOS TCP proxy without a calculator or privileged network setup."""
import importlib.util
from pathlib import Path
import queue
import socket
import struct
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[3] / "tools/bridge/lwip-acm-bridge.py"
spec = importlib.util.spec_from_file_location("acm_bridge", SOURCE)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class ProxyTest(unittest.TestCase):
    def setUp(self):
        self.host = bridge.UserSpaceHost(bridge.MiniNet())
        self.addCleanup(self.host.__exit__)
        sock = patch.object(bridge.socket, 'socket').start()
        self.addCleanup(patch.stopall)
        self.server = sock.return_value
        self.server.getsockopt.return_value = 0
        self.server.recv.side_effect = BlockingIOError
        with patch.object(bridge.os, 'urandom', return_value=b'\xff\xff\xff\x00'):
            self.send(0, flags=bridge._F_SYN, opts=struct.pack('>BBH', 2, 4, 512))
        with patch.object(bridge.select, 'select', return_value=([], [self.server], [])):
            syn = self.host.recv()
        self.base = struct.unpack_from('>I', syn, 38)[0] + 1

    def send(self, ack, win=4096, flags=bridge._F_ACK, data=b'', opts=b''):
        packet = bridge._mk_tcp(self.host._cip(), socket.inet_aton('127.0.0.1'),
                                1234, 4321, 100 if flags & 2 else 101,
                                ack, flags, win, data, opts)
        self.host.send(bytes(12) + b'\x08\x00' + packet)

    def test_full_window_loss_and_wraparound(self):
        self.assertIsNone(self.host.recv())
        self.server.recv.assert_not_called()
        self.send(self.base)
        blocks = [bytes([i]) * 512 for i in range(8)]
        self.server.recv.side_effect = blocks + [b'next']
        for block in blocks:
            self.assertEqual(self.host.recv()[54:], block)
            self.server.recv.assert_called_with(512)
        self.assertIsNone(self.host.recv())
        # Drop the first segment. Three duplicate ACKs request fast recovery.
        for _ in range(3):
            self.send(self.base)
        retry = self.host.recv()
        self.assertEqual(struct.unpack_from('>I', retry, 38)[0], self.base)
        self.assertEqual(retry[54:], blocks[0])
        self.send(self.base + 4096)
        self.assertEqual(self.host.recv()[54:], b'next')

    def test_repair_without_out_of_order_buffer(self):
        self.send(self.base)
        self.server.recv.side_effect = [b'a' * 512, b'b' * 512, b'fresh']
        self.host.recv()
        self.host.recv()
        for _ in range(3):
            self.send(self.base)
        self.assertEqual(self.host.recv()[54:], b'a' * 512)
        self.send(self.base + 512)
        self.assertEqual(self.host.recv()[54:], b'b' * 512)
        self.send(self.base + 1024)
        self.assertEqual(self.host.recv()[54:], b'fresh')

    def test_slow_ack_trace_does_not_replay_the_window(self):
        # Six segments observed in the Expance startup burst on hardware.
        with patch.object(bridge.time, 'monotonic', return_value=100) as clock:
            self.send(self.base)
            sizes = [512] * 5 + [268]
            self.server.recv.side_effect = [bytes(n) for n in sizes]
            for n in sizes:
                self.assertEqual(len(self.host.recv()), 54 + n)
            self.server.recv.side_effect = BlockingIOError
            ack = self.base
            for n, delay in zip(sizes, [.344, .751, .913, 1.326, 1.681, 1.787]):
                clock.return_value = 100 + delay
                self.assertIsNone(self.host.recv())
                ack += n
                self.send(ack)
                self.assertIsNone(self.host.recv())

    def test_late_ack_after_timeout_does_not_replay_the_window(self):
        with patch.object(bridge.time, 'monotonic', return_value=100) as clock:
            self.send(self.base)
            self.server.recv.side_effect = [b'a' * 512, b'b' * 512, BlockingIOError]
            self.host.recv()
            self.host.recv()
            clock.return_value += 2.1
            self.assertEqual(self.host.recv()[54:], b'a' * 512)
            self.send(self.base + 512)
            self.assertIsNone(self.host.recv())

    def test_timeout_and_partial_ack(self):
        with patch.object(bridge.time, 'monotonic', return_value=100) as clock:
            self.send(self.base, 6)
            self.server.recv.side_effect = [b'abcdef']
            self.assertEqual(self.host.recv()[54:], b'abcdef')
            self.send(self.base + 2, 4)
            clock.return_value += 2.1
            self.assertEqual(self.host.recv()[54:], b'cdef')
            self.assertEqual(self.server.recv.call_count, 1)

    def test_partial_write_and_fin(self):
        self.server.send.side_effect = [2, 3]
        for ack in [103, 107]:
            self.send(self.base, flags=bridge._F_ACK | bridge._F_FIN, data=b'hello')
            self.assertEqual(struct.unpack_from('>I', self.host.recv(), 42)[0], ack)
        self.server.send.assert_called_with(b'llo')
        self.server.shutdown.assert_called_once()
        self.server.recv.side_effect = [b'']
        self.assertTrue(self.host.recv()[47] & bridge._F_FIN)
        self.send(self.base + 1)
        self.assertFalse(self.host._tcp)

    def test_an_ack_rides_on_the_servers_data(self):
        with patch.object(bridge.time, 'monotonic', return_value=100) as clock:
            self.send(self.base)
            self.server.send.side_effect = len
            self.send(self.base, data=b'key')
            self.assertIsNone(self.host.recv())              # held...
            clock.return_value += .02
            self.server.recv.side_effect = [b'view', BlockingIOError, BlockingIOError]
            frame = self.host.recv()                         # ...until there is data
            self.assertEqual(frame[54:], b'view')
            self.assertEqual(struct.unpack_from('>I', frame, 42)[0], 104)
            self.send(self.base + 4)
            clock.return_value += 1
            self.assertIsNone(self.host.recv())              # nothing left to acknowledge

    def test_a_held_ack_goes_alone_after_a_while(self):
        with patch.object(bridge.time, 'monotonic', return_value=100) as clock:
            self.send(self.base)
            self.server.send.side_effect = len
            self.send(self.base, data=b'key')
            self.assertIsNone(self.host.recv())
            clock.return_value += .041
            frame = self.host.recv()
            self.assertEqual(len(frame), 54)
            self.assertEqual(struct.unpack_from('>I', frame, 42)[0], 104)
            self.assertIsNone(self.host.recv())

    def test_bulk_and_repeated_data_are_acknowledged_at_once(self):
        self.send(self.base)
        self.server.send.side_effect = len
        self.send(self.base, data=bytes(1024))
        self.assertEqual(struct.unpack_from('>I', self.host.recv(), 42)[0], 101 + 1024)
        self.send(self.base, data=bytes(1024))               # (its ACK was lost)
        self.assertEqual(struct.unpack_from('>I', self.host.recv(), 42)[0], 101 + 1024)

    def test_a_window_opening_a_little_is_not_filled_a_little(self):
        with patch.object(bridge.time, 'monotonic', return_value=100) as clock:
            self.send(self.base)
            self.server.recv.side_effect = [b'x' * 512, BlockingIOError]
            self.send(self.base, 40)
            self.assertIsNone(self.host.recv())
            self.send(self.base, 80)
            self.assertIsNone(self.host.recv())
            self.assertFalse(next(iter(self.host._tcp.values())).wants_read())   # (no busy loop)
            self.send(self.base, 600)
            self.assertEqual(len(self.host.recv()), 54 + 512)
            # and one that never opens further gets it in pieces after all
            self.server.recv.side_effect = [b'y' * 100, BlockingIOError, BlockingIOError]
            self.send(self.base + 512, 40)
            self.assertIsNone(self.host.recv())
            clock.return_value += .21
            self.assertEqual(self.host.recv()[54:], b'y' * 40)

    def test_a_short_message_goes_into_a_small_window(self):
        self.send(self.base)
        self.send(self.base, 40)
        self.server.recv.side_effect = [b'z' * 30, BlockingIOError]
        self.assertEqual(self.host.recv()[54:], b'z' * 30)

    def test_what_was_read_is_sent_before_the_end(self):
        self.send(self.base)
        self.send(self.base, 512)
        self.server.recv.side_effect = [b'bye', b'']
        self.assertEqual(self.host.recv()[54:], b'bye')
        self.assertTrue(self.host.recv()[47] & bridge._F_FIN)


    def test_a_server_reset_is_not_an_orderly_end(self):
        self.send(self.base)
        self.server.recv.side_effect = [b'half', ConnectionResetError]
        self.assertEqual(self.host.recv()[54:], b'half')
        self.assertEqual(self.host.recv()[47] & (bridge._F_RST | bridge._F_FIN), bridge._F_RST)
        self.assertFalse(self.host._tcp)

    def test_a_connection_that_is_gone_is_reset(self):
        with patch.object(bridge.time, 'monotonic', return_value=100) as clock:
            self.send(self.base)
            self.server.recv.side_effect = [b'']
            self.assertTrue(self.host.recv()[47] & bridge._F_FIN)
            self.send(self.base + 1)
            clock.return_value = bridge.time.monotonic() + 61
            self.assertTrue(self.host.recv()[47] & bridge._F_RST)
            self.assertFalse(self.host._tcp)
            self.send(self.base + 1, data=b'late')
            frame = self.host.recv()
            self.assertEqual(frame[47], bridge._F_RST)
            self.assertEqual(struct.unpack_from('>I', frame, 38)[0], self.base + 1)

    def test_no_route_refuses_one_connection(self):
        self.server.connect.side_effect = OSError('no route')
        packet = bridge._mk_tcp(self.host._cip(), socket.inet_aton('192.0.2.1'),
                                1235, 80, 7, 0, bridge._F_SYN, 4096)
        self.host.send(bytes(12) + b'\x08\x00' + packet)
        frame = self.host.recv()
        self.assertEqual(frame[47], bridge._F_RST | bridge._F_ACK)
        self.assertEqual(struct.unpack_from('>I', frame, 42)[0], 8)
        self.assertEqual(len(self.host._tcp), 1)             # (the one from setUp)

    def test_udp_replies_come_from_the_server_and_fit(self):
        packet = bridge._mk_udp(self.host._cip(), socket.inet_aton('192.0.2.1'), 1000, 53, b'?')
        self.host.send(bytes(12) + b'\x08\x00' + packet)
        self.server.recvfrom.side_effect = [
            (b'forged', ('192.0.2.2', 53)), (b'forged', ('192.0.2.1', 54)),
            (bytes(1473), ('192.0.2.1', 53)), (bytes(1472), ('192.0.2.1', 53))]
        for _ in range(3):
            self.assertIsNone(self.host.recv())
        self.assertEqual(len(self.host.recv()), bridge.ETH_MAX)


class WaitTest(unittest.TestCase):
    def test_the_usb_reader_wakes_the_loop(self):
        link = bridge.UsbLink.__new__(bridge.UsbLink)
        link.queue, link.error = queue.Queue(), None
        link.wait_fd, link._wake = socket.socketpair()
        for s in (link.wait_fd, link._wake):
            s.setblocking(False)
            self.addCleanup(s.close)
        ready = lambda: bridge.select.select([link.wait_fd], [], [], 0)[0]    # noqa: E731
        self.assertFalse(ready())
        link._put(b'abc')
        self.assertTrue(ready())
        self.assertEqual(link.read(), b'abc')
        self.assertFalse(ready())

    def test_a_port_that_cannot_be_waited_on_is_polled(self):
        with patch.object(bridge.time, 'sleep') as sleep:
            bridge.wait_for_traffic(object(), bridge.UserSpaceHost(bridge.MiniNet()))
        sleep.assert_called_once_with(.005)


if __name__ == "__main__":
    unittest.main()
