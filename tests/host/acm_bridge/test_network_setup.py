"""Check the bridge's temporary host networking changes."""

import importlib.util
import io
import logging
import os
import stat
import struct
import sys
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[3] / "tools/bridge/lwip-acm-bridge.py"
spec = importlib.util.spec_from_file_location("acm_bridge", SOURCE)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class HostNetworkingTest(unittest.TestCase):
    def test_sudo_launch_is_rejected_before_network_setup(self):
        with patch.object(sys, "argv", ["bridge.py"]), \
                patch.object(bridge.platform, "system", return_value="Darwin"), \
                patch.object(bridge.os, "geteuid", return_value=0), \
                patch.object(bridge, "active_uplinks") as uplinks, \
                redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as raised:
            bridge.main()
        self.assertEqual(raised.exception.code, 2)
        uplinks.assert_not_called()

    def test_ctrl_c_restores_forwarding_when_bridge_enabled_it(self):
        read = subprocess.CompletedProcess([], 0, stdout="0\n")
        with patch.object(subprocess, "run", return_value=read) as run, \
                patch.object(bridge, "privileged") as privileged:
            with redirect_stdout(io.StringIO()):
                with self.assertRaises(KeyboardInterrupt):
                    with bridge.temporary_ipv4_forwarding():
                        raise KeyboardInterrupt
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0],
                         ["sysctl", "-n", "net.inet.ip.forwarding"])
        self.assertEqual([call.args for call in privileged.call_args_list], [
            ("sysctl", "-w", "net.inet.ip.forwarding=1"),
            ("sysctl", "-w", "net.inet.ip.forwarding=0"),
        ])

    def test_preexisting_forwarding_is_left_alone(self):
        read = subprocess.CompletedProcess([], 0, stdout="1\n")
        with patch.object(subprocess, "run", return_value=read) as run:
            with bridge.temporary_ipv4_forwarding():
                pass
        run.assert_called_once()

    def test_requires_an_existing_pf_nat_anchor(self):
        self.assertEqual(bridge.select_pf_nat_anchor(
            'nat-anchor "com.apple/*" all\n'),
            "com.apple/lwip-ce-bridge")
        with self.assertRaisesRegex(RuntimeError, "refusing to replace"):
            bridge.select_pf_nat_anchor('nat-anchor "lwip-ce-bridge" all\n')
        with self.assertRaisesRegex(RuntimeError, "refusing to replace"):
            bridge.select_pf_nat_anchor('nat on en0 from any to any -> (en0)\n')

    def test_pf_enable_token_is_parsed_for_reference_release(self):
        self.assertEqual(bridge.pf_enable_token(
            "pf enabled\nToken : 123456789\n"), "123456789")
        with self.assertRaisesRegex(RuntimeError, "did not return an enable token"):
            bridge.pf_enable_token("pf enabled\n")

    def test_malformed_dhcp_option_is_discarded(self):
        payload = bytearray(242)
        payload[236:240] = b"\x63\x82\x53\x63"
        payload[240:] = b"\x35\x01"  # type option claims a missing byte
        frame = bytearray(b"\0" * 12 + b"\x08\x00" + b"\0" * 28 + payload)
        frame[23] = 17               # UDP
        frame[36:38] = b"\0\x43"  # DHCP server port
        self.assertIsNone(bridge.MiniNet().handle(frame))

    def test_failed_cleanup_is_logged(self):
        failure = subprocess.CalledProcessError(1, ["nft", "delete"],
                                                stderr="permission denied")
        with patch.object(bridge, "privileged", side_effect=failure), \
                self.assertLogs(bridge.LOG, level="ERROR") as logs:
            bridge.cleanup_command("test table", "nft", "delete")
        self.assertIn("permission denied", logs.output[0])

    def test_linux_forwarding_restores_after_write_reports_failure(self):
        read = subprocess.CompletedProcess([], 0, stdout="0\n")
        failure = subprocess.CalledProcessError(1, ["sysctl", "-w"])
        with patch.object(subprocess, "run", return_value=read), \
                patch.object(bridge, "privileged", side_effect=[failure, None]) as run, \
                ExitStack() as stack:
            with self.assertRaises(subprocess.CalledProcessError):
                bridge.TapHost.write_sysctl("net.ipv4.conf.eth0.forwarding",
                                            "1", restore=stack)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[-1].args,
                         ("sysctl", "-w", "net.ipv4.conf.eth0.forwarding=0"))

    def test_debug_log_does_not_contain_packet_bytes(self):
        frame = b"\xff" * 12 + b"\x08\x00" + b"\x45" + b"\0" * 19 + b"secret"
        wire = len(frame).to_bytes(2, "big") + frame

        class Link:
            def __init__(self):
                self.first = True

            def read(self):
                if self.first:
                    self.first = False
                    return wire
                return b""

        class Host:
            forwards = (0x0800,)

            def send(self, _frame):
                pass

            def recv(self):
                return None

        with self.assertLogs(bridge.LOG, level="DEBUG") as logs:
            bridge.run_bridge(Link(), bridge.MiniNet(), Host(), 0.01,
                              quiet=True, debug=True)
        self.assertIn("out frame bytes=40", "\n".join(logs.output))
        self.assertNotIn("secret", "\n".join(logs.output))

    def test_log_file_is_private_and_rotates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "bridge.log")
            handler = bridge.PrivateRotatingFileHandler(
                path, maxBytes=30, backupCount=1)
            try:
                record = logging.LogRecord("bridge", logging.INFO, __file__,
                                           1, "a log entry", (), None)
                handler.emit(record)
                handler.emit(record)
                handler.emit(record)
            finally:
                handler.close()
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertTrue(os.path.exists(path + ".1"))

    def test_reassembler_zeroes_consumed_bytes(self):
        asm = bridge.LengthPrefixReassembler()
        secret = b"\xaa" * 60
        seen = []
        real_delitem = bytearray.__delitem__

        class Spy(bytearray):
            def __delitem__(self, key):
                seen.append(bytes(self[key]))
                real_delitem(self, key)

        asm.buf = Spy()
        frames = list(asm.feed(struct.pack(">H", len(secret)) + secret))
        self.assertEqual(frames, [secret])
        self.assertEqual(seen, [bytes(2 + len(secret))])
        self.assertEqual(len(asm.buf), 0)

    def test_harden_process_sets_zero_core_limit(self):
        import resource
        with patch.object(resource, "setrlimit") as setrlimit, \
                patch.object(bridge.sys, "platform", "darwin"):
            bridge.harden_process()
        setrlimit.assert_called_once_with(resource.RLIMIT_CORE, (0, 0))

    def test_harden_process_marks_linux_process_non_dumpable(self):
        import ctypes
        import resource
        libc = unittest.mock.MagicMock()
        libc.prctl.return_value = 0
        with patch.object(resource, "setrlimit"), \
                patch.object(bridge.sys, "platform", "linux"), \
                patch.object(ctypes, "CDLL", return_value=libc):
            bridge.harden_process()
        libc.prctl.assert_called_once_with(bridge.PR_SET_DUMPABLE, 0, 0, 0, 0)

    def test_harden_process_warns_when_prctl_fails(self):
        import ctypes
        import resource
        libc = unittest.mock.MagicMock()
        libc.prctl.return_value = -1
        with patch.object(resource, "setrlimit"), \
                patch.object(bridge.sys, "platform", "linux"), \
                patch.object(ctypes, "CDLL", return_value=libc), \
                patch.object(ctypes, "get_errno", return_value=1), \
                self.assertLogs(bridge.LOG, level="WARNING") as logs:
            bridge.harden_process()
        self.assertIn("non-dumpable", "\n".join(logs.output))

    def test_default_log_path_uses_platform_user_log_dir(self):
        home = "/home/u"
        tail = os.path.join("lwip-acm-bridge", "bridge.log")
        with patch.dict(os.environ, {"XDG_STATE_HOME": "/xdg"}):
            self.assertEqual(bridge.default_log_path("Darwin", home),
                             os.path.join(home, "Library", "Logs", tail))
            self.assertEqual(bridge.default_log_path("Linux", home),
                             os.path.join("/xdg", tail))
        for unset in ({}, {"XDG_STATE_HOME": "relative/dir"}):
            env = {k: v for k, v in os.environ.items() if k != "XDG_STATE_HOME"}
            env.update(unset)
            with patch.dict(os.environ, env, clear=True):
                self.assertEqual(bridge.default_log_path("Linux", home),
                                 os.path.join(home, ".local", "state", tail))


class UtunWatchdogTest(unittest.TestCase):
    """Unit tests for UtunHost.watchdog() — PF anchor re-injection on Murus reload."""

    def _make_host(self):
        host = bridge.UtunHost.__new__(bridge.UtunHost)
        host._anchor = "com.apple/lwip-ce-bridge-deadbeef"
        host._pf_rule = "nat on en0 from 10.84.0.10 to any -> (en0)\npass in quick from 10.84.0.10 to any keep state\n"
        host.stack = ExitStack()
        return host

    def _ok(self, stdout=""):
        return subprocess.CompletedProcess([], 0, stdout=stdout)

    def test_watchdog_does_nothing_when_anchor_has_nat_rules(self):
        host = self._make_host()
        nat_present = "nat on en0 inet from 10.84.0.10 to any -> (en0) round-robin"
        with patch.object(bridge, "privileged", return_value=self._ok(nat_present)) as priv:
            host.watchdog()
        priv.assert_called_once()
        self.assertIn("-s", priv.call_args.args)
        self.assertIn("nat", priv.call_args.args)

    def test_watchdog_reinjects_when_anchor_is_empty(self):
        host = self._make_host()
        main_with_anchor = 'nat-anchor "com.apple/*" all\n'
        calls = []

        def fake_privileged(*args, **kwargs):
            calls.append(args)
            if "-s" in args and "nat" in args:
                return self._ok("")           # anchor empty → trigger re-inject
            if "-sn" in args:
                return self._ok(main_with_anchor)
            return self._ok("ok")

        with patch.object(bridge, "privileged", side_effect=fake_privileged), \
                self.assertLogs(bridge.LOG, level="WARNING") as logs:
            host.watchdog()

        self.assertTrue(any("cleared" in msg for msg in logs.output))
        inject_calls = [c for c in calls if "-f" in c]
        self.assertEqual(len(inject_calls), 1)
        self.assertIn(host._anchor, inject_calls[0])

    def test_watchdog_reinjects_main_nat_anchor_when_missing(self):
        host = self._make_host()
        main_without_anchor = "nat on en0 from any to any -> (en0)\n"
        calls = []

        def fake_privileged(*args, **kwargs):
            calls.append(args)
            if "-s" in args and "nat" in args:
                return self._ok("")
            if "-sn" in args:
                return self._ok(main_without_anchor)
            if "-N" in args:
                return self._ok("")
            return self._ok("")

        with patch.object(bridge, "privileged", side_effect=fake_privileged), \
                self.assertLogs(bridge.LOG, level="WARNING") as logs:
            host.watchdog()

        self.assertTrue(any("com.apple" in msg for msg in logs.output))
        self.assertEqual(len([c for c in calls if "-N" in c]), 1)

    def test_watchdog_skips_when_anchor_not_set(self):
        host = bridge.UtunHost.__new__(bridge.UtunHost)
        host._anchor = ""
        host._pf_rule = ""
        with patch.object(bridge, "privileged") as priv:
            host.watchdog()
        priv.assert_not_called()

    def test_run_bridge_calls_watchdog_on_utun_host(self):
        """run_bridge() should call host.watchdog() at startup and periodically."""
        watchdog_calls = []

        class FakeUtunHost:
            forwards = (0x0800,)

            def send(self, _frame):
                pass

            def recv(self):
                return None

            def watchdog(self):
                watchdog_calls.append(1)

        class Link:
            def read(self):
                return b""

        bridge.run_bridge(Link(), bridge.MiniNet(), FakeUtunHost(),
                          0.001, quiet=True)
        self.assertGreater(len(watchdog_calls), 0,
                           "watchdog should be called at least once at startup")

    def test_run_bridge_works_without_watchdog_method(self):
        """run_bridge() must not break for TapHost which has no watchdog."""

        class FakeTapHost:
            forwards = (0x0800,)

            def send(self, _frame):
                pass

            def recv(self):
                return None

        class Link:
            def read(self):
                return b""

        bridge.run_bridge(Link(), bridge.MiniNet(), FakeTapHost(),
                          0.001, quiet=True)


if __name__ == "__main__":
    unittest.main()
