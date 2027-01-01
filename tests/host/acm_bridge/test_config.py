"""Service config parsing and forwarding without opening a real USB device."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[3] / "tools/bridge/lwip-acm-bridge.py"
spec = importlib.util.spec_from_file_location("acm_bridge", SOURCE)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class ConfigTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "settings file.conf"

    def run_config(self, text, *args):
        self.path.write_text(text, encoding="utf-8-sig")
        with patch.object(sys, "argv", ["bridge", "--config", str(self.path), *args]), \
                patch.object(bridge.platform, "system", return_value="Darwin"), \
                patch.object(os, "geteuid", return_value=501, create=True):
            return bridge.main()

    def test_packaged_defaults(self):
        values = bridge.config_defaults(SOURCE.with_suffix(".conf"))
        self.assertFalse(values["accelerate_crypto"])
        self.assertTrue(values["quiet"])
        self.assertIsNone(values["port"])

    def test_service_reads_settings_and_cli_overrides(self):
        with patch.object(bridge, "configure_logging") as logging, \
                patch.object(bridge, "open_link") as opened, \
                patch.object(bridge, "run_bridge") as run, \
                patch.object(bridge, "CryptoResponder") as responder, \
                patch.object(bridge, "harden_process") as harden:
            opened.return_value.usb_acl = None
            result = self.run_config(
                "[bridge]\naccelerate_crypto=yes\nquiet=true\ndebug=true\n"
                "port=/dev/cu.test\ndns=8.8.8.8\nntp=10.0.0.2\n"
                "host_ip=10.0.0.1\nclient_ip=10.0.0.5\n",
                "--once", "--no-quiet", "--dns", "9.9.9.9")
            self.assertEqual(result, 0)
            self.assertEqual(opened.call_args.args[0].port, "/dev/cu.test")
            self.assertTrue(logging.call_args.args[1])
            net = run.call_args.args[1]
            self.assertEqual(net.dns_ip, bytes([9]*4))
            self.assertEqual(net.ntp_ip, bytes([10, 0, 0, 2]))
            self.assertEqual(net.client_ip, bytes([10, 0, 0, 5]))
            self.assertFalse(run.call_args.kwargs["quiet"])
            self.assertIs(run.call_args.kwargs["crypto"], responder.return_value)
            harden.assert_called_once()

    def test_validate_without_accessing_device(self):
        with patch.object(bridge, "open_link") as opened, \
                patch.object(bridge, "CryptoResponder") as crypto, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.run_config("[bridge]\naccelerate_crypto=true",
                                             "--no-accelerate-crypto", "--check-config"), 0)
            opened.assert_not_called()
            crypto.assert_not_called()

    def test_invalid_settings_rejected(self):
        for text in ("[wrong]", "[bridge]\ndebug=maybe", "[bridge]\ndns=999.0.0.1",
                     "[bridge]\nclient_ip=192.168.1.2", "[bridge]\nport=/tmp/file",
                     "[bridge]\naccelerate_cyrpto=true", "[bridge]\nquiet=0\nquiet=1"):
            with self.subTest(text=text), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as exc:
                self.run_config(text, "--check-config")
            self.assertEqual(exc.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
