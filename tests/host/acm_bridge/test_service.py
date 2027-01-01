"""Background service transport tests without real devices or root access."""
import importlib.util
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[3] / "tools/bridge/lwip-acm-bridge.py"
spec = importlib.util.spec_from_file_location("acm_bridge", SOURCE)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class ServiceTest(unittest.TestCase):
    def test_mac_only_selects_matching_callout(self):
        def device(pid, port):
            return dict(idVendor=bridge.VID, idProduct=pid, IORegistryEntryChildren=[
                dict(IORegistryEntryChildren=[dict(IOCalloutDevice=port)])])
        devices = [device(0, '/dev/cu.usbmodem1')]
        with patch('glob.glob', return_value=['/dev/cu.usbmodem2']), \
                patch.object(subprocess, 'check_output') as registry:
            registry.return_value = plistlib.dumps(devices)
            self.assertIsNone(bridge.find_calculator_tty())
            devices.append(device(bridge.PID, '/dev/cu.usbmodem2'))
            registry.return_value = plistlib.dumps(devices)
            self.assertEqual(bridge.find_calculator_tty(), '/dev/cu.usbmodem2')

    def test_windows_serial(self):
        ports = [SimpleNamespace(vid=None, pid=None, device="COM1"),
                 SimpleNamespace(vid=bridge.VID, pid=bridge.PID, device="COM12")]
        serial = Mock()
        serial.tools.list_ports.comports.return_value = ports
        with patch.dict(sys.modules, {"serial": serial, "serial.tools": serial.tools,
                                     "serial.tools.list_ports": serial.tools.list_ports}):
            link = bridge.open_link(SimpleNamespace(port=None, quiet=True), 'Windows')
            self.assertEqual(link.name, 'COM12')
            port = serial.Serial.return_value
            port.in_waiting = 0
            self.assertEqual(link.read(), b'')
            port.in_waiting = 3
            port.read.return_value = b'abc'
            self.assertEqual(link.read(), b'abc')
            frame = bytes(62)
            port.write.return_value = 65
            link.write_frame(frame)
            port.write.assert_called_once_with(b'\x00\x3e' + frame + b'\x00')
            port.write.return_value = 12
            with self.assertRaises(bridge.SerialFrameWriteError):
                link.write_frame(frame)
            link.close()
            port.close.assert_called_once()

    def test_linux_service_no_uplink_or_privileged_setup(self):
        usb = Mock()
        with patch.dict(sys.modules, {"usb": usb, "usb.core": usb.core,
                                      "usb.backend": usb.backend,
                                      "usb.backend.libusb1": usb.backend.libusb1}), \
                patch.object(bridge.platform, 'system', return_value='Linux'), \
                patch.object(os, 'geteuid', return_value=1000, create=True), \
                patch.object(sys, 'argv', ['bridge', '--userspace', '--once']), \
                patch.object(bridge, 'configure_logging'), \
                patch.object(bridge, 'active_uplinks') as uplinks, \
                patch.object(bridge, 'privileged') as privileged, \
                patch.object(bridge, 'open_link') as opened, \
                patch.object(bridge, 'run_bridge') as run:
            opened.return_value.usb_acl = None
            self.assertEqual(bridge.main(), 0)
            self.assertIsInstance(run.call_args.args[2], bridge.UserSpaceHost)
            self.assertTrue(run.call_args.args[1].answer_arp)
            uplinks.assert_not_called()
            privileged.assert_not_called()
            opened.return_value.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
