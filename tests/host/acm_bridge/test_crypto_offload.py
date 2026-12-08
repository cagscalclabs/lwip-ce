"""Exercise ACM PQ crypto dispatch against the installed PyCA APIs."""

import importlib.util
from pathlib import Path
import unittest


SOURCE = Path(__file__).resolve().parents[3] / "tools/bridge/lwip-acm-bridge.py"
spec = importlib.util.spec_from_file_location("acm_bridge_crypto_test", SOURCE)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


def request(op, body=b""):
    return (b"\xff" * 6 + b"\x02\x00\x00\x00\x00\x01" + b"\x88\xb5" +
            bytes((bridge.CTL_VERSION, op, 7, 0)) + body)


class CryptoOffloadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.crypto = bridge.CryptoResponder()
        except ImportError as exc:
            raise unittest.SkipTest(f"cryptography is unavailable: {exc}")

    def test_info_reports_available_pq_implementations(self):
        status, body = self.crypto._compute(10, b"")
        self.assertEqual(status, bridge.CTL_ST_OK)
        self.assertEqual(body[0], self.crypto.caps)
        self.assertEqual(body[1], len(self.crypto.VERSION))

    def test_mlkem768_encapsulates_and_decapsulates(self):
        if self.crypto.mlkem768 is None:
            self.skipTest("installed cryptography has no ML-KEM-768 support")
        mlkem = self.crypto.mlkem768
        private = mlkem.MLKEM768PrivateKey.generate()
        public_bytes = private.public_key().public_bytes_raw()
        status, enc = self.crypto._compute(19, public_bytes)
        self.assertEqual(status, bridge.CTL_ST_OK)
        self.assertEqual(len(enc), 1088 + 32)
        status, dec = self.crypto._compute(20, private.private_bytes_raw() + enc[:1088])
        self.assertEqual(status, bridge.CTL_ST_OK)
        self.assertEqual(dec, enc[1088:])

    def test_mlkem512_encapsulates_and_decapsulates(self):
        if self.crypto.mlkem512 is None:
            self.assertEqual(self.crypto._compute(22, bytes(800)),
                             (bridge.CTL_ST_BAD_REQUEST, b""))
            self.assertEqual(self.crypto._compute(23, bytes(64 + 768)),
                             (bridge.CTL_ST_BAD_REQUEST, b""))
            return
        mlkem = self.crypto.mlkem512
        private = mlkem.MLKEM512PrivateKey.generate()
        public_bytes = private.public_key().public_bytes_raw()
        status, enc = self.crypto._compute(22, public_bytes)
        self.assertEqual(status, bridge.CTL_ST_OK)
        self.assertEqual(len(enc), 768 + 32)
        status, dec = self.crypto._compute(23, private.private_bytes_raw() + enc[:768])
        self.assertEqual(status, bridge.CTL_ST_OK)
        self.assertEqual(dec, enc[768:])

    def test_mldsa44_verifies_and_rejects_bad_signature(self):
        if self.crypto.mldsa44 is None:
            self.skipTest("installed cryptography has no ML-DSA-44 support")
        mldsa = self.crypto.mldsa44
        private = mldsa.MLDSA44PrivateKey.generate()
        public = private.public_key().public_bytes_raw()
        message = b"TLS certificate verification test"
        signature = private.sign(message, context=b"")
        body = public + signature + len(message).to_bytes(2, "little") + message
        self.assertEqual(self.crypto._compute(21, body), (bridge.CTL_ST_OK, b""))
        bad = bytearray(body)
        bad[-1] ^= 1
        self.assertEqual(self.crypto._compute(21, bytes(bad)),
                         (bridge.CTL_ST_REJECTED, b""))

    def test_mlkem512_requests_are_answered(self):
        for op, body in ((22, bytes(800)), (23, bytes(64 + 768))):
            reply = self.crypto.handle(request(op, body), b"\x02" * 6)
            self.assertIsNotNone(reply)
            self.assertEqual(reply[15], op | bridge.CTL_REPLY)
            if self.crypto.mlkem512 is None:
                self.assertEqual(reply[17], bridge.CTL_ST_BAD_REQUEST)

    def test_reassembler_accepts_bounded_crypto_frames_over_mtu(self):
        frame = b"\xaa" * 4000
        asm = bridge.LengthPrefixReassembler()
        self.assertEqual(list(asm.feed(len(frame).to_bytes(2, "big") + frame)), [frame])


if __name__ == "__main__":
    unittest.main()
