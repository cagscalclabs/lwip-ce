"""Self-test for tests/security/secret_audit.py on synthetic TLS 1.3 captures."""
import importlib.util
import os
import struct
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCRIPT = Path(__file__).resolve().parents[3] / "tests/security/secret_audit.py"
SPEC = importlib.util.spec_from_file_location("secret_audit", SCRIPT)
AUDIT = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = AUDIT
SPEC.loader.exec_module(AUDIT)

CALC, HOST = bytes([192, 168, 84, 2]), bytes([192, 168, 84, 1])


def test_hkdf_expand_label_matches_rfc8448() -> None:
    secret = bytes.fromhex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
    assert AUDIT.hkdf_expand_label(secret, "key", b"", 16, "sha256").hex() == "dbfaa693d1762c5b666af5d950258d01"
    assert AUDIT.hkdf_expand_label(secret, "iv", b"", 12, "sha256").hex() == "5bd3c71b836e0b76bb73265f"


def client_hello(random: bytes, share: bytes) -> bytes:
    shares = struct.pack(">HH", 0x001D, len(share)) + share
    ext = (struct.pack(">HHB", 43, 3, 2) + b"\x03\x04"
           + struct.pack(">HHH", 51, len(shares) + 2, len(shares)) + shares)
    body = (b"\x03\x03" + random + b"\x20" + os.urandom(32) + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack(">H", len(ext)) + ext)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def server_hello(suite: int = 0x1301) -> bytes:
    body = b"\x03\x03" + os.urandom(32) + b"\x00" + struct.pack(">HB", suite, 0) + b"\x00\x00"
    return b"\x02" + len(body).to_bytes(3, "big") + body


def record(content_type: int, body: bytes) -> bytes:
    return bytes([content_type]) + b"\x03\x03" + struct.pack(">H", len(body)) + body


def encrypted(secret: bytes, seq: int, inner: bytes, inner_type: int) -> bytes:
    key = AUDIT.hkdf_expand_label(secret, "key", b"", 16, "sha256")
    iv = AUDIT.hkdf_expand_label(secret, "iv", b"", 12, "sha256")
    plaintext = inner + bytes([inner_type])
    header = b"\x17\x03\x03" + struct.pack(">H", len(plaintext) + 16)
    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))
    return header + AESGCM(key).encrypt(nonce, plaintext, header)


def segment(src: bytes, dst: bytes, sport: int, dport: int, seq: int, payload: bytes, flags: int = 0x18) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 0, 0, 64, 6, 0, src, dst)
    frame = b"\x00" * 12 + b"\x08\x00" + ip + tcp + payload
    return struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame


def write_pcap(path: Path, client: bytes, server: bytes, port: int = 50000) -> None:
    packets = [segment(CALC, HOST, port, 7100, 999, b"", 0x02),
               segment(CALC, HOST, port, 7100, 1000, client),
               segment(HOST, CALC, 7100, port, 5000, server)]
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets))


def session(trial: Path, *, random: bytes, share: bytes, records: list[bytes], secrets: dict[str, bytes],
            ram: bytes = b"") -> None:
    trial.mkdir(parents=True)
    client = record(22, client_hello(random, share)) + b"".join(records)
    write_pcap(trial / "wire.pcap", client, record(22, server_hello()))
    (trial / "keylog.txt").write_text("".join(f"{label} {random.hex()} {value.hex()}\n"
                                              for label, value in secrets.items()))
    memory = trial / "memory-tls"
    memory.mkdir()
    (memory / "ram-D00000.bin").write_bytes(os.urandom(4096) + ram + os.urandom(4096))
    (memory / "appvar-NETLOG.bin").write_bytes(b"DONE pass 1 fail 0\n")


def secrets() -> dict[str, bytes]:
    return {"CLIENT_HANDSHAKE_TRAFFIC_SECRET": os.urandom(32), "SERVER_HANDSHAKE_TRAFFIC_SECRET": os.urandom(32),
            "CLIENT_TRAFFIC_SECRET_0": os.urandom(32), "SERVER_TRAFFIC_SECRET_0": os.urandom(32)}


def clean_records(keys: dict[str, bytes]) -> list[bytes]:
    hs, app = keys["CLIENT_HANDSHAKE_TRAFFIC_SECRET"], keys["CLIENT_TRAFFIC_SECRET_0"]
    return [record(20, b"\x01"), encrypted(hs, 0, b"\x14\x00\x00\x20" + bytes(32), 22),
            encrypted(app, 0, b"hello", 23), encrypted(app, 1, b"world", 23)]


def grades(report: dict) -> list[str]:
    return [row["grade"] for row in report["rows"]]


def test_clean_campaign_passes_every_check() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ("a", "b"):
            keys = secrets()
            session(root / name, random=os.urandom(32), share=os.urandom(32), records=clean_records(keys), secrets=keys)
        report = AUDIT.audit(root)
        assert grades(report) == ["Pass"] * 6, report
        assert report["evidence"]["decrypted_sessions"] == 2


def test_derived_key_left_in_ram_fails() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        keys = secrets()
        leaked = AUDIT.hkdf_expand_label(keys["CLIENT_TRAFFIC_SECRET_0"], "key", b"", 16, "sha256")
        session(Path(tmp) / "a", random=os.urandom(32), share=os.urandom(32), records=clean_records(keys),
                secrets=keys, ram=leaked)
        report = AUDIT.audit(Path(tmp))
        assert grades(report)[0] == "Fail"
        assert report["findings"]["ram"][0]["secret"] == "CLIENT_TRAFFIC_SECRET_0/key128"
        assert report["findings"]["ram"][0]["offsets"] == ["0x1000"]


def test_nonce_reuse_is_detected() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        keys = secrets()
        records = clean_records(keys)
        records[-1] = encrypted(keys["CLIENT_TRAFFIC_SECRET_0"], 0, b"world", 23)  # seq 0 reused
        session(Path(tmp) / "a", random=os.urandom(32), share=os.urandom(32), records=records, secrets=keys)
        report = AUDIT.audit(Path(tmp))
        assert grades(report)[3] == "Fail", report["findings"]


def test_record_under_unlogged_keys_is_unverifiable_not_a_finding() -> None:
    # e.g. the server rejected the client Finished and never derived the
    # client application secret, or a tampered key exchange diverged.
    with tempfile.TemporaryDirectory() as tmp:
        keys = secrets()
        records = clean_records(keys)
        records[-1] = encrypted(os.urandom(32), 1, b"world", 23)
        session(Path(tmp) / "a", random=os.urandom(32), share=os.urandom(32), records=records, secrets=keys)
        report = AUDIT.audit(Path(tmp))
        assert grades(report)[3] == "Pass", report["findings"]
        assert report["evidence"]["unverifiable_record_tails"] == 1


def test_record_after_fatal_alert_is_detected() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        keys = secrets()
        app = keys["CLIENT_TRAFFIC_SECRET_0"]
        records = clean_records(keys)[:3] + [encrypted(app, 1, b"\x02\x14", 21), encrypted(app, 2, b"late", 23)]
        session(Path(tmp) / "a", random=os.urandom(32), share=os.urandom(32), records=records, secrets=keys)
        report = AUDIT.audit(Path(tmp))
        assert grades(report)[3:5] == ["Pass", "Fail"], report["findings"]


def test_repeat_within_one_boot_fails() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        trial = Path(tmp) / "a"
        trial.mkdir()
        random, share = os.urandom(32), os.urandom(32)
        hello = record(22, client_hello(random, share))
        server = record(22, server_hello())
        packets = []
        for port in (50000, 50001):   # two sessions in the same emulator boot
            packets += [segment(CALC, HOST, port, 7100, 999, b"", 0x02),
                        segment(CALC, HOST, port, 7100, 1000, hello),
                        segment(HOST, CALC, 7100, port, 5000, server)]
        (trial / "wire.pcap").write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                                          + b"".join(packets))
        report = AUDIT.audit(Path(tmp))
        assert grades(report)[5] == "Fail"
        problems = " ".join(report["findings"]["client_hello"])
        assert "random repeats" in problems and "key share" in problems


def test_repeat_across_boots_is_evidence_not_a_finding() -> None:
    # Every trial boots CEmu from one snapshot with a deterministic entropy source.
    with tempfile.TemporaryDirectory() as tmp:
        random, share = os.urandom(32), os.urandom(32)
        for name in ("a", "b"):
            keys = secrets()
            session(Path(tmp) / name, random=random, share=share, records=clean_records(keys), secrets=keys)
        report = AUDIT.audit(Path(tmp))
        assert grades(report) == ["Pass"] * 6, report["findings"]
        assert report["evidence"]["decrypted_sessions"] == 2   # each trial used its own key log
        assert report["evidence"]["cross_boot_repeated_client_randoms"] == 1


def test_no_evidence_is_skipped_not_passed() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        report = AUDIT.audit(Path(tmp))
        assert grades(report) == ["Skipped"] * 6


if __name__ == "__main__":
    test_hkdf_expand_label_matches_rfc8448()
    test_clean_campaign_passes_every_check()
    test_derived_key_left_in_ram_fails()
    test_nonce_reuse_is_detected()
    test_record_under_unlogged_keys_is_unverifiable_not_a_finding()
    test_record_after_fatal_alert_is_detected()
    test_repeat_within_one_boot_fails()
    test_repeat_across_boots_is_evidence_not_a_finding()
    test_no_evidence_is_skipped_not_passed()
    print("secret audit self-test: PASS")
