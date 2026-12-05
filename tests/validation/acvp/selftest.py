#!/usr/bin/env python3
"""Validate ACVP parsing and response generation without CEbox."""

import json
import socket
import threading
import tempfile
from pathlib import Path

from acvp_client import (HEADER, MAGIC_REQUEST, MAGIC_RESPONSE, OP_P256_CDH,
                         OP_P256_SIGGEN_ACTIVE, OP_P256_SIGGEN_BEGIN, OP_P256_SIGVER,
                         OP_P384_CDH, OP_P384_SIGGEN_ACTIVE, OP_P384_SIGGEN_BEGIN,
                         OP_P384_SIGVER, OP_SHA2_384,
                         OP_RSA_PKCS1_SHA2_256_VERIFY, OP_RSA_PSS_SHA2_256_VERIFY,
                         OP_SHA2_256, OP_X25519_SSC, SocketBackend,
                         process_document, reference_backend)
from generate_vectors import GENERATED_ALGORITHMS, build_corpus
from summary import render, write_evidence_bundle
from validate import validate_document

HERE = Path(__file__).resolve().parent
prompt = json.loads((HERE / "fixtures" / "prompt.json").read_text())
expected = json.loads((HERE / "fixtures" / "expected.json").read_text())
capabilities = json.loads((HERE / "capabilities.json").read_text())["algorithms"]
assert {(item["algorithm"], item.get("mode")) for item in capabilities} == {
    ("SHA2-256", None), ("SHA2-384", None), ("SHA2-512", None),
    ("HMAC-SHA2-256", None), ("HMAC-SHA2-384", None), ("HMAC-SHA2-512", None),
    ("ACVP-AES-CBC", None), ("ACVP-AES-GCM", None), ("ACVP-AES-CCM", None),
    ("PBKDF", None), ("KDA", "HKDF"), ("RSA", "sigVer"),
    ("ECDSA", "sigVer"), ("DetECDSA", "sigGen"),
    ("XECDH", "SSC"), ("KAS-ECC", "CDH-Component"),
    ("SHA3-256", None), ("SHA3-512", None), ("SHAKE-128", None), ("SHAKE-256", None),
    ("ML-KEM", "encapDecap"), ("TLS-v1.3", "KDF"),
    ("HMAC-SHA3-256", None), ("HMAC-SHA3-512", None),
    ("ML-DSA", "keyGen"), ("ML-DSA", "sigVer"), ("ML-DSA", "sigGen"),
}
gcm_capability = next(item for item in capabilities
                      if item["algorithm"] == "ACVP-AES-GCM")
assert gcm_capability["ivLen"] == [{"min": 8, "max": 1024, "increment": 8}]
fixture_deterministic = [prompt[0], *[vector for vector in prompt[1:]
                                     if vector["algorithm"] not in GENERATED_ALGORITHMS]]
actual = process_document(fixture_deterministic, reference_backend)
if actual != expected:
    raise SystemExit("ACVP fixture response mismatch")

markdown, report, passed = render(fixture_deterministic, expected, actual, {}, "success")
assert passed and report["passedTests"] == 544 and "544/544 test cases matched" in markdown
_, failed_report, passed = render(fixture_deterministic, expected, None, {}, "failure")
assert not passed and failed_report["failedTests"] == 544

corpus, corpus_expected, corpus_oracle = build_corpus()
assert sum(corpus_oracle["counts"].values()) == 404
assert all(count >= 16 for count in corpus_oracle["counts"].values())
deterministic = [corpus[0], *[vector for vector in corpus[1:]
                              if vector["algorithm"] not in GENERATED_ALGORITHMS]]
assert process_document(deterministic, reference_backend) == corpus_expected

# Exercise semantic grading for all generated-key vector families.
class SemanticBackend:
    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        self.ec = ec
        self.signing_key = ec.derive_private_key(7, ec.SECP256R1())
        self.signing_key_384 = ec.derive_private_key(7, ec.SECP384R1())
        self.signature_cache = {}
        self.counter = 0

    @staticmethod
    def point(public, coord_len: int = 32) -> bytes:
        numbers = public.public_numbers()
        return b"\x04" + numbers.x.to_bytes(coord_len, "big") + numbers.y.to_bytes(coord_len, "big")

    def __call__(self, operation: int, payload: bytes) -> bytes:
        from hashlib import sha256, sha384
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, utils, x25519
        if operation == OP_P256_SIGGEN_BEGIN:
            return self.point(self.signing_key.public_key())
        if operation == OP_P256_SIGGEN_ACTIVE:
            if payload not in self.signature_cache:
                der = self.signing_key.sign(payload, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
                r, s = utils.decode_dss_signature(der)
                self.signature_cache[payload] = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            return self.signature_cache[payload]
        if operation == OP_P384_SIGGEN_BEGIN:
            return self.point(self.signing_key_384.public_key(), coord_len=48)
        if operation == OP_P384_SIGGEN_ACTIVE:
            if payload not in self.signature_cache:
                der = self.signing_key_384.sign(payload, ec.ECDSA(utils.Prehashed(hashes.SHA384())))
                r, s = utils.decode_dss_signature(der)
                self.signature_cache[payload] = r.to_bytes(48, "big") + s.to_bytes(48, "big")
            return self.signature_cache[payload]
        if operation == OP_X25519_SSC:
            self.counter += 1
            private = x25519.X25519PrivateKey.from_private_bytes(
                sha256(b"x" + self.counter.to_bytes(2, "big")).digest())
            public = private.public_key().public_bytes(serialization.Encoding.Raw,
                                                        serialization.PublicFormat.Raw)
            return public + private.exchange(x25519.X25519PublicKey.from_public_bytes(payload))
        if operation == OP_P256_CDH:
            self.counter += 1
            scalar = 1 + int.from_bytes(sha256(b"p" + self.counter.to_bytes(2, "big")).digest(), "big") % (2**255)
            private = ec.derive_private_key(scalar, ec.SECP256R1())
            peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), payload)
            return self.point(private.public_key()) + private.exchange(ec.ECDH(), peer)
        if operation == OP_P384_CDH:
            self.counter += 1
            scalar = 1 + int.from_bytes(sha384(b"p" + self.counter.to_bytes(2, "big")).digest(), "big") % (2**383)
            private = ec.derive_private_key(scalar, ec.SECP384R1())
            peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), payload)
            return self.point(private.public_key(), coord_len=48) + private.exchange(ec.ECDH(), peer)
        return reference_backend(operation, payload)

corpus_response = process_document(corpus, SemanticBackend())
corpus_report = validate_document(corpus, corpus_expected, corpus_response, corpus_oracle)
assert corpus_report["passed"] and corpus_report["passedTests"] == 404
corpus_markdown, corpus_summary, passed = render(
    corpus, corpus_expected, corpus_response, corpus_oracle, "success")
assert passed and corpus_summary["passedTests"] == 404
assert "404/404 test cases matched" in corpus_markdown and "| SHA2-256 |" in corpus_markdown
assert "Actual vector inputs" not in corpus_markdown
with tempfile.TemporaryDirectory() as artifact_tmp:
    artifact_dir = Path(artifact_tmp)
    write_evidence_bundle(artifact_dir, corpus, corpus_expected,
                          corpus_response, corpus_summary, corpus_oracle)
    assert {path.name for path in artifact_dir.iterdir()} == {"acvp-validation.vectors"}
    bundle = json.loads((artifact_dir / "acvp-validation.vectors").read_text())
    assert bundle["format"] == "lwip-ce-acvp-vectors-v1"
    assert bundle["knownAnswerVectors"] == corpus
    assert bundle["expectedResults"]["exactResults"] == corpus_expected
    assert bundle["calculatorResults"] == corpus_response
    assert bundle["validationResults"]["passedTests"] == 404
    assert len(bundle["expectedResults"]["semanticExpectations"]["XECDH"]["serverPrivateByTcId"]) == 16

# Revision 1.0 carries HMAC lengths on the group instead of each test case.
revision_one = {
    "vsId": 3, "algorithm": "HMAC-SHA2-256", "revision": "1.0",
    "testGroups": [{"tgId": 3, "testType": "AFT", "keyLen": 8,
                    "msgLen": 0, "macLen": 32,
                    "tests": [{"tcId": 4, "key": "00", "msg": ""}]}],
}
revision_one_response = process_document(revision_one, reference_backend)
assert len(revision_one_response["testGroups"][0]["tests"][0]["mac"]) == 8

# Exercise the asymmetric ACVP schemas without making host crypto a second IUT.
gx = bytes.fromhex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296")
gy = bytes.fromhex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")
gx384 = bytes.fromhex("AA87CA22BE8B05378EB1C71EF352AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7")
gy384 = bytes.fromhex("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F")
def asymmetric_backend(operation: int, payload: bytes) -> bytes:
    if operation in (OP_SHA2_256, OP_SHA2_384):
        return reference_backend(operation, payload)
    if operation in (OP_RSA_PSS_SHA2_256_VERIFY, OP_RSA_PKCS1_SHA2_256_VERIFY,
                     OP_P256_SIGVER, OP_P384_SIGVER):
        return b"\1"
    if operation == OP_P256_SIGGEN_BEGIN:
        return b"\x04" + gx + gy
    if operation == OP_P256_CDH:
        return b"\x04" + gx + gy + b"\x55" * 32
    if operation == OP_P256_SIGGEN_ACTIVE:
        return b"\x11" * 32 + b"\x22" * 32
    if operation == OP_P384_SIGGEN_BEGIN:
        return b"\x04" + gx384 + gy384
    if operation == OP_P384_CDH:
        return b"\x04" + gx384 + gy384 + b"\x55" * 48
    if operation == OP_P384_SIGGEN_ACTIVE:
        return b"\x11" * 48 + b"\x22" * 48
    if operation == OP_X25519_SSC:
        return b"\x33" * 32 + b"\x44" * 32
    raise AssertionError(f"unexpected operation {operation}")

asymmetric_vectors = [
    {"vsId": 8, "algorithm": "RSA", "mode": "sigVer", "revision": "FIPS186-5",
     "testGroups": [
         {"tgId": 8, "testType": "GDT", "conformance": "none",
          "sigType": "pkcs1v1.5", "hashAlg": "SHA2-256", "n": "AA" * 256,
          "tests": [{"tcId": 9, "message": "00", "signature": "BB" * 256}]},
         {"tgId": 18, "testType": "AFT", "sigType": "pss",
          "hashAlg": "SHA2-256", "saltLen": 32, "maskFunction": "mgf1",
          "n": "AA" * 256, "e": "010001",
          "tests": [{"tcId": 19, "message": "00", "signature": "BB" * 256}]},
     ]},
    {"vsId": 9, "algorithm": "ECDSA", "mode": "sigVer", "revision": "FIPS186-5",
     "testGroups": [
         {"tgId": 9, "testType": "AFT", "curve": "P-256", "hashAlg": "SHA2-256",
          "tests": [{"tcId": 10, "message": "00", "qx": gx.hex(), "qy": gy.hex(),
                     "r": "11" * 32, "s": "22" * 32}]},
         {"tgId": 19, "testType": "AFT", "curve": "P-384", "hashAlg": "SHA2-384",
          "tests": [{"tcId": 110, "message": "00", "qx": gx384.hex(), "qy": gy384.hex(),
                     "r": "11" * 48, "s": "22" * 48}]},
     ]},
    {"vsId": 10, "algorithm": "DetECDSA", "mode": "sigGen", "revision": "FIPS186-5",
     "testGroups": [
         {"tgId": 10, "testType": "AFT", "curve": "P-256", "hashAlg": "SHA2-256",
          "tests": [{"tcId": 11, "message": "00"}]},
         {"tgId": 20, "testType": "AFT", "curve": "P-384", "hashAlg": "SHA2-384",
          "tests": [{"tcId": 111, "message": "00"}]},
     ]},
    {"vsId": 11, "algorithm": "XECDH", "mode": "SSC", "revision": "RFC7748",
     "testGroups": [{"tgId": 11, "testType": "AFT", "curve": "Curve25519",
                     "tests": [{"tcId": 12, "publicServer": "09" + "00" * 31}]}]},
    {"vsId": 12, "algorithm": "KAS-ECC", "mode": "CDH-Component", "revision": "1.0",
     "testGroups": [
         {"tgId": 12, "testType": "AFT", "curve": "P-256",
          "tests": [{"tcId": 13, "publicServerX": gx.hex(), "publicServerY": gy.hex()}]},
         {"tgId": 22, "testType": "AFT", "curve": "P-384",
          "tests": [{"tcId": 113, "publicServerX": gx384.hex(), "publicServerY": gy384.hex()}]},
     ]},
]
asymmetric_response = process_document(asymmetric_vectors, asymmetric_backend)
assert all(item["testGroups"][0]["tests"] for item in asymmetric_response)

# Exercise the actual synchronous frame format independently of CEbox.
client, server = socket.socketpair()
def reply() -> None:
    magic, operation, reserved, request_id, length = HEADER.unpack(server.recv(HEADER.size))
    payload = server.recv(length)
    assert (magic, operation, reserved) == (MAGIC_REQUEST, OP_SHA2_256, 0)
    digest = reference_backend(operation, payload)
    server.sendall(HEADER.pack(MAGIC_RESPONSE, 0, 0, request_id, len(digest)) + digest)
    server.close()

thread = threading.Thread(target=reply)
thread.start()
backend = SocketBackend(client)
from hashlib import sha256 as _sha256
assert backend(OP_SHA2_256, b"abc").hex() == _sha256(b"abc").hexdigest()
client.close()
thread.join()

# SHA3 MCT, standard and alternate: the client loop plus the reference
# operations must match a direct transcription of ACVP SHA3 6.2.1 (and
# libacvp's acvp_hash_sha3_mct), for seeds shorter than, equal to and longer
# than the digest. Also: SHAKE FIPS202 AFT honours the per-test outLen.
import hashlib as _hl
def _spec_mct(fn, seed, alternate):
    out, msg, initial = [], seed, len(seed)
    for _ in range(100):
        for _ in range(1000):
            md = fn(msg).digest()
            msg = (md[:initial] + bytes(max(0, initial - len(md)))) if alternate else md
        out.append(md.hex().upper())
    return out
for _alg, _fn in (("SHA3-256", _hl.sha3_256), ("SHA3-512", _hl.sha3_512)):
    for _version in ("standard", "alternate"):
        for _seed in (bytes(range(16)), bytes(range(32)), bytes(range(64)), bytes(range(100))):
            _vs = {"vsId": 1, "algorithm": _alg, "revision": "2.0", "testGroups": [
                {"tgId": 1, "testType": "MCT", "mctVersion": _version,
                 "tests": [{"tcId": 1, "len": len(_seed) * 8, "msg": _seed.hex()}]}]}
            _got = process_document(_vs, reference_backend)["testGroups"][0]["tests"][0]["resultsArray"]
            assert [r["md"] for r in _got] == _spec_mct(_fn, _seed, _version == "alternate"), (_alg, _version, len(_seed))
_vs = {"vsId": 2, "algorithm": "SHAKE-128", "revision": "FIPS202", "testGroups": [
    {"tgId": 1, "testType": "AFT", "tests": [{"tcId": 1, "len": 24, "msg": "616263", "outLen": 200}]}]}
assert process_document(_vs, reference_backend)["testGroups"][0]["tests"][0]["md"] == \
    _hl.shake_128(b"abc").digest(25).hex().upper()

# Every registered SHA3/SHAKE message and output length must fit the calculator
# transport (the offline corpus uses short messages, so check the registered
# maxima directly, for the offline and the live registrations).
from acvp_client import MAX_PAYLOAD
def _framed_backend(operation, payload):
    assert len(payload) <= MAX_PAYLOAD, (operation, len(payload))
    out = reference_backend(operation, payload)
    assert len(out) <= MAX_PAYLOAD, (operation, len(out))
    return out
for _caps_path in (HERE / "capabilities.json", HERE.parent.parent / "acvp-live" / "capabilities.json"):
    _caps = json.loads(_caps_path.read_text())
    _caps = _caps["algorithms"] if isinstance(_caps, dict) else _caps
    for _cap in _caps:
        _alg = _cap["algorithm"]
        if _alg not in ("SHA3-256", "SHA3-512", "SHAKE-128", "SHAKE-256"):
            continue
        _msg = bytes(max(d["max"] for d in _cap["messageLength"]) // 8)
        _test = {"tcId": 1, "len": len(_msg) * 8, "msg": _msg.hex() or "00"}
        if _alg.startswith("SHAKE"):
            _test["outLen"] = max(d["max"] for d in _cap["outputLen"])
        _vs = {"vsId": 3, "algorithm": _alg, "revision": _cap["revision"], "testGroups": [
            {"tgId": 1, "testType": "AFT", "tests": [_test]}]}
        process_document(_vs, _framed_backend)
print("ACVP host client self-test: PASS")
