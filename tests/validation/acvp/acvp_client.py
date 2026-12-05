#!/usr/bin/env python3
"""Focused ACVP 1.0 host client and CEbox operation bridge.

This module deliberately keeps ACVP JSON and future ACVTS credentials on the
host.  The calculator sees only bounded binary primitive-operation requests.
Supported adapters cover SHA-256/384/512, HMAC-SHA-256/384/512,
AES-CBC/GCM/CCM, PBKDF2-HMAC-SHA-256, KDA/HKDF-SHA-256, RSA signature
verification, deterministic ECDSA P-256/P-384 signing and verification,
P-256/P-384 CDH, and X25519 SSC.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import socket
import struct
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Protocol

MAGIC_REQUEST = b"ACV1"
MAGIC_RESPONSE = b"ACR1"
HEADER = struct.Struct("!4sBBHI")
MAX_PAYLOAD = 8192 + 16  # message limit plus operation prefix (calc REQUEST_PREFIX_MAX)

OP_STOP = 0
OP_SHA2_256 = 1
OP_HMAC_SHA2_256 = 2
OP_SHA2_256_MCT = 3
OP_AES_CBC = 4
OP_AES_GCM = 5
OP_AES_CCM = 6
OP_PBKDF2_SHA2_256 = 7
OP_HKDF_SHA2_256 = 8
OP_RSA_PSS_SHA2_256_VERIFY = 9
OP_RSA_PKCS1_SHA2_256_VERIFY = 10
OP_X25519_PUBLIC = 11
OP_X25519_SECRET = 12
OP_P256_PUBLIC = 13
OP_P256_SECRET = 14
OP_P256_SIGGEN = 15
OP_P256_SIGVER = 16
OP_X25519_SSC = 17
OP_P256_CDH = 18
OP_P256_SIGGEN_BEGIN = 19
OP_P256_SIGGEN_ACTIVE = 20
OP_AES_CBC_MCT = 21
OP_SHA2_384 = 22
OP_HMAC_SHA2_384 = 23
OP_SHA2_384_MCT = 24
OP_SHA2_512 = 25
OP_HMAC_SHA2_512 = 26
OP_SHA2_512_MCT = 27
OP_P384_PUBLIC = 28
OP_P384_SECRET = 29
OP_P384_SIGGEN = 30
OP_P384_SIGVER = 31
OP_P384_CDH = 32
OP_P384_SIGGEN_BEGIN = 33
OP_P384_SIGGEN_ACTIVE = 34
OP_SHA3_256 = 35
OP_SHA3_512 = 36
OP_SHAKE128 = 37
OP_SHAKE256 = 38
OP_SHA3_256_MCT = 39
OP_SHA3_512_MCT = 40
OP_MLKEM_DECAPS = 41     # set(0=512, 1=768) || dk || c          -> k (32)
OP_MLKEM_EK_CHECK = 42   # set || ek                             -> 1 byte (1 = pass)
OP_MLKEM_DK_CHECK = 43   # set || dk                             -> 1 byte (1 = pass)
OP_TLS13_KDF = 44        # see _tls13_kdf_payload               -> 8 secrets
OP_HMAC_SHA3_256 = 45    # keyLen(2) || macLen(2) || key || msg  -> mac
OP_HMAC_SHA3_512 = 46    # keyLen(2) || macLen(2) || key || msg  -> mac
OP_SHA3_256_MCT_ALT = 47 # seed (any length)                     -> MD[1000]
OP_SHA3_512_MCT_ALT = 48 # seed (any length)                     -> MD[1000]
OP_MLDSA44_KEYGEN = 49   # seed xi (32)                          -> pk || sk
OP_MLDSA44_SIGVER = 50   # ctxLen(1)||ctx||pkLen(2)||pk||sigLen(2)||sig||msg -> 1 byte
OP_MLDSA44_SIGGEN = 51   # ctxLen(1)||ctx||skLen(2)||sk||msg     -> deterministic sig

# ML-DSA: the calculator implements ML-DSA-44 only (pure ML-DSA).
MLDSA44_PK_LEN = 1312
MLDSA44_SK_LEN = 2560
MLDSA44_SIG_LEN = 2420

# ML-KEM parameter sets the calculator implements (no ML-KEM-1024).
MLKEM_SETS = {"ML-KEM-512": 0, "ML-KEM-768": 1}
TLS13_HASHES = {"SHA2-256": (0, 32), "SHA2-384": (1, 48)}
TLS13_SECRETS = ("clientEarlyTrafficSecret", "earlyExporterMasterSecret",
                 "clientHandshakeTrafficSecret", "serverHandshakeTrafficSecret",
                 "clientApplicationTrafficSecret", "serverApplicationTrafficSecret",
                 "exporterMasterSecret", "resumptionMasterSecret")

# algorithm -> (digest op, standard MCT op, alternate MCT op, digest bytes)
SHA3_PARAMS = {"SHA3-256": (OP_SHA3_256, OP_SHA3_256_MCT, OP_SHA3_256_MCT_ALT, 32),
               "SHA3-512": (OP_SHA3_512, OP_SHA3_512_MCT, OP_SHA3_512_MCT_ALT, 64)}
SHA3_MCT_SEED_MAX = 8128  # calculator working buffer (result minus digest slot)
# algorithm -> (op, maximum MAC bits, hashlib name)
HMAC_SHA3_PARAMS = {"HMAC-SHA3-256": (OP_HMAC_SHA3_256, 256, "sha3_256"),
                    "HMAC-SHA3-512": (OP_HMAC_SHA3_512, 512, "sha3_512")}
# algorithm -> (op, default AFT output bits)
SHAKE_PARAMS = {"SHAKE-128": (OP_SHAKE128, 128), "SHAKE-256": (OP_SHAKE256, 256)}
SHAKE_MAX_OUT_BYTES = 8180  # calculator response buffer minus frame header


class AcvpError(RuntimeError):
    """The vector set or calculator response is invalid."""


class Backend(Protocol):
    def __call__(self, operation: int, payload: bytes) -> bytes: ...


def _hex(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        raise AcvpError(f"{field} must be a hexadecimal string")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise AcvpError(f"{field} is not valid hexadecimal") from exc


def _byte_message(test: dict, field: str = "msg", default_length: object = None) -> bytes:
    length = test.get("len", test.get("msgLen", default_length))
    if not isinstance(length, int) or length < 0 or length % 8:
        raise AcvpError(f"tcId {test.get('tcId')}: only byte-aligned messages are supported")
    message = _hex(test.get(field), field)
    needed = length // 8
    if length == 0:
        if message not in (b"", b"\0"):
            raise AcvpError(f"tcId {test.get('tcId')}: non-empty {field} for a zero-bit message")
        return b""
    if len(message) != needed:
        raise AcvpError(f"tcId {test.get('tcId')}: {field} length does not match {length} bits")
    return message


def _vector_objects(document: object) -> tuple[dict | None, list[dict]]:
    if isinstance(document, dict):
        return None, [document]
    if not isinstance(document, list) or not document:
        raise AcvpError("ACVP document must be a vector-set object or a non-empty array")
    header = document[0] if isinstance(document[0], dict) and "acvVersion" in document[0] else None
    vectors = document[1:] if header else document
    if not vectors or not all(isinstance(item, dict) for item in vectors):
        raise AcvpError("ACVP document contains no vector sets")
    return header, vectors


def _sha_vector_set(vector: dict, backend: Backend) -> dict:
    groups = []
    for group in vector.get("testGroups", []):
        test_type = group.get("testType")
        tests = []
        if test_type == "AFT":
            for test in group.get("tests", []):
                digest = backend(OP_SHA2_256, _byte_message(test))
                if len(digest) != 32:
                    raise AcvpError("calculator returned a non-SHA-256-sized digest")
                tests.append({"tcId": test["tcId"], "md": digest.hex().upper()})
        elif test_type == "MCT" and group.get("mctVersion", "standard") == "standard":
            for test in group.get("tests", []):
                seed = _byte_message(test)
                if len(seed) != 32:
                    raise AcvpError("SHA2-256 MCT seed must be 256 bits")
                iterations = []
                for _ in range(100):
                    seed = backend(OP_SHA2_256_MCT, seed)
                    if len(seed) != 32:
                        raise AcvpError("calculator returned a non-SHA-256-sized MCT digest")
                    iterations.append({"md": seed.hex().upper()})
                tests.append({"tcId": test["tcId"], "resultsArray": iterations})
        else:
            raise AcvpError(f"unsupported SHA2-256 test group {test_type!r}")
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _sha384_vector_set(vector: dict, backend: Backend) -> dict:
    groups = []
    for group in vector.get("testGroups", []):
        test_type = group.get("testType")
        tests = []
        if test_type == "AFT":
            for test in group.get("tests", []):
                digest = backend(OP_SHA2_384, _byte_message(test))
                if len(digest) != 48:
                    raise AcvpError("calculator returned a non-SHA-384-sized digest")
                tests.append({"tcId": test["tcId"], "md": digest.hex().upper()})
        elif test_type == "MCT" and group.get("mctVersion", "standard") == "standard":
            for test in group.get("tests", []):
                seed = _byte_message(test)
                if len(seed) != 48:
                    raise AcvpError("SHA2-384 MCT seed must be 384 bits")
                iterations = []
                for _ in range(100):
                    seed = backend(OP_SHA2_384_MCT, seed)
                    if len(seed) != 48:
                        raise AcvpError("calculator returned a non-SHA-384-sized MCT digest")
                    iterations.append({"md": seed.hex().upper()})
                tests.append({"tcId": test["tcId"], "resultsArray": iterations})
        else:
            raise AcvpError(f"unsupported SHA2-384 test group {test_type!r}")
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _sha3_vector_set(vector: dict, backend: Backend) -> dict:
    """SHA3-256/512 AFT and MCT, standard or alternate (ACVP SHA3 6.2.1).

    standard:  MSG = MD[i-1].
    alternate: MSG = MD[i-1] truncated or zero-padded to the initial seed
               length, for every iteration of every outer round."""
    algorithm = vector["algorithm"]
    op, std_op, alt_op, size = SHA3_PARAMS[algorithm]
    groups = []
    for group in vector.get("testGroups", []):
        test_type = group.get("testType")
        tests = []
        if test_type == "AFT":
            for test in group.get("tests", []):
                digest = backend(op, _byte_message(test))
                if len(digest) != size:
                    raise AcvpError(f"calculator returned a wrongly sized {algorithm} digest")
                tests.append({"tcId": test["tcId"], "md": digest.hex().upper()})
        elif test_type == "MCT" and group.get("mctVersion", "standard") in ("standard", "alternate"):
            alternate = group.get("mctVersion") == "alternate"
            for test in group.get("tests", []):
                seed = _byte_message(test)
                if len(seed) > SHA3_MCT_SEED_MAX:
                    raise AcvpError(f"{algorithm} MCT seed exceeds {SHA3_MCT_SEED_MAX} bytes")
                initial_len = len(seed)
                iterations = []
                for _ in range(100):
                    md = backend(alt_op if alternate else std_op, seed)
                    if len(md) != size:
                        raise AcvpError(f"calculator returned a wrongly sized {algorithm} MCT digest")
                    iterations.append({"md": md.hex().upper()})
                    # Next outer round: standard reseeds with MD[1000]; alternate
                    # keeps every message at the initial seed length.
                    seed = (md[:initial_len] + bytes(max(0, initial_len - size))
                            if alternate else md)
                tests.append({"tcId": test["tcId"], "resultsArray": iterations})
        else:
            raise AcvpError(f"unsupported {algorithm} test group {test_type!r}")
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _shake_vector_set(vector: dict, backend: Backend) -> dict:
    """SHAKE-128/256 AFT and VOT, revisions 1.0 and FIPS202 (no MCT in either here).

    Revision FIPS202 carries an outLen on every test; revision 1.0 AFT uses the
    default output length (128/256 bits) when outLen is absent."""
    algorithm = vector["algorithm"]
    op, default_bits = SHAKE_PARAMS[algorithm]
    groups = []
    for group in vector.get("testGroups", []):
        test_type = group.get("testType")
        if test_type not in ("AFT", "VOT"):
            raise AcvpError(f"unsupported {algorithm} test group {test_type!r}")
        tests = []
        for test in group.get("tests", []):
            out_bits = test.get("outLen", default_bits)
            if not isinstance(out_bits, int) or out_bits <= 0 or out_bits % 8:
                raise AcvpError(f"tcId {test.get('tcId')}: only byte-aligned SHAKE output is supported")
            if out_bits // 8 > SHAKE_MAX_OUT_BYTES:
                raise AcvpError(f"tcId {test.get('tcId')}: SHAKE output exceeds {SHAKE_MAX_OUT_BYTES} bytes")
            output = backend(op, struct.pack("!H", out_bits // 8) + _byte_message(test))
            if len(output) != out_bits // 8:
                raise AcvpError(f"calculator returned a wrongly sized {algorithm} output")
            response = {"tcId": test["tcId"], "md": output.hex().upper()}
            if test_type == "VOT":
                response["outLen"] = out_bits
            tests.append(response)
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _mlkem_vector_set(vector: dict, backend: Backend) -> dict:
    """ML-KEM encapDecap: decapsulation (VAL, expanded dk) and both key checks.

    keyGen and encapsulation need caller-chosen seeds, which the release
    library deliberately does not expose, so they are not registered."""
    if vector.get("mode") != "encapDecap":
        raise AcvpError(f"unsupported ML-KEM mode {vector.get('mode')!r}")
    groups = []
    for group in vector.get("testGroups", []):
        name, function = group.get("parameterSet"), group.get("function")
        if name not in MLKEM_SETS:
            raise AcvpError(f"unsupported ML-KEM parameter set {name!r}")
        prefix = bytes([MLKEM_SETS[name]])
        tests = []
        for test in group.get("tests", []):
            if function == "decapsulation":
                if group.get("keyFormat", "expanded") != "expanded":
                    raise AcvpError("only expanded ML-KEM decapsulation keys are supported")
                dk = bytes.fromhex(test.get("dk") or group["dk"])
                k = backend(OP_MLKEM_DECAPS, prefix + dk + bytes.fromhex(test["c"]))
                if len(k) != 32:
                    raise AcvpError("calculator returned a wrongly sized ML-KEM shared secret")
                tests.append({"tcId": test["tcId"], "k": k.hex().upper()})
            elif function in ("encapsulationKeyCheck", "decapsulationKeyCheck"):
                field, op = (("ek", OP_MLKEM_EK_CHECK) if function == "encapsulationKeyCheck"
                             else ("dk", OP_MLKEM_DK_CHECK))
                result = backend(op, prefix + bytes.fromhex(test.get(field) or group[field]))
                if len(result) != 1:
                    raise AcvpError("calculator returned a malformed ML-KEM key-check result")
                tests.append({"tcId": test["tcId"], "testPassed": result[0] == 1})
            else:
                raise AcvpError(f"unsupported ML-KEM function {function!r}")
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _mldsa_sigver_payload(pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bytes:
    if len(ctx) > 255:
        raise AcvpError("ML-DSA context string longer than 255 bytes")
    return (bytes([len(ctx)]) + ctx + struct.pack("!H", len(pk)) + pk +
            struct.pack("!H", len(sig)) + sig + msg)


def _mldsa_siggen_payload(sk: bytes, msg: bytes, ctx: bytes) -> bytes:
    if len(ctx) > 255:
        raise AcvpError("ML-DSA context string longer than 255 bytes")
    return bytes([len(ctx)]) + ctx + struct.pack("!H", len(sk)) + sk + msg


def _mldsa_vector_set(vector: dict, backend: Backend) -> dict:
    """ML-DSA keyGen (from the seed), sigGen and sigVer (external interface, pure).

    sigGen is registered for the deterministic variant only (rnd = 0^32),
    answered by tls_mldsa44_sign_deterministic(). The hedged signer draws rnd
    from its own RNG, so it cannot answer vectors that supply rnd."""
    mode = vector.get("mode")
    groups = []
    for group in vector.get("testGroups", []):
        if group.get("parameterSet") != "ML-DSA-44":
            raise AcvpError(f"unsupported ML-DSA parameter set {group.get('parameterSet')!r}")
        tests = []
        if mode == "keyGen":
            for test in group.get("tests", []):
                out = backend(OP_MLDSA44_KEYGEN, bytes.fromhex(test["seed"]))
                if len(out) != MLDSA44_PK_LEN + MLDSA44_SK_LEN:
                    raise AcvpError("calculator returned a wrongly sized ML-DSA key pair")
                tests.append({"tcId": test["tcId"], "pk": out[:MLDSA44_PK_LEN].hex().upper(),
                              "sk": out[MLDSA44_PK_LEN:].hex().upper()})
        elif mode == "sigGen":
            if group.get("signatureInterface") != "external" or group.get("preHash") != "pure":
                raise AcvpError("only the external interface with pure ML-DSA is supported")
            if group.get("deterministic") is not True:
                raise AcvpError("only deterministic ML-DSA sigGen is supported")
            if group.get("keyFormat", "expanded") != "expanded":
                raise AcvpError("only expanded ML-DSA signing keys are supported")
            for test in group.get("tests", []):
                sk = bytes.fromhex(test.get("sk") or group["sk"])
                sig = backend(OP_MLDSA44_SIGGEN, _mldsa_siggen_payload(
                    sk, bytes.fromhex(test.get("message") or ""),
                    bytes.fromhex(test.get("context") or "")))
                if len(sig) != MLDSA44_SIG_LEN:
                    raise AcvpError("calculator returned a wrongly sized ML-DSA signature")
                tests.append({"tcId": test["tcId"], "signature": sig.hex().upper()})
        elif mode == "sigVer":
            if group.get("signatureInterface") != "external" or group.get("preHash") != "pure":
                raise AcvpError("only the external interface with pure ML-DSA is supported")
            for test in group.get("tests", []):
                pk = bytes.fromhex(test.get("pk") or group["pk"])
                result = backend(OP_MLDSA44_SIGVER, _mldsa_sigver_payload(
                    pk, bytes.fromhex(test.get("message") or ""), bytes.fromhex(test["signature"]),
                    bytes.fromhex(test.get("context") or "")))
                if len(result) != 1:
                    raise AcvpError("calculator returned a malformed ML-DSA verification result")
                tests.append({"tcId": test["tcId"], "testPassed": result[0] == 1})
        else:
            raise AcvpError(f"unsupported ML-DSA mode {mode!r}")
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _tls13_kdf_payload(hash_id: int, psk: bytes | None, dhe: bytes | None,
                       messages: list[bytes]) -> bytes:
    """hash(0=SHA-256,1=SHA-384) || flags(bit0 psk, bit1 dhe) || be16-prefixed
    psk, dhe, ClientHello, ServerHello, server Finished, client Finished."""
    flags = (psk is not None) | ((dhe is not None) << 1)
    out = bytes([hash_id, flags])
    for field in (psk or b"", dhe or b"", *messages):
        out += struct.pack("!H", len(field)) + field
    return out


def _tls13_kdf_vector_set(vector: dict, backend: Backend) -> dict:
    """TLS-v1.3 KDF (RFC 8446 7.1). A missing psk or dhe is hash-length zeros."""
    if vector.get("mode") != "KDF":
        raise AcvpError(f"unsupported TLS-v1.3 mode {vector.get('mode')!r}")
    groups = []
    for group in vector.get("testGroups", []):
        if group.get("hmacAlg") not in TLS13_HASHES:
            raise AcvpError(f"unsupported TLS-v1.3 hmacAlg {group.get('hmacAlg')!r}")
        hash_id, size = TLS13_HASHES[group["hmacAlg"]]
        mode = group.get("runningMode")
        if mode not in ("DHE", "PSK", "PSK-DHE"):
            raise AcvpError(f"unsupported TLS-v1.3 runningMode {mode!r}")
        tests = []
        for test in group.get("tests", []):
            psk = bytes.fromhex(test["psk"]) if "PSK" in mode and test.get("psk") else None
            dhe = bytes.fromhex(test["dhe"]) if "DHE" in mode and test.get("dhe") else None
            messages = [bytes.fromhex(test[name]) for name in
                        ("helloClientRandom", "helloServerRandom",
                         "finishedServerRandom", "finishedClientRandom")]
            out = backend(OP_TLS13_KDF, _tls13_kdf_payload(hash_id, psk, dhe, messages))
            if len(out) != 8 * size:
                raise AcvpError("calculator returned a wrongly sized TLS-v1.3 KDF result")
            response = {"tcId": test["tcId"]}
            for i, name in enumerate(TLS13_SECRETS):
                response[name] = out[i * size:(i + 1) * size].hex().upper()
            tests.append(response)
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _hmac_vector_set(vector: dict, backend: Backend) -> dict:
    groups = []
    for group in vector.get("testGroups", []):
        if group.get("testType", "AFT") != "AFT":
            raise AcvpError(f"unsupported HMAC test group {group.get('testType')!r}")
        tests = []
        for test in group.get("tests", []):
            key = _hex(test.get("key"), "key")
            key_len = test.get("keyLen", group.get("keyLen", len(key) * 8))
            mac_bits = test.get("macLen", group.get("macLen"))
            if key_len != len(key) * 8 or not key or len(key) > 0xFFFF:
                raise AcvpError(f"tcId {test.get('tcId')}: invalid HMAC key length")
            if not isinstance(mac_bits, int) or mac_bits < 32 or mac_bits > 256 or mac_bits % 8:
                raise AcvpError(f"tcId {test.get('tcId')}: invalid HMAC output length")
            message = _byte_message(test, default_length=group.get("msgLen"))
            payload = struct.pack("!HH", len(key), mac_bits // 8) + key + message
            mac = backend(OP_HMAC_SHA2_256, payload)
            if len(mac) != mac_bits // 8:
                raise AcvpError("calculator returned an incorrectly sized HMAC")
            tests.append({"tcId": test["tcId"], "mac": mac.hex().upper()})
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _sha512_vector_set(vector: dict, backend: Backend) -> dict:
    groups = []
    for group in vector.get("testGroups", []):
        test_type = group.get("testType")
        tests = []
        if test_type == "AFT":
            for test in group.get("tests", []):
                digest = backend(OP_SHA2_512, _byte_message(test))
                if len(digest) != 64:
                    raise AcvpError("calculator returned a non-SHA-512-sized digest")
                tests.append({"tcId": test["tcId"], "md": digest.hex().upper()})
        elif test_type == "MCT" and group.get("mctVersion", "standard") == "standard":
            for test in group.get("tests", []):
                seed = _byte_message(test)
                if len(seed) != 64:
                    raise AcvpError("SHA2-512 MCT seed must be 512 bits")
                iterations = []
                for _ in range(100):
                    seed = backend(OP_SHA2_512_MCT, seed)
                    if len(seed) != 64:
                        raise AcvpError("calculator returned a non-SHA-512-sized MCT digest")
                    iterations.append({"md": seed.hex().upper()})
                tests.append({"tcId": test["tcId"], "resultsArray": iterations})
        else:
            raise AcvpError(f"unsupported SHA2-512 test group {test_type!r}")
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _hmac_sha384_vector_set(vector: dict, backend: Backend) -> dict:
    groups = []
    for group in vector.get("testGroups", []):
        if group.get("testType", "AFT") != "AFT":
            raise AcvpError(f"unsupported HMAC-SHA384 test group {group.get('testType')!r}")
        tests = []
        for test in group.get("tests", []):
            key = _hex(test.get("key"), "key")
            key_len = test.get("keyLen", group.get("keyLen", len(key) * 8))
            mac_bits = test.get("macLen", group.get("macLen"))
            if key_len != len(key) * 8 or not key or len(key) > 0xFFFF:
                raise AcvpError(f"tcId {test.get('tcId')}: invalid HMAC key length")
            if not isinstance(mac_bits, int) or mac_bits < 32 or mac_bits > 384 or mac_bits % 8:
                raise AcvpError(f"tcId {test.get('tcId')}: invalid HMAC-SHA384 output length")
            message = _byte_message(test, default_length=group.get("msgLen"))
            payload = struct.pack("!HH", len(key), mac_bits // 8) + key + message
            mac = backend(OP_HMAC_SHA2_384, payload)
            if len(mac) != mac_bits // 8:
                raise AcvpError("calculator returned an incorrectly sized HMAC-SHA384")
            tests.append({"tcId": test["tcId"], "mac": mac.hex().upper()})
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _hmac_sha512_vector_set(vector: dict, backend: Backend) -> dict:
    groups = []
    for group in vector.get("testGroups", []):
        if group.get("testType", "AFT") != "AFT":
            raise AcvpError(f"unsupported HMAC-SHA512 test group {group.get('testType')!r}")
        tests = []
        for test in group.get("tests", []):
            key = _hex(test.get("key"), "key")
            key_len = test.get("keyLen", group.get("keyLen", len(key) * 8))
            mac_bits = test.get("macLen", group.get("macLen"))
            if key_len != len(key) * 8 or not key or len(key) > 0xFFFF:
                raise AcvpError(f"tcId {test.get('tcId')}: invalid HMAC key length")
            if not isinstance(mac_bits, int) or mac_bits < 32 or mac_bits > 512 or mac_bits % 8:
                raise AcvpError(f"tcId {test.get('tcId')}: invalid HMAC-SHA512 output length")
            message = _byte_message(test, default_length=group.get("msgLen"))
            payload = struct.pack("!HH", len(key), mac_bits // 8) + key + message
            mac = backend(OP_HMAC_SHA2_512, payload)
            if len(mac) != mac_bits // 8:
                raise AcvpError("calculator returned an incorrectly sized HMAC-SHA512")
            tests.append({"tcId": test["tcId"], "mac": mac.hex().upper()})
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _hmac_sha3_vector_set(vector: dict, backend: Backend) -> dict:
    """HMAC-SHA3-256/512 AFT (same wire format as the HMAC-SHA2 operations)."""
    algorithm = vector["algorithm"]
    operation, max_bits, _ = HMAC_SHA3_PARAMS[algorithm]
    groups = []
    for group in vector.get("testGroups", []):
        if group.get("testType", "AFT") != "AFT":
            raise AcvpError(f"unsupported {algorithm} test group {group.get('testType')!r}")
        tests = []
        for test in group.get("tests", []):
            key = _hex(test.get("key"), "key")
            key_len = test.get("keyLen", group.get("keyLen", len(key) * 8))
            mac_bits = test.get("macLen", group.get("macLen"))
            if key_len != len(key) * 8 or not key or len(key) > 0xFFFF:
                raise AcvpError(f"tcId {test.get('tcId')}: invalid HMAC key length")
            if not isinstance(mac_bits, int) or mac_bits < 32 or mac_bits > max_bits or mac_bits % 8:
                raise AcvpError(f"tcId {test.get('tcId')}: invalid {algorithm} output length")
            message = _byte_message(test, default_length=group.get("msgLen"))
            payload = struct.pack("!HH", len(key), mac_bits // 8) + key + message
            mac = backend(operation, payload)
            if len(mac) != mac_bits // 8:
                raise AcvpError(f"calculator returned an incorrectly sized {algorithm}")
            tests.append({"tcId": test["tcId"], "mac": mac.hex().upper()})
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _expect_bits(group: dict, field: str, value: bytes) -> None:
    bits = group.get(field, len(value) * 8)
    if bits != len(value) * 8:
        raise AcvpError(f"tgId {group.get('tgId')}: {field} does not match the supplied value")


def _aes_call(operation: int, direction: str, key: bytes, iv: bytes,
              aad: bytes, data: bytes, tag: bytes, tag_len: int,
              backend: Backend) -> tuple[bool, bytes, bytes]:
    decrypt = direction == "decrypt"
    payload = (bytes((decrypt, len(key))) + key + bytes((len(iv),)) + iv +
               struct.pack("!H", len(aad)) + aad + struct.pack("!H", len(data)) +
               data + bytes((tag_len,)) + (tag if decrypt else b""))
    response = backend(operation, payload)
    if len(response) < 4:
        raise AcvpError("calculator returned a short authenticated-cipher response")
    accepted = bool(response[0])
    data_len = struct.unpack("!H", response[1:3])[0]
    if 3 + data_len >= len(response):
        raise AcvpError("calculator returned a malformed authenticated-cipher response")
    output = response[3:3 + data_len]
    returned_tag_len = response[3 + data_len]
    returned_tag = response[4 + data_len:]
    if len(returned_tag) != returned_tag_len:
        raise AcvpError("calculator returned a malformed authentication tag")
    return accepted, output, returned_tag


def _aes_vector_set(vector: dict, backend: Backend) -> dict:
    algorithm = vector["algorithm"]
    operation = {"ACVP-AES-CBC": OP_AES_CBC, "ACVP-AES-GCM": OP_AES_GCM,
                 "ACVP-AES-CCM": OP_AES_CCM}[algorithm]
    groups = []
    for group in vector.get("testGroups", []):
        test_type = group.get("testType")
        if test_type not in (("AFT", "MCT") if algorithm == "ACVP-AES-CBC" else ("AFT",)):
            raise AcvpError(f"{algorithm} test type {test_type!r} is not implemented")
        direction = group.get("direction")
        if direction not in ("encrypt", "decrypt"):
            raise AcvpError(f"tgId {group.get('tgId')}: invalid direction")
        tests = []
        for test in group.get("tests", []):
            key, iv = _hex(test.get("key"), "key"), _hex(test.get("iv"), "iv")
            _expect_bits(group, "keyLen", key); _expect_bits(group, "ivLen", iv)
            if algorithm == "ACVP-AES-GCM" and group.get("ivGen") != "external":
                raise AcvpError("only externally generated GCM IVs are registered")
            if algorithm == "ACVP-AES-CBC":
                field = "ct" if direction == "decrypt" else "pt"
                data = _hex(test.get(field), field)
                if test_type == "AFT": _expect_bits(group, "payloadLen", data)
                if test_type == "MCT":
                    if len(data) != 16 or len(iv) != 16:
                        raise AcvpError("AES-CBC MCT requires one block and a 128-bit IV")
                    key_now, iv_now, input_now = key, iv, data
                    iterations = []
                    for _ in range(100):
                        start_key, start_iv, start_input = key_now, iv_now, input_now
                        payload = (bytes((direction == "decrypt", len(key_now))) + key_now + iv_now +
                                   struct.pack("!H", 16) + input_now)
                        raw = backend(OP_AES_CBC_MCT, payload)
                        if len(raw) != 32:
                            raise AcvpError("calculator returned a malformed CBC MCT result")
                        input_now, output = raw[:16], raw[16:]
                        record = {"key": start_key.hex().upper(), "iv": start_iv.hex().upper(),
                                  field: start_input.hex().upper(),
                                  "pt" if direction == "decrypt" else "ct": output.hex().upper()}
                        iterations.append(record)
                        material = (input_now[-8:] + output) if len(key_now) == 24 else ((input_now + output) if len(key_now) == 32 else output)
                        key_now = bytes(a ^ b for a, b in zip(key_now, material))
                        iv_now = output
                    tests.append({"tcId": test["tcId"], "resultsArray": iterations})
                    continue
                payload = bytes((direction == "decrypt", len(key))) + key + iv + struct.pack("!H", len(data)) + data
                response = backend(operation, payload)
                if len(response) < 2 or struct.unpack("!H", response[:2])[0] != len(response) - 2:
                    raise AcvpError("calculator returned a malformed CBC response")
                tests.append({"tcId": test["tcId"], "pt" if direction == "decrypt" else "ct": response[2:].hex().upper()})
                continue
            aad = _hex(test.get("aad", ""), "aad")
            field = ("ct" if "ct" in test else "cipherText") if direction == "decrypt" else ("pt" if "pt" in test else "plainText")
            data = _hex(test.get(field), field)
            tag = _hex(test.get("tag", ""), "tag")
            tag_len = group.get("tagLen")
            if not isinstance(tag_len, int) or tag_len % 8:
                raise AcvpError(f"tgId {group.get('tgId')}: invalid tagLen")
            _expect_bits(group, "aadLen", aad)
            if algorithm == "ACVP-AES-CCM" and direction == "decrypt":
                tag_bytes = tag_len // 8
                if len(data) < tag_bytes: raise AcvpError("CCM ciphertext is shorter than its tag")
                data, tag = data[:-tag_bytes], data[-tag_bytes:]
            _expect_bits(group, "payloadLen", data)
            if direction == "decrypt" and len(tag) != tag_len // 8:
                raise AcvpError("authentication tag length does not match tagLen")
            accepted, output, out_tag = _aes_call(operation, direction, key, iv, aad,
                                                   data, tag, tag_len // 8, backend)
            response = {"tcId": test["tcId"]}
            if direction == "decrypt":
                response.update({"pt": output.hex().upper()} if accepted else {"testPassed": False})
            else:
                response["ct"] = (output + out_tag if algorithm == "ACVP-AES-CCM" else output).hex().upper()
                if algorithm != "ACVP-AES-CCM": response["tag"] = out_tag.hex().upper()
                if algorithm == "ACVP-AES-GCM" and group.get("ivGen") == "internal":
                    response["iv"] = iv.hex().upper()
            tests.append(response)
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _pbkdf_vector_set(vector: dict, backend: Backend) -> dict:
    groups = []
    for group in vector.get("testGroups", []):
        if group.get("testType", "AFT") != "AFT" or group.get("hmacAlg") != "SHA2-256":
            raise AcvpError("only PBKDF AFT with HMAC-SHA2-256 is supported")
        tests = []
        for test in group.get("tests", []):
            password = test.get("password")
            if not isinstance(password, str): raise AcvpError("password must be a string")
            password_bytes, salt = password.encode(), _hex(test.get("salt"), "salt")
            rounds, key_bits = test.get("iterationCount"), test.get("keyLen")
            if not isinstance(rounds, int) or not isinstance(key_bits, int) or key_bits % 8:
                raise AcvpError("invalid PBKDF iterationCount or keyLen")
            payload = (struct.pack("!H", len(password_bytes)) + password_bytes +
                       struct.pack("!H", len(salt)) + salt + struct.pack("!II", rounds, key_bits // 8))
            response = backend(OP_PBKDF2_SHA2_256, payload)
            if len(response) < 4 or struct.unpack("!I", response[:4])[0] != len(response) - 4:
                raise AcvpError("calculator returned a malformed PBKDF response")
            tests.append({"tcId": test["tcId"], "derivedKey": response[4:].hex().upper()})
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _fixed_info(pattern: str, test: dict, length_bits: int) -> bytes:
    pieces = []
    for name in pattern.split("||"):
        if name == "uPartyInfo": source = test.get("fixedInfoPartyU", {})
        elif name == "vPartyInfo": source = test.get("fixedInfoPartyV", {})
        elif name == "l": pieces.append(length_bits.to_bytes(4, "big")); continue
        elif name in ("label", "context", "algorithmId"):
            pieces.append(_hex(test.get("kdfParameter", {}).get(name, ""), name)); continue
        elif name.startswith("literal[") and name.endswith("]"):
            pieces.append(bytes.fromhex(name[8:-1])); continue
        else: raise AcvpError(f"unsupported fixedInfo token {name!r}")
        pieces.extend(_hex(source.get(field, ""), field) for field in ("partyId", "ephemeralData"))
    return b"".join(pieces)


def _hkdf_vector_set(vector: dict, backend: Backend) -> dict:
    groups = []
    for group in vector.get("testGroups", []):
        config = group.get("kdfConfiguration", {})
        if config.get("hmacAlg") != "SHA2-256" or config.get("fixedInfoEncoding") != "concatenation":
            raise AcvpError("only concatenated KDA/HKDF with SHA2-256 is supported")
        tests = []
        for test in group.get("tests", []):
            params = test.get("kdfParameter", {})
            z, salt, length_bits = _hex(params.get("z"), "z"), _hex(params.get("salt", ""), "salt"), params.get("l", config.get("l"))
            if not isinstance(length_bits, int) or length_bits % 8: raise AcvpError("invalid HKDF output length")
            info = _fixed_info(config.get("fixedInfoPattern", ""), test, length_bits)
            payload = (struct.pack("!H", len(z)) + z + struct.pack("!H", len(salt)) + salt +
                       struct.pack("!H", len(info)) + info + struct.pack("!H", length_bits // 8))
            response = backend(OP_HKDF_SHA2_256, payload)
            if len(response) < 2 or struct.unpack("!H", response[:2])[0] != len(response) - 2:
                raise AcvpError("calculator returned a malformed HKDF response")
            dkm = response[2:]
            item = {"tcId": test["tcId"]}
            if group.get("testType") == "VAL": item["testPassed"] = hmac.compare_digest(dkm, _hex(test.get("dkm"), "dkm"))
            else: item["dkm"] = dkm.hex().upper()
            tests.append(item)
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _rsa_vector_set(vector: dict, backend: Backend) -> dict:
    if vector.get("mode") != "sigVer": raise AcvpError("only RSA sigVer is supported")
    groups = []
    for group in vector.get("testGroups", []):
        sig_type = group.get("sigType")
        if group.get("hashAlg") != "SHA2-256" or sig_type not in ("pss", "pkcs1v1.5"):
            raise AcvpError("only RSA PSS/PKCS1v1.5 verification with SHA2-256 is supported")
        test_type = group.get("testType", "AFT")
        conformance = group.get("conformance")
        if test_type not in ("AFT", "GDT"):
            raise AcvpError(f"unsupported RSA sigVer test type {test_type!r}")
        if conformance not in (None, "", "none"):
            raise AcvpError(f"unsupported RSA sigVer conformance {conformance!r}")
        if sig_type == "pss" and (group.get("saltLen") != 32 or
                                  group.get("maskFunction", "mgf1").lower() != "mgf1"):
            raise AcvpError("RSA-PSS requires a 32-byte salt and MGF1")
        n = _hex(group.get("n"), "n")
        # This registration advertises pubExpMode=fixed and
        # fixedPubExp=010001.  Some servers omit e from such prompt groups.
        e = _hex(group.get("e", "010001"), "e")
        if e != b"\x01\x00\x01": raise AcvpError("the RSA implementation supports public exponent 65537 only")
        tests = []
        for test in group.get("tests", []):
            message, signature = _hex(test.get("message"), "message"), _hex(test.get("signature"), "signature")
            payload = (struct.pack("!H", len(n)) + n + bytes((len(e),)) + e +
                       struct.pack("!H", len(message)) + message + struct.pack("!H", len(signature)) + signature)
            verdict = backend(OP_RSA_PSS_SHA2_256_VERIFY if sig_type == "pss" else OP_RSA_PKCS1_SHA2_256_VERIFY, payload)
            if len(verdict) != 1: raise AcvpError("calculator returned a malformed RSA verdict")
            tests.append({"tcId": test["tcId"], "testPassed": bool(verdict[0])})
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _xecdh_vector_set(vector: dict, backend: Backend) -> dict:
    if vector.get("mode") != "SSC": raise AcvpError("only XECDH SSC is supported")
    groups = []
    for group in vector.get("testGroups", []):
        if group.get("curve") != "Curve25519" or group.get("testType") != "AFT":
            raise AcvpError("only Curve25519 SSC AFT is supported")
        tests = []
        for test in group.get("tests", []):
            response = backend(OP_X25519_SSC, _hex(test.get("publicServer"), "publicServer"))
            if len(response) != 64: raise AcvpError("calculator returned a malformed XECDH result")
            tests.append({"tcId": test["tcId"], "publicIut": response[:32].hex().upper(), "z": response[32:].hex().upper()})
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def _ecdsa_vector_set(vector: dict, backend: Backend) -> dict:
    mode = vector.get("mode")
    if mode not in ("sigGen", "sigVer"): raise AcvpError("only ECDSA signature modes are supported")
    groups = []
    for group in vector.get("testGroups", []):
        curve = group.get("curve")
        hash_alg = group.get("hashAlg")
        if curve == "P-256" and hash_alg == "SHA2-256":
            coord_len = 32
            op_begin = OP_P256_SIGGEN_BEGIN
            op_active = OP_P256_SIGGEN_ACTIVE
            op_ver = OP_P256_SIGVER
            op_hash = OP_SHA2_256
        elif curve == "P-384" and hash_alg == "SHA2-384":
            coord_len = 48
            op_begin = OP_P384_SIGGEN_BEGIN
            op_active = OP_P384_SIGGEN_ACTIVE
            op_ver = OP_P384_SIGVER
            op_hash = OP_SHA2_384
        else:
            raise AcvpError(f"unsupported ECDSA curve/hash combination {curve!r}/{hash_alg!r}")
        if group.get("testType", "AFT") != "AFT" or group.get("conformance") is not None:
            raise AcvpError("only ordinary ECDSA AFT groups are supported")
        pub_len = 1 + 2 * coord_len
        group_response = {"tgId": group["tgId"]}
        if mode == "sigGen":
            public_key = backend(op_begin, b"")
            if len(public_key) != pub_len or public_key[0] != 4:
                raise AcvpError(f"calculator returned a malformed {curve} public key")
            group_response.update({"qx": public_key[1:1 + coord_len].hex().upper(),
                                   "qy": public_key[1 + coord_len:].hex().upper()})
        tests = []
        for test in group.get("tests", []):
            message = _hex(test.get("message"), "message")
            digest = backend(op_hash, message)
            if mode == "sigGen":
                signature = backend(op_active, digest)
                if len(signature) != 2 * coord_len:
                    raise AcvpError(f"calculator returned a malformed {curve} ECDSA signature")
                tests.append({"tcId": test["tcId"], "r": signature[:coord_len].hex().upper(),
                              "s": signature[coord_len:].hex().upper()})
            else:
                qx, qy = _hex(test.get("qx"), "qx"), _hex(test.get("qy"), "qy")
                r, s = _hex(test.get("r"), "r"), _hex(test.get("s"), "s")
                if any(len(x) != coord_len for x in (qx, qy, r, s)):
                    raise AcvpError(f"{curve} coordinates and signature components must be {coord_len} bytes")
                verdict = backend(op_ver, b"\x04" + qx + qy + digest + r + s)
                if len(verdict) != 1: raise AcvpError(f"calculator returned a malformed {curve} ECDSA verdict")
                tests.append({"tcId": test["tcId"], "testPassed": bool(verdict[0])})
        group_response["tests"] = tests
        groups.append(group_response)
    return {"vsId": vector["vsId"], "testGroups": groups}


def _ecc_cdh_vector_set(vector: dict, backend: Backend) -> dict:
    if vector.get("mode") != "CDH-Component": raise AcvpError("only KAS-ECC CDH-Component is supported")
    groups = []
    for group in vector.get("testGroups", []):
        curve = group.get("curve")
        if group.get("testType") != "AFT":
            raise AcvpError("only KAS-ECC CDH-Component AFT is supported")
        if curve == "P-256":
            coord_len = 32
            op_cdh = OP_P256_CDH
        elif curve == "P-384":
            coord_len = 48
            op_cdh = OP_P384_CDH
        else:
            raise AcvpError(f"unsupported KAS-ECC curve {curve!r}")
        pub_len = 1 + 2 * coord_len
        tests = []
        for test in group.get("tests", []):
            x, y = _hex(test.get("publicServerX"), "publicServerX"), _hex(test.get("publicServerY"), "publicServerY")
            if len(x) != coord_len or len(y) != coord_len:
                raise AcvpError(f"{curve} server coordinates must be {coord_len} bytes")
            response = backend(op_cdh, b"\x04" + x + y)
            if len(response) != pub_len + coord_len or response[0] != 4:
                raise AcvpError(f"calculator returned a malformed {curve} CDH result")
            tests.append({"tcId": test["tcId"],
                          "publicIutX": response[1:1 + coord_len].hex().upper(),
                          "publicIutY": response[1 + coord_len:pub_len].hex().upper(),
                          "z": response[pub_len:].hex().upper()})
        groups.append({"tgId": group["tgId"], "tests": tests})
    return {"vsId": vector["vsId"], "testGroups": groups}


def process_document(document: object, backend: Backend) -> object:
    """Process ACVP vector-set JSON through ``backend``."""
    header, vectors = _vector_objects(document)
    responses = []
    for vector in vectors:
        algorithm = vector.get("algorithm")
        revision = vector.get("revision")
        if algorithm == "SHA2-256" and revision == "1.0":
            responses.append(_sha_vector_set(vector, backend))
        elif algorithm == "SHA2-384" and revision == "1.0":
            responses.append(_sha384_vector_set(vector, backend))
        elif algorithm == "SHA2-512" and revision == "1.0":
            responses.append(_sha512_vector_set(vector, backend))
        elif algorithm in SHA3_PARAMS and revision == "2.0":
            responses.append(_sha3_vector_set(vector, backend))
        elif algorithm in SHAKE_PARAMS and revision in ("1.0", "FIPS202"):
            responses.append(_shake_vector_set(vector, backend))
        # FIPS203-tr1 / FIPS204-tr1 add keyFormat (registered "expanded" only);
        # the test fields are otherwise unchanged.
        elif algorithm == "ML-KEM" and revision in ("FIPS203", "FIPS203-tr1"):
            responses.append(_mlkem_vector_set(vector, backend))
        elif algorithm == "ML-DSA" and revision in ("FIPS204", "FIPS204-tr1"):
            responses.append(_mldsa_vector_set(vector, backend))
        elif algorithm == "TLS-v1.3" and revision == "RFC8446":
            responses.append(_tls13_kdf_vector_set(vector, backend))
        elif algorithm == "HMAC-SHA2-256" and revision in ("1.0", "2.0"):
            responses.append(_hmac_vector_set(vector, backend))
        elif algorithm == "HMAC-SHA2-384" and revision in ("1.0", "2.0"):
            responses.append(_hmac_sha384_vector_set(vector, backend))
        elif algorithm == "HMAC-SHA2-512" and revision in ("1.0", "2.0"):
            responses.append(_hmac_sha512_vector_set(vector, backend))
        elif algorithm in HMAC_SHA3_PARAMS and revision in ("1.0", "2.0"):
            responses.append(_hmac_sha3_vector_set(vector, backend))
        elif algorithm in ("ACVP-AES-CBC", "ACVP-AES-GCM", "ACVP-AES-CCM") and revision == "1.0":
            responses.append(_aes_vector_set(vector, backend))
        elif algorithm == "PBKDF" and revision == "1.0":
            responses.append(_pbkdf_vector_set(vector, backend))
        elif algorithm == "KDA" and vector.get("mode") == "HKDF" and revision == "Sp800-56Cr1":
            responses.append(_hkdf_vector_set(vector, backend))
        elif algorithm == "RSA" and revision in ("FIPS186-4", "FIPS186-5"):
            responses.append(_rsa_vector_set(vector, backend))
        elif algorithm == "XECDH" and revision == "RFC7748":
            responses.append(_xecdh_vector_set(vector, backend))
        elif algorithm in ("ECDSA", "DetECDSA") and revision in ("FIPS186-4", "FIPS186-5"):
            responses.append(_ecdsa_vector_set(vector, backend))
        elif algorithm == "KAS-ECC" and revision == "1.0":
            responses.append(_ecc_cdh_vector_set(vector, backend))
        else:
            raise AcvpError(f"unsupported ACVP capability {algorithm!r} revision {revision!r}")
    return [header, *responses] if header else (responses[0] if len(responses) == 1 else responses)


@dataclass
class SocketBackend:
    connection: socket.socket
    request_id: int = 0

    def _recv_exact(self, length: int) -> bytes:
        data = bytearray()
        while len(data) < length:
            chunk = self.connection.recv(length - len(data))
            if not chunk:
                raise AcvpError("calculator closed the ACVP connection")
            data.extend(chunk)
        return bytes(data)

    def __call__(self, operation: int, payload: bytes) -> bytes:
        if len(payload) > MAX_PAYLOAD:
            raise AcvpError(f"operation payload exceeds {MAX_PAYLOAD} bytes")
        self.request_id = (self.request_id + 1) & 0xFFFF
        if not self.request_id:
            self.request_id = 1
        self.connection.sendall(HEADER.pack(MAGIC_REQUEST, operation, 0,
                                             self.request_id, len(payload)) + payload)
        magic, status, reserved, request_id, length = HEADER.unpack(self._recv_exact(HEADER.size))
        if magic != MAGIC_RESPONSE or reserved or request_id != self.request_id:
            raise AcvpError("malformed or out-of-sequence calculator response")
        if length > MAX_PAYLOAD:
            raise AcvpError("calculator response exceeds the protocol limit")
        body = self._recv_exact(length)
        if status:
            raise AcvpError(f"calculator rejected operation {operation} with status {status}")
        return body

    def stop(self) -> None:
        self(OP_STOP, b"")


def _load_mldsa_ref():
    """mldsa_ref.py next to this file (works under python -I too)."""
    import importlib.util
    import sys
    if "mldsa_ref" not in sys.modules:
        spec = importlib.util.spec_from_file_location("mldsa_ref", Path(__file__).resolve().parent / "mldsa_ref.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules["mldsa_ref"] = module
        spec.loader.exec_module(module)
    return sys.modules["mldsa_ref"]


def _load_mlkem_ref():
    """mlkem_ref.py next to this file (works under python -I too)."""
    import importlib.util
    import sys
    if "mlkem_ref" not in sys.modules:
        spec = importlib.util.spec_from_file_location("mlkem_ref", Path(__file__).resolve().parent / "mlkem_ref.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules["mlkem_ref"] = module
        spec.loader.exec_module(module)
    return sys.modules["mlkem_ref"]


def _tls13_kdf_reference(payload: bytes) -> bytes:
    """RFC 8446 7.1 key schedule with hashlib/hmac (independent of lwIP)."""
    hash_id, flags = payload[0], payload[1]
    fields, pos = [], 2
    for _ in range(6):
        (n,) = struct.unpack("!H", payload[pos:pos + 2])
        fields.append(payload[pos + 2:pos + 2 + n])
        pos += 2 + n
    h = hashlib.sha256 if hash_id == 0 else hashlib.sha384
    size = h().digest_size
    psk = fields[0] if flags & 1 else bytes(size)
    dhe = fields[1] if flags & 2 else bytes(size)
    ch, sh, sf, cf = fields[2:]

    def extract(salt: bytes, ikm: bytes) -> bytes:
        return hmac.new(salt or bytes(size), ikm, h).digest()

    def derive(secret: bytes, label: bytes, messages: bytes) -> bytes:
        full = b"tls13 " + label
        context = h(messages).digest()
        info = struct.pack("!H", size) + bytes([len(full)]) + full + bytes([len(context)]) + context
        return hmac.new(secret, info + b"\x01", h).digest()[:size]

    early = extract(b"", psk)
    handshake = extract(derive(early, b"derived", b""), dhe)
    master = extract(derive(handshake, b"derived", b""), bytes(size))
    return b"".join((
        derive(early, b"c e traffic", ch), derive(early, b"e exp master", ch),
        derive(handshake, b"c hs traffic", ch + sh), derive(handshake, b"s hs traffic", ch + sh),
        derive(master, b"c ap traffic", ch + sh + sf), derive(master, b"s ap traffic", ch + sh + sf),
        derive(master, b"exp master", ch + sh + sf), derive(master, b"res master", ch + sh + sf + cf)))


def reference_backend(operation: int, payload: bytes) -> bytes:
    """Host implementation used only by parser/protocol self-tests."""
    if operation == OP_MLDSA44_KEYGEN:
        if len(payload) != 32:
            raise AcvpError("bad ML-DSA seed")
        pk, sk = _load_mldsa_ref().keygen(payload)
        return pk + sk
    if operation == OP_MLDSA44_SIGVER:
        if not payload:
            raise AcvpError("short ML-DSA sigVer payload")
        off = 1 + payload[0]
        ctx = payload[1:off]
        (pk_len,) = struct.unpack("!H", payload[off:off + 2]); off += 2
        pk = payload[off:off + pk_len]; off += pk_len
        (sig_len,) = struct.unpack("!H", payload[off:off + 2]); off += 2
        sig = payload[off:off + sig_len]; off += sig_len
        return bytes([_load_mldsa_ref().verify(pk, payload[off:], sig, ctx)])
    if operation == OP_MLDSA44_SIGGEN:
        if not payload:
            raise AcvpError("short ML-DSA sigGen payload")
        off = 1 + payload[0]
        ctx = payload[1:off]
        (sk_len,) = struct.unpack("!H", payload[off:off + 2]); off += 2
        sk = payload[off:off + sk_len]; off += sk_len
        return _load_mldsa_ref().sign(sk, payload[off:], ctx, bytes(32))
    if operation in (OP_MLKEM_DECAPS, OP_MLKEM_EK_CHECK, OP_MLKEM_DK_CHECK):
        mlkem_ref = _load_mlkem_ref()
        if not payload or payload[0] > 1:
            raise AcvpError("bad ML-KEM parameter set")
        name = ("ML-KEM-512", "ML-KEM-768")[payload[0]]
        ek_len, dk_len, ct_len = mlkem_ref.sizes(name)
        body = payload[1:]
        if operation == OP_MLKEM_DECAPS:
            if len(body) != dk_len + ct_len:
                raise AcvpError("bad ML-KEM decapsulation payload")
            return mlkem_ref.decaps(name, body[:dk_len], body[dk_len:])
        if operation == OP_MLKEM_EK_CHECK:
            return bytes([mlkem_ref.check_ek(name, body)])
        return bytes([mlkem_ref.check_dk(name, body)])
    if operation == OP_TLS13_KDF:
        return _tls13_kdf_reference(payload)
    if operation == OP_SHA2_256:
        return sha256(payload).digest()
    if operation == OP_SHA2_384:
        return hashlib.sha384(payload).digest()
    if operation in (OP_SHA3_256, OP_SHA3_512):
        return (hashlib.sha3_256 if operation == OP_SHA3_256 else hashlib.sha3_512)(payload).digest()
    if operation in (OP_SHA3_256_MCT, OP_SHA3_512_MCT):
        fn = hashlib.sha3_256 if operation == OP_SHA3_256_MCT else hashlib.sha3_512
        for _ in range(1000):
            payload = fn(payload).digest()
        return payload
    if operation in (OP_SHA3_256_MCT_ALT, OP_SHA3_512_MCT_ALT):
        fn = hashlib.sha3_256 if operation == OP_SHA3_256_MCT_ALT else hashlib.sha3_512
        seed_len = len(payload)
        msg = payload
        for _ in range(1000):
            md = fn(msg).digest()
            msg = md[:seed_len] + bytes(max(0, seed_len - len(md)))
        return md
    if operation in (OP_SHAKE128, OP_SHAKE256):
        if len(payload) < 2:
            raise AcvpError("short SHAKE payload")
        (out_len,) = struct.unpack("!H", payload[:2])
        fn = hashlib.shake_128 if operation == OP_SHAKE128 else hashlib.shake_256
        return fn(payload[2:]).digest(out_len)
    if operation == OP_SHA2_384_MCT:
        a = b = c = payload
        for _ in range(1000):
            a, b, c = b, c, hashlib.sha384(a + b + c).digest()
        return c
    if operation == OP_HMAC_SHA2_384:
        if len(payload) < 4:
            raise AcvpError("short HMAC-SHA384 payload")
        key_len, mac_len = struct.unpack("!HH", payload[:4])
        key = payload[4:4 + key_len]
        return hmac.digest(key, payload[4 + key_len:], "sha384")[:mac_len]
    if operation == OP_SHA2_512:
        return hashlib.sha512(payload).digest()
    if operation == OP_SHA2_512_MCT:
        a = b = c = payload
        for _ in range(1000):
            a, b, c = b, c, hashlib.sha512(a + b + c).digest()
        return c
    if operation in (OP_HMAC_SHA3_256, OP_HMAC_SHA3_512):
        if len(payload) < 4:
            raise AcvpError("short HMAC-SHA3 payload")
        key_len, mac_len = struct.unpack("!HH", payload[:4])
        key = payload[4:4 + key_len]
        name = "sha3_256" if operation == OP_HMAC_SHA3_256 else "sha3_512"
        return hmac.digest(key, payload[4 + key_len:], name)[:mac_len]
    if operation == OP_HMAC_SHA2_512:
        if len(payload) < 4:
            raise AcvpError("short HMAC-SHA512 payload")
        key_len, mac_len = struct.unpack("!HH", payload[:4])
        key = payload[4:4 + key_len]
        return hmac.digest(key, payload[4 + key_len:], "sha512")[:mac_len]
    if operation == OP_HMAC_SHA2_256:
        if len(payload) < 4:
            raise AcvpError("short HMAC payload")
        key_len, mac_len = struct.unpack("!HH", payload[:4])
        key = payload[4:4 + key_len]
        return hmac.digest(key, payload[4 + key_len:], "sha256")[:mac_len]
    if operation == OP_SHA2_256_MCT:
        a = b = c = payload
        for _ in range(1000):
            a, b, c = b, c, sha256(a + b + c).digest()
        return c
    if operation == OP_PBKDF2_SHA2_256:
        pw_len = struct.unpack("!H", payload[:2])[0]; off = 2
        password = payload[off:off + pw_len]; off += pw_len
        salt_len = struct.unpack("!H", payload[off:off + 2])[0]; off += 2
        salt = payload[off:off + salt_len]; off += salt_len
        rounds, length = struct.unpack("!II", payload[off:off + 8])
        value = hashlib.pbkdf2_hmac("sha256", password, salt, rounds, length)
        return struct.pack("!I", len(value)) + value
    if operation == OP_HKDF_SHA2_256:
        z_len = struct.unpack("!H", payload[:2])[0]; off = 2
        z = payload[off:off + z_len]; off += z_len
        salt_len = struct.unpack("!H", payload[off:off + 2])[0]; off += 2
        salt = payload[off:off + salt_len]; off += salt_len
        info_len = struct.unpack("!H", payload[off:off + 2])[0]; off += 2
        info = payload[off:off + info_len]; off += info_len
        length = struct.unpack("!H", payload[off:off + 2])[0]
        prk = hmac.digest(salt, z, "sha256")
        output = b""; previous = b""
        for counter in range(1, (length + 31) // 32 + 1):
            previous = hmac.digest(prk, previous + info + bytes((counter,)), "sha256")
            output += previous
        output = output[:length]
        return struct.pack("!H", length) + output
    if operation == OP_P256_SIGVER:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec, utils
        except ImportError as exc:
            raise AcvpError("reference P-256 tests require python3-cryptography") from exc
        if len(payload) != 161 or payload[0] != 4: raise AcvpError("malformed reference P-256 payload")
        public = ec.EllipticCurvePublicNumbers(int.from_bytes(payload[1:33], "big"),
                                               int.from_bytes(payload[33:65], "big"),
                                               ec.SECP256R1()).public_key()
        signature = utils.encode_dss_signature(int.from_bytes(payload[97:129], "big"),
                                               int.from_bytes(payload[129:], "big"))
        try:
            public.verify(signature, payload[65:97], ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            return b"\1"
        except InvalidSignature:
            return b"\0"
    if operation == OP_P384_SIGVER:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec, utils
        except ImportError as exc:
            raise AcvpError("reference P-384 tests require python3-cryptography") from exc
        if len(payload) != 241 or payload[0] != 4: raise AcvpError("malformed reference P-384 payload")
        public = ec.EllipticCurvePublicNumbers(int.from_bytes(payload[1:49], "big"),
                                               int.from_bytes(payload[49:97], "big"),
                                               ec.SECP384R1()).public_key()
        signature = utils.encode_dss_signature(int.from_bytes(payload[145:193], "big"),
                                               int.from_bytes(payload[193:], "big"))
        try:
            public.verify(signature, payload[97:145], ec.ECDSA(utils.Prehashed(hashes.SHA384())))
            return b"\1"
        except InvalidSignature:
            return b"\0"
    if operation in (OP_RSA_PSS_SHA2_256_VERIFY, OP_RSA_PKCS1_SHA2_256_VERIFY):
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
        except ImportError as exc:
            raise AcvpError("reference RSA tests require python3-cryptography") from exc
        n_len = struct.unpack("!H", payload[:2])[0]; off = 2
        n = int.from_bytes(payload[off:off + n_len], "big"); off += n_len
        e_len = payload[off]; off += 1; e = int.from_bytes(payload[off:off + e_len], "big"); off += e_len
        msg_len = struct.unpack("!H", payload[off:off + 2])[0]; off += 2
        message = payload[off:off + msg_len]; off += msg_len
        sig_len = struct.unpack("!H", payload[off:off + 2])[0]; off += 2
        signature = payload[off:off + sig_len]
        scheme = (padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
                  if operation == OP_RSA_PSS_SHA2_256_VERIFY else padding.PKCS1v15())
        try:
            rsa.RSAPublicNumbers(e, n).public_key().verify(signature, message, scheme, hashes.SHA256())
            return b"\1"
        except InvalidSignature:
            return b"\0"
    if operation == OP_AES_CBC_MCT:
        decrypt, key_len = payload[0], payload[1]
        key = payload[2:2 + key_len]; iv = payload[2 + key_len:18 + key_len]
        current = payload[20 + key_len:36 + key_len]
        previous = b""; chain = iv
        for j in range(1000):
            framed = reference_backend(OP_AES_CBC, bytes((decrypt, key_len)) + key + chain + b"\x00\x10" + current)
            output = framed[2:]
            next_input = iv if j == 0 else previous
            chain = current if decrypt else output
            previous, current = output, next_input
        return current + previous
    if operation in (OP_AES_CBC, OP_AES_GCM, OP_AES_CCM):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM
        except ImportError as exc:
            raise AcvpError("reference AES tests require python3-cryptography") from exc
        decrypt, key_len = payload[0], payload[1]; off = 2
        key = payload[off:off + key_len]; off += key_len
        if operation == OP_AES_CBC:
            iv = payload[off:off + 16]; off += 16
            length = struct.unpack("!H", payload[off:off + 2])[0]; off += 2
            transform = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor() if decrypt else Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
            output = transform.update(payload[off:off + length]) + transform.finalize()
            return struct.pack("!H", len(output)) + output
        iv_len = payload[off]; off += 1; iv = payload[off:off + iv_len]; off += iv_len
        aad_len = struct.unpack("!H", payload[off:off + 2])[0]; off += 2
        aad = payload[off:off + aad_len]; off += aad_len
        data_len = struct.unpack("!H", payload[off:off + 2])[0]; off += 2
        data = payload[off:off + data_len]; off += data_len
        tag_len = payload[off]; off += 1; tag = payload[off:off + tag_len]
        aead = AESGCM(key) if operation == OP_AES_GCM else AESCCM(key, tag_length=tag_len)
        if decrypt:
            try: output = aead.decrypt(iv, data + tag, aad); accepted = 1
            except Exception: output = b""; accepted = 0
            return bytes((accepted,)) + struct.pack("!H", len(output)) + output + b"\0"
        combined = aead.encrypt(iv, data, aad)
        return b"\1" + struct.pack("!H", len(data)) + combined[:-tag_len] + bytes((tag_len,)) + combined[-tag_len:]
    if operation == OP_STOP:
        return b""
    raise AcvpError(f"unsupported reference operation {operation}")


def process_file(source: Path, destination: Path, backend: Backend) -> object:
    response = process_document(json.loads(source.read_text()), backend)
    destination.write_text(json.dumps(response, indent=2) + "\n")
    return response
