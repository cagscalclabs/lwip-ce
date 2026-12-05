#!/usr/bin/env python3
"""Generate an ACVP-shaped differential corpus for self-test validation."""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from acvp_client import process_document, reference_backend

HERE = Path(__file__).resolve().parent
SEED = 0x4C57495041435650
GENERATED_ALGORITHMS = {"DetECDSA", "XECDH", "KAS-ECC"}


class Corpus:
    def __init__(self) -> None:
        self.rng = random.Random(SEED)
        self.tc = 0
        self.tg = 0
        self.vs = 0
        self.vectors: list[dict] = []
        self.oracle: dict[str, dict[str, str]] = {"x25519": {}, "p256": {}, "p384": {}}

    def bytes(self, length: int) -> bytes:
        return self.rng.randbytes(length)

    def test(self, **fields) -> dict:
        self.tc += 1
        return {"tcId": self.tc, **fields}

    def group(self, tests: list[dict], **fields) -> dict:
        self.tg += 1
        return {"tgId": self.tg, **fields, "tests": tests}

    def vector(self, algorithm: str, revision: str, groups: list[dict], **fields) -> None:
        self.vs += 1
        self.vectors.append({"vsId": self.vs, "algorithm": algorithm,
                             "revision": revision, **fields, "testGroups": groups})


def build_corpus(num: int = 16) -> tuple[list[dict], list[dict], dict]:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, x25519
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

    c = Corpus()
    half = max(1, num // 2)

    # SHA-256: (num-1) AFT lengths plus one full standard MCT seed.
    sha_fixed = [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 55, 56, 63, 64, 65,
                 127, 128, 255, 256, 511, 512, 1023, 2048, 4096, 8192]
    lengths = sha_fixed[:num - 1] + [c.rng.randrange(0, 8193) for _ in range(max(0, num - 1 - len(sha_fixed)))]
    sha_aft = [c.test(len=n * 8, msg=(c.bytes(n).hex() if n else "00")) for n in lengths]
    sha_groups = [c.group(sha_aft, testType="AFT"),
                  c.group([c.test(len=256, msg=c.bytes(32).hex())],
                          testType="MCT", mctVersion="standard")]
    c.vector("SHA2-256", "1.0", sha_groups)

    # SHA-384: same AFT length spread plus one MCT seed.
    lengths384 = sha_fixed[:num - 1] + [c.rng.randrange(0, 8193) for _ in range(max(0, num - 1 - len(sha_fixed)))]
    sha384_aft = [c.test(len=n * 8, msg=(c.bytes(n).hex() if n else "00")) for n in lengths384]
    sha384_groups = [c.group(sha384_aft, testType="AFT"),
                     c.group([c.test(len=384, msg=c.bytes(48).hex())],
                             testType="MCT", mctVersion="standard")]
    c.vector("SHA2-384", "1.0", sha384_groups)

    # SHA-512: same AFT length spread plus one MCT seed.
    lengths512 = sha_fixed[:num - 1] + [c.rng.randrange(0, 8193) for _ in range(max(0, num - 1 - len(sha_fixed)))]
    sha512_aft = [c.test(len=n * 8, msg=(c.bytes(n).hex() if n else "00")) for n in lengths512]
    sha512_groups = [c.group(sha512_aft, testType="AFT"),
                     c.group([c.test(len=512, msg=c.bytes(64).hex())],
                             testType="MCT", mctVersion="standard")]
    c.vector("SHA2-512", "1.0", sha512_groups)

    # HMAC: key, message, and truncation boundaries.
    hmac_tests = []
    key_lengths = [1, 4, 16, 32, 63, 64, 65, 128, 256]
    msg_lengths = [0, 1, 15, 16, 31, 32, 55, 56, 64, 65, 127, 255, 512]
    mac_lengths = [4, 8, 16, 24, 32]
    for i in range(num):
        kl, ml, tl = key_lengths[i % len(key_lengths)], msg_lengths[(i * 3) % len(msg_lengths)], mac_lengths[i % 5]
        hmac_tests.append(c.test(key=c.bytes(kl).hex(), keyLen=kl * 8,
                                 msg=(c.bytes(ml).hex() if ml else ""), len=ml * 8,
                                 macLen=tl * 8))
    c.vector("HMAC-SHA2-256", "2.0", [c.group(hmac_tests, testType="AFT")])

    # HMAC-SHA-384: same spread, mac truncation up to 48 bytes.
    hmac384_tests = []
    mac384_lengths = [4, 8, 16, 24, 32, 48]
    for i in range(num):
        kl = key_lengths[i % len(key_lengths)]
        ml = msg_lengths[(i * 3) % len(msg_lengths)]
        tl = mac384_lengths[i % len(mac384_lengths)]
        hmac384_tests.append(c.test(key=c.bytes(kl).hex(), keyLen=kl * 8,
                                    msg=(c.bytes(ml).hex() if ml else ""), len=ml * 8,
                                    macLen=tl * 8))
    c.vector("HMAC-SHA2-384", "2.0", [c.group(hmac384_tests, testType="AFT")])

    # HMAC-SHA-512: same spread, mac truncation up to 64 bytes.
    hmac512_tests = []
    mac512_lengths = [4, 8, 16, 24, 32, 48, 64]
    for i in range(num):
        kl = key_lengths[i % len(key_lengths)]
        ml = msg_lengths[(i * 3) % len(msg_lengths)]
        tl = mac512_lengths[i % len(mac512_lengths)]
        hmac512_tests.append(c.test(key=c.bytes(kl).hex(), keyLen=kl * 8,
                                    msg=(c.bytes(ml).hex() if ml else ""), len=ml * 8,
                                    macLen=tl * 8))
    c.vector("HMAC-SHA2-512", "2.0", [c.group(hmac512_tests, testType="AFT")])

    # AES-CBC: (half-1) AFTs in each direction and one MCT seed per direction.
    cbc_groups = []
    for direction in ("encrypt", "decrypt"):
        for i in range(half - 1):
            key = c.bytes((16, 24, 32)[i % 3]); iv = c.bytes(16)
            plain = c.bytes(16 * (1 + i % 8))
            enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
            cipher = enc.update(plain) + enc.finalize()
            field = {"pt": plain.hex()} if direction == "encrypt" else {"ct": cipher.hex()}
            cbc_groups.append(c.group([c.test(key=key.hex(), iv=iv.hex(), **field)],
                                      testType="AFT", direction=direction, keyLen=len(key) * 8,
                                      ivLen=128, payloadLen=len(plain) * 8))
        key, iv, block = c.bytes(16), c.bytes(16), c.bytes(16)
        cbc_groups.append(c.group([c.test(key=key.hex(), iv=iv.hex(),
                                              **({"pt": block.hex()} if direction == "encrypt" else {"ct": block.hex()}))],
                                  testType="MCT", direction=direction, keyLen=128, ivLen=128))
    c.vector("ACVP-AES-CBC", "1.0", cbc_groups)

    def add_aead(algorithm: str) -> None:
        groups = []
        # Exercise the optimized 96-bit GCM path and representative values
        # across the registered 8..1024-bit, byte-aligned IV domain.  Python's
        # AESGCM oracle accepts IVs of at least 8 bytes, so the 1-byte boundary
        # is covered by the calculator AES unit test instead.
        gcm_iv_lengths = (8, 12, 16, 31, 64, 128)
        for i in range(half):
            key = c.bytes((16, 24, 32)[i % 3])
            iv_len = (gcm_iv_lengths[i % len(gcm_iv_lengths)]
                      if algorithm.endswith("GCM") else 7 + i % 7)
            iv, aad = c.bytes(iv_len), c.bytes((i * 7) % 65)
            plain = c.bytes((i * 13) % 129)
            tag_len = 16 if algorithm.endswith("GCM") else (4, 6, 8, 10, 12, 14, 16)[i % 7]
            aead = AESGCM(key) if algorithm.endswith("GCM") else AESCCM(key, tag_length=tag_len)
            combined = aead.encrypt(iv, plain, aad); cipher, tag = combined[:-tag_len], combined[-tag_len:]
            common = dict(testType="AFT", keyLen=len(key) * 8, ivLen=iv_len * 8,
                          payloadLen=len(plain) * 8, aadLen=len(aad) * 8, tagLen=tag_len * 8)
            if algorithm.endswith("GCM"): common["ivGen"] = "external"
            groups.append(c.group([c.test(key=key.hex(), iv=iv.hex(), pt=plain.hex(), aad=aad.hex())],
                                  direction="encrypt", **common))
            if i & 1:
                tag = tag[:-1] + bytes((tag[-1] ^ 1,))
            decrypt_fields = {"ct": (cipher + tag).hex()} if algorithm.endswith("CCM") else {"ct": cipher.hex(), "tag": tag.hex()}
            groups.append(c.group([c.test(key=key.hex(), iv=iv.hex(), aad=aad.hex(), **decrypt_fields)],
                                  direction="decrypt", **common))
        c.vector(algorithm, "1.0", groups)

    add_aead("ACVP-AES-GCM")
    add_aead("ACVP-AES-CCM")

    pbkdf_tests = []
    for i in range(num):
        password = "p" + c.bytes(1 + i % 31).hex()
        salt = c.bytes(1 + (i * 5) % 64)
        pbkdf_tests.append(c.test(password=password, salt=salt.hex(),
                                  iterationCount=(1, 2, 10, 100, 1000)[i % 5],
                                  keyLen=(1, 16, 32, 48, 64)[i % 5] * 8))
    c.vector("PBKDF", "1.0", [c.group(pbkdf_tests, testType="AFT", hmacAlg="SHA2-256")])

    hkdf_tests = []
    for i in range(num):
        z, salt = c.bytes(14 + i % 65), c.bytes(i % 33)
        out_len = (1, 16, 32, 64, 96, 128)[i % 6]
        hkdf_tests.append(c.test(
            kdfParameter={"kdfType": "hkdf", "z": z.hex(), "salt": salt.hex(), "l": out_len * 8},
            fixedInfoPartyU={"partyId": c.bytes(i % 17).hex()},
            fixedInfoPartyV={"partyId": c.bytes((i * 3) % 19).hex()}))
    hkdf_config = {"kdfType": "hkdf", "l": 1024, "saltLen": 256,
                   "saltMethod": "random", "fixedInfoPattern": "uPartyInfo||vPartyInfo||l",
                   "fixedInfoEncoding": "concatenation", "hmacAlg": "SHA2-256"}
    c.vector("KDA", "Sp800-56Cr1", [c.group(hkdf_tests, testType="AFT", kdfConfiguration=hkdf_config)], mode="HKDF")

    # RSA sigVer: 8 valid and 8 invalid cases for each supported encoding.
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = rsa_key.public_key().public_numbers()
    rsa_groups = []
    for sig_type in ("pkcs1v1.5", "pss"):
        tests = []
        scheme = padding.PKCS1v15() if sig_type == "pkcs1v1.5" else padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        for i in range(half):
            message = c.bytes(i * 11 % 257)
            signature = rsa_key.sign(message, scheme, hashes.SHA256())
            if i & 1: signature = signature[:-1] + bytes((signature[-1] ^ 1,))
            tests.append(c.test(message=message.hex(), signature=signature.hex()))
        extra = {"saltLen": 32, "maskFunction": "mgf1"} if sig_type == "pss" else {}
        rsa_groups.append(c.group(tests, testType="AFT", sigType=sig_type,
                                  hashAlg="SHA2-256", modulo=2048, e="010001",
                                  n=numbers.n.to_bytes(256, "big").hex(), **extra))
    c.vector("RSA", "FIPS186-5", rsa_groups, mode="sigVer")

    # ECDSA verification: alternating valid/invalid signatures for P-256 and P-384.
    from cryptography.hazmat.primitives.asymmetric import utils
    ecdsa_key = ec.derive_private_key(1 + int.from_bytes(c.bytes(32), "big") % (2**255), ec.SECP256R1())
    pub = ecdsa_key.public_key().public_numbers(); ecdsa_tests = []
    for i in range(half):
        message = c.bytes(i * 9 % 193)
        r, s = utils.decode_dss_signature(ecdsa_key.sign(message, ec.ECDSA(hashes.SHA256())))
        if i & 1: s ^= 1
        ecdsa_tests.append(c.test(message=message.hex(), qx=f"{pub.x:064x}", qy=f"{pub.y:064x}",
                                  r=f"{r:064x}", s=f"{s:064x}"))
    ecdsa384_key = ec.derive_private_key(1 + int.from_bytes(c.bytes(48), "big") % (2**383), ec.SECP384R1())
    pub384 = ecdsa384_key.public_key().public_numbers(); ecdsa384_tests = []
    for i in range(half):
        message = c.bytes(i * 9 % 193)
        r, s = utils.decode_dss_signature(ecdsa384_key.sign(message, ec.ECDSA(hashes.SHA384())))
        if i & 1: s ^= 1
        ecdsa384_tests.append(c.test(message=message.hex(), qx=f"{pub384.x:096x}", qy=f"{pub384.y:096x}",
                                     r=f"{r:096x}", s=f"{s:096x}"))
    c.vector("ECDSA", "FIPS186-5", [
        c.group(ecdsa_tests, testType="AFT", curve="P-256", hashAlg="SHA2-256"),
        c.group(ecdsa384_tests, testType="AFT", curve="P-384", hashAlg="SHA2-384"),
    ], mode="sigVer")

    # Generated-key algorithms are graded semantically instead of by byte equality.
    messages = [c.bytes((i * 7) % 129) for i in range(half)]
    siggen_tests = [c.test(message=messages[i % half].hex()) for i in range(half)]
    siggen384_tests = [c.test(message=messages[i % half].hex()) for i in range(half)]
    c.vector("DetECDSA", "FIPS186-5", [
        c.group(siggen_tests, testType="AFT", curve="P-256", hashAlg="SHA2-256"),
        c.group(siggen384_tests, testType="AFT", curve="P-384", hashAlg="SHA2-384"),
    ], mode="sigGen")

    x_tests = []
    for _ in range(num):
        private_bytes = c.bytes(32)
        private = x25519.X25519PrivateKey.from_private_bytes(private_bytes)
        public = private.public_key().public_bytes(serialization.Encoding.Raw,
                                                    serialization.PublicFormat.Raw)
        test = c.test(publicServer=public.hex()); c.oracle["x25519"][str(test["tcId"])] = private_bytes.hex(); x_tests.append(test)
    c.vector("XECDH", "RFC7748", [c.group(x_tests, testType="AFT", curve="Curve25519")], mode="SSC")

    p_tests = []
    for _ in range(half):
        scalar = 1 + int.from_bytes(c.bytes(32), "big") % (2**255)
        private = ec.derive_private_key(scalar, ec.SECP256R1()); public = private.public_key().public_numbers()
        test = c.test(publicServerX=f"{public.x:064x}", publicServerY=f"{public.y:064x}")
        c.oracle["p256"][str(test["tcId"])] = f"{scalar:064x}"; p_tests.append(test)
    p384_tests = []
    for _ in range(half):
        scalar = 1 + int.from_bytes(c.bytes(48), "big") % (2**383)
        private = ec.derive_private_key(scalar, ec.SECP384R1()); public = private.public_key().public_numbers()
        test = c.test(publicServerX=f"{public.x:096x}", publicServerY=f"{public.y:096x}")
        c.oracle["p384"][str(test["tcId"])] = f"{scalar:096x}"; p384_tests.append(test)
    c.vector("KAS-ECC", "1.0", [
        c.group(p_tests, testType="AFT", curve="P-256"),
        c.group(p384_tests, testType="AFT", curve="P-384"),
    ], mode="CDH-Component")

    # SHA3-256/512: AFT only; lengths straddle both rates (72, 136 bytes) so
    # every pad10*1 case is hit, including the shared 0x86 pad byte at r-1.
    # Standard MCT is supported by the adapter but omitted from this fast
    # corpus: one seed is 100,000 permutations (~36 min on the calculator).
    sha3_fixed = [0, 1, 71, 72, 73, 135, 136, 137, 143, 144, 167, 168, 169, 271, 272, 1024]
    for alg in ("SHA3-256", "SHA3-512"):
        lens = sha3_fixed[:num] + [c.rng.randrange(0, 1025) for _ in range(max(0, num - len(sha3_fixed)))]
        tests = [c.test(len=n * 8, msg=(c.bytes(n).hex() if n else "00")) for n in lens]
        c.vector(alg, "2.0", [c.group(tests, testType="AFT")])

    # SHAKE-128/256 revision FIPS202 (what libacvp registers; no MCT): half
    # AFT at the default output length, half VOT across rate boundaries. Every
    # test carries outLen, as in FIPS202. Outputs fit one response frame.
    shake_aft_lens = [0, 1, 135, 136, 167, 168, 169, 337]
    shake_vot_bits = [8, 16, 1088, 1344, 1352, 2696, 8192, 16384]
    for alg in ("SHAKE-128", "SHAKE-256"):
        default_bits = 128 if alg == "SHAKE-128" else 256
        aft = [c.test(len=n * 8, msg=(c.bytes(n).hex() if n else "00"), outLen=default_bits)
               for n in (shake_aft_lens * num)[:half]]
        vot = [c.test(len=128, msg=c.bytes(16).hex(), outLen=bits)
               for bits in (shake_vot_bits * num)[:num - half]]
        c.vector(alg, "FIPS202", [c.group(aft, testType="AFT"), c.group(vot, testType="VOT")])

    # ML-KEM (FIPS 203) encapDecap: per parameter set, decapsulation of valid
    # and tampered ciphertexts (implicit rejection) with expanded dks, and
    # both key checks with valid and corrupted keys. Keys and ciphertexts come
    # from the independent Python reference (mlkem_ref.py) with corpus seeds.
    import mlkem_ref
    per_set = max(4, num // 2)
    groups = []
    for name in ("ML-KEM-512", "ML-KEM-768"):
        ek_len, dk_len, _ = mlkem_ref.sizes(name)
        n_dec = per_set - 2 * (per_set // 4)
        n_chk = per_set // 4
        keys = [mlkem_ref.keygen(name, c.bytes(32), c.bytes(32)) for _ in range(max(n_dec, n_chk))]
        dec = []
        for i in range(n_dec):
            ek, dk = keys[i]
            ct, _ = mlkem_ref.encaps(name, ek, c.bytes(32))
            if i % 2:
                ct = bytearray(ct); ct[c.rng.randrange(len(ct))] ^= 1 << c.rng.randrange(8); ct = bytes(ct)
            dec.append(c.test(dk=dk.hex().upper(), c=ct.hex().upper()))
        groups.append(c.group(dec, testType="VAL", parameterSet=name, function="decapsulation",
                              keyFormat="expanded"))
        ekc = []
        for i in range(n_chk):
            ek = bytearray(keys[i][0])
            if i % 2:          # coefficient 4095 >= q: fails the modulus check
                ek[0] = 0xFF; ek[1] |= 0x0F
            ekc.append(c.test(ek=bytes(ek).hex().upper()))
        groups.append(c.group(ekc, testType="VAL", parameterSet=name, function="encapsulationKeyCheck"))
        dkc = []
        for i in range(n_chk):
            dk = bytearray(keys[i][1])
            if i % 2:          # corrupt H(ek): fails the hash check
                dk[dk_len - 64] ^= 0x01
            dkc.append(c.test(dk=bytes(dk).hex().upper()))
        groups.append(c.group(dkc, testType="VAL", parameterSet=name, function="decapsulationKeyCheck"))
    c.vector("ML-KEM", "FIPS203", groups, mode="encapDecap")

    # TLS-v1.3 KDF (RFC 8446 7.1): the lwIP key schedule fed hybrid 64-byte
    # (EC)DHE inputs (X25519MLKEM768 / SecP256r1MLKEM768 shared secrets) and
    # classical 32-byte ones, with and without a PSK, for both hashes.
    kdf_groups = []
    plans = [("SHA2-256", "DHE", 64), ("SHA2-384", "DHE", 64),
             ("SHA2-256", "PSK-DHE", 64), ("SHA2-256", "DHE", 32), ("SHA2-384", "PSK", 0)]
    kdf_counts = [num // len(plans) + (i < num % len(plans)) for i in range(len(plans))]
    for (alg, mode, dhe_len), count in zip(plans, kdf_counts):
        size = 32 if alg == "SHA2-256" else 48
        tests = []
        for _ in range(count):
            fields = {}
            if "PSK" in mode:
                fields["psk"] = c.bytes(size).hex().upper()
            if "DHE" in mode:
                fields["dhe"] = c.bytes(dhe_len).hex().upper()
            for name in ("helloClientRandom", "helloServerRandom",
                         "finishedClientRandom", "finishedServerRandom"):
                fields[name] = c.bytes(c.rng.randrange(32, 129)).hex().upper()
            tests.append(c.test(**fields))
        kdf_groups.append(c.group(tests, testType="AFT", hmacAlg=alg, runningMode=mode))
    c.vector("TLS-v1.3", "RFC8446", kdf_groups, mode="KDF")

    # HMAC-SHA3-256/512: key lengths straddle both rates (72 and 136 bytes),
    # so the hash-the-key path (key longer than B) is hit for each. Generated
    # last so the earlier primitives' vectors are unchanged.
    sha3_key_lengths = [1, 16, 32, 71, 72, 73, 135, 136, 137, 256]
    for alg, max_mac in (("HMAC-SHA3-256", 32), ("HMAC-SHA3-512", 64)):
        mac_lengths = [m for m in (4, 8, 16, 24, 32, 48, 64) if m <= max_mac]
        tests = []
        for i in range(num):
            kl = sha3_key_lengths[i % len(sha3_key_lengths)]
            ml = msg_lengths[(i * 3) % len(msg_lengths)]
            tl = mac_lengths[i % len(mac_lengths)]
            tests.append(c.test(key=c.bytes(kl).hex(), keyLen=kl * 8,
                                msg=(c.bytes(ml).hex() if ml else ""), len=ml * 8,
                                macLen=tl * 8))
        c.vector(alg, "2.0", [c.group(tests, testType="AFT")])

    # ML-DSA-44 (FIPS 204): keyGen from corpus seeds, and pure sigVer through
    # the external interface (context strings 0..255 bytes). Signatures come
    # from the independent Python reference (mldsa_ref.py, deterministic
    # signer); half are then broken: a flipped signature byte, a changed
    # message, a different context, or a hint list that is out of order.
    # Messages stay well under the calculator's 8 KiB request frame. Generated
    # last so the earlier primitives' vectors are unchanged.
    import mldsa_ref
    half_dsa = max(2, num // 2)
    kg = [c.test(seed=c.bytes(32).hex().upper()) for _ in range(half_dsa)]
    c.vector("ML-DSA", "FIPS204", [c.group(kg, testType="AFT", parameterSet="ML-DSA-44")],
             mode="keyGen")
    sv = []
    msg_lens = [0, 1, 32, 135, 136, 137, 1000, 4096]
    ctx_lens = [0, 0, 1, 16, 255, 0, 64, 0]
    for i in range(num - half_dsa):
        pk, sk = mldsa_ref.keygen(c.bytes(32))
        msg = c.bytes(msg_lens[i % len(msg_lens)])
        ctx = c.bytes(ctx_lens[i % len(ctx_lens)])
        sig = bytearray(mldsa_ref.sign(sk, msg, ctx))
        kind = i % 8
        if kind == 1:
            sig[c.rng.randrange(len(sig))] ^= 1 << c.rng.randrange(8)
        elif kind == 3:
            msg = msg + b"\x00"
        elif kind == 5:
            ctx = bytes([len(ctx) & 0xFF]) + ctx[:254]
        elif kind == 7:            # hint positions must strictly increase
            h = mldsa_ref.SIG_LEN - mldsa_ref.OMEGA - mldsa_ref.K
            if sig[h + mldsa_ref.OMEGA] >= 2:
                sig[h], sig[h + 1] = sig[h + 1], sig[h]
            else:
                sig[0] ^= 1
        sv.append(c.test(pk=pk.hex().upper(), message=msg.hex().upper(),
                         context=ctx.hex().upper(), signature=bytes(sig).hex().upper()))
    c.vector("ML-DSA", "FIPS204", [c.group(sv, testType="AFT", parameterSet="ML-DSA-44",
                                           signatureInterface="external", preHash="pure")],
             mode="sigVer")

    # ML-DSA-44 deterministic sigGen (rnd = 0^32), external/pure: the expected
    # signatures come from the reference signer through reference_backend.
    # Kept small: every signature costs seconds of emulated calculator time.
    sg = []
    sg_msg_lens = [0, 32, 137, 1000]
    sg_ctx_lens = [0, 255, 16, 0]
    n_siggen = max(2, num // 4)
    for i in range(n_siggen):
        _, sk = mldsa_ref.keygen(c.bytes(32))
        sg.append(c.test(sk=sk.hex().upper(),
                         message=c.bytes(sg_msg_lens[i % len(sg_msg_lens)]).hex().upper(),
                         context=c.bytes(sg_ctx_lens[i % len(sg_ctx_lens)]).hex().upper()))
    c.vector("ML-DSA", "FIPS204", [c.group(sg, testType="AFT", parameterSet="ML-DSA-44",
                                           deterministic=True, signatureInterface="external",
                                           preHash="pure")],
             mode="sigGen")

    prompt = [{"acvVersion": "1.0"}, *c.vectors]
    deterministic = [{"acvVersion": "1.0"}, *[v for v in c.vectors if v["algorithm"] not in GENERATED_ALGORITHMS]]
    expected = process_document(deterministic, reference_backend)
    counts: dict[str, int] = {}
    for v in c.vectors:  # an algorithm may span several vector sets (ML-DSA modes)
        counts[v["algorithm"]] = counts.get(v["algorithm"], 0) + sum(len(g["tests"]) for g in v["testGroups"])
    expected_counts = {
        "SHA2-256": num, "SHA2-384": num, "SHA2-512": num,
        "HMAC-SHA2-256": num, "HMAC-SHA2-384": num, "HMAC-SHA2-512": num,
        "ACVP-AES-CBC": num, "ACVP-AES-GCM": num, "ACVP-AES-CCM": num,
        "PBKDF": num, "KDA": num, "RSA": num,
        "ECDSA": num, "DetECDSA": num, "XECDH": num, "KAS-ECC": num,
        "SHA3-256": num, "SHA3-512": num, "SHAKE-128": num, "SHAKE-256": num,
        "ML-KEM": 2 * max(4, num // 2), "TLS-v1.3": num,
        "HMAC-SHA3-256": num, "HMAC-SHA3-512": num, "ML-DSA": num + n_siggen,
    }
    assert counts == expected_counts, f"vector counts mismatch: {counts} != {expected_counts}"
    c.oracle["counts"] = counts
    return prompt, expected, c.oracle


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=HERE / "corpus")
    parser.add_argument("--samples", type=int, default=16,
                        help="Vectors per primitive (default: 16)")
    args = parser.parse_args(); args.output.mkdir(parents=True, exist_ok=True)
    prompt, expected, oracle = build_corpus(args.samples)
    for name, value in (("prompt.json", prompt), ("expected.json", expected), ("oracle.json", oracle)):
        (args.output / name).write_text(json.dumps(value, indent=2) + "\n")
    print(f"generated {sum(oracle['counts'].values())} ACVP vectors: {oracle['counts']}")


if __name__ == "__main__":
    main()
