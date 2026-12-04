"""Pure-Python ML-KEM (FIPS 203) reference for the ACVP harness.

Independent of the calculator code (written from the standard): KeyGen /
Encaps with explicit seeds (corpus generation), Decaps with implicit
rejection, and the Section 7.2 / 7.3 key checks (reference backend).
Validated against the NIST ACVP vectors in selftest.py. Slow; test use only.
"""

from __future__ import annotations

import hashlib

Q = 3329
N = 256
PARAMS = {  # name: (k, eta1, eta2, du, dv)
    "ML-KEM-512": (2, 3, 2, 10, 4),
    "ML-KEM-768": (3, 2, 2, 10, 4),
    "ML-KEM-1024": (4, 2, 2, 11, 5),
}


def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


def _G(data: bytes) -> tuple[bytes, bytes]:
    h = hashlib.sha3_512(data).digest()
    return h[:32], h[32:]


def _H(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _J(data: bytes) -> bytes:
    return hashlib.shake_256(data).digest(32)


def _prf(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def _byte_encode(f: list[int], d: int) -> bytes:
    bits = 0
    nbits = 0
    out = bytearray()
    for c in f:
        bits |= (c % (1 << d) if d < 12 else c) << nbits
        nbits += d
        while nbits >= 8:
            out.append(bits & 0xFF)
            bits >>= 8
            nbits -= 8
    return bytes(out)


def _byte_decode(b: bytes, d: int) -> list[int]:
    x = int.from_bytes(b, "little")
    m = Q if d == 12 else 1 << d
    return [((x >> (d * i)) & ((1 << d) - 1)) % m for i in range(N)]


def _compress(x: int, d: int) -> int:
    return ((x << d) + Q // 2) // Q % (1 << d)


def _decompress(y: int, d: int) -> int:
    return (y * Q + (1 << (d - 1))) >> d


def _sample_ntt(seed: bytes) -> list[int]:
    stream = hashlib.shake_128(seed).digest(840 * 3)
    a, pos = [], 0
    while len(a) < N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) * 2)
        b0, b1, b2 = stream[pos:pos + 3]
        pos += 3
        d1 = b0 + 256 * (b1 % 16)
        d2 = (b1 // 16) + 16 * b2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def _sample_cbd(b: bytes, eta: int) -> list[int]:
    bits = int.from_bytes(b, "little")
    f = []
    for i in range(N):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        f.append((x - y) % Q)
    return f


def _ntt(f: list[int]) -> list[int]:
    f = list(f)
    i, length = 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            z = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = z * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def _intt(f: list[int]) -> list[int]:
    f = list(f)
    i, length = 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            z = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = z * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def _mul_ntt(f: list[int], g: list[int]) -> list[int]:
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f: list[int], g: list[int]) -> list[int]:
    return [(a + b) % Q for a, b in zip(f, g)]


def _pke_keygen(d: bytes, k: int, eta1: int) -> tuple[bytes, bytes]:
    rho, sigma = _G(d + bytes([k]))
    a = [[_sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]
    s = [_ntt(_sample_cbd(_prf(eta1, sigma, i), eta1)) for i in range(k)]
    e = [_ntt(_sample_cbd(_prf(eta1, sigma, k + i), eta1)) for i in range(k)]
    t = []
    for i in range(k):
        acc = e[i]
        for j in range(k):
            acc = _add(acc, _mul_ntt(a[i][j], s[j]))
        t.append(acc)
    ek = b"".join(_byte_encode(p, 12) for p in t) + rho
    dk = b"".join(_byte_encode(p, 12) for p in s)
    return ek, dk


def _pke_encrypt(ek: bytes, m: bytes, r: bytes, p: tuple) -> bytes:
    k, eta1, eta2, du, dv = p
    t = [_byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(k)]
    rho = ek[384 * k:]
    a = [[_sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]
    y = [_ntt(_sample_cbd(_prf(eta1, r, i), eta1)) for i in range(k)]
    e1 = [_sample_cbd(_prf(eta2, r, k + i), eta2) for i in range(k)]
    e2 = _sample_cbd(_prf(eta2, r, 2 * k), eta2)
    u = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            acc = _add(acc, _mul_ntt(a[j][i], y[j]))
        u.append(_add(_intt(acc), e1[i]))
    mu = [_decompress(b, 1) for b in _byte_decode(m, 1)]
    acc = [0] * N
    for i in range(k):
        acc = _add(acc, _mul_ntt(t[i], y[i]))
    v = _add(_add(_intt(acc), e2), mu)
    c1 = b"".join(_byte_encode([_compress(x, du) for x in poly], du) for poly in u)
    return c1 + _byte_encode([_compress(x, dv) for x in v], dv)


def _pke_decrypt(dk_pke: bytes, c: bytes, p: tuple) -> bytes:
    k, _, _, du, dv = p
    u = [[_decompress(x, du) for x in _byte_decode(c[32 * du * i:32 * du * (i + 1)], du)]
         for i in range(k)]
    v = [_decompress(x, dv) for x in _byte_decode(c[32 * du * k:], dv)]
    s = [_byte_decode(dk_pke[384 * i:384 * (i + 1)], 12) for i in range(k)]
    acc = [0] * N
    for i in range(k):
        acc = _add(acc, _mul_ntt(s[i], _ntt(u[i])))
    w = [(a - b) % Q for a, b in zip(v, _intt(acc))]
    return _byte_encode([_compress(x, 1) for x in w], 1)


def sizes(name: str) -> tuple[int, int, int]:
    k, _, _, du, dv = PARAMS[name]
    return 384 * k + 32, 768 * k + 96, 32 * (du * k + dv)


def keygen(name: str, d: bytes, z: bytes) -> tuple[bytes, bytes]:
    k, eta1 = PARAMS[name][:2]
    ek, dk_pke = _pke_keygen(d, k, eta1)
    return ek, dk_pke + ek + _H(ek) + z


def encaps(name: str, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    key, r = _G(m + _H(ek))
    return _pke_encrypt(ek, m, r, PARAMS[name]), key


def decaps(name: str, dk: bytes, c: bytes) -> bytes:
    p = PARAMS[name]
    k = p[0]
    dk_pke, ek = dk[:384 * k], dk[384 * k:768 * k + 32]
    h, z = dk[768 * k + 32:768 * k + 64], dk[768 * k + 64:]
    m = _pke_decrypt(dk_pke, c, p)
    key, r = _G(m + h)
    rejected = _J(z + c)
    return key if _pke_encrypt(ek, m, r, p) == c else rejected


def check_ek(name: str, ek: bytes) -> bool:
    k = PARAMS[name][0]
    if len(ek) != sizes(name)[0]:
        return False
    body = ek[:384 * k]
    return b"".join(_byte_encode(_byte_decode(body[384 * i:384 * (i + 1)], 12), 12)
                    for i in range(k)) == body


def check_dk(name: str, dk: bytes) -> bool:
    k = PARAMS[name][0]
    if len(dk) != sizes(name)[1]:
        return False
    return _H(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]
