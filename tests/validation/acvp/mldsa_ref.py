"""Pure-Python ML-DSA-44 (FIPS 204) reference for the ACVP harness.

Independent of the calculator code (written from the standard):
ML-DSA.KeyGen_internal from a seed (Algorithm 6), ML-DSA.Verify for pure
ML-DSA with a context string (Algorithms 3 and 8), and a deterministic
ML-DSA.Sign_internal (Algorithm 7) used only to build sigVer vectors.
Validated against the NIST ACVP vectors in selftest.py. Slow; test use only.
"""

from __future__ import annotations

import hashlib

Q = 8380417
N = 256
D = 13
K, L = 4, 4
ETA = 2
TAU = 39
LAMBDA = 128
GAMMA1 = 1 << 17
GAMMA2 = (Q - 1) // 88
BETA = TAU * ETA
OMEGA = 80
PK_LEN = 32 + 32 * K * 10
SK_LEN = 32 + 32 + 64 + 32 * ((K + L) * 3 + D * K)
SIG_LEN = LAMBDA // 4 + L * 32 * 18 + OMEGA + K


def _bitrev8(i: int) -> int:
    return int(f"{i:08b}"[::-1], 2)


ZETAS = [pow(1753, _bitrev8(i), Q) for i in range(256)]


def _shake256(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


class _Xof:
    """Byte stream from SHAKE128/256 (hashlib cannot squeeze incrementally)."""

    def __init__(self, fn, seed: bytes) -> None:
        self.fn, self.seed, self.buf, self.pos = fn, seed, b"", 0

    def read(self, n: int) -> bytes:
        while self.pos + n > len(self.buf):
            self.buf = self.fn(self.seed).digest(max(2 * len(self.buf), 1024))
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out


# ---- NTT (Algorithms 41, 42) -------------------------------------------------

def _ntt(w: list[int]) -> list[int]:
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def _intt(w: list[int]) -> list[int]:
    w = list(w)
    m, length = 256, 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            z = Q - ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
            start += 2 * length
        length *= 2
    f = 8347681  # 256^-1 mod q
    return [x * f % Q for x in w]


def _pmul(a: list[int], b: list[int]) -> list[int]:
    return [x * y % Q for x, y in zip(a, b)]


def _padd(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _psub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


# ---- Sampling (Algorithms 29-34) ---------------------------------------------

def _rej_ntt_poly(seed: bytes) -> list[int]:
    xof, a = _Xof(hashlib.shake_128, seed), []
    while len(a) < N:
        b = xof.read(3)
        z = b[0] | (b[1] << 8) | ((b[2] & 0x7F) << 16)
        if z < Q:
            a.append(z)
    return a


def _rej_bounded_poly(seed: bytes) -> list[int]:
    xof, a = _Xof(hashlib.shake_256, seed), []
    while len(a) < N:
        z = xof.read(1)[0]
        for half in (z & 15, z >> 4):
            if half < 15 and len(a) < N:
                a.append((ETA - half % 5) % Q)
    return a


def _expand_a(rho: bytes) -> list[list[list[int]]]:
    return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(L)] for r in range(K)]


def _expand_s(rho1: bytes) -> tuple[list[list[int]], list[list[int]]]:
    s1 = [_rej_bounded_poly(rho1 + r.to_bytes(2, "little")) for r in range(L)]
    s2 = [_rej_bounded_poly(rho1 + (r + L).to_bytes(2, "little")) for r in range(K)]
    return s1, s2


def _expand_mask(rho2: bytes, kappa: int) -> list[list[int]]:
    y = []
    for r in range(L):
        v = _shake256(rho2 + (kappa + r).to_bytes(2, "little"), 32 * 18)
        y.append([(GAMMA1 - c) % Q for c in _bit_unpack_raw(v, 18)])
    return y


def _sample_in_ball(rho: bytes) -> list[int]:
    xof = _Xof(hashlib.shake_256, rho)
    signs = int.from_bytes(xof.read(8), "little")
    c = [0] * N
    for i in range(N - TAU, N):
        while True:
            j = xof.read(1)[0]
            if j <= i:
                break
        c[i] = c[j]
        c[j] = 1 if (signs >> (i + TAU - N)) & 1 == 0 else Q - 1
    return c


# ---- Rounding (Algorithms 35-40) ---------------------------------------------

def _mod_pm(r: int, alpha: int) -> int:
    r %= alpha
    return r - alpha if r > alpha // 2 else r


def _power2round(r: int) -> tuple[int, int]:
    r %= Q
    r0 = _mod_pm(r, 1 << D)
    return (r - r0) >> D, r0


def _decompose(r: int) -> tuple[int, int]:
    r %= Q
    r0 = _mod_pm(r, 2 * GAMMA2)
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def _make_hint(z: int, r: int) -> int:
    return int(_decompose(r)[0] != _decompose(r + z)[0])


def _use_hint(h: int, r: int) -> int:
    m = (Q - 1) // (2 * GAMMA2)
    r1, r0 = _decompose(r)
    if h and r0 > 0:
        return (r1 + 1) % m
    if h:
        return (r1 - 1) % m
    return r1


def _centered(x: int) -> int:
    x %= Q
    return x - Q if x > Q // 2 else x


# ---- Encoding (Algorithms 16-28) ---------------------------------------------

def _bit_pack_raw(values: list[int], bits: int) -> bytes:
    acc = 0
    for i, v in enumerate(values):
        acc |= v << (i * bits)
    return acc.to_bytes(len(values) * bits // 8, "little")


def _bit_unpack_raw(data: bytes, bits: int) -> list[int]:
    acc, mask = int.from_bytes(data, "little"), (1 << bits) - 1
    return [(acc >> (i * bits)) & mask for i in range(len(data) * 8 // bits)]


def _pk_encode(rho: bytes, t1: list[list[int]]) -> bytes:
    return rho + b"".join(_bit_pack_raw(p, 10) for p in t1)


def _pk_decode(pk: bytes) -> tuple[bytes, list[list[int]]]:
    return pk[:32], [_bit_unpack_raw(pk[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(K)]


def _sk_encode(rho: bytes, key: bytes, tr: bytes, s1, s2, t0) -> bytes:
    out = rho + key + tr
    out += b"".join(_bit_pack_raw([(ETA - _centered(c)) for c in p], 3) for p in s1 + s2)
    out += b"".join(_bit_pack_raw([((1 << (D - 1)) - _centered(c)) for c in p], D) for p in t0)
    return out


def _sk_decode(sk: bytes):
    rho, key, tr = sk[:32], sk[32:64], sk[64:128]
    off = 128
    polys = []
    for _ in range(L + K):
        polys.append([(ETA - v) % Q for v in _bit_unpack_raw(sk[off:off + 96], 3)])
        off += 96
    t0 = []
    for _ in range(K):
        t0.append([((1 << (D - 1)) - v) % Q for v in _bit_unpack_raw(sk[off:off + 416], D)])
        off += 416
    return rho, key, tr, polys[:L], polys[L:], t0


def _hint_bit_pack(h: list[list[int]]) -> bytes:
    y, index = [0] * (OMEGA + K), 0
    for i in range(K):
        for j in range(N):
            if h[i][j]:
                y[index] = j
                index += 1
        y[OMEGA + i] = index
    return bytes(y)


def _hint_bit_unpack(y: bytes):
    h, index = [[0] * N for _ in range(K)], 0
    for i in range(K):
        if y[OMEGA + i] < index or y[OMEGA + i] > OMEGA:
            return None
        first = index
        while index < y[OMEGA + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[i] for i in range(index, OMEGA)):
        return None
    return h


def _sig_encode(ctilde: bytes, z: list[list[int]], h: list[list[int]]) -> bytes:
    zb = b"".join(_bit_pack_raw([GAMMA1 - _centered(c) for c in p], 18) for p in z)
    return ctilde + zb + _hint_bit_pack(h)


def _sig_decode(sig: bytes):
    ctilde = sig[:LAMBDA // 4]
    off = LAMBDA // 4
    z = []
    for _ in range(L):
        z.append([(GAMMA1 - v) % Q for v in _bit_unpack_raw(sig[off:off + 576], 18)])
        off += 576
    return ctilde, z, _hint_bit_unpack(sig[off:])


def _w1_encode(w1: list[list[int]]) -> bytes:
    return b"".join(_bit_pack_raw(p, 6) for p in w1)


def _mat_vec_ntt(a_hat, v_hat) -> list[list[int]]:
    out = []
    for r in range(K):
        acc = [0] * N
        for s in range(L):
            acc = _padd(acc, _pmul(a_hat[r][s], v_hat[s]))
        out.append(acc)
    return out


# ---- ML-DSA-44 ---------------------------------------------------------------

def keygen(xi: bytes) -> tuple[bytes, bytes]:
    """ML-DSA.KeyGen_internal (Algorithm 6): seed xi (32 bytes) -> (pk, sk)."""
    assert len(xi) == 32
    seed = _shake256(xi + bytes([K, L]), 128)
    rho, rho1, key = seed[:32], seed[32:96], seed[96:]
    a_hat = _expand_a(rho)
    s1, s2 = _expand_s(rho1)
    t = [_padd(_intt(p), s2[r]) for r, p in enumerate(_mat_vec_ntt(a_hat, [_ntt(p) for p in s1]))]
    t1 = [[_power2round(c)[0] for c in p] for p in t]
    t0 = [[_power2round(c)[1] % Q for c in p] for p in t]
    pk = _pk_encode(rho, t1)
    tr = _shake256(pk, 64)
    return pk, _sk_encode(rho, key, tr, s1, s2, t0)


def _message_prime(msg: bytes, ctx: bytes) -> bytes:
    return bytes([0, len(ctx)]) + ctx + msg


def verify(pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    """ML-DSA.Verify (Algorithm 3) for pure ML-DSA-44."""
    if len(ctx) > 255 or len(pk) != PK_LEN or len(sig) != SIG_LEN:
        return False
    rho, t1 = _pk_decode(pk)
    ctilde, z, h = _sig_decode(sig)
    if h is None:
        return False
    if max(abs(_centered(c)) for p in z for c in p) >= GAMMA1 - BETA:
        return False
    a_hat = _expand_a(rho)
    tr = _shake256(pk, 64)
    mu = _shake256(tr + _message_prime(msg, ctx), 64)
    c_hat = _ntt(_sample_in_ball(ctilde))
    az = _mat_vec_ntt(a_hat, [_ntt(p) for p in z])
    w_approx = [_intt(_psub(az[r], _pmul(c_hat, _ntt([(x << D) % Q for x in t1[r]]))))
                for r in range(K)]
    w1 = [[_use_hint(h[r][j], w_approx[r][j]) for j in range(N)] for r in range(K)]
    return _shake256(mu + _w1_encode(w1), LAMBDA // 4) == ctilde


def sign(sk: bytes, msg: bytes, ctx: bytes = b"", rnd: bytes = bytes(32)) -> bytes:
    """ML-DSA.Sign_internal (Algorithm 7); rnd = 0^32 is the deterministic variant.

    Used only to build sigVer vectors on the host."""
    assert len(sk) == SK_LEN and len(ctx) <= 255
    rho, key, tr, s1, s2, t0 = _sk_decode(sk)
    s1_hat, s2_hat, t0_hat = ([_ntt(p) for p in v] for v in (s1, s2, t0))
    a_hat = _expand_a(rho)
    mu = _shake256(tr + _message_prime(msg, ctx), 64)
    rho2 = _shake256(key + rnd + mu, 64)
    kappa = 0
    while True:
        y = _expand_mask(rho2, kappa)
        kappa += L
        w = [_intt(p) for p in _mat_vec_ntt(a_hat, [_ntt(p) for p in y])]
        w1 = [[_decompose(c)[0] for c in p] for p in w]
        ctilde = _shake256(mu + _w1_encode(w1), LAMBDA // 4)
        c_hat = _ntt(_sample_in_ball(ctilde))
        z = [_padd(y[r], _intt(_pmul(c_hat, s1_hat[r]))) for r in range(L)]
        cs2 = [_intt(_pmul(c_hat, s2_hat[r])) for r in range(K)]
        w_cs2 = [_psub(w[r], cs2[r]) for r in range(K)]
        r0 = [[_decompose(c)[1] for c in p] for p in w_cs2]
        if (max(abs(_centered(c)) for p in z for c in p) >= GAMMA1 - BETA or
                max(abs(c) for p in r0 for c in p) >= GAMMA2 - BETA):
            continue
        ct0 = [_intt(_pmul(c_hat, t0_hat[r])) for r in range(K)]
        if max(abs(_centered(c)) for p in ct0 for c in p) >= GAMMA2:
            continue
        h = [[_make_hint((Q - ct0[r][j]) % Q, (w_cs2[r][j] + ct0[r][j]) % Q)
              for j in range(N)] for r in range(K)]
        if sum(map(sum, h)) > OMEGA:
            continue
        return _sig_encode(ctilde, z, h)
