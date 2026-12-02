#!/usr/bin/env python3
"""Reference LZSS codec for lwIP-CE's lzss_compress / lzss_decompress.

This is the bit-exact host model of src/parsers/lzss.s.  The calculator
encoder is deterministic, so for any input this script produces the same
bytes the calculator does; tests compare the two directly.

Stream format (no header):
  The stream is a sequence of groups.  Each group is one flag byte followed by
  up to eight tokens.  Flag bits are consumed MSB first: 0 = literal, 1 = match.
    literal: 1 byte, copied verbatim.
    match:   2 bytes b0, b1:
               offset = (((b1 & 0x0F) << 8) | b0) + 1      1..4096
               length = (b1 >> 4) + 3                      3..18
             copy `length` bytes from `offset` bytes back in the output
             (byte by byte, so overlapping copies repeat a pattern).
  The final group may hold fewer than eight tokens; its unused flag bits are
  zero and the stream simply ends.  An empty input encodes to zero bytes.

Encoder (greedy, one hash probe per position):
  h = rotl8(rotl8(p[0]) ^ p[1]) ^ p[2]
  head[256] holds the low 16 bits of the most recent position with hash h,
  initialised to (-4097 & 0xffff) so no entry is a valid candidate at first.
  At each position with >= 3 bytes left: probe head[h], store the current
  position, and if 1 <= distance <= 4096 compare up to min(18, remaining)
  bytes.  A run of >= 3 is emitted as a match and the encoder skips past it
  without inserting the skipped positions; otherwise one literal is emitted.

Usage:
  lzss.py c IN OUT      compress
  lzss.py d IN OUT      decompress
  lzss.py selftest      round-trip a set of generated inputs
"""

import sys

WINDOW = 4096
MIN_MATCH = 3
MAX_MATCH = 18


def _rotl8(x):
    return ((x << 1) | (x >> 7)) & 0xFF


def lzss_hash(b0, b1, b2):
    return _rotl8(_rotl8(b0) ^ b1) ^ b2


def compress(data):
    data = bytes(data)
    n = len(data)
    head = [(-(WINDOW + 1)) & 0xFFFF] * 256
    out = bytearray()
    flag_pos = -1
    flag = 0
    nbits = 8
    p = 0
    while p < n:
        if nbits == 8:
            flag_pos = len(out)
            out.append(0)
            flag = 0
            nbits = 0
        rem = n - p
        length = 0
        dm1 = 0
        if rem >= MIN_MATCH:
            h = lzss_hash(data[p], data[p + 1], data[p + 2])
            stored = head[h]
            head[h] = p & 0xFFFF
            dm1 = (p - stored - 1) & 0xFFFF
            if dm1 < WINDOW:
                cand = p - dm1 - 1
                maxl = min(MAX_MATCH, rem)
                while length < maxl and data[cand + length] == data[p + length]:
                    length += 1
        if length >= MIN_MATCH:
            out.append(dm1 & 0xFF)
            out.append(((length - MIN_MATCH) << 4) | (dm1 >> 8))
            flag |= 0x80 >> nbits
            p += length
        else:
            out.append(data[p])
            p += 1
        nbits += 1
        out[flag_pos] = flag
    return bytes(out)


class LzssError(ValueError):
    pass


def decompress(stream, max_out=None):
    stream = bytes(stream)
    out = bytearray()
    i = 0
    n = len(stream)
    while i < n:
        flag = stream[i]
        i += 1
        if i >= n:
            raise LzssError("flag byte with no tokens")
        for bit in range(8):
            if i >= n:
                break
            if not flag & (0x80 >> bit):
                out.append(stream[i])
                i += 1
            else:
                if i + 1 >= n:
                    raise LzssError("truncated match token")
                b0, b1 = stream[i], stream[i + 1]
                i += 2
                off = (((b1 & 0x0F) << 8) | b0) + 1
                length = (b1 >> 4) + MIN_MATCH
                if off > len(out):
                    raise LzssError("match offset before start of output")
                start = len(out) - off
                for k in range(length):
                    out.append(out[start + k])
            if max_out is not None and len(out) > max_out:
                raise LzssError("output exceeds capacity")
    return bytes(out)


def compress_bound(n):
    """Worst-case compressed size (all literals) for an n-byte input."""
    return n + (n + 7) // 8


def _sample_inputs():
    import random
    rng = random.Random(0x4C5A)
    words = (b"the quick brown fox jumps over lazy dog lwip tcp udp "
             b"packet socket buffer window offset length ").split()
    text = b" ".join(rng.choice(words) for _ in range(3000))
    yield b""
    yield b"a"
    yield b"ab"
    yield b"abc"
    yield b"aaaa"
    yield b"\x00" * 10000
    yield bytes(range(256)) * 40
    yield bytes(rng.getrandbits(8) for _ in range(5000))
    yield text
    yield text[:17]
    yield text[:18]
    yield text[:19]
    yield (b"abcdefgh" * 3000)[:20011]


def selftest():
    for i, data in enumerate(_sample_inputs()):
        c = compress(data)
        d = decompress(c)
        assert d == data, "round-trip failed for sample %d" % i
        assert len(c) <= compress_bound(len(data))
        print("sample %2d: %6d -> %6d" % (i, len(data), len(c)))
    print("ok")


def main(argv):
    if len(argv) == 2 and argv[1] == "selftest":
        selftest()
        return 0
    if len(argv) != 4 or argv[1] not in ("c", "d"):
        sys.stderr.write(__doc__)
        return 2
    with open(argv[2], "rb") as f:
        data = f.read()
    result = compress(data) if argv[1] == "c" else decompress(data)
    with open(argv[3], "wb") as f:
        f.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
