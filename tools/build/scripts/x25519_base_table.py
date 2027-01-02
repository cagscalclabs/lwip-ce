#!/usr/bin/env python3
"""Writes src/tls/core/primitives/x25519_base_table.s, the multiples of the X25519 base point that x25519_base.s adds up.

The points are on edwards25519, where the base point is (x, 4/5). Each is stored as y + x, y - x and 2dxy.
"""
from pathlib import Path

P = 2**255 - 19
D = -121665 * pow(121666, -1, P) % P
TEETH = 6
SPACING = 43  # bits between teeth
BLOCK = 22  # columns in the first table; the second one is 2^BLOCK times the first
OUTPUT = Path(__file__).parents[3] / "src/tls/core/primitives/x25519_base_table.s"


def add(a, b):
    (x1, y1), (x2, y2) = a, b
    k = D * x1 * x2 * y1 * y2
    return (x1 * y2 + x2 * y1) * pow(1 + k, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - k, -1, P) % P


def double(point, times):
    for _ in range(times):
        point = add(point, point)
    return point


def negate(point):
    return P - point[0], point[1]


def base():
    y = 4 * pow(5, -1, P) % P
    xx = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    assert (x * x - xx) % P == 0
    return (P - x if x & 1 else x), y


def main():
    lines = ["; Made by tools/build/scripts/x25519_base_table.py.", "",
             "    .section .rodata", "    .global _x25519_base_table", "_x25519_base_table:"]
    for block in range(2):
        teeth = [double(base(), SPACING * tooth + BLOCK * block) for tooth in range(TEETH)]
        for index in range(1 << (TEETH - 1)):
            # The top tooth always counts as +1. Bit i of the index says whether tooth i is +1 or -1.
            point = teeth[-1]
            for i, tooth in enumerate(teeth[:-1]):
                point = add(point, tooth if index >> i & 1 else negate(tooth))
            x, y = point
            for value in (y + x, y - x, 2 * D * x * y):
                data = (value % P).to_bytes(32, "little")
                lines.append("    .db " + ", ".join(f"0x{byte:02X}" for byte in data))
    OUTPUT.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
