#!/usr/bin/env python3
"""Run convbin, then clear the TI-OS launch-copy fields of an 8ek app header.

Usage (from the generated app.mk): convbin_app.py <real convbin> <convbin args...>

convbin treats every ELF segment whose run address differs from its flash
address as app "init data" and records that span in the 8ek header (data
offset at metadata+0x15, size at +0x18). TI-OS copies that span to 0xD1787C
every time the app is opened, and only 8,197 bytes fit there before the
stack guard at 0xD19881.

For lwIP the span is .data (copied by crt0 itself) plus every fast-RAM code
image linked at 0xE30800 (X25519, AES, SHA, powmod, Keccak, ML-KEM, ML-DSA),
which each routine copies from flash when it runs. Nothing reads the OS copy,
and once the images outgrew 8 KiB (v4.0.0) the copy overran the stack guard
and opening the app reset the calculator. With the size cleared, TI-OS copies
nothing at launch, the same header convbin writes for an app without init
data.
"""
import subprocess
import sys

MARKER = b"eZ8"            # start of the app metadata block in the 8ek
CODE_OFFSET = 0x12         # metadata field: code start (payload-relative)
DATA_OFFSET = 0x15         # metadata field: init-data start
DATA_SIZE = 0x18           # metadata field: init-data size
CODE_OFFSET_COPY = 0x1B    # metadata field: repeats the code start
SEARCH_LIMIT = 0x400


def u24(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 3], "little")


def clear_launch_copy(path: str) -> None:
    data = bytearray(open(path, "rb").read())
    meta = data.find(MARKER, 0, SEARCH_LIMIT)
    if meta < 0:
        sys.exit(f"convbin_app: no app metadata in {path}")
    if u24(data, meta + CODE_OFFSET) != u24(data, meta + CODE_OFFSET_COPY):
        sys.exit(f"convbin_app: unexpected app metadata layout in {path}")
    size = u24(data, meta + DATA_SIZE)
    if size == 0:
        return
    data[meta + DATA_OFFSET:meta + DATA_OFFSET + 3] = bytes(3)
    data[meta + DATA_SIZE:meta + DATA_SIZE + 3] = bytes(3)
    open(path, "wb").write(data)
    print(f"[convbin_app] cleared {size}-byte TI-OS launch copy in {path}")


def main() -> int:
    if len(sys.argv) < 2:
        sys.exit("usage: convbin_app.py <convbin> <args...>")
    convbin, args = sys.argv[1], sys.argv[2:]
    result = subprocess.run([convbin, *args])
    if result.returncode:
        return result.returncode
    formats = [args[i + 1] for i, arg in enumerate(args[:-1]) if arg in ("-k", "--oformat")]
    outputs = [args[i + 1] for i, arg in enumerate(args[:-1]) if arg in ("-o", "--output")]
    if "8ek" in formats:
        for path in outputs:
            clear_launch_copy(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
