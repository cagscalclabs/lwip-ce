#!/usr/bin/env python3
"""Build and run the ML-KEM-512 + ML-KEM-768 host test against the NIST ACVP
fixtures (512 shared with tests/host/mlkem, 768 here)."""
from pathlib import Path
import gzip
import json
import subprocess
import tempfile

here = Path(__file__).resolve().parent
root = here.parents[2]
lines = []
for ps in ("512", "768"):
    fixture = (here.parent / "mlkem" if ps == "512" else here) / f"acvp_mlkem{ps}.json.gz"
    vectors = json.loads(gzip.open(fixture, "rt").read())
    lines += [f"{ps} KG {t['d']} {t['z']} {t['ek']} {t['dk']}" for t in vectors["keyGen"]]
    lines += [f"{ps} EN {t['ek']} {t['m']} {t['c']} {t['k']}" for t in vectors["encapsulation"]]
    lines += [f"{ps} DE {t['dk']} {t['c']} {t['k']}" for t in vectors["decapsulation"]]
    lines += [f"{ps} DK {t['dk']} {int(t['testPassed'])}" for t in vectors["decapsulationKeyCheck"]]
    lines += [f"{ps} EK {t['ek']} {int(t['testPassed'])}" for t in vectors["encapsulationKeyCheck"]]

with tempfile.TemporaryDirectory() as tmp:
    binary = Path(tmp) / "test"
    subprocess.run(["cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    str(here / "test.c"), str(here.parent / "mlkem" / "host_shims.c"), str(here.parent / "mlkem" / "heap_shim.c"),
                    str(root / "src/tls/core/sha3.c"), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], input="\n".join(lines) + "\n", text=True, check=True)
