#!/usr/bin/env python3
"""Build and run the ML-KEM-512 host test against the NIST ACVP fixture."""
from pathlib import Path
import gzip
import json
import subprocess
import tempfile

here = Path(__file__).resolve().parent
root = here.parents[2]
vectors = json.loads(gzip.open(here / "acvp_mlkem512.json.gz", "rt").read())
lines = []
lines += [f"KG {t['d']} {t['z']} {t['ek']} {t['dk']}" for t in vectors["keyGen"]]
lines += [f"EN {t['ek']} {t['m']} {t['c']} {t['k']}" for t in vectors["encapsulation"]]
lines += [f"DE {t['dk']} {t['c']} {t['k']}" for t in vectors["decapsulation"]]
lines += [f"DK {t['dk']} {int(t['testPassed'])}" for t in vectors["decapsulationKeyCheck"]]
lines += [f"EK {t['ek']} {int(t['testPassed'])}" for t in vectors["encapsulationKeyCheck"]]

with tempfile.TemporaryDirectory() as tmp:
    binary = Path(tmp) / "test"
    subprocess.run(["cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    str(here / "test.c"), str(here / "host_shims.c"), str(here / "heap_shim.c"),
                    str(root / "src/tls/core/sha3.c"), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], input="\n".join(lines) + "\n", text=True, check=True)
