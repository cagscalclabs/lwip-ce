#!/usr/bin/env python3
"""Build and run the ML-DSA-44 host test (tests/host/mldsa44/test.c).

Feeds it the NIST ACVP ML-DSA vectors in acvp_mldsa44.json.gz (see
make_fixture.py) and, when pyca/cryptography with ML-DSA is importable,
independently generated signatures. Prints, for every ACVP group, how many
vectors were run and how many skipped and why. Skips are allowed only for
other parameter sets and the pre-hash (HashML-DSA) interface; any pure
ML-DSA-44 sigVer case not run is a failure.
"""
from pathlib import Path
import gzip
import json
import os
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
root = here.parents[2]
fixture = json.loads(gzip.open(here / "acvp_mldsa44.json.gz", "rt").read())


def h(s):
    return s if s else "-"


lines = []
plan = []   # (set, tgId, description, planned, skipped, reason)
problems = []

for g in fixture["sigVer"]["testGroups"]:
    tg, n = g["tgId"], g["testCount"]
    desc = f'{g["parameterSet"]} {g["signatureInterface"]} preHash={g["preHash"]} externalMu={g["externalMu"]}'
    pure44 = (g["parameterSet"] == "ML-DSA-44" and g["signatureInterface"] == "external"
              and g["preHash"] == "pure")
    tests = g.get("tests", [])
    if pure44 and len(tests) != n:
        problems.append(f"sigVer tg {tg}: pure ML-DSA-44 group has {len(tests)} of {n} vectors in the fixture")
    if g["parameterSet"] != "ML-DSA-44":
        plan.append(("sigVer", tg, desc, 0, n, "other parameter set"))
    elif g["preHash"] == "preHash":
        plan.append(("sigVer", tg, desc, 0, n, "HashML-DSA (pre-hash) not implemented"))
    elif pure44:
        for t in tests:
            lines.append(f'SV {tg} {t["tcId"]} {int(t["testPassed"])} {t["pk"]} {h(t["message"])} '
                         f'{h(t["context"])} {t["signature"]}')
        plan.append(("sigVer", tg, desc, len(tests), n - len(tests), ""))
    elif g["externalMu"]:
        for t in tests:
            lines.append(f'SVM {tg} {t["tcId"]} {int(t["testPassed"])} {t["pk"]} {t["mu"]} {t["signature"]}')
        plan.append(("sigVer", tg, desc, len(tests), n - len(tests), "internal interface, test-only hook"))
    else:
        for t in tests:
            lines.append(f'SVI {tg} {t["tcId"]} {int(t["testPassed"])} {t["pk"]} {h(t["message"])} {t["signature"]}')
        plan.append(("sigVer", tg, desc, len(tests), n - len(tests), "internal interface, test-only hook"))

for g in fixture["keyGen"]["testGroups"]:
    tg, n = g["tgId"], g["testCount"]
    if g["parameterSet"] != "ML-DSA-44":
        plan.append(("keyGen", tg, g["parameterSet"], 0, n, "other parameter set"))
        continue
    for t in g["tests"]:
        lines.append(f'KG {tg} {t["tcId"]} {t["seed"]} {t["pk"]} {t["sk"]}')
    plan.append(("keyGen", tg, g["parameterSet"], len(g["tests"]), n - len(g["tests"]), ""))

for g in fixture["sigGen"]["testGroups"]:
    tg, n = g["tgId"], g["testCount"]
    mode = "deterministic" if g["deterministic"] else "hedged"
    desc = f'{g["parameterSet"]} {g["signatureInterface"]} preHash={g["preHash"]} externalMu={g["externalMu"]} {mode}'
    if g["parameterSet"] != "ML-DSA-44":
        plan.append(("sigGen", tg, desc, 0, n, "other parameter set"))
        continue
    if g["preHash"] == "preHash":
        plan.append(("sigGen", tg, desc, 0, n, "HashML-DSA (pre-hash) not implemented"))
        continue
    tests = g["tests"]
    for t in tests:
        rnd = t.get("rnd") or "00" * 32
        if g["signatureInterface"] == "external":
            lines.append(f'SG {tg} {t["tcId"]} {t["sk"]} {h(t["message"])} {h(t["context"])} {rnd} {t["signature"]}')
        elif g["externalMu"]:
            lines.append(f'SGM {tg} {t["tcId"]} {t["sk"]} {t["mu"]} {rnd} {t["signature"]}')
        else:
            lines.append(f'SGI {tg} {t["tcId"]} {t["sk"]} {h(t["message"])} {rnd} {t["signature"]}')
    plan.append(("sigGen", tg, desc, len(tests), n - len(tests),
                 "fixture keeps the first vectors of each sigGen group" if len(tests) < n else ""))

# Independent implementation: pyca/cryptography (OpenSSL / aws-lc) ML-DSA-44.
pyca_n = 0
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from cryptography.hazmat.primitives import serialization
    pyca_n = 40
    for i in range(pyca_n):
        seed = os.urandom(32)
        key = mldsa.MLDSA44PrivateKey.from_seed_bytes(seed)
        pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        msg = os.urandom([0, 1, 135, 136, 137, 1000, 4096][i % 7])
        ctx = os.urandom([0, 0, 1, 255][i % 4])
        sig = key.sign(msg, ctx if ctx else None)
        lines.append(f"XV 0 {i} {seed.hex()} {pub.hex()} {h(msg.hex())} {h(ctx.hex())} {sig.hex()}")
except (ImportError, AttributeError) as exc:
    print(f"pyca/cryptography ML-DSA cross-check: skipped ({exc.__class__.__name__}: {exc})")

with tempfile.TemporaryDirectory() as tmp:
    binary = Path(tmp) / "test"
    subprocess.run(["cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    str(here / "test.c"), str(root / "tests/host/mlkem/host_shims.c"), str(root / "tests/host/mlkem/heap_shim.c"),
                    str(root / "src/tls/core/sha3.c"), "-o", str(binary)], check=True)
    proc = subprocess.run([str(binary)], input="\n".join(lines) + "\n", text=True,
                          stdout=subprocess.PIPE)

results = {}
for out in proc.stdout.splitlines():
    if out.startswith("RESULT "):
        _, s, tg, passed, run = out.split()
        results[(s, int(tg))] = (int(passed), int(run))
    else:
        print(out)

print("\nNIST ACVP ML-DSA (FIPS204) vectors, per group:")
print(f'{"set":7} {"tg":>3}  {"run":>4} {"pass":>4} {"skip":>4}  group / skip reason')
for s, tg, desc, planned, skipped, reason in plan:
    passed, run = results.get((s, tg), (0, 0))
    if run != planned:
        problems.append(f"{s} tg {tg}: planned {planned}, ran {run}")
    if passed != run:
        problems.append(f"{s} tg {tg}: {run - passed} of {run} failed")
    note = f"  [{reason}]" if reason else ""
    print(f"{s:7} {tg:>3}  {run:>4} {passed:>4} {skipped:>4}  {desc}{note}")
if pyca_n:
    passed, run = results.get(("pyca", 0), (0, 0))
    print(f"pyca/cryptography ML-DSA-44 signatures verified: {passed}/{run}")
    if passed != pyca_n or run != pyca_n:
        problems.append("pyca cross-check failed")

for p in problems:
    print("FAIL:", p)
if proc.returncode or problems:
    sys.exit(1)
print("ML-DSA-44 host test: PASS")
