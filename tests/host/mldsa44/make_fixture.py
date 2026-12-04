#!/usr/bin/env python3
"""Regenerate acvp_mldsa44.json.gz from NIST ACVP-Server ML-DSA vector sets.

Inputs are the internalProjection.json files (prompt + expected results) of
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/
  ML-DSA-sigVer-FIPS204, ML-DSA-keyGen-FIPS204, ML-DSA-sigGen-FIPS204

    python3 -I make_fixture.py SIGVER.json KEYGEN.json SIGGEN.json

Only what run.py executes is kept: every ML-DSA-44 sigVer and keyGen group
that is not pre-hash (HashML-DSA is not implemented), and the first
SIGGEN_PER_GROUP tests of each such sigGen group (sigGen only exercises the
test-only reference signer). Every other group keeps its metadata and test
count, so run.py still reports it, as skipped.
"""
import gzip
import json
import sys
from pathlib import Path

SIGGEN_PER_GROUP = 4

out = {}
for mode, path in zip(("sigVer", "keyGen", "sigGen"), sys.argv[1:4]):
    data = json.loads(Path(path).read_text())
    groups = []
    for g in data["testGroups"]:
        meta = {k: v for k, v in g.items() if k != "tests"}
        meta["testCount"] = len(g["tests"])
        if g["parameterSet"] == "ML-DSA-44" and g.get("preHash") != "preHash":
            meta["tests"] = g["tests"][:SIGGEN_PER_GROUP] if mode == "sigGen" else g["tests"]
        groups.append(meta)
    out[mode] = {"vsId": data["vsId"], "revision": data["revision"], "testGroups": groups}

dest = Path(__file__).resolve().parent / "acvp_mldsa44.json.gz"
with gzip.open(dest, "wt") as f:
    json.dump(out, f, separators=(",", ":"))
print(f"wrote {dest} ({dest.stat().st_size} bytes)")
