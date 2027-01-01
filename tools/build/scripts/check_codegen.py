#!/usr/bin/env python3
"""Fail the build if ez80-clang moved a load past something that may change it.

The Z80 "Pre-RA Optimization" pass keeps its list of foldable loads for the
whole function instead of resetting it at every basic block, so a load can be
folded into an instruction in a later block although a store on the way changes
the memory. CEdev v15.0 and v16.0 both do this; v16.0 folds more instructions.
There is no flag to turn the pass off and no warning.

This repeats the last compile step of the finished build with the code printed
before and after that pass, and reports every load folded across blocks with a
store or a call on the way.
"""
import argparse
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

BEFORE, AFTER = "z80-machine-early-opt", "detect-dead-lanes"
DEF = re.compile(r"(?:early-clobber )?%(\d+):[^=]* = .*:: \(.*\bload\b")
# "&_name" is a compiler arithmetic helper (_lcmpu, _idivs, ...): no memory access.
WRITES = re.compile(r":: \(.*\bstore\b|\bCALL(?!\w* &_)|\bINLINEASM\b|\bvolatile\b")


def compile_command(makefile: str, bitcode: str, asm: str) -> list[str]:
    out = subprocess.run(["make", "-f", makefile, "-n", "-W", bitcode, asm],
                         check=True, capture_output=True, text=True).stdout
    lines = [l for l in out.splitlines() if "clang" in l and bitcode in l]
    if len(lines) != 1:
        sys.exit(f"check_codegen: cannot find the compile command for {asm}")
    return shlex.split(lines[0])


def blocks(dump: str) -> tuple[dict[int, list[str]], dict[int, list[int]]]:
    code: dict[int, list[str]] = {}
    succ: dict[int, list[int]] = {}
    bb = None
    for line in dump.splitlines():
        if m := re.match(r"bb\.(\d+)", line):
            bb = int(m[1])
            code[bb], succ[bb] = [], []
        elif bb is not None and (s := line.strip()):
            if s.startswith("successors:"):
                succ[bb] = [int(x) for x in re.findall(r"%bb\.(\d+)", s.split(";")[0])]
            elif not s.startswith((";", "liveins:")):
                code[bb].append(s)
    return code, succ


def reach(start: int, edges: dict[int, list[int]], avoid: int) -> set[int]:
    seen: set[int] = set()
    todo = [start]
    while todo:
        for nxt in edges.get(todo.pop(), []):
            if nxt != avoid and nxt not in seen:
                seen.add(nxt)
                todo.append(nxt)
    return seen


def bad_folds(before: str, after: str) -> list[str]:
    code, succ = blocks(before)
    kept = {m[1] for body in blocks(after)[0].values() for l in body
            if (m := re.match(r"(?:early-clobber )?%(\d+):", l))}
    pred: dict[int, list[int]] = {}
    for b, nexts in succ.items():
        for n in nexts:
            pred.setdefault(n, []).append(b)
    uses: dict[str, list[tuple[int, int]]] = {}
    for b, body in code.items():
        for i, line in enumerate(body):
            for reg in set(re.findall(r"%(\d+)\b", line)):
                uses.setdefault(reg, []).append((b, i))
    found = []
    for d, body in code.items():
        for i, load in enumerate(body):
            m = DEF.match(load)
            if not m or m[1] in kept or "invariant load" in load:
                continue
            for u, j in uses[m[1]]:
                if u == d:
                    continue
                between = reach(d, succ, d) & reach(u, pred, d)
                path = body[i + 1:] + code[u][:j]
                for b in between - {u}:
                    path += code[b]
                if u in reach(u, succ, d):  # the use repeats without the load
                    path += code[u][j:]
                if any(WRITES.search(l) for l in path):
                    found.append(f"bb.{d}: {load}\n      bb.{u}: {code[u][j]}")
    return found


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--makefile", default="obj/libify/app.mk")
    ap.add_argument("--bitcode", default="obj/lto.bc")
    ap.add_argument("--asm", default="obj/lto.s")
    args = ap.parse_args()

    cmd = compile_command(args.makefile, args.bitcode, args.asm)
    with tempfile.TemporaryDirectory() as tmp:
        cmd[cmd.index("-o") + 1] = f"{tmp}/lto.s"
        for name in (BEFORE, AFTER):
            cmd += ["-mllvm", f"-print-after={name}"]
        run = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        if run.returncode:
            sys.exit(f"check_codegen: compiler failed\n{run.stderr[-2000:]}")
        if Path(tmp, "lto.s").read_bytes() != Path(args.asm).read_bytes():
            sys.exit(f"check_codegen: {args.asm} is not what this compiler produces; rebuild first")

    dumps: dict[str, dict[str, str]] = {}
    for part in re.split(r"(?m)^(?=# \*\*\* IR Dump After )", run.stderr):
        name = re.search(r"^# Machine code for function ([^:]+):", part, re.M)
        which = next((p for p in (BEFORE, AFTER) if f"({p})" in part.split("\n", 1)[0]), None)
        if name and which:
            dumps.setdefault(name[1], {})[which] = part
    pairs = {f: d for f, d in dumps.items() if len(d) == 2}
    if not pairs or len(pairs) != len(dumps):
        sys.exit(f"check_codegen: unexpected compiler output ({len(pairs)} of {len(dumps)} functions)")

    bad = {f: r for f, d in pairs.items() if (r := bad_folds(d[BEFORE], d[AFTER]))}
    for f, reports in bad.items():
        for r in reports:
            print(f"  {f}\n      {r}", file=sys.stderr)
    if bad:
        print("check_codegen: ez80-clang moved the loads above past code that may change them.\n"
              "Make the variable that holds the loaded value volatile; rewriting the expression\n"
              "usually compiles to the same code.", file=sys.stderr)
        return 1
    print(f"check_codegen: {len(pairs)} functions, no load moved past a store or call")
    return 0


if __name__ == "__main__":
    sys.exit(main())
