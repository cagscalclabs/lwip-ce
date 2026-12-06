#!/usr/bin/env python3
"""
Host-side timing gate: reads ctstats/*_ctstats.json from a checkout of the
statistics branch (default <repo>/statistics, or LWIP_STATISTICS_DIR) and
grades every primitive without running on an emulator.

Rows are parsed, graded and printed one at a time with the summarizer's parser
(tests/profiling/tls_timing/tools/summarize_timing_stats.py), so a capture may
carry any subset of XTIMING's rows, old or new, in any order. A row the
summarizer does not know is graded like any other row.

Rows captured with side-channel comparisons (permutation difference of means
and permutation KS per class pair, Holm-adjusted per capture):
  - "reproducible": the same class pair rejected at Holm alpha 0.05, same
    direction, in two or more captures                         -> fails;
  - "investigate": rejected in one capture only                -> warns;
  - "no difference detected"                                   -> passes.
Rows only ever captured without comparisons keep the legacy c=6 grade (fail
at 75% over, warn above 50% or on a failed c=4 check).

Exit codes:
  0  No graded primitive failed and every positive control was detected.
  1  A graded primitive failed (reproducible difference, or legacy c=6
     failure), or a positive control (a deliberately leaky row) was NOT
     detected in every profile that measured it.
  2  No usable *_ctstats.json profile, or a file or row could not be parsed
     (the rest are still checked and printed).
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SUMMARIZER_PATH = ROOT / "tests/profiling/tls_timing/tools/summarize_timing_stats.py"
_SPEC = importlib.util.spec_from_file_location("summarize_timing_stats", SUMMARIZER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
STATS = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(STATS)

CLASSES = STATS.CLASSES
BAR_WIDTH = 40

STATUS = {
    "no-difference": "✅ no difference detected",
    "investigate": "⚠️  INVESTIGATE (one capture)",
    "reproducible": "❌ FAIL (reproducible difference)",
    "pass": "✅ pass",
    "warn": "⚠️  WARN",
    "fail": "❌ FAIL",
    "control-detected": "✅ control detected",
    "control-missed": "❌ FAIL (control NOT detected: harness insensitive)",
    "informational": "ℹ️  informational (not gated)",
}


def bar(value: float, maximum: float = 100.0, width: int = BAR_WIDTH) -> str:
    filled = max(0, min(int(round(value / maximum * width)), width))
    return "█" * filled + "░" * (width - filled)


def warn_reason(primitive: dict) -> str:
    if primitive["worst_standard_over_percent"] > STATS.WARN_THRESHOLD:
        return " (c6 >50%)"
    return " (c4 fail)"


def main(stats_dir: Path = Path(os.environ.get("LWIP_STATISTICS_DIR") or ROOT / "statistics") / "ctstats") -> int:
    profiles, problems = STATS.load_profiles(stats_dir)
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
    if not profiles:
        print(f"ERROR: no usable *_ctstats.json profiles in {stats_dir}", file=sys.stderr)
        return 2

    print(f"Loaded {len(profiles)} profile(s) from {stats_dir}\n")
    names = STATS.measured(profiles)
    summaries = [STATS.summarize_primitive(name, profiles) for name in names]

    partial = [s["primitive"] for s in summaries if s["profiles"] != len(profiles)]
    if partial:
        print(f"NOTE: {len(partial)} primitive(s) appear in only some profiles "
              f"(older or partial captures): {', '.join(partial)}\n")
    unknown = [s["primitive"] for s in summaries if not s["known"]]
    if unknown:
        print(f"NOTE: graded by default, not in the summarizer's row table: {', '.join(unknown)}\n")

    compared = [s for s in summaries if s["comparison_profiles"]]
    legacy = [s for s in summaries if not s["comparison_profiles"]]
    if compared:
        print("=" * 96)
        print(f"{'Primitive':<16} {'A vs B':<15} {'Med A':>10} {'Med B':>10} {'Δmed':>8} "
              f"{'p':>8} {'Holm p':>8} {'KS p':>8} {'flagged':>8}")
        print("=" * 96)
        for s in compared:
            for index, c in enumerate(s["comparisons"]):
                name = s["primitive"] if index == 0 else ""
                print(f"  {name:<14} {c['a'] + ' vs ' + c['b']:<15} {c['median_a']:>10} {c['median_b']:>10} "
                      f"{c['delta_median']:>+8d} {STATS.format_p(c['p']):>8} "
                      f"{STATS.format_p(min(c['holm_p'], c['holm_ks_p'])):>8} "
                      f"{STATS.format_p(c['ks_p']):>8} {c['rejected_in']:>4}/{c['profiles']:<3}")
            print(f"  {'':<14} -> {STATUS[s['result']]}")
        print("=" * 96)
        print()

    if legacy:
        print("Rows captured without comparisons (legacy c=6 / c=4 grading):")
        print("=" * 72)
        print(f"{'Primitive':<16} {'Max c6 over%':>13} {'Max c4 over%':>13}  Status")
        print("=" * 72)
        for s in legacy:
            status = STATUS[s["result"]] + (warn_reason(s) if s["result"] == "warn" else "")
            print(f"  {s['primitive']:<14} {s['worst_standard_over_percent']:>12.2f}%  "
                  f"{s['worst_rigorous_over_percent']:>12.2f}%  {status}")
        print("=" * 72)
        print()

        print("Chart: average c=6 over% per class (each bar = 0–100%)")
        print()
    for s in legacy:
        rows = STATS.rows_named(s["primitive"], profiles)
        flag = {"control-detected": " (positive control)",
                "control-missed": " (positive control) ❌",
                "informational": " (informational)",
                "fail": " ❌", "warn": " ⚠️"}.get(s["result"], "")
        coverage = f" ({s['profiles']}/{len(profiles)} profiles)" if s["primitive"] in partial else ""
        print(f"  {s['primitive']} [{s['unit']}]{flag}{coverage}")
        for cls in CLASSES:
            values = [row["classes"][cls]["over_percent"] for row in rows if cls in row["classes"]]
            if not values:
                print(f"    {cls:<8} (not measured)")
                continue
            avg = sum(values) / len(values)
            print(f"    {cls:<8} [{bar(avg)}] {avg:.1f}%")
        print()

    results = [s["result"] for s in summaries]
    failing = [s["primitive"] for s in summaries
               if s["result"] in ("fail", "control-missed", "reproducible")]
    warnings = [s["primitive"] for s in summaries if s["result"] in ("warn", "investigate")]
    n_info = results.count("informational")
    n_pass = results.count("pass") + results.count("control-detected") + results.count("no-difference")

    print("=" * 72)
    print(f"Result: {len(summaries)} primitives — {n_pass} pass, {len(warnings)} warn, "
          f"{len(failing)} fail" + (f", {n_info} informational" if n_info else "")
          + (f", {len(problems)} rejected file(s)/row(s)" if problems else ""))
    if warnings:
        print(f"  warnings:                {', '.join(warnings)}")
    if failing:
        print(f"  FAILING:                 {', '.join(failing)}")
    print("=" * 72)

    if failing:
        return 1
    return 2 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
