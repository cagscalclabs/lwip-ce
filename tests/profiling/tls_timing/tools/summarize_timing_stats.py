#!/usr/bin/env python3
"""Build human- and machine-readable summaries of checked-in timing profiles."""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path
from typing import Any, NamedTuple


# One entry per row XTIMING can emit: the current all-cycles rows in run
# order, then the clock()-tick rows of earlier builds (v4.0 and before; the
# clock rows of a name are a different measurement from its -CYC row, so they
# are kept apart). Each row of a capture is parsed, graded and reported on its
# own: a capture may carry any subset of these rows in any order, and a row
# this table does not know is still parsed and reported, graded like any
# other row.
#
# role: "graded"        counts toward the totals.
#       "control"       deliberately leaky positive control: it must be
#                       detected in every profile, or the harness could not
#                       have seen a real leak and the passes mean nothing.
#       "informational" reported, never graded.
class RowSpec(NamedTuple):
    name: str
    role: str
    description: str


_ROW_DESCRIPTIONS = (
    ("BYTES", "graded", "tls_bytes_compare"),
    ("AESGCM-E", "graded", "AES-128-GCM encrypt"),
    ("AESGCM-DV", "graded", "AES-128-GCM decrypt and verify"),
    ("AESCBC-E", "graded", "AES-128-CBC encrypt"),
    ("AESCBC-D", "graded", "AES-128-CBC decrypt"),
    ("AESCCM-E", "graded", "AES-128-CCM encrypt"),
    ("AESCCM-D", "graded", "AES-128-CCM decrypt"),
    ("X25519", "graded", "X25519 shared secret"),
    ("P256-KG", "graded", "P-256 key generation"),
    ("P256-DH", "graded", "P-256 ECDH"),
    ("P256-SG", "graded", "P-256 signing"),
    ("P384-KG", "graded", "P-384 key generation"),
    ("P384-DH", "graded", "P-384 ECDH"),
    ("P384-SG", "graded", "P-384 signing"),
    ("MLKEM768-D", "graded", "ML-KEM-768 decapsulation (valid vs implicit rejection)"),
    ("HYB-FIN", "graded", "X25519MLKEM768 client finish"),
    ("SHA3-256", "graded", "SHA3-256 over 272 bytes"),
    ("MLKEM512-D", "graded", "ML-KEM-512 decapsulation (valid vs implicit rejection)"),
    # One fixed seed per class; ExpandA/ExpandS rejection sampling runs a
    # seed-dependent number of SHAKE blocks, which FIPS 204 permits (rejected
    # bytes are discarded), so the classes differ by design.
    ("MLDSA44-KG", "informational", "ML-DSA-44 key generation (seed-dependent by design)"),
)
ROWS: tuple[RowSpec, ...] = (
    tuple(RowSpec(f"{name}-CYC", role, description) for name, role, description in _ROW_DESCRIPTIONS)
    + (
        RowSpec("BYTES16-CYC", "graded", "tls_bytes_compare on 16 bytes (tag compare)"),
        RowSpec("LEAKCTL-CYC", "control", "deliberately leaky early-exit compare (must be detected)"),
        RowSpec("GCMTAG-CYC", "graded", "AES-GCM tag verify, invalid tag"),
        RowSpec("CCMTAG-CYC", "graded", "AES-CCM tag verify, invalid tag"),
    )
    + tuple(RowSpec(name, role, description) for name, role, description in _ROW_DESCRIPTIONS)
)
ROW_SPECS = {spec.name: spec for spec in ROWS}
ALL_PRIMITIVES = tuple(spec.name for spec in ROWS)
PRIMITIVES = tuple(name for name in ALL_PRIMITIVES if not name.endswith("-CYC"))
CYCLE_PRIMITIVES = tuple(name for name in ALL_PRIMITIVES if name.endswith("-CYC"))
POSITIVE_CONTROLS = frozenset(spec.name for spec in ROWS if spec.role == "control")
INFORMATIONAL = frozenset(spec.name for spec in ROWS if spec.role == "informational")
UNGRADED = POSITIVE_CONTROLS | INFORMATIONAL
CLASSES = ("best", "worst", "random", "edge")
CONFIGURATION = {"c": 6, "c_rig": 4, "sigma_scale": 14826}
# Legacy c=6/c=4 grading, used only for rows captured without comparisons.
FAIL_THRESHOLD = 75.0   # c=6 over% at which a graded row fails
WARN_THRESHOLD = 50.0   # c=6 over% above which a graded row warns
# Side-channel comparisons: Holm-Bonferroni over every test (difference of
# means and KS, per class pair) of a capture's graded rows; the control is
# its own family. A row is "investigate" when any of its tests is rejected in
# one capture, and "reproducible" when the same class pair is rejected, with
# the same direction of the median difference, in two or more captures.
ALPHA = 0.05
REPRODUCE_MIN = 2
COMPARISON_INTEGERS = ("mean_a", "mean_b", "median_a", "median_b", "mad_a", "mad_b",
                       "ks_dn", "mean_ge", "mean_n", "ks_ge", "ks_n")
CAPTURE_FORMAT = re.compile(r"^cagscalclabs-ctstats-v[0-9]+$")


def spec_for(name: str) -> RowSpec:
    """The row's spec; a name this table does not know is graded by default."""
    return ROW_SPECS.get(name) or RowSpec(name, "graded", "not in this summarizer's row table")


def unit_for(name: str) -> str:
    return "CPU cycles" if name.endswith("-CYC") else "clock() ticks"


def is_cycle_row(name: str) -> bool:
    return name.endswith("-CYC")


def run_order(names: Any) -> list[str]:
    """Known rows in XTIMING's run order, then unknown rows in first-seen order."""
    unique = list(dict.fromkeys(names))
    known = [name for name in ALL_PRIMITIVES if name in unique]
    return known + [name for name in unique if name not in ROW_SPECS]


def require_int(value: Any, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{label} must be an integer >= {minimum}")
    return value


def require_number(value: Any, label: str, minimum: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be numeric")
    number = float(value)
    if number < minimum:
        raise ValueError(f"{label} must be >= {minimum}")
    return number


def validate_classes(value: Any, label: str) -> dict[str, dict[str, Any]]:
    """The input classes a row measured. A missing class is allowed (and left
    out); an unknown class name or a malformed class rejects the row."""
    if not isinstance(value, dict) or not value:
        raise ValueError(f"{label} must be a non-empty object")
    unknown = set(value) - set(CLASSES)
    if unknown:
        raise ValueError(f"{label} has unknown classes {sorted(unknown)}")
    normalized: dict[str, dict[str, Any]] = {}
    for name in CLASSES:
        if name not in value:
            continue
        row = value[name]
        if not isinstance(row, dict):
            raise ValueError(f"{label}.{name} must be an object")
        trend = row.get("trend")
        if trend not in {"+", "-", "="}:
            raise ValueError(f"{label}.{name}.trend is invalid")
        over_percent = require_number(
            row.get("over_percent"), f"{label}.{name}.over_percent"
        )
        if over_percent > 100.0:
            raise ValueError(f"{label}.{name}.over_percent must be <= 100")
        normalized[name] = {
            "mean": require_int(row.get("mean"), f"{label}.{name}.mean"),
            "median": require_int(row.get("median"), f"{label}.{name}.median"),
            "trend": trend,
            "over_percent": over_percent,
        }
    return normalized


def validate_threshold(value: Any, label: str, expected_c: int) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    differential_pass = value.get("differential_pass")
    if not isinstance(differential_pass, bool):
        raise ValueError(f"{label}.differential_pass must be boolean")
    c_value = require_int(value.get("c"), f"{label}.c", 1)
    if c_value != expected_c:
        raise ValueError(f"{label}.c must be {expected_c}")
    return {
        "median": require_int(value.get("median"), f"{label}.median"),
        "mad": require_int(value.get("mad"), f"{label}.mad"),
        "sigma": require_number(value.get("sigma"), f"{label}.sigma"),
        "c": c_value,
        "accept": require_int(value.get("accept"), f"{label}.accept"),
        "differential_pass": differential_pass,
    }


def validate_comparisons(value: Any, label: str, samples: int) -> list[dict[str, Any]]:
    """The row's class-pair comparisons (absent in captures from builds that
    did not emit them). Unknown keys are ignored, so the profiler can add
    keys, rows or classes without a schema change; a malformed comparison
    rejects the row."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        where = f"{label}[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{where} must be an object")
        a, b = item.get("a"), item.get("b")
        if a not in CLASSES or b not in CLASSES or a == b:
            raise ValueError(f"{where} compares unknown or identical classes")
        if (a, b) in seen:
            raise ValueError(f"{where} duplicates {a}/{b}")
        seen.add((a, b))
        parsed: dict[str, Any] = {"a": a, "b": b}
        for key in COMPARISON_INTEGERS:
            parsed[key] = require_int(item.get(key), f"{where}.{key}")
        for key in ("p", "ks_p"):
            parsed[key] = require_number(item.get(key), f"{where}.{key}")
            if parsed[key] > 1.0:
                raise ValueError(f"{where}.{key} must be <= 1")
        if (parsed["ks_dn"] > samples or parsed["mean_n"] < 1 or parsed["ks_n"] < 1
                or parsed["mean_ge"] > parsed["mean_n"] or parsed["ks_ge"] > parsed["ks_n"]):
            raise ValueError(f"{where} has inconsistent permutation counts")
        out.append(parsed)
    return out


def parse_row(row: Any, label: str) -> dict[str, Any]:
    """Validate one capture row on its own; raises ValueError if it is unusable."""
    if not isinstance(row, dict):
        raise ValueError(f"{label}: row must be an object")
    name = row.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"{label}: row has no name")
    name = name.strip()
    label = f"{label}:{name}"
    samples = require_int(row.get("samples"), f"{label}.samples", 1)
    return {
        "name": name,
        "reps": require_int(row.get("reps"), f"{label}.reps", 1),
        "samples": samples,
        "comparisons": validate_comparisons(row.get("comparisons"), f"{label}.comparisons", samples),
        "robust": validate_threshold(row.get("robust"), f"{label}.robust", 6),
        "rigorous": validate_threshold(row.get("rigorous"), f"{label}.rigorous", 4),
        "classes": validate_classes(row.get("classes"), f"{label}.classes"),
        "rigorous_classes": validate_classes(
            row.get("rigorous_classes"), f"{label}.rigorous_classes"
        ),
    }


def validate_profile(path: Path, stored: Any) -> dict[str, Any]:
    """Parse one capture. File-level problems (format, model, configuration,
    no usable rows, a stored summary that contradicts the rows) raise
    ValueError. A single bad or duplicated row is skipped and listed in
    "skipped_rows"; every other row is kept."""
    if not isinstance(stored, dict):
        raise ValueError(f"{path}: root must be an object")
    capture_format = stored.get("capture_format")
    if not isinstance(capture_format, str) or not CAPTURE_FORMAT.match(capture_format):
        raise ValueError(f"{path}: unsupported capture_format")
    model = stored.get("model")
    if not isinstance(model, str) or not model.strip():
        raise ValueError(f"{path}: model must be a non-empty string")
    if stored.get("configuration") != CONFIGURATION:
        raise ValueError(f"{path}: unsupported timing configuration")
    rows = stored.get("primitives")
    if not isinstance(rows, list):
        raise ValueError(f"{path}: primitives must be a list")

    primitives: list[dict[str, Any]] = []
    skipped: list[str] = []
    for index, row in enumerate(rows):
        try:
            parsed = parse_row(row, f"{path.name}[{index}]")
        except ValueError as error:
            skipped.append(str(error))
            continue
        if any(item["name"] == parsed["name"] for item in primitives):
            skipped.append(f"{path.name}[{index}]:{parsed['name']}: duplicate row")
            continue
        primitives.append(parsed)
    if not primitives:
        raise ValueError(f"{path}: no usable primitive rows"
                         + (f" ({'; '.join(skipped)})" if skipped else ""))

    standard_passes = sum(row["robust"]["differential_pass"] for row in primitives)
    rigorous_passes = sum(row["rigorous"]["differential_pass"] for row in primitives)
    summary = {
        "primitives": len(primitives),
        "samples_per_class": primitives[0]["samples"],
        "standard_passes": standard_passes,
        "standard_failures": len(primitives) - standard_passes,
        "rigorous_passes": rigorous_passes,
        "rigorous_failures": len(primitives) - rigorous_passes,
    }
    # The stored summary is the collector's own count; when every row parsed
    # it must agree with the rows, or the file is internally inconsistent.
    stored_summary = stored.get("summary")
    if not skipped and isinstance(stored_summary, dict):
        compared = {key: value for key, value in summary.items()
                    if key != "samples_per_class"
                    or len({row["samples"] for row in primitives}) == 1}
        if any(stored_summary.get(key) != value for key, value in compared.items()):
            raise ValueError(f"{path}: stored summary does not match primitive results")

    apply_holm(primitives)
    return {
        "source_file": path.name,
        "capture_id": str(stored.get("capture_id") or path.stem.removesuffix("_ctstats")),
        "model": model.strip(),
        "summary": summary,
        "primitives": primitives,
        "skipped_rows": skipped,
    }


def holm_adjust(p_values: list[float]) -> list[float]:
    """Holm-Bonferroni step-down adjusted p-values, in the input order."""
    m = len(p_values)
    order = sorted(range(m), key=lambda i: p_values[i])
    adjusted = [1.0] * m
    running = 0.0
    for rank, index in enumerate(order):
        running = max(running, min(1.0, (m - rank) * p_values[index]))
        adjusted[index] = running
    return adjusted


def apply_holm(primitives: list[dict[str, Any]]) -> None:
    """Add holm_p / holm_ks_p and a per-comparison "rejected" flag to every
    comparison of one capture. Family: both tests of every comparison of the
    capture's graded rows; the positive control is its own family, and
    informational rows are adjusted within their own row only."""
    families: dict[str, list[dict[str, Any]]] = {}
    for row in primitives:
        role = spec_for(row["name"]).role
        key = "graded" if role == "graded" else f"{role}:{row['name']}"
        families.setdefault(key, []).extend(row["comparisons"])
    for comparisons in families.values():
        adjusted = holm_adjust([c[k] for c in comparisons for k in ("p", "ks_p")])
        for index, comparison in enumerate(comparisons):
            comparison["holm_p"] = adjusted[2 * index]
            comparison["holm_ks_p"] = adjusted[2 * index + 1]
            comparison["rejected"] = min(comparison["holm_p"], comparison["holm_ks_p"]) < ALPHA
            comparison["direction"] = (comparison["median_b"] > comparison["median_a"]) - (
                comparison["median_b"] < comparison["median_a"])


def load_profiles(stats_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Every readable capture, and one message per rejected file or row."""
    profiles: list[dict[str, Any]] = []
    problems: list[str] = []
    for path in sorted(stats_dir.glob("*_ctstats.json")):
        try:
            stored = json.loads(path.read_text(encoding="utf-8"))
            profile = validate_profile(path, stored)
        except (OSError, json.JSONDecodeError) as error:
            problems.append(f"{path.name}: cannot read JSON: {error}")
            continue
        except ValueError as error:
            problems.append(str(error))
            continue
        profiles.append(profile)
        problems.extend(f"skipped row {message}" for message in profile["skipped_rows"])
    return profiles, problems


def rows_named(name: str, profiles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for profile in profiles for row in profile["primitives"]
            if row["name"] == name]


def max_over(row: dict[str, Any], key: str = "classes") -> float:
    return max((item["over_percent"] for item in row[key].values()), default=0.0)


def flagged(row: dict[str, Any]) -> bool:
    return not row["robust"]["differential_pass"] or max_over(row) >= FAIL_THRESHOLD


def summarize_scope(name: str, profiles: list[dict[str, Any]]) -> dict[str, Any]:
    # Positive controls fail by design and informational rows are not graded;
    # both are reported per primitive, not counted against the pass rate.
    rows = [row for profile in profiles for row in profile["primitives"]
            if spec_for(row["name"]).role == "graded"]
    evaluations = len(rows)
    standard_passes = sum(row["robust"]["differential_pass"] for row in rows)
    rigorous_passes = sum(row["rigorous"]["differential_pass"] for row in rows)
    return {
        "scope": name,
        "profiles": len(profiles),
        "primitive_evaluations": evaluations,
        "standard_passes": standard_passes,
        "standard_failures": evaluations - standard_passes,
        "standard_pass_rate": standard_passes / evaluations if evaluations else None,
        "rigorous_passes": rigorous_passes,
        "rigorous_failures": evaluations - rigorous_passes,
        "rigorous_pass_rate": rigorous_passes / evaluations if evaluations else None,
        # Graded rows of each capture that carry comparisons, by that
        # capture's Holm result (reproduction is judged per primitive).
        "compared_rows": sum(bool(row["comparisons"]) for row in rows),
        "compared_rows_flagged": sum(any(c["rejected"] for c in row["comparisons"]) for row in rows),
    }


def summarize_primitive(name: str, profiles: list[dict[str, Any]]) -> dict[str, Any]:
    """One summary row for one primitive, over the profiles that measured it."""
    spec = spec_for(name)
    rows = rows_named(name, profiles)
    standard_passes = sum(row["robust"]["differential_pass"] for row in rows)
    rigorous_passes = sum(row["rigorous"]["differential_pass"] for row in rows)
    summary = {
        "primitive": name,
        "description": spec.description,
        "unit": unit_for(name),
        "role": spec.role,
        "known": name in ROW_SPECS,
        "positive_control": spec.role == "control",
        "informational": spec.role == "informational",
        "profiles": len(rows),
        "standard_passes": standard_passes,
        "standard_failures": len(rows) - standard_passes,
        "rigorous_passes": rigorous_passes,
        "rigorous_failures": len(rows) - rigorous_passes,
        "worst_standard_over_percent": max((max_over(row) for row in rows), default=0.0),
        "worst_rigorous_over_percent": max(
            (max_over(row, "rigorous_classes") for row in rows), default=0.0),
        # Flagged in a profile: the profiler's own differential test failed
        # there, or a class reached the c=6 fail threshold.
        "detected_in": sum(flagged(row) for row in rows),
        "missing_classes": sorted({cls for row in rows for cls in CLASSES
                                   if cls not in row["classes"]}),
    }
    summary.update(summarize_comparisons(rows))
    summary["result"] = grade(summary)
    return summary


def summarize_comparisons(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Comparison evidence for one primitive over the profiles whose row
    carries comparisons: per class pair, the most significant capture's
    figures and how many captures rejected it, and in which direction."""
    with_cmp = [row for row in rows if row["comparisons"]]
    pairs: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in with_cmp:
        for comparison in row["comparisons"]:
            pairs.setdefault((comparison["a"], comparison["b"]), []).append(
                {**comparison, "samples": row["samples"]})
    summaries = []
    for (a, b), items in pairs.items():
        strongest = min(items, key=lambda c: (min(c["holm_p"], c["holm_ks_p"]), c["p"]))
        rejected = [c for c in items if c["rejected"]]
        same_direction = max((sum(c["direction"] == d for c in rejected) for d in (-1, 0, 1)), default=0)
        delta = strongest["median_b"] - strongest["median_a"]
        summaries.append({
            "a": a, "b": b, "profiles": len(items), "rejected_in": len(rejected),
            "reproduced": same_direction >= REPRODUCE_MIN,
            "median_a": strongest["median_a"], "median_b": strongest["median_b"],
            "delta_median": delta,
            "delta_median_percent": (100.0 * delta / strongest["median_a"]) if strongest["median_a"] else None,
            "mad_a": strongest["mad_a"], "mad_b": strongest["mad_b"],
            "p": strongest["p"], "holm_p": strongest["holm_p"],
            "ks_p": strongest["ks_p"], "holm_ks_p": strongest["holm_ks_p"],
            "samples": strongest["samples"],
        })
    summaries.sort(key=lambda c: CLASSES.index(c["b"]))
    return {
        "comparison_profiles": len(with_cmp),
        "comparisons": summaries,
        "comparison_detected_in": sum(any(c["rejected"] for c in row["comparisons"]) for row in with_cmp),
    }


def grade(primitive: dict[str, Any]) -> str:
    """Rows captured with comparisons: no-difference / investigate /
    reproducible (graded), control-detected / control-missed, informational.
    Rows only ever captured without them keep the legacy c=6 grade: pass /
    warn / fail (and the control and informational grades)."""
    if primitive.get("comparison_profiles"):
        if primitive["role"] == "control":
            detected = primitive["comparison_detected_in"] == primitive["comparison_profiles"]
            return "control-detected" if detected else "control-missed"
        if primitive["role"] == "informational":
            return "informational"
        if any(c["reproduced"] for c in primitive["comparisons"]):
            return "reproducible"
        if primitive["comparison_detected_in"]:
            return "investigate"
        return "no-difference"
    if primitive["role"] == "control":
        detected = primitive["detected_in"] == primitive["profiles"] and primitive["profiles"]
        return "control-detected" if detected else "control-missed"
    if primitive["role"] == "informational":
        return "informational"
    if primitive["detected_in"]:
        return "fail"
    if primitive["worst_standard_over_percent"] > WARN_THRESHOLD or primitive["rigorous_failures"]:
        return "warn"
    return "pass"


def measured(profiles: list[dict[str, Any]]) -> list[str]:
    """Primitives present in at least one of the profiles, in run order."""
    return run_order(row["name"] for profile in profiles for row in profile["primitives"])


def build_report(profiles: list[dict[str, Any]], problems: list[str] | None = None) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for profile in profiles:
        grouped.setdefault(profile["model"], []).append(profile)
    return {
        "capture_format": "cagscalclabs-ctstats-summary-v2",
        "configuration": CONFIGURATION,
        "source_files": [profile["source_file"] for profile in profiles],
        "problems": list(problems or []),
        "scopes": [summarize_scope("All models", profiles)]
        + [
            summarize_scope(model, grouped[model])
            for model in sorted(grouped, key=str.casefold)
        ],
        "primitives": [summarize_primitive(name, profiles)
                       for name in measured(profiles)],
        "models": [
            {
                "model": model,
                "profiles": len(grouped[model]),
                "primitives": [
                    summarize_primitive(name, grouped[model])
                    for name in measured(grouped[model])
                ],
            }
            for model in sorted(grouped, key=str.casefold)
        ],
    }


def markdown_escape(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def ratio(passes: int, failures: int) -> str:
    return f"{passes}/{passes + failures}"


RESULT_LABELS = {
    "no-difference": "✅ No difference detected",
    "investigate": "⚠️ Investigate (not reproduced)",
    "reproducible": "❌ Reproducible timing difference",
    "pass": "✅ Pass",
    "warn": "⚠️ Warn",
    "fail": "❌ Fail",
    "control-detected": "✅ Control detected",
    "control-missed": "❌ Control not detected",
    "informational": "ℹ️ Informational (not graded)",
}


def timing_result(primitive: dict[str, Any]) -> str:
    return RESULT_LABELS[primitive.get("result") or grade(primitive)]


def format_p(value: float | None) -> str:
    if value is None:
        return "—"
    if value < 0.0001:
        return "<0.0001"
    return f"{value:.4f}" if value < 1.0 else "1"


def comparison_lines(primitives: list[dict[str, Any]]) -> list[str]:
    lines = [
        "| Primitive | A vs B | Median A | Median B | Δ median | Δ % | MAD A / B "
        "| p (means) | Holm p | KS p | n | Captures flagged | Verdict |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---|",
    ]
    for primitive in primitives:
        for index, c in enumerate(primitive["comparisons"]):
            name = markdown_escape(primitive["primitive"]) if index == 0 else ""
            verdict = timing_result(primitive) if index == 0 else ""
            percent = "—" if c["delta_median_percent"] is None else f"{c['delta_median_percent']:+.3f}%"
            lines.append(
                f"| {name} | {c['a']} vs {c['b']} | {c['median_a']} | {c['median_b']} "
                f"| {c['delta_median']:+d} | {percent} | {c['mad_a']} / {c['mad_b']} "
                f"| {format_p(c['p'])} | {format_p(min(c['holm_p'], c['holm_ks_p']))} "
                f"| {format_p(c['ks_p'])} | {c['samples']} | {c['rejected_in']}/{c['profiles']} | {verdict} |"
            )
    return lines


def write_markdown(path: Path, report: dict[str, Any]) -> None:
    lines = [
        "# TLS timing statistics",
        "",
        f"Processed **{len(report['source_files'])} hardware profiles**.",
        "",
        "## What this means",
        "",
        (
            "XTIMING times each primitive with 32 samples from each of four "
            "input classes (`best`, `worst`, `random`, `edge`), counting CPU "
            "cycles with interrupts disabled. Each class is compared with "
            "`best` by two permutation tests that make no normality "
            "assumption and are exact for tied integer cycle counts: a "
            "difference of means (p) and a two-sample Kolmogorov–Smirnov test "
            "of the whole distribution (KS p). Their p-values are sequential "
            "Monte Carlo estimates (Besag–Clifford: up to 19,999 "
            "permutations, so the smallest is 0.00005)."
        ),
        "",
        (
            "Holm p is the smaller of the two tests' Holm–Bonferroni adjusted "
            "p-values, adjusted over every test of the capture's graded rows "
            "(the positive control is its own family). The table shows, for "
            "each class pair, the capture with the strongest evidence."
        ),
        "",
        "- **No difference detected**: no test was rejected at Holm α = 0.05 in any capture.",
        "- **Investigate**: a test was rejected in a capture, but no second capture reproduced it.",
        (
            "- **Reproducible timing difference**: the same class pair was rejected, with the "
            "same direction of the median difference, in at least two captures. Its security "
            "impact still needs analysis: a timing difference only implies a leak when the "
            "classes vary secret-dependent inputs."
        ),
        "",
        "## Aggregate",
        "",
        "| Scope | Profiles | Graded rows compared | Flagged at Holm α=0.05 |",
        "|---|---:|---:|---:|",
    ]
    for scope in report["scopes"][:1]:
        lines.append(
            f"| {markdown_escape(scope['scope'])} | {scope['profiles']} "
            f"| {scope['compared_rows']} | {scope['compared_rows_flagged']} |"
        )

    lines.extend(["", "## Per model"])
    for model in report["models"]:
        profile_label = "profile" if model["profiles"] == 1 else "profiles"
        compared = [p for p in model["primitives"] if p["comparison_profiles"]]
        legacy = [p for p in model["primitives"] if not p["comparison_profiles"]]
        lines.extend(["", f"### {markdown_escape(model['model'])} ({model['profiles']} {profile_label})"])
        if compared:
            lines.extend(["", *comparison_lines(compared)])
        if legacy:
            lines.extend([
                "",
                "Rows captured before XTIMING reported comparisons, graded by the legacy "
                "MAD threshold (c=6 fails at 75% of a class's samples beyond the "
                "jitter margin; c=4 is the more sensitive check):",
                "",
                "| Primitive | Unit | Profiles | Max c=6 deviation | Max c=4 deviation | Result |",
                "|---|---|---:|---:|---:|:---:|",
            ])
            for primitive in legacy:
                note = "" if primitive["known"] else " (unrecognised row)"
                if primitive["missing_classes"]:
                    note += f" (missing: {', '.join(primitive['missing_classes'])})"
                lines.append(
                    f"| {markdown_escape(primitive['primitive'])}{note} "
                    f"| {primitive['unit']} "
                    f"| {primitive['profiles']} "
                    f"| {primitive['worst_standard_over_percent']:.2f}% "
                    f"| {primitive['worst_rigorous_over_percent']:.2f}% "
                    f"| {timing_result(primitive)} |"
                )

    if report["problems"]:
        lines.extend(["", "## Rejected input", "",
                      "These files or rows could not be parsed and are left out of every table above:", ""])
        lines.extend(f"- {markdown_escape(problem)}" for problem in report["problems"])

    lines.extend(
        [
            "",
            "> No detected difference is evidence about the measured inputs and device, not proof that every implementation path is constant-time.",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


CSV_FIELDS = [
    "primitive",
    "description",
    "unit",
    "role",
    "known",
    "positive_control",
    "informational",
    "profiles",
    "standard_passes",
    "standard_failures",
    "rigorous_passes",
    "rigorous_failures",
    "worst_standard_over_percent",
    "worst_rigorous_over_percent",
    "detected_in",
    "comparison_profiles",
    "comparison_detected_in",
    "result",
]


def write_csv(path: Path, report: dict[str, Any]) -> None:
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(report["primitives"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stats-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    profiles, problems = load_profiles(args.stats_dir)
    for problem in problems:
        print(f"warning: {problem}")
    if not profiles:
        print(f"error: no usable *_ctstats.json profiles in {args.stats_dir}")
        return 1
    report = build_report(profiles, problems)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "timing-statistics.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    write_csv(args.output_dir / "timing-statistics.csv", report)
    write_markdown(args.output_dir / "timing-statistics.md", report)
    print(
        f"wrote timing report for {len(profiles)} profiles and "
        f"{sum(len(p['primitives']) for p in profiles)} primitive evaluations to {args.output_dir}"
    )
    # Rejected input is reported in the summary and fails the step.
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
