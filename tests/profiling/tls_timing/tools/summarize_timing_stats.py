#!/usr/bin/env python3
"""Build human- and machine-readable summaries of checked-in timing profiles."""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path
from typing import Any, NamedTuple


# One entry per row XTIMING can emit, in its run order. Each row of a capture
# is parsed, graded and reported on its own: a capture may carry any subset of
# these rows in any order (older builds stop after 14, 17, 18 or 19 rows,
# `make CYC_ONLY=1` emits only the -CYC rows), and a row this table does not
# know is still parsed and reported, graded like any other row.
#
# role: "graded"        counts toward the pass rate; fails at c=6 >= 75%.
#       "control"       deliberately leaky positive control: it must be
#                       flagged in every profile, or the harness could not
#                       have seen a real leak and the passes mean nothing.
#       "informational" reported, never graded.
class RowSpec(NamedTuple):
    name: str
    role: str
    description: str


ROWS: tuple[RowSpec, ...] = (
    RowSpec("BYTES", "graded", "tls_bytes_compare"),
    RowSpec("AESGCM-E", "graded", "AES-128-GCM encrypt"),
    RowSpec("AESGCM-DV", "graded", "AES-128-GCM decrypt and verify"),
    RowSpec("AESCBC-E", "graded", "AES-128-CBC encrypt"),
    RowSpec("AESCBC-D", "graded", "AES-128-CBC decrypt"),
    RowSpec("AESCCM-E", "graded", "AES-128-CCM encrypt"),
    RowSpec("AESCCM-D", "graded", "AES-128-CCM decrypt"),
    RowSpec("X25519", "graded", "X25519 shared secret"),
    RowSpec("P256-KG", "graded", "P-256 key generation"),
    RowSpec("P256-DH", "graded", "P-256 ECDH"),
    RowSpec("P256-SG", "graded", "P-256 signing"),
    RowSpec("P384-KG", "graded", "P-384 key generation"),
    RowSpec("P384-DH", "graded", "P-384 ECDH"),
    RowSpec("P384-SG", "graded", "P-384 signing"),
    RowSpec("MLKEM768-D", "graded", "ML-KEM-768 decapsulation (valid vs implicit rejection)"),
    RowSpec("HYB-FIN", "graded", "X25519MLKEM768 client finish"),
    RowSpec("SHA3-256", "graded", "SHA3-256 over 272 bytes"),
    RowSpec("MLKEM512-D", "graded", "ML-KEM-512 decapsulation (valid vs implicit rejection)"),
    # One fixed seed per class; ExpandA/ExpandS rejection sampling runs a
    # seed-dependent number of SHAKE blocks, which FIPS 204 permits (rejected
    # bytes are discarded), so the classes differ by design.
    RowSpec("MLDSA44-KG", "informational", "ML-DSA-44 key generation (seed-dependent by design)"),
    RowSpec("BYTES16-CYC", "graded", "tls_bytes_compare on 16 bytes (tag compare)"),
    RowSpec("LEAKCTL-CYC", "control", "deliberately leaky early-exit compare (must be flagged)"),
    RowSpec("GCMTAG-CYC", "graded", "AES-GCM tag verify, invalid tag"),
    RowSpec("CCMTAG-CYC", "graded", "AES-CCM tag verify, invalid tag"),
    RowSpec("AESGCM-E-CYC", "graded", "AES-128-GCM encrypt"),
    RowSpec("AESGCM-DV-CYC", "graded", "AES-128-GCM decrypt and verify"),
    RowSpec("AESCCM-E-CYC", "graded", "AES-128-CCM encrypt"),
    RowSpec("AESCCM-D-CYC", "graded", "AES-128-CCM decrypt"),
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
FAIL_THRESHOLD = 75.0   # c=6 over% at which a graded row fails
WARN_THRESHOLD = 50.0   # c=6 over% above which a graded row warns
CAPTURE_FORMAT = re.compile(r"^cagscalclabs-ctstats-v[0-9]+$")


def spec_for(name: str) -> RowSpec:
    """The row's spec; a name this table does not know is graded by default."""
    return ROW_SPECS.get(name) or RowSpec(name, "graded", "not in this summarizer's row table")


def unit_for(name: str) -> str:
    return "CPU cycles" if name.endswith("-CYC") else "clock() ticks"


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


def parse_row(row: Any, label: str) -> dict[str, Any]:
    """Validate one capture row on its own; raises ValueError if it is unusable."""
    if not isinstance(row, dict):
        raise ValueError(f"{label}: row must be an object")
    name = row.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"{label}: row has no name")
    name = name.strip()
    label = f"{label}:{name}"
    return {
        "name": name,
        "reps": require_int(row.get("reps"), f"{label}.reps", 1),
        "samples": require_int(row.get("samples"), f"{label}.samples", 1),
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

    return {
        "source_file": path.name,
        "capture_id": str(stored.get("capture_id") or path.stem.removesuffix("_ctstats")),
        "model": model.strip(),
        "summary": summary,
        "primitives": primitives,
        "skipped_rows": skipped,
    }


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
    summary["result"] = grade(summary)
    return summary


def grade(primitive: dict[str, Any]) -> str:
    """pass / warn / fail / control-detected / control-missed / informational."""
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
    "pass": "✅ Pass",
    "warn": "⚠️ Warn",
    "fail": "❌ Fail",
    "control-detected": "✅ Control detected",
    "control-missed": "❌ Control not detected",
    "informational": "ℹ️ Informational (not graded)",
}


def timing_result(primitive: dict[str, Any]) -> str:
    return RESULT_LABELS[primitive.get("result") or grade(primitive)]


def write_markdown(path: Path, report: dict[str, Any]) -> None:
    lines = [
        "# TLS timing statistics",
        "",
        f"Processed **{len(report['source_files'])} hardware profiles**.",
        "",
        (
            "> The standard result uses c=6. The more sensitive rigorous result uses "
            "c=4. Pass counts reproduce each profiler's differential-pass decision."
        ),
        "",
        "## What this means",
        "",
        (
            "This is a median-absolute-deviation (MAD) based statistical "
            "constant-time profiler. For each primitive it collects 32 timing "
            "samples from each of four input classes: `best`, `worst`, `random`, "
            "and `edge`. The `best` class is the calibration baseline."
        ),
        "",
        "`median = median(samples)`",
        "",
        "`MAD = median(abs(sample - median))`",
        "",
        "`acceptable CPU jitter margin = max(c, 1.4826 × MAD × c)`",
        "",
        (
            "The standard check uses `c=6`; the more sensitive rigorous check "
            "uses `c=4`. A class becomes a candidate timing deviation when its "
            "median differs from the baseline median by more than the applicable "
            "jitter margin."
        ),
        "",
        (
            "To distinguish a likely input-dependent branch from an isolated "
            "jitter spike, a branch-style deviation is reported only when at "
            "least 75% of that class's samples—24 of 32—cross the same side of "
            "the baseline margin. The c=6 gate fails at 75% deviation; results "
            "above 50%, or a failed c=4 check, are warnings."
        ),
        "",
        "## Aggregate",
        "",
        "| Scope | Profiles | Checks | c=6 pass | c=4 pass |",
        "|---|---:|---:|---:|---:|",
    ]
    for scope in report["scopes"][:1]:
        lines.append(
            f"| {markdown_escape(scope['scope'])} | {scope['profiles']} "
            f"| {scope['primitive_evaluations']} "
            f"| {ratio(scope['standard_passes'], scope['standard_failures'])} "
            f"| {ratio(scope['rigorous_passes'], scope['rigorous_failures'])} |"
        )

    lines.extend(["", "## Per model"])
    for model in report["models"]:
        profile_label = "profile" if model["profiles"] == 1 else "profiles"
        lines.extend(
            [
                "",
                f"### {markdown_escape(model['model'])} "
                f"({model['profiles']} {profile_label})",
                "",
                "| Primitive | Unit | Profiles | Max c=6 deviation | Max c=4 deviation | Result |",
                "|---|---|---:|---:|---:|:---:|",
            ]
        )
        for primitive in model["primitives"]:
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
            "> A passing hardware profile is evidence about the measured inputs and device, not proof that every implementation path is constant-time.",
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
