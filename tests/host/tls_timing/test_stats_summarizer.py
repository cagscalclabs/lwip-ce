#!/usr/bin/env python3
"""Regression tests for the checked-in timing statistics summarizer."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SUMMARIZER_PATH = (
    ROOT / "tests/profiling/tls_timing/tools/summarize_timing_stats.py"
)
SPEC = importlib.util.spec_from_file_location("summarize_timing_stats", SUMMARIZER_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load timing summarizer from {SUMMARIZER_PATH}")
SUMMARIZER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SUMMARIZER)
COUNT = len(SUMMARIZER.PRIMITIVES)
GRADED = sum(name not in SUMMARIZER.UNGRADED for name in SUMMARIZER.PRIMITIVES)
# Row counts of real captures: before the post-quantum rows, before
# MLKEM512-D, before MLDSA44-KG.
LEGACY_COUNT, PQ768_COUNT, PQ512_COUNT = 14, 17, 18
FULL = SUMMARIZER.PRIMITIVES + SUMMARIZER.CYCLE_PRIMITIVES


def load(stats_dir: Path) -> list[dict]:
    """Strict load for tests that expect clean input."""
    profiles, problems = SUMMARIZER.load_profiles(stats_dir)
    if problems:
        raise ValueError("; ".join(problems))
    return profiles


def write(stats_dir: Path, name: str, document: dict) -> None:
    (stats_dir / f"{name}_ctstats.json").write_text(json.dumps(document), encoding="utf-8")


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # the generator's dataclasses look themselves up
    spec.loader.exec_module(module)
    return module


def fixture(model: str = "TI-84 Plus CE / M", failure: str = "BYTES",
            count: int = COUNT, names: tuple[str, ...] | None = None,
            failures: frozenset[str] = frozenset()) -> dict:
    primitives = []
    names = SUMMARIZER.PRIMITIVES[:count] if names is None else names
    for index, name in enumerate(names):
        standard_pass = name != failure and name not in failures
        classes = {
            class_name: {
                "mean": 1001 + index,
                "median": 1000 + index,
                "trend": "=",
                "over_percent": float(index),
            }
            for class_name in SUMMARIZER.CLASSES
        }
        rigorous_classes = {
            class_name: {**row, "over_percent": row["over_percent"] + 0.5}
            for class_name, row in classes.items()
        }
        primitives.append(
            {
                "name": name,
                "reps": 16,
                "samples": 32,
                "robust": {
                    "median": 1000,
                    "mad": 2,
                    "sigma": 2.9652,
                    "c": 6,
                    "accept": 18,
                    "differential_pass": standard_pass,
                },
                "rigorous": {
                    "median": 1000,
                    "mad": 2,
                    "sigma": 2.9652,
                    "c": 4,
                    "accept": 12,
                    "differential_pass": True,
                },
                "classes": classes,
                "rigorous_classes": rigorous_classes,
            }
        )
    return {
        "capture_format": "cagscalclabs-ctstats-v1",
        "model": model,
        "profiler": "lwIP-CE tests/profiling/tls_timing",
        "configuration": dict(SUMMARIZER.CONFIGURATION),
        "summary": {
            "primitives": len(primitives),
            "samples_per_class": 32,
            "standard_passes": sum(r["robust"]["differential_pass"] for r in primitives),
            "standard_failures": sum(not r["robust"]["differential_pass"] for r in primitives),
            "rigorous_passes": len(primitives),
            "rigorous_failures": 0,
        },
        "primitives": primitives,
    }


class TimingStatisticsTests(unittest.TestCase):
    def test_legacy_and_extended_profiles_mix(self) -> None:
        legacy = LEGACY_COUNT
        with tempfile.TemporaryDirectory() as temporary:
            stats_dir = Path(temporary)
            (stats_dir / "old_ctstats.json").write_text(
                json.dumps(fixture(count=legacy)), encoding="utf-8"
            )
            (stats_dir / "new_ctstats.json").write_text(
                json.dumps(fixture(failure="MLKEM768-D")), encoding="utf-8"
            )
            report = SUMMARIZER.build_report(load(stats_dir))
        self.assertEqual(report["scopes"][0]["primitive_evaluations"], legacy + GRADED)
        rows = {row["primitive"]: row for row in report["primitives"]}
        self.assertEqual(len(rows), COUNT)
        self.assertEqual(rows["BYTES"]["profiles"], 2)
        self.assertEqual(rows["MLKEM768-D"]["profiles"], 1)
        self.assertEqual(rows["MLKEM768-D"]["standard_failures"], 1)

    def test_cycle_rows_and_positive_control(self) -> None:
        base = SUMMARIZER.PRIMITIVES[:PQ512_COUNT]
        layouts = (base + SUMMARIZER.CYCLE_PRIMITIVES,
                   SUMMARIZER.PRIMITIVES + SUMMARIZER.CYCLE_PRIMITIVES)
        for names in layouts:
            for control_flagged, expected in ((True, "✅ Control detected"),
                                              (False, "❌ Control not detected")):
                with self.subTest(rows=len(names), control_flagged=control_flagged):
                    with tempfile.TemporaryDirectory() as temporary:
                        stats_dir = Path(temporary)
                        failures = frozenset({"LEAKCTL-CYC"}) if control_flagged else frozenset()
                        (stats_dir / "cyc_ctstats.json").write_text(json.dumps(
                            fixture(failure="", names=names, failures=failures)), encoding="utf-8")
                        report = SUMMARIZER.build_report(load(stats_dir))
                        rows = {row["primitive"]: row for row in report["primitives"]}
                        self.assertEqual(SUMMARIZER.timing_result(rows["LEAKCTL-CYC"]), expected)
                        self.assertEqual(SUMMARIZER.timing_result(rows["GCMTAG-CYC"]), "✅ Pass")
                        # A flagged control does not count against the pass rate.
                        self.assertEqual(report["scopes"][0]["standard_failures"], 0)

    def test_informational_row_not_graded(self) -> None:
        names = SUMMARIZER.PRIMITIVES + SUMMARIZER.CYCLE_PRIMITIVES
        with tempfile.TemporaryDirectory() as temporary:
            stats_dir = Path(temporary)
            failures = frozenset({"LEAKCTL-CYC", "MLDSA44-KG"})
            (stats_dir / "kg_ctstats.json").write_text(json.dumps(
                fixture(failure="", names=names, failures=failures)), encoding="utf-8")
            report = SUMMARIZER.build_report(load(stats_dir))
            rows = {row["primitive"]: row for row in report["primitives"]}
            self.assertEqual(SUMMARIZER.timing_result(rows["MLDSA44-KG"]),
                             "ℹ️ Informational (not graded)")
            self.assertEqual(rows["MLDSA44-KG"]["standard_failures"], 1)
            # Neither the control nor the informational row counts as a failure.
            self.assertEqual(report["scopes"][0]["standard_failures"], 0)

    def test_any_subset_and_order_of_rows_is_accepted(self) -> None:
        layouts = {
            "legacy": SUMMARIZER.PRIMITIVES[:LEGACY_COUNT],
            "pq768": SUMMARIZER.PRIMITIVES[:PQ768_COUNT],
            "pq512": SUMMARIZER.PRIMITIVES[:PQ512_COUNT],
            "base": SUMMARIZER.PRIMITIVES,
            "full": FULL,
            "cyc-only": SUMMARIZER.CYCLE_PRIMITIVES,       # make CYC_ONLY=1
            "reversed": tuple(reversed(FULL)),
            "gap": FULL[:5] + FULL[9:],
            "odd-count": SUMMARIZER.PRIMITIVES[:LEGACY_COUNT + 1],
        }
        for label, names in layouts.items():
            with self.subTest(layout=label), tempfile.TemporaryDirectory() as temporary:
                stats_dir = Path(temporary)
                failures = frozenset({"LEAKCTL-CYC"})
                write(stats_dir, label, fixture(failure="", names=names, failures=failures))
                report = SUMMARIZER.build_report(load(stats_dir))
                rows = [row["primitive"] for row in report["primitives"]]
                # Every row is echoed, always in XTIMING's run order.
                self.assertEqual(rows, [name for name in FULL if name in names])

    def test_old_and_new_captures_summarize_per_primitive(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            stats_dir = Path(temporary)
            write(stats_dir, "old", fixture(count=LEGACY_COUNT))
            write(stats_dir, "new", fixture(failure="", names=FULL,
                                            failures=frozenset({"LEAKCTL-CYC"})))
            write(stats_dir, "cyc", fixture(failure="", names=SUMMARIZER.CYCLE_PRIMITIVES,
                                            failures=frozenset({"LEAKCTL-CYC"})))
            report = SUMMARIZER.build_report(load(stats_dir))
        rows = {row["primitive"]: row for row in report["primitives"]}
        self.assertEqual((rows["BYTES"]["profiles"], rows["BYTES"]["result"]), (2, "fail"))
        self.assertEqual(rows["MLKEM512-D"]["profiles"], 1)
        self.assertEqual(rows["GCMTAG-CYC"]["profiles"], 2)
        self.assertEqual(rows["GCMTAG-CYC"]["unit"], "CPU cycles")
        self.assertEqual(rows["LEAKCTL-CYC"]["result"], "control-detected")

    def test_unknown_row_is_parsed_graded_and_reported(self) -> None:
        names = SUMMARIZER.PRIMITIVES[:3] + ("FUTURE-ROW",)
        with tempfile.TemporaryDirectory() as temporary:
            stats_dir = Path(temporary)
            write(stats_dir, "future", fixture(failure="FUTURE-ROW", names=names))
            report = SUMMARIZER.build_report(load(stats_dir))
        rows = {row["primitive"]: row for row in report["primitives"]}
        self.assertEqual(list(rows)[-1], "FUTURE-ROW")
        self.assertFalse(rows["FUTURE-ROW"]["known"])
        self.assertEqual(rows["FUTURE-ROW"]["result"], "fail")
        self.assertEqual(report["scopes"][0]["standard_failures"], 1)

    def test_bad_row_is_skipped_and_the_rest_are_kept(self) -> None:
        profile = fixture(failure="")
        del profile["primitives"][2]["robust"]                  # malformed
        profile["primitives"].append(dict(profile["primitives"][0]))  # duplicate
        with tempfile.TemporaryDirectory() as temporary:
            stats_dir = Path(temporary)
            write(stats_dir, "partial", profile)
            profiles, problems = SUMMARIZER.load_profiles(stats_dir)
            report = SUMMARIZER.build_report(profiles, problems)
        self.assertEqual(len(problems), 2)
        self.assertIn("AESGCM-DV", problems[0])
        self.assertIn("duplicate", problems[1])
        names = [row["primitive"] for row in report["primitives"]]
        self.assertNotIn("AESGCM-DV", names)
        self.assertEqual(len(names), COUNT - 1)

    def test_missing_class_is_reported_not_fatal(self) -> None:
        profile = fixture(failure="", count=3)
        del profile["primitives"][1]["classes"]["edge"]
        with tempfile.TemporaryDirectory() as temporary:
            stats_dir = Path(temporary)
            write(stats_dir, "noedge", profile)
            report = SUMMARIZER.build_report(load(stats_dir))
        self.assertEqual(report["primitives"][1]["missing_classes"], ["edge"])

    def test_bad_file_does_not_hide_good_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            stats_dir = Path(temporary)
            write(stats_dir, "good", fixture(failure=""))
            (stats_dir / "broken_ctstats.json").write_text("{", encoding="utf-8")
            write(stats_dir, "otherformat", {**fixture(), "capture_format": "something-else"})
            profiles, problems = SUMMARIZER.load_profiles(stats_dir)
        self.assertEqual([p["source_file"] for p in profiles], ["good_ctstats.json"])
        self.assertEqual(len(problems), 2)

    def test_gate_and_whitepaper_read_the_same_rows(self) -> None:
        gate = load_module("check_timing_stats", ROOT / "tests/host/tls_timing/check_timing_stats.py")
        docs = load_module("generate_docs_data", ROOT / "docs/whitepaper/scripts/generate_docs_data.py")
        cases = {
            "clean": (frozenset({"LEAKCTL-CYC"}), 0),
            "control missed": (frozenset(), 1),
            "graded failure": (frozenset({"LEAKCTL-CYC", "GCMTAG-CYC"}), 1),
            "informational only": (frozenset({"LEAKCTL-CYC", "MLDSA44-KG"}), 0),
        }
        for label, (failures, expected) in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as temporary:
                stats_dir = Path(temporary)
                write(stats_dir, "new", fixture(failure="", names=FULL, failures=failures))
                write(stats_dir, "old", fixture(failure="", count=LEGACY_COUNT))
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(gate.main(stats_dir), expected)
                tex = docs.build_timing_appendix(stats_dir)
                for name in FULL:
                    self.assertIn(f"\\paragraph{{{docs.tex_escape(name)}}}", tex)
                self.assertIn("Positive control", tex)
                self.assertIn("CPU cycles", tex)
                self.assertNotIn("Rejected input", tex)
        with tempfile.TemporaryDirectory() as temporary:
            stats_dir = Path(temporary)
            write(stats_dir, "new", fixture(failure="", names=FULL,
                                            failures=frozenset({"LEAKCTL-CYC"})))
            (stats_dir / "broken_ctstats.json").write_text("{", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(gate.main(stats_dir), 2)
            self.assertIn("Rejected input", docs.build_timing_appendix(stats_dir))

    def test_cli_writes_json_csv_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stats_dir = root / "statistics" / "timing"
            output_dir = root / "build"
            stats_dir.mkdir(parents=True)
            (stats_dir / "capture_ctstats.json").write_text(
                json.dumps(fixture()), encoding="utf-8"
            )

            subprocess.run(
                [
                    sys.executable,
                    str(SUMMARIZER_PATH),
                    "--stats-dir",
                    str(stats_dir),
                    "--output-dir",
                    str(output_dir),
                ],
                check=True,
            )

            report = json.loads(
                (output_dir / "timing-statistics.json").read_text(encoding="utf-8")
            )
            markdown = (output_dir / "timing-statistics.md").read_text(
                encoding="utf-8"
            )
            self.assertEqual(report["scopes"][0]["standard_failures"], 1)
            self.assertTrue((output_dir / "timing-statistics.csv").is_file())
            self.assertIn("# TLS timing statistics", markdown)
            self.assertIn("## What this means", markdown)
            self.assertIn("acceptable CPU jitter margin", markdown)
            self.assertIn("24 of 32", markdown)
            self.assertIn("### TI-84 Plus CE / M", markdown)
            self.assertIn("| BYTES | clock() ticks | 1 | 0.00% | 0.50% | ❌ Fail |", markdown)

    def test_loads_and_aggregates_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            stats_dir = Path(temporary)
            (stats_dir / "first_ctstats.json").write_text(
                json.dumps(fixture()), encoding="utf-8"
            )
            (stats_dir / "second_ctstats.json").write_text(
                json.dumps(fixture(model="TI-84 Plus CE / L", failure="AESGCM-E")),
                encoding="utf-8",
            )

            report = SUMMARIZER.build_report(load(stats_dir))

        self.assertEqual(report["capture_format"], "cagscalclabs-ctstats-summary-v2")
        self.assertEqual(report["scopes"][0]["profiles"], 2)
        self.assertEqual(report["scopes"][0]["primitive_evaluations"], 2 * GRADED)
        self.assertEqual(report["scopes"][0]["standard_passes"], 2 * GRADED - 2)
        self.assertEqual(report["scopes"][0]["rigorous_passes"], 2 * GRADED)
        self.assertEqual([row["scope"] for row in report["scopes"][1:]], [
            "TI-84 Plus CE / L",
            "TI-84 Plus CE / M",
        ])
        self.assertEqual(report["primitives"][0]["standard_failures"], 1)
        self.assertEqual(report["primitives"][1]["standard_failures"], 1)
        self.assertEqual([row["model"] for row in report["models"]], [
            "TI-84 Plus CE / L",
            "TI-84 Plus CE / M",
        ])

    def test_rejects_inconsistent_stored_summary(self) -> None:
        profile = fixture()
        profile["summary"]["standard_passes"] = COUNT
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "bad_ctstats.json"
            path.write_text(json.dumps(profile), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "stored summary"):
                load(path.parent)


if __name__ == "__main__":
    unittest.main()
