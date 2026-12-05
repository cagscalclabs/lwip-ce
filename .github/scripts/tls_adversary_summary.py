#!/usr/bin/env python3
"""Render the TLS smoke-test coverage table for the GitHub Actions summary."""
from __future__ import annotations

import argparse
from itertools import combinations
import json
import math
from pathlib import Path
import statistics


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def tls_tests(document) -> list[dict]:
    if not isinstance(document, list):
        return []
    for module in document:
        if not isinstance(module, dict) or module.get("module") != "net":
            continue
        for unit in module.get("units", []):
            if isinstance(unit, dict) and unit.get("unit") == "tls":
                return [test for test in unit.get("tests", []) if isinstance(test, dict)]
    return []


def test_status(tests: list[dict], needles: tuple[str, ...]) -> str:
    matched = [test for test in tests
               if any(needle in str(test.get("test", "")).casefold() for needle in needles)]
    if not matched:
        return "NOT RUN — no matching NETTLS results"
    states = {str(test.get("status", "")).casefold() for test in matched}
    if "fail" in states:
        return "FAIL"
    if states <= {"pass"}:
        return "PASS"
    return "PARTIAL — one or more checks skipped"


def campaign_cases(document) -> list[dict]:
    if not isinstance(document, dict) or not isinstance(document.get("probes"), list):
        return []
    return [case for case in document["probes"] if isinstance(case, dict)]


def campaign_status(cases: list[dict], probes: set[str]) -> str:
    matched = [case for case in cases if case.get("probe") in probes]
    if not matched:
        return "NOT RUN"
    if any(case.get("status") != "pass" for case in matched):
        return "FAIL"
    return "PASS — smoke only"


def aead_status(cases: list[dict]) -> str:
    matched = [case for case in cases if case.get("probe") in {"aead-baseline", "aead-bitflip"}]
    if not matched:
        return "NOT RUN"
    expected = 16  # 2 ciphers x (2 controls + 3 offsets x 2 repeats)
    passed = sum(case.get("status") == "pass" for case in matched)
    expected_plan = {
        ("aead-baseline", cipher, None, repeat)
        for cipher in ("gcm", "ccm") for repeat in (1, 2)
    } | {
        ("aead-bitflip", cipher, offset, repeat)
        for cipher in ("gcm", "ccm") for offset in (0, 7, 22) for repeat in (1, 2)
    }
    actual_plan = {
        (case.get("probe"), case.get("cipher"), case.get("offset"), case.get("repeat"))
        for case in matched
    }
    if (len(matched) != expected or passed != expected
            or actual_plan != expected_plan):
        return f"FAIL / INCOMPLETE — {passed}/{expected} cases passed ({len(matched)} reported)"
    return ("PASS — smoke only; 16 cases, two controls per cipher and two flips at each "
            "of byte offsets 0, 7, and 22 for GCM and CCM; see exploratory timing below")


def exact_permutation_p(left: list[float], right: list[float]) -> float:
    pooled = left + right
    observed = abs(statistics.mean(left) - statistics.mean(right))
    extreme = total = 0
    for selected in combinations(range(len(pooled)), len(left)):
        selected = set(selected)
        a = statistics.mean(value for i, value in enumerate(pooled) if i in selected)
        b = statistics.mean(value for i, value in enumerate(pooled) if i not in selected)
        total += 1
        extreme += abs(a - b) >= observed - 1e-12
    return (extreme + 1) / (total + 1)


def timing_report(cases: list[dict]) -> tuple[str, str]:
    cca: dict[tuple[str, str], list[tuple[int, float]]] = {}
    cpa = None
    for case in cases:
        directory = Path(str(case.get("evidence_directory", "")))
        if case.get("probe") == "aead-plaintext-timing":
            path = Path(case.get("timing_analysis") or directory / "timing-analysis.json")
            cpa = load_json(path)
            continue
        if case.get("probe") != "aead-bitflip" or case.get("status") != "pass":
            continue
        cipher, offset = case.get("cipher"), case.get("offset")
        metric_name = f"tls_aead_{cipher}_offset_{offset}_response_ms"
        metrics = load_json(directory / "metrics.json") or {}
        value = metrics.get("tls", metrics).get(metric_name, {}).get("value")
        events_doc = load_json(directory / "proxy-events.json") or {}
        events = events_doc.get("events", [])
        reaction = next((e.get("reaction_seconds") for e in events
                         if e.get("event") == "forward-error" and e.get("direction") == "c2s"
                         and e.get("reaction_seconds") is not None), None)
        if value is not None and reaction is not None:
            cca.setdefault(("emulator", cipher), []).append((offset, float(value)))
            cca.setdefault(("proxy", cipher), []).append((offset, float(reaction) * 1000))

    lines = ["", "### Timing measurements (exploratory CI smoke data)", "",
             "CCA uses two observations per invalid-record byte offset. Pairwise p-values are exact two-sided permutation values, unadjusted; the sample is too small for a security conclusion.", "",
             "| CCA source | Cipher | Offset | n | Mean (ms) | Variance (ms²) |",
             "|---|---|---:|---:|---:|---:|"]
    comparisons = []
    for (source, cipher), rows in sorted(cca.items()):
        conditions = {}
        for offset in (0, 7, 22):
            values = [row[1] for row in rows if row[0] == offset]
            conditions[offset] = values
            if values:
                variance = statistics.variance(values) if len(values) > 1 else 0.0
                lines.append(f"| {source} | {cipher.upper()} | {offset} | {len(values)} | {statistics.mean(values):.3f} | {variance:.3f} |")
        for left, right in ((0, 7), (0, 22), (7, 22)):
            a, b = conditions[left], conditions[right]
            if len(a) < 2 or len(b) < 2:
                continue
            ma, mb = statistics.mean(a), statistics.mean(b)
            comparisons.append((source, cipher, left, right, mb-ma,
                                (mb-ma)*100/ma if ma else math.nan,
                                exact_permutation_p(a, b)))
    order = sorted(range(len(comparisons)), key=lambda i: comparisons[i][6])
    adjusted = [0.0] * len(comparisons)
    running = 0.0
    for rank, index in enumerate(order):
        running = max(running, min(1.0, (len(order) - rank) * comparisons[index][6]))
        adjusted[index] = running
    lines.extend(["", "| CCA source | Cipher | Comparison | Δ mean (ms) | Δ (%) | p raw | p Holm |",
                  "|---|---|---|---:|---:|---:|---:|"])
    for i, (source, cipher, left, right, delta, pct, p) in enumerate(comparisons):
        lines.append(f"| {source} | {cipher.upper()} | {left} vs {right} | {delta:.3f} | {pct:.2f}% | {p:.4f} | {adjusted[i]:.4f} |")

    if not isinstance(cpa, dict):
        cpa_text = "NOT RUN"
    else:
        block = cpa["blocked_comparison"]
        a = block["class_A_batch"]
        b = block["class_B_batch"]
        cpa_text = (f"PASS — smoke only; {cpa['chosen_plaintext']['verified_records_each_direction']:,} records; "
                    f"A mean {a['mean_ms']:.3f} ms/100 (variance {a['variance_ms2']:.3f} ms²), "
                    f"B mean {b['mean_ms']:.3f} ms/100 (variance {b['variance_ms2']:.3f} ms²), "
                    f"Δ {block['mean_B_minus_A_ms_per_100_record_batch']:.3f} ms "
                    f"({block['percent_B_minus_A_vs_A']:.2f}%), p={block['two_sided_p_student_t']:.4f} "
                    f"(Student t, {block['blocks']} blocks)")
        lines.extend(["", "Chosen-plaintext used 100-record batches; the p-value is a blocked Student t comparison across randomized blocks.", ""])
        lines.append("| CPA class | Mean (ms/100 records) | Variance (ms²) | n batches |")
        lines.append("|---|---:|---:|---:|")
        lines.append(f"| A | {a['mean_ms']:.3f} | {a['variance_ms2']:.3f} | {a['n']} |")
        lines.append(f"| B | {b['mean_ms']:.3f} | {b['variance_ms2']:.3f} | {b['n']} |")
        lines.append(f"| B−A | {block['mean_B_minus_A_ms_per_100_record_batch']:.3f} ms ({block['percent_B_minus_A_vs_A']:.2f}%), p={block['two_sided_p_student_t']:.4f}, df={block['degrees_of_freedom']} | | |")
    return cpa_text, "\n".join(lines)


def render(net_results: Path, campaign_path: Path) -> str:
    tests = tls_tests(load_json(net_results))
    cases = campaign_cases(load_json(campaign_path))
    cpa_state, timing_details = timing_report(cases)
    rows = [
        (
            "Supported cipher and group negotiation",
            "Exercise TLS 1.3 PSK cipher/group negotiation, including classical and required hybrid/standalone ML-KEM groups.",
            test_status(tests, (" negotiated ",)),
        ),
        (
            "Negotiation and authentication rejection",
            "Reject wrong PSKs, unknown identities, unsupported AES-256/P-384, and TLS 1.2-only peers.",
            test_status(tests, ("wrong psk", "unknown psk", "aes-256 only", "p-384 only", "tls 1.2-only")),
        ),
        (
            "TLS session and application behavior",
            "Exercise KeyUpdate, ALPN, ticket resumption, and a 128 KiB transfer.",
            test_status(tests, ("keyupdate", "alpn", "ticket", "resumed", "128 kib")),
        ),
        (
            "Handshake and key-share mutation probes",
            "Flip a ClientHello bit. Key-share and other handshake mutations are outside this CI smoke subset.",
            campaign_status(cases, {"clienthello-flip"}),
        ),
        (
            "Application-record mutation and framing probes",
            "Flip client-to-server and server-to-client application records. Replay, drop, reorder, and truncation probes are not in this subset.",
            campaign_status(cases, {"app-c2s-flip", "app-s2c-flip"}),
        ),
        (
            "TCP record segmentation control",
            "Split a valid TLS record across one-byte TCP writes.",
            "NOT RUN — excluded from the CI smoke subset",
        ),
        (
            "Chosen-ciphertext AES-GCM/AES-CCM invalid-record timing screen",
            "For GCM and CCM, run two valid controls and flip one selected bit at byte offsets 0, 7, and 22 twice per offset.",
            aead_status(cases),
        ),
        (
            "Chosen-plaintext network timing screen",
            "Compare outbound timing for randomized equal-length plaintext classes in one 100,000-record TLS session.",
            cpa_state,
        ),
    ]
    lines = [
        "## TLS adversarial test coverage",
        "",
        "**These CI checks are smoke tests, not a thorough stress test or evidence that TLS is free of side channels.**",
        "",
        "| Test | What it was intended to test | State and observation |",
        "|---|---|---|",
    ]
    lines.extend(f"| {name} | {purpose} | **{state}** |" for name, purpose, state in rows)
    lines.append("")
    return "\n".join(lines) + timing_details


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-results", type=Path, required=True)
    parser.add_argument("--smoke-campaign", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(render(args.net_results, args.smoke_campaign), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
