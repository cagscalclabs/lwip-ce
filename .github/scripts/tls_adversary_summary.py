#!/usr/bin/env python3
"""Render the TLS smoke-test coverage table for the GitHub Actions summary."""
from __future__ import annotations

import argparse
from itertools import combinations
import json
import math
from pathlib import Path
import statistics
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_nettests import (AEAD_CCA_OFFSETS, AEAD_CCA_REPEATS,  # noqa: E402
                          AEAD_CONTROL_REPEATS)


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


def campaign_status(cases: list[dict], probes: set[str], expected: int) -> str:
    matched = [case for case in cases if case.get("probe") in probes]
    if not matched:
        return "NOT RUN"
    passed = sum(case.get("status") == "pass" for case in matched)
    complete = len(matched) == expected
    return f"{'PASS' if complete and passed == expected else 'FAIL / INCOMPLETE'} ({passed}/{expected} probes passed)"


def aead_status(cases: list[dict]) -> str:
    matched = [case for case in cases if case.get("probe") in {"aead-baseline", "aead-bitflip"}]
    if not matched:
        return "NOT RUN"
    passed = sum(case.get("status") == "pass" for case in matched)
    expected_plan = {
        ("aead-baseline", cipher, None, repeat)
        for cipher in ("gcm", "ccm") for repeat in range(1, AEAD_CONTROL_REPEATS + 1)
    } | {
        ("aead-bitflip", cipher, offset, repeat)
        for cipher in ("gcm", "ccm") for offset in AEAD_CCA_OFFSETS
        for repeat in range(1, AEAD_CCA_REPEATS + 1)
    }
    expected = len(expected_plan)
    actual_plan = {
        (case.get("probe"), case.get("cipher"), case.get("offset"), case.get("repeat"))
        for case in matched
    }
    if (len(matched) != expected or passed != expected
            or actual_plan != expected_plan):
        return f"FAIL / INCOMPLETE — {passed}/{expected} cases passed ({len(matched)} reported)"
    offsets = ", ".join(str(o) for o in AEAD_CCA_OFFSETS)
    return (f"PASS ({passed}/{expected} trials; GCM and CCM, offsets {offsets}, "
            f"{AEAD_CCA_REPEATS} repeats each)")


def exact_permutation_p(left: list[float], right: list[float]) -> float:
    """Two-sided exact permutation p for a difference of means.

    Every relabelling is enumerated (the observed one included), so p is the
    plain fraction of arrangements at least as extreme; no +1 correction,
    which only Monte Carlo sampling needs."""
    pooled = left + right
    observed = abs(statistics.mean(left) - statistics.mean(right))
    extreme = total = 0
    for selected in combinations(range(len(pooled)), len(left)):
        selected = set(selected)
        a = statistics.mean(value for i, value in enumerate(pooled) if i in selected)
        b = statistics.mean(value for i, value in enumerate(pooled) if i not in selected)
        total += 1
        extreme += abs(a - b) >= observed - 1e-12
    return extreme / total


# Read timeout the calculator uses for the probe echo (tests/net/tls/src/main.c).
CCA_READ_TIMEOUT_MS = 3000


def cca_reaction(events: list[dict], emulator_ms: float | None) -> tuple[str, float | None]:
    """Classify how the calculator ended a bit-flip trial, from the proxy log.

    Returns (class, proxy reaction ms). The reaction time is that of the first
    termination signal: the first post-mutation client record if one was sent,
    else the FIN or RST. Classes: rst, fin, alert+rst, alert+fin, alert (no
    close seen), data-after-mutation (client sent a non-alert record:
    investigate, possible acceptance), timeout (no termination, or the
    calculator's own read timed out)."""
    def first(name: str, **match):
        return next((e for e in events if e.get("event") == name and e.get("direction", "c2s") == "c2s"
                     and all(e.get(k) == v for k, v in match.items())
                     and e.get("reaction_seconds") is not None), None)

    records = [e for e in events if e.get("event") == "client-record-after-mutation"
               and e.get("reaction_seconds") is not None]
    alert = next((e for e in records if e.get("likely_alert")), None)
    data = next((e for e in records if not e.get("likely_alert")), None)
    fin = first("client-fin")
    rst = first("forward-error")
    if emulator_ms is not None and emulator_ms >= CCA_READ_TIMEOUT_MS:
        return "timeout", None
    if data:
        return "data-after-mutation", data["reaction_seconds"] * 1000
    close = "fin" if fin else "rst" if rst else None
    close_event = fin or rst
    if alert:
        return ("alert+" + close if close else "alert"), alert["reaction_seconds"] * 1000
    if close:
        return close, close_event["reaction_seconds"] * 1000
    return "timeout", None


def timing_report(cases: list[dict]) -> tuple[str, str]:
    # (source, cipher, reaction class) -> [(offset, ms)]; timing is only ever
    # compared between trials that ended the same way.
    cca: dict[tuple[str, str, str], list[tuple[int, float]]] = {}
    reactions: dict[str, dict[str, int]] = {}
    cpa = None
    cpa_case_seen = False
    cpa_passed = False
    for case in cases:
        directory = Path(str(case.get("evidence_directory", "")))
        if case.get("probe") == "aead-plaintext-timing":
            cpa_case_seen = True
            path = Path(case.get("timing_analysis") or directory / "timing-analysis.json")
            cpa = load_json(path)
            cpa_passed = case.get("status") == "pass"
            continue
        if case.get("probe") != "aead-bitflip":
            continue
        cipher, offset = case.get("cipher"), case.get("offset")
        metric_name = f"tls_aead_{cipher}_offset_{offset}_response_ms"
        metrics = load_json(directory / "metrics.json") or {}
        value = metrics.get("tls", metrics).get(metric_name, {}).get("value")
        events = (load_json(directory / "proxy-events.json") or {}).get("events", [])
        cls, reaction = cca_reaction(events, float(value) if value is not None else None)
        if case.get("status") != "pass":
            cls = f"failed/{cls}"
        # Every trial is counted, passed or not, so no ending is silently dropped.
        counts = reactions.setdefault(cipher, {})
        counts[cls] = counts.get(cls, 0) + 1
        if case.get("status") != "pass":
            continue
        if value is not None:
            cca.setdefault(("emulator", cipher, cls), []).append((offset, float(value)))
        if reaction is not None:
            cca.setdefault(("proxy", cipher, cls), []).append((offset, reaction))

    comparisons = []
    variances: dict[str, list[float]] = {"emulator": [], "proxy": []}
    for (source, cipher, cls), rows in sorted(cca.items()):
        conditions = {}
        for offset in AEAD_CCA_OFFSETS:
            values = [row[1] for row in rows if row[0] == offset]
            conditions[offset] = values
            if values:
                variance = statistics.variance(values) if len(values) > 1 else 0.0
                variances[source].append(variance)
        for left, right in combinations(AEAD_CCA_OFFSETS, 2):
            a, b = conditions[left], conditions[right]
            if len(a) < 2 or len(b) < 2:
                continue
            ma, mb = statistics.mean(a), statistics.mean(b)
            comparisons.append((source, cipher, left, right, mb-ma,
                                (mb-ma)*100/ma if ma else math.nan,
                                exact_permutation_p(a, b), cls))
    order = sorted(range(len(comparisons)), key=lambda i: comparisons[i][6])
    adjusted = [0.0] * len(comparisons)
    running = 0.0
    for rank, index in enumerate(order):
        running = max(running, min(1.0, (len(order) - rank) * comparisons[index][6]))
        adjusted[index] = running
    cca_parts = []
    if reactions:
        cca_parts.append("reactions " + ", ".join(
            f"{cipher.upper()}: " + " ".join(f"{cls} {n}" for cls, n in sorted(counts.items()))
            for cipher, counts in sorted(reactions.items())))
    for source in ("emulator", "proxy"):
        source_indices = [i for i, row in enumerate(comparisons) if row[0] == source]
        if not source_indices:
            continue
        best = min(source_indices, key=lambda i: (adjusted[i], comparisons[i][6], -abs(comparisons[i][5])))
        _, cipher, left, right, delta, pct, p, cls = comparisons[best]
        variance_range = variances[source]
        variance_text = (f"variance {min(variance_range):.3f}–{max(variance_range):.3f} ms²; "
                         if variance_range else "")
        cca_parts.append(f"{source}: {variance_text}smallest p of {len(source_indices)}: "
                         f"{cipher.upper()} [{cls}] {left} vs {right}, "
                         f"Δ {delta:.3f} ms ({pct:.2f}%), p={p:.4f}, Holm p={adjusted[best]:.4f}")
    cca_status = aead_status(cases)
    cca_text = f"{cca_status}; {'; '.join(cca_parts)}" if cca_parts else f"{cca_status}; timing data unavailable"

    if not isinstance(cpa, dict):
        cpa_text = "FAIL — no timing data" if cpa_case_seen and not cpa_passed else "NOT RUN"
    else:
        block = cpa["blocked_comparison"]
        a = block["class_A_batch"]
        b = block["class_B_batch"]
        blocked = block["mean_B_minus_A_ms_per_100_record_batch"]
        unblocked = b["mean_ms"] - a["mean_ms"]
        cpa_text = (f"{'PASS' if cpa_passed else 'FAIL'} ({cpa['chosen_plaintext']['verified_records_each_direction']:,} records); "
                    f"A mean {a['mean_ms']:.3f} ms/100 (variance {a['variance_ms2']:.3f} ms²), "
                    f"B mean {b['mean_ms']:.3f} ms/100 (variance {b['variance_ms2']:.3f} ms²); "
                    f"Δ_blocked {blocked:+.3f} ms ({blocked * 100 / a['mean_ms']:+.2f}%), "
                    f"p={block['two_sided_p_student_t']:.4f} (Student t, {block['blocks']} blocks); "
                    f"Δ_unblocked {unblocked:+.3f} ms ({unblocked * 100 / a['mean_ms']:+.2f}%, untested)")
    return cca_text, cpa_text


def render(net_results: Path, campaign_path: Path) -> str:
    tests = tls_tests(load_json(net_results))
    cases = campaign_cases(load_json(campaign_path))
    cca_state, cpa_state = timing_report(cases)
    rows = [
        (
            "Supported cipher and group negotiation",
            "Negotiate TLS 1.3 PSK cipher suites and supported key-exchange groups.",
            test_status(tests, (" negotiated ",)),
        ),
        (
            "Negotiation and authentication rejection",
            "Reject invalid PSKs and identities, unsupported algorithms, and TLS 1.2-only peers.",
            test_status(tests, ("wrong psk", "unknown psk", "aes-256 only", "p-384 only", "tls 1.2-only")),
        ),
        (
            "TLS session and application behavior",
            "Check KeyUpdate, ALPN, ticket resumption, and application data transfer.",
            test_status(tests, ("keyupdate", "alpn", "ticket", "resumed", "128 kib")),
        ),
        (
            "Handshake and key-share mutation probes",
            "Flip a ClientHello bit and check handshake rejection.",
            campaign_status(cases, {"clienthello-flip"}, 1),
        ),
        (
            "Application-record mutation and framing probes",
            "Mutate encrypted application records in both directions and check rejection.",
            campaign_status(cases, {"app-c2s-flip", "app-s2c-flip"}, 2),
        ),
        (
            "TCP record segmentation control",
            "Verify TLS record parsing when a record arrives across many TCP segments.",
            "NOT RUN",
        ),
        (
            "Chosen-ciphertext AES-GCM/AES-CCM invalid-record timing screen",
            "Flip ciphertext and tag bits in AES-GCM and AES-CCM records; compare invalid-record response timing.",
            cca_state,
        ),
        (
            "Chosen-plaintext network timing screen",
            "Compare outbound timing for randomized equal-length plaintext classes in one TLS session.",
            cpa_state,
        ),
    ]
    lines = [
        "<details>",
        "<summary><b>NETTEST — TLS adversarial-testing</b></summary>",
        "",
        "CI runs a reduced smoke-test subset; the thorough stress test is run locally.",
        "",
        "| Test | Purpose | Result |",
        "|---|---|---|",
    ]
    lines.extend(f"| {name} | {purpose} | **{state}** |" for name, purpose, state in rows)
    lines.extend(["", "</details>", ""])
    return "\n".join(lines) + "\n"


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
