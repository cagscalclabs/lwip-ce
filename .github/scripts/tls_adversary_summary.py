#!/usr/bin/env python3
"""Render the TLS adversarial coverage table (smoke or full campaign) for the GitHub Actions summary."""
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


def load_campaigns(paths: list[Path]) -> tuple[list[dict], dict]:
    """Merge one campaign.json per shard; evidence paths are re-rooted next to
    each file, so a campaign downloaded from another runner still resolves."""
    cases: list[dict] = []
    info = {"mode": None, "planned": 0, "files": 0, "filtered": False, "shards": set()}
    for path in paths:
        document = load_json(path)
        if not isinstance(document, dict):
            continue
        info["files"] += 1
        info["mode"] = document.get("mode", info["mode"] or "smoke")
        info["planned"] = max(info["planned"], int(document.get("planned_case_count") or 0))
        info["filtered"] |= bool(document.get("filtered"))
        info["shards"].add(document.get("shard", "1/1"))
        for case in campaign_cases(document):
            local = path.parent / str(case.get("case_id", ""))
            if case.get("case_id") and local.is_dir():
                case = {**case, "evidence_directory": str(local)}
                if case.get("timing_analysis"):
                    case["timing_analysis"] = str(local / Path(case["timing_analysis"]).name)
            cases.append(case)
    return cases, info


def campaign_status(cases: list[dict], probes: set[str], expected: int | None = None) -> str:
    matched = [case for case in cases if case.get("probe") in probes]
    if not matched:
        return "NOT RUN"
    if expected is None:
        expected = len(matched)
    passed = sum(case.get("status") == "pass" for case in matched)
    complete = len(matched) == expected
    return f"{'PASS' if complete and passed == expected else 'FAIL / INCOMPLETE'} ({passed}/{expected} probes passed)"


def aead_status(cases: list[dict]) -> str:
    matched = [case for case in cases if case.get("probe") in {"aead-baseline", "aead-bitflip"}
               and not case.get("audit")]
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


def matching(predicate):
    return lambda cases: [case for case in cases if predicate(str(case.get("probe", "")), case)]


def group_status(matched: list[dict]) -> str:
    if not matched:
        return "NOT RUN"
    passed = sum(case.get("status") == "pass" for case in matched)
    state = "PASS" if passed == len(matched) else "FAIL"
    failed = [case.get("case_id", "?") for case in matched if case.get("status") != "pass"]
    detail = f" — failed: {', '.join(failed[:6])}{' …' if len(failed) > 6 else ''}" if failed else ""
    return f"{state} ({passed}/{len(matched)}){detail}"


FULL_ROWS = (
    ("Handshake message mutation",
     "Flip, truncate, duplicate and drop ClientHello/ServerHello/Finished; the handshake must abort.",
     matching(lambda p, c: p.startswith(("clienthello-", "serverhello-")) or p.endswith("-finished-flip"))),
    ("Key-share and ML-KEM mutation",
     "Corrupt hybrid key shares (value and length) and the ML-KEM ciphertext.",
     matching(lambda p, c: p.startswith("keyshare-") or p == "mlkem-ciphertext-flip")),
    ("HelloRetryRequest mutation",
     "Corrupt and replay the P-256 HelloRetryRequest.",
     matching(lambda p, c: p.startswith("hrr-"))),
    ("Client-to-server record mutation",
     "Flip, truncate, duplicate, drop, reorder and retype the calculator's records at the server.",
     matching(lambda p, c: p.startswith("app-c2s-"))),
    ("Server-to-client record attacks and fatal alerts",
     "Flipped, truncated, oversized, zero-length, CCS, reordered and replayed records; "
     "RST/blackhole after the alert; repeated attack sessions then a clean one.",
     matching(lambda p, c: p.startswith("app-s2c-"))),
    ("TCP record segmentation control",
     "A record split across many TCP segments must still parse.",
     matching(lambda p, c: p == "split-record" and not c.get("audit"))),
    ("Clean sessions per key-exchange profile",
     "Unmodified sessions (classical, P-256 HRR, hybrid, ML-KEM; GCM and CCM) for the secret audit.",
     matching(lambda p, c: p == "baseline" or bool(c.get("audit")))),
)


def render(net_results: Path | None, campaign_paths: list[Path], audit_path: Path | None = None) -> str:
    tests = tls_tests(load_json(net_results)) if net_results else []
    cases, info = load_campaigns(campaign_paths)
    cca_state, cpa_state = timing_report(cases)
    rows = []
    if net_results:
        rows += [
            ("Supported cipher and group negotiation",
             "Negotiate TLS 1.3 PSK cipher suites and supported key-exchange groups.",
             test_status(tests, (" negotiated ",))),
            ("Negotiation and authentication rejection",
             "Reject invalid PSKs and identities, unsupported algorithms, and TLS 1.2-only peers.",
             test_status(tests, ("wrong psk", "unknown psk", "aes-256 only", "p-384 only", "tls 1.2-only"))),
            ("TLS session and application behavior",
             "Check KeyUpdate, ALPN, ticket resumption, and application data transfer.",
             test_status(tests, ("keyupdate", "alpn", "ticket", "resumed", "128 kib"))),
        ]
    if info["mode"] == "full":
        rows += [(name, purpose, group_status(select(cases))) for name, purpose, select in FULL_ROWS]
    else:
        rows += [
            ("Handshake and key-share mutation probes",
             "Flip a ClientHello bit and check handshake rejection.",
             campaign_status(cases, {"clienthello-flip"}, 1)),
            ("Application-record mutation and framing probes",
             "Mutate encrypted application records in both directions and check rejection.",
             campaign_status(cases, {"app-c2s-flip", "app-s2c-flip"}, 2)),
            ("TCP record segmentation control",
             "Verify TLS record parsing when a record arrives across many TCP segments.",
             "NOT RUN"),
        ]
    rows += [
        ("Chosen-ciphertext AES-GCM/AES-CCM invalid-record timing screen",
         "Flip ciphertext and tag bits in AES-GCM and AES-CCM records; compare invalid-record response timing.",
         cca_state),
        ("Chosen-plaintext network timing screen",
         "Compare outbound timing for randomized equal-length plaintext classes in one TLS session.",
         cpa_state),
    ]
    audit = load_json(audit_path) if audit_path else None
    if isinstance(audit, dict):
        for item in audit.get("rows", []):
            findings = audit.get("findings", {})
            rows.append((f"Secret audit: {item.get('test')}", "Key-log ground truth vs RAM, AppVars, wire and records.",
                         {"Pass": "PASS", "Fail": "FAIL", "Skipped": "NOT RUN — no evidence"}.get(item.get("grade"), "?")))
        evidence = audit.get("evidence", {})
    else:
        findings, evidence = {}, {}
    title = "full campaign" if info["mode"] == "full" else "smoke subset"
    complete = (info["planned"] and len(cases) == info["planned"] and not info["filtered"])
    lines = [
        "<details>",
        f"<summary><b>TLS adversarial testing — {title}</b></summary>",
        "",
        (f"{len(cases)} of {info['planned']} planned cases reported from {info['files']} shard(s)"
         + ("." if complete else " — **INCOMPLETE**.")),
        "",
        "| Test | Purpose | Result |",
        "|---|---|---|",
    ]
    lines.extend(f"| {name} | {purpose} | **{state}** |" for name, purpose, state in rows)
    if evidence:
        lines += ["", "Secret-audit evidence: " + ", ".join(f"{k} {v}" for k, v in evidence.items())]
    for name, items in findings.items():
        for item in items[:5]:
            lines.append(f"- finding [{name}]: `{json.dumps(item) if isinstance(item, dict) else item}`")
    lines.extend(["", "</details>", ""])
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-results", type=Path, help="NETTEST results (adds negotiation rows)")
    parser.add_argument("--campaign", "--smoke-campaign", dest="campaigns", type=Path,
                        action="append", required=True, help="campaign.json; repeat once per shard")
    parser.add_argument("--secret-audit", type=Path, help="tests/security/secret_audit.py --output report")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(render(args.net_results, args.campaigns, args.secret_audit), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
