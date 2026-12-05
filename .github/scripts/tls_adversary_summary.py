#!/usr/bin/env python3
"""Render the TLS adversarial coverage table (smoke or full campaign) for the GitHub Actions summary."""
from __future__ import annotations

import argparse
from itertools import combinations
import json
import math
import re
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


def campaign_cases(document) -> list[dict]:
    if not isinstance(document, dict) or not isinstance(document.get("probes"), list):
        return []
    return [case for case in document["probes"] if isinstance(case, dict)]


def load_campaigns(paths: list[Path]) -> tuple[list[dict], dict]:
    """Merge one campaign.json per shard; evidence paths are re-rooted next to
    each file, so a campaign downloaded from another runner still resolves."""
    cases: list[dict] = []
    info = {"mode": None, "planned": 0, "files": 0, "filtered": False, "shards": set(), "reproduction": {}}
    for path in paths:
        document = load_json(path)
        if not isinstance(document, dict):
            continue
        info["files"] += 1
        info["mode"] = document.get("mode", info["mode"] or "smoke")
        info["planned"] = max(info["planned"], int(document.get("planned_case_count") or 0))
        info["filtered"] |= bool(document.get("filtered"))
        info["shards"].add(document.get("shard", "1/1"))
        info["reproduction"].update(document.get("timing_reproduction") or {})
        for case in campaign_cases(document):
            local = path.parent / str(case.get("case_id", ""))
            if case.get("case_id") and local.is_dir():
                case = {**case, "evidence_directory": str(local)}
                if case.get("timing_analysis"):
                    case["timing_analysis"] = str(local / Path(case["timing_analysis"]).name)
            cases.append(case)
    return cases, info


def aead_status(cases: list[dict]) -> str:
    matched = [case for case in cases if case.get("probe") in {"aead-baseline", "aead-bitflip"}
               and not case.get("audit") and not case.get("reproduction")]
    if not matched:
        return "NOT RUN"
    passed = sum(case.get("status") in ("pass", "flaky") for case in matched)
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


ALPHA = 0.05   # significance level for the timing screens (Holm-adjusted for CCA)


def cca_comparisons(cases: list[dict]) -> tuple[list[dict], dict, dict]:
    """Pairwise offset comparisons of chosen-ciphertext response times.

    Returns (comparisons with exact-permutation and Holm-adjusted p, reaction
    counts per cipher, per-source variances). Timing is only compared between
    trials that ended the same way.
    """
    cca: dict[tuple[str, str, str], list[tuple[int, float]]] = {}
    reactions: dict[str, dict[str, int]] = {}
    for case in cases:
        if case.get("probe") != "aead-bitflip":
            continue
        directory = Path(str(case.get("evidence_directory", "")))
        cipher, offset = case.get("cipher"), case.get("offset")
        metric_name = f"tls_aead_{cipher}_offset_{offset}_response_ms"
        metrics = load_json(directory / "metrics.json") or {}
        value = metrics.get("tls", metrics).get(metric_name, {}).get("value")
        events = (load_json(directory / "proxy-events.json") or {}).get("events", [])
        cls, reaction = cca_reaction(events, float(value) if value is not None else None)
        ok = case.get("status") in ("pass", "flaky")
        if not ok:
            cls = f"failed/{cls}"
        # Every trial is counted, passed or not, so no ending is silently dropped.
        counts = reactions.setdefault(cipher, {})
        counts[cls] = counts.get(cls, 0) + 1
        if not ok:
            continue
        if value is not None:
            cca.setdefault(("emulator", cipher, cls), []).append((offset, float(value)))
        if reaction is not None:
            cca.setdefault(("proxy", cipher, cls), []).append((offset, reaction))

    comparisons: list[dict] = []
    variances: dict[str, list[float]] = {"emulator": [], "proxy": []}
    for (source, cipher, cls), rows in sorted(cca.items()):
        conditions = {}
        for offset in AEAD_CCA_OFFSETS:
            values = [row[1] for row in rows if row[0] == offset]
            conditions[offset] = values
            if values:
                variances[source].append(statistics.variance(values) if len(values) > 1 else 0.0)
        for left, right in combinations(AEAD_CCA_OFFSETS, 2):
            a, b = conditions[left], conditions[right]
            if len(a) < 2 or len(b) < 2:
                continue
            ma, mb = statistics.mean(a), statistics.mean(b)
            comparisons.append({"source": source, "cipher": cipher, "left": left, "right": right,
                                "delta": mb - ma, "pct": (mb - ma) * 100 / ma if ma else math.nan,
                                "p": exact_permutation_p(a, b), "cls": cls})
    order = sorted(range(len(comparisons)), key=lambda i: comparisons[i]["p"])
    running = 0.0
    for rank, index in enumerate(order):
        running = max(running, min(1.0, (len(order) - rank) * comparisons[index]["p"]))
        comparisons[index]["holm"] = running
    return comparisons, reactions, variances


def same_effect(first: dict, second: dict) -> bool:
    """The repeat shows the same comparison, significant, in the same direction."""
    return (all(first[k] == second[k] for k in ("source", "cipher", "left", "right", "cls"))
            and second["holm"] < ALPHA and (first["delta"] > 0) == (second["delta"] > 0))


def timing_report(cases: list[dict], reproduction: dict | None = None) -> tuple[str, str]:
    reproduction = reproduction or {}
    primary = [case for case in cases if not case.get("reproduction")]
    cpa = None
    cpa_case_seen = False
    cpa_passed = False
    for case in primary:
        if case.get("probe") == "aead-plaintext-timing":
            cpa_case_seen = True
            directory = Path(str(case.get("evidence_directory", "")))
            cpa = load_json(Path(case.get("timing_analysis") or directory / "timing-analysis.json"))
            cpa_passed = case.get("status") in ("pass", "flaky")
    comparisons, reactions, variances = cca_comparisons(primary)
    cca_parts = []
    if reactions:
        cca_parts.append("reactions " + ", ".join(
            f"{cipher.upper()}: " + " ".join(f"{cls} {n}" for cls, n in sorted(counts.items()))
            for cipher, counts in sorted(reactions.items())))
    for source in ("emulator", "proxy"):
        mine = [c for c in comparisons if c["source"] == source]
        if not mine:
            continue
        best = min(mine, key=lambda c: (c["holm"], c["p"], -abs(c["pct"])))
        variance_range = variances[source]
        variance_text = (f"variance {min(variance_range):.3f}–{max(variance_range):.3f} ms²; "
                         if variance_range else "")
        cca_parts.append(f"{source}: {variance_text}smallest p of {len(mine)}: "
                         f"{best['cipher'].upper()} [{best['cls']}] {best['left']} vs {best['right']}, "
                         f"Δ {best['delta']:.3f} ms ({best['pct']:.2f}%), p={best['p']:.4f}, Holm p={best['holm']:.4f}")
    cca_reproduced = False
    for block, outcome in sorted(reproduction.items()):
        if not block.startswith("aead-"):
            continue
        cca_reproduced |= bool(outcome.get("reproduced"))
        cca_parts.append(f"{block}: Holm p<{ALPHA} on first run ({outcome.get('first')}), re-ran the block: "
                         + ("REPRODUCED" if outcome.get("reproduced") else "did not reproduce")
                         + f" ({outcome.get('repeat')})")
    cca_status = aead_status(primary)
    if cca_reproduced:
        cca_status = "FAIL — timing difference reproduced"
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
        cpa_repro = reproduction.get("cpa")
        if cpa_repro:
            cpa_text += (f"; p<{ALPHA} on first run, repeated in a fresh session: "
                         + ("REPRODUCED" if cpa_repro.get("reproduced") else "did not reproduce")
                         + f" (Δ_blocked {cpa_repro.get('repeat_delta_ms', float('nan')):+.3f} ms, "
                         f"p={cpa_repro.get('repeat_p', float('nan')):.4f})")
            if cpa_repro.get("reproduced"):
                cpa_text = "FAIL — timing difference reproduced; " + cpa_text.partition("; ")[2]
    return cca_text, cpa_text


ICONS = {True: "\u2705", False: "\u274c", None: "\u23ed\ufe0f", "flaky": "\u26a0\ufe0f"}

# What each proxy probe does to the session (tests/security/tls_proxy.py).
PROBE_DETAIL = {
    "baseline": "Clean session through the proxy; must succeed",
    "split-record": "Server records split across many TCP segments; must still parse",
    "clienthello-flip": "Bit flipped in the ClientHello",
    "clienthello-duplicate": "ClientHello sent twice",
    "clienthello-truncate": "ClientHello truncated",
    "serverhello-flip": "Bit flipped in the ServerHello",
    "serverhello-drop": "ServerHello dropped",
    "client-finished-flip": "Bit flipped in the client Finished",
    "server-finished-flip": "Bit flipped in the server Finished",
    "keyshare-flip": "Hybrid key share corrupted",
    "keyshare-length": "Hybrid key share length corrupted",
    "mlkem-ciphertext-flip": "ML-KEM ciphertext corrupted",
    "hrr-flip": "Bit flipped in the HelloRetryRequest",
    "hrr-duplicate": "HelloRetryRequest replayed",
    "app-c2s-flip": "Bit flipped in a calculator record",
    "app-c2s-duplicate": "Calculator record replayed",
    "app-c2s-drop": "Calculator record dropped",
    "app-c2s-content-type": "Calculator record content type changed",
    "app-c2s-reorder": "Calculator records reordered",
    "app-c2s-truncate": "Calculator record truncated",
    "app-s2c-flip": "Bit flipped in a server record",
    "app-s2c-drop": "Server record dropped",
    "app-s2c-duplicate": "Server record replayed",
    "app-s2c-reorder": "Server records reordered",
    "app-s2c-ccs": "ChangeCipherSpec injected after the handshake",
    "app-s2c-content-type": "Server record content type changed",
    "app-s2c-flip-then-valid": "Corrupted server record followed by a valid one",
    "app-s2c-truncate": "Server record truncated",
    "app-s2c-oversize": "Oversized server record",
    "app-s2c-oversize-max": "65535-byte server record claim",
    "app-s2c-zero-length": "Zero-length record injected",
    "app-s2c-flip-rst": "Corrupted server record, then RST after the alert",
    "app-s2c-flip-blackhole": "Corrupted server record, then the alert is never acknowledged",
    "app-s2c-flip-repeat": "Six corrupted sessions, then a clean one",
    "app-s2c-flip-blackhole-repeat": "Six blackholed corrupted sessions, then a clean one",
    "app-s2c-oversize-max-repeat": "Six oversize-record sessions, then a clean one",
    "aead-baseline": "Clean AEAD session",
}
GROUP_LABEL = {"classical": "", "p256-hrr": "P-256 HRR", "hybrid": "hybrid ML-KEM", "mlkem": "ML-KEM"}
TIMING_PROBES = {"aead-bitflip", "aead-plaintext-timing"}


def case_row(case: dict) -> tuple[str, str, bool | str]:
    probe = str(case.get("probe", "?"))
    tags = [str(case.get("cipher", "gcm")).upper()]
    if GROUP_LABEL.get(case.get("group", "classical")):
        tags.append(GROUP_LABEL[case["group"]])
    name = f"{probe} ({', '.join(tags)})" + (" — secret audit" if case.get("audit") else "")
    detail = PROBE_DETAIL.get(probe, probe)
    status = case.get("status")
    passed = status in ("pass", "flaky")
    events = (load_json(Path(str(case.get("evidence_directory", ""))) / "proxy-events.json") or {}).get("events", [])
    if probe not in {"baseline", "split-record", "aead-baseline"} and events:
        ending, _ = cca_reaction(events, None)
        detail += f"; calculator ended with {ending}"
    attempts, failures = case.get("attempts", 1), case.get("failed_attempts", 0)
    if status == "flaky":
        detail += f"; failed {failures} of {attempts} attempts, did not reproduce"
    elif not passed:
        detail += f"; runner exit {case.get('returncode')}"
        if case.get("accepted_mutation"):
            detail += "; calculator kept sending data after the mutation (possible acceptance)"
        elif attempts > 1:
            detail += f"; reproduced on all {attempts} attempts"
    return name, detail, "flaky" if status == "flaky" else passed


def split_state(text: str) -> tuple[bool | None, str]:
    """('PASS (52/52 ...); stats' -> (True, '52/52 ...; stats')): the verdict goes in Result."""
    head, _, rest = text.partition(";")
    if head.startswith("NOT RUN"):
        return None, rest.strip() or "not run"
    state = head.startswith("PASS")
    detail = re.sub(r"^(PASS|FAIL / INCOMPLETE|FAIL)\s*(—\s*)?", "", text).strip()
    detail = re.sub(r"^\((.*?)\)(;|$)", r"\1\2", detail)
    return state, detail


def md(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def case_of(location: str) -> str:
    """'tls-campaign-shard-3/artifacts/adversarial-full/<case>/wire.pcap port 1#1' -> '<case>'."""
    path = location.split(" port ")[0]
    parts = Path(path).parts
    for index, part in enumerate(parts):
        if part.startswith("adversarial-") and index + 1 < len(parts):
            return parts[index + 1]
    return Path(path).parent.name or path


def describe_finding(kind: str, finding) -> str:
    if isinstance(finding, str):           # client_hello: "<path> port N#G: message"
        location, _, message = finding.partition(": ")
        message = message.replace(location, "")
        message = " ".join(case_of(word) if "/" in word else word for word in message.split())
        return f"{case_of(location)}: {message}"
    if kind in ("ram", "appvars", "wire"):
        where = {"ram": "RAM", "appvars": "AppVar", "wire": "capture"}[kind]
        offsets = ", ".join(finding.get("offsets", []))
        return (f"{case_of(finding.get('file', ''))}: {finding.get('secret')} found in {where} "
                f"{Path(finding.get('file', '')).name} at {offsets}")
    return f"{case_of(finding.get('connection', ''))}: {finding.get('problem')}"


AUDIT_EVIDENCE = {
    "ram": lambda e: f"{e.get('sessions_with_secrets', 0)} sessions' secrets searched in {e.get('ram_images', 0)} RAM images",
    "appvars": lambda e: f"searched {e.get('appvars', 0)} AppVars",
    "wire": lambda e: f"searched {e.get('pcaps', 0)} captures",
    "records": lambda e: (f"{e.get('decrypted_sessions', 0)} sessions decrypted"
                          + (f"; {e['unverifiable_record_tails']} ended under keys the peer never derived "
                             "(rejected handshake or diverged key exchange)"
                             if e.get("unverifiable_record_tails") else "")),
    "post_alert": lambda e: f"{e.get('decrypted_sessions', 0)} sessions checked",
    "client_hello": lambda e: (f"{e.get('client_hellos', 0)} ClientHellos; repeats across emulator boots "
                               f"(same snapshot, not a finding): {e.get('cross_boot_repeated_client_randoms', 0)}"),
}


def render(campaign_paths: list[Path], audit_path: Path | None = None) -> str:
    cases, info = load_campaigns(campaign_paths)
    cca_text, cpa_text = timing_report(cases, info["reproduction"])
    rows: list[tuple[str, str, bool | str | None]] = []
    for case in cases:
        if case.get("reproduction") or case.get("probe") in TIMING_PROBES or (
                case.get("probe") == "aead-baseline" and not case.get("audit")):
            continue   # summarised by the timing rows below
        rows.append(case_row(case))
    cca_state, cca_detail = split_state(cca_text)
    cpa_state, cpa_detail = split_state(cpa_text)
    rows.append(("Chosen-ciphertext timing (AES-GCM/CCM)", cca_detail, cca_state))
    rows.append(("Chosen-plaintext timing", cpa_detail, cpa_state))
    audit = load_json(audit_path) if audit_path else None
    if isinstance(audit, dict):
        evidence = audit.get("evidence", {})
        findings = audit.get("findings", {})
        keys = ("ram", "appvars", "wire", "records", "post_alert", "client_hello")
        for item, key in zip(audit.get("rows", []), keys):
            grade = {"Pass": True, "Fail": False}.get(item.get("grade"))
            found = findings.get(key, [])
            if found:
                shown = "; ".join(describe_finding(key, finding) for finding in found[:3])
                more = f" (+{len(found) - 3} more in secret-audit.json)" if len(found) > 3 else ""
                detail = f"{len(found)} finding(s): {shown}{more}"
            elif grade is None:
                detail = "no evidence to examine"
            else:
                detail = AUDIT_EVIDENCE[key](evidence)
            rows.append((f"Secret audit: {item.get('test')}", detail, grade))
    passed = sum(state is True or state == "flaky" for _, _, state in rows)
    failed = any(state is False for _, _, state in rows)
    complete = bool(info["planned"]) and len(cases) == info["planned"] and not info["filtered"]
    lines = [f"### {ICONS[not failed and complete]} Adversarial tests — {passed}/{len(rows)} passed", ""]
    if not complete:
        lines += [f"**Incomplete:** {len(cases)} of {info['planned']} planned cases reported "
                  f"from {info['files']} shard(s).", ""]
    lines += ["| Test | Detail | Result |", "|---|---|---|"]
    lines += [f"| {md(name)} | {md(detail)} | {ICONS[state]} |" for name, detail, state in rows]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", "--smoke-campaign", dest="campaigns", type=Path,
                        action="append", required=True, help="campaign.json; repeat once per shard")
    parser.add_argument("--secret-audit", type=Path, help="tests/security/secret_audit.py --output report")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(render(args.campaigns, args.secret_audit), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
