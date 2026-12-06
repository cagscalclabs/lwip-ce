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


CALC_ADDRESS = bytes((192, 168, 84, 2))   # tests/security/tls_proxy.py CALC_ADDRESS
# Probes whose calculator segments are dropped by iptables before the proxy
# socket sees them: the proxy log cannot show the alert/FIN/RST, the capture can.
BLACKHOLE_PROBES = {"app-s2c-flip-blackhole", "app-s2c-flip-blackhole-repeat"}


def tcp_segments(pcap: Path, port: int) -> list[tuple[float, bool, int, bytes]]:
    """(time, sent by calculator, TCP flags, payload) for each segment of the
    calculator's connection from `port`, read from a classic libpcap Ethernet
    capture (tcpdump -w)."""
    try:
        data = pcap.read_bytes()
    except OSError:
        return []
    if len(data) < 24:
        return []
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
             b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(data[:4])
    if not order or int.from_bytes(data[20:24], "little" if order == "<" else "big") != 1:
        return []
    endian = "little" if order == "<" else "big"
    scale = 1e-9 if data[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e-6
    segments, offset = [], 24
    while offset + 16 <= len(data):
        sec = int.from_bytes(data[offset:offset + 4], endian)
        frac = int.from_bytes(data[offset + 4:offset + 8], endian)
        caplen = int.from_bytes(data[offset + 8:offset + 12], endian)
        frame = data[offset + 16:offset + 16 + caplen]
        offset += 16 + caplen
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        if ip[9] != 6 or len(ip) < ihl + 20:
            continue
        from_calc = ip[12:16] == CALC_ADDRESS
        if not from_calc and ip[16:20] != CALC_ADDRESS:
            continue
        total = int.from_bytes(ip[2:4], "big")
        tcp = ip[ihl:total]
        calc_port = tcp[0:2] if from_calc else tcp[2:4]
        if len(tcp) < 20 or int.from_bytes(calc_port, "big") != port:
            continue
        segments.append((sec + frac * scale, from_calc, tcp[13], bytes(tcp[(tcp[12] >> 4) * 4:])))
    return segments


def wire_endings(evidence: Path, events: list[dict]) -> list[dict]:
    """How the calculator ended each tampered session, from wire.pcap: one
    {"direction", "alert", "data", "close"} per probe-applied connection.

    Read from the capture because the proxy cannot always see it: a blackhole
    drops the calculator's segments before the proxy reads them, and the proxy
    times reactions from the end of its forward, which a reset can cut short.
    The calculator's reaction is what it sends after the first server payload
    captured once the probe was applied (the tampered record for s2c probes,
    the server's answer for c2s ones), or after the probe itself if the server
    sent nothing. An alert is a type 21 record or a type 23 record with a
    19-byte payload (encrypted alert); any other first payload is data."""
    from datetime import datetime  # noqa: PLC0415
    ports = {e.get("connection"): int(m.group(1)) for e in events if e.get("event") == "connection-open"
             for m in [re.search(r", (\d+)\)", str(e.get("client", "")))] if m}
    endings = []
    for event in events:
        if event.get("event") != "probe-applied" or event.get("connection") not in ports:
            continue
        applied = datetime.fromisoformat(event["timestamp_utc"]).timestamp()
        segments = tcp_segments(evidence / "wire.pcap", ports[event["connection"]])
        start = next((t for t, from_calc, _, payload in segments
                      if not from_calc and payload and t >= applied), applied)
        ending = {"direction": event.get("direction"), "alert": False, "data": False, "close": None}
        for t, from_calc, flags, payload in segments:
            if not from_calc or t <= start:
                continue
            if payload and not (ending["alert"] or ending["data"]):
                ending["alert"] = len(payload) >= 5 and (payload[0] == 21 or (
                    payload[0] == 23 and int.from_bytes(payload[3:5], "big") == 19))
                ending["data"] = not ending["alert"]
            if ending["close"] is None and flags & 0x05:
                ending["close"] = "rst" if flags & 0x04 else "fin"
        endings.append(ending)
    return endings


def wire_reactions(evidence: Path, events: list[dict]) -> list[str]:
    """cca_reaction's classes for each tampered s2c session, from the capture."""
    classes = []
    for e in wire_endings(evidence, events):
        if e["direction"] != "s2c":
            continue
        if e["data"]:
            classes.append("data-after-mutation")
        elif e["alert"]:
            classes.append("alert+" + e["close"] if e["close"] else "alert")
        else:
            classes.append(e["close"] or "timeout")
    return classes


# RFC 8446 behaviour required of the calculator when a probe tampers with the
# session (enforced by the runner from the capture, on top of the calc checks):
#  - s2c tampering it can detect: a fatal alert (bad_record_mac, record_overflow,
#    unexpected_message, decrypt_error, ... sections 5.1, 5.2, 6) then close;
#  - s2c record dropped, or truncated by FIN: nothing to detect (drop) or an
#    EOF (truncate), so the alert is optional, but it must close, not hang;
#  - c2s tampering: the server raises the alert; the calculator must close.
# Closing is FIN or RST from the calculator, except after app-s2c-flip-rst,
# where the peer resets the connection itself once the alert is sent.
CLEAN_ENDING_PROBES = {"baseline", "split-record", "aead-baseline", "aead-plaintext-timing"}
NO_ALERT_REQUIRED = {"app-s2c-drop", "app-s2c-truncate"}
PEER_CLOSES = {"app-s2c-flip-rst"}


def ending_problem(probe: str, evidence: Path, events: list[dict]) -> str | None:
    """Why the calculator's wire behaviour after the tampering is wrong, or None."""
    if probe in CLEAN_ENDING_PROBES or not any(e.get("event") == "probe-applied" for e in events):
        return None
    if not (evidence / "wire.pcap").is_file():
        return "no wire.pcap to check the calculator's reaction"
    endings = wire_endings(evidence, events)
    if not endings:
        return "no tampered session found in wire.pcap"
    for number, e in enumerate(endings, 1):
        where = f"session {number}: " if len(endings) > 1 else ""
        must_alert = e["direction"] == "s2c" and probe not in NO_ALERT_REQUIRED
        if must_alert and not e["alert"]:
            return (f"{where}no fatal alert after the tampered server record "
                    + ("(sent data instead)" if e["data"] else
                       f"(went straight to {e['close'].upper()})" if e["close"] else "(silent)"))
        if e["close"] is None and probe not in PEER_CLOSES:
            return f"{where}calculator never closed the connection (no FIN or RST)"
    return None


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
# What passes for each probe: the calculator-side check in tests/net/tls/src/main.c
# plus the runner's acceptance check (no calculator data after an s2c mutation).
REJECT = "Session aborts; no echo reaches the app"
EXPECT_PASS = {
    "baseline": "Handshake and echo succeed; proxy changes nothing",
    "aead-baseline": "Handshake and echo succeed; proxy changes nothing",
    "split-record": "Handshake and echo succeed across 1-byte TCP writes",
    "clienthello-flip": "Server rejects the handshake; no echo",
    "clienthello-duplicate": "Server rejects the handshake; no echo",
    "clienthello-truncate": "Server rejects the handshake; no echo",
    "serverhello-flip": "Calculator rejects the handshake (alert); no echo",
    "serverhello-drop": "Handshake never completes; no echo",
    "client-finished-flip": "Server rejects the handshake; no echo",
    "server-finished-flip": "Calculator rejects the handshake (alert); no echo",
    "keyshare-flip": "Handshake fails (no shared key); no echo",
    "keyshare-length": "Handshake fails; no echo",
    "mlkem-ciphertext-flip": "Handshake fails (no shared key); no echo",
    "hrr-flip": "Handshake fails; no echo",
    "hrr-duplicate": "Handshake fails; no echo",
    "app-c2s-flip": "Server rejects the record; no echo",
    "app-c2s-duplicate": "One echo for the original; replay yields nothing",
    "app-c2s-drop": "Server sees a sequence gap; no echo",
    "app-c2s-content-type": "Server rejects the record; no echo",
    "app-c2s-reorder": "Server rejects the out-of-order record; no echo",
    "app-c2s-truncate": "Server rejects the record; no echo",
    "app-s2c-flip": "Calculator sends an alert and aborts; no echo or later data",
    "app-s2c-drop": "No echo; calculator sends no data after the gap",
    "app-s2c-duplicate": "One echo for the original; replay rejected",
    "app-s2c-reorder": "Calculator aborts on the out-of-order record; no echo",
    "app-s2c-ccs": "Calculator rejects post-handshake CCS (alert); no echo",
    "app-s2c-content-type": "Calculator rejects the record (alert); no echo",
    "app-s2c-flip-then-valid": "Calculator aborts on the bad record; valid copy ignored; no echo",
    "app-s2c-truncate": "Calculator aborts at the FIN; no partial data delivered",
    "app-s2c-oversize": "Calculator rejects the oversize record (alert); no echo",
    "app-s2c-oversize-max": "Calculator rejects at the header (alert) without buffering 64 KiB; no echo",
    "app-s2c-zero-length": "Calculator rejects the empty ciphertext (alert); no echo",
    "app-s2c-flip-rst": "Calculator alerts, then survives the peer's RST; no echo",
    "app-s2c-flip-blackhole": "Calculator alerts, then tears down when the alert is never acked; no echo",
    "app-s2c-flip-repeat": "0 of 6 corrupted sessions echo; clean 7th echoes",
    "app-s2c-flip-blackhole-repeat": "0 of 6 blackholed sessions echo; clean 7th echoes",
    "app-s2c-oversize-max-repeat": "0 of 6 oversize sessions echo; clean 7th echoes",
}
EXPECT_TIMING = {
    "Chosen-ciphertext timing (AES-GCM/CCM)":
        "All offset trials rejected; no timing difference that survives Holm correction on a re-run",
    "Chosen-plaintext timing": "All records echo; no blocked timing difference that reproduces (p ≥ 0.05)",
}
EXPECT_AUDIT = {
    "ram": "No session secret in any RAM image",
    "appvars": "No session secret in any AppVar",
    "wire": "No session secret in clear in any capture",
    "records": "Every calculator record decrypts in sequence",
    "post_alert": "Nothing sent after the calculator's own fatal alert",
    "client_hello": "Randoms/session ids/key shares unique per boot; TLS 1.3 only",
}

GROUP_LABEL = {"classical": "", "p256-hrr": "P-256 HRR", "hybrid": "hybrid ML-KEM", "mlkem": "ML-KEM"}
TIMING_PROBES = {"aead-bitflip", "aead-plaintext-timing"}


def reaction_text(classes: list[str]) -> str:
    if len(classes) == 1:
        return classes[0]
    counts = {cls: classes.count(cls) for cls in dict.fromkeys(classes)}
    return ", ".join(f"{cls} ×{n}" for cls, n in counts.items()) + f" across {len(classes)} sessions"


def case_row(case: dict) -> tuple[str, str, str, bool | str]:
    probe = str(case.get("probe", "?"))
    tags = [str(case.get("cipher", "gcm")).upper()]
    if GROUP_LABEL.get(case.get("group", "classical")):
        tags.append(GROUP_LABEL[case["group"]])
    name = f"{probe} ({', '.join(tags)})" + (" — secret audit" if case.get("audit") else "")
    detail = PROBE_DETAIL.get(probe, probe)
    status = case.get("status")
    passed = status in ("pass", "flaky")
    evidence = Path(str(case.get("evidence_directory", "")))
    events = (load_json(evidence / "proxy-events.json") or {}).get("events", [])
    if probe not in {"baseline", "split-record", "aead-baseline"} and events:
        ending, _ = cca_reaction(events, None)
        if probe in BLACKHOLE_PROBES or ending == "timeout":
            # The proxy cannot see these reactions; the capture can.
            wire = wire_reactions(evidence, events)
            if wire:
                ending = reaction_text(wire) + " (from the capture)"
        detail += f"; calculator ended with {ending}"
    attempts, failures = case.get("attempts", 1), case.get("failed_attempts", 0)
    if status == "flaky":
        detail += f"; failed {failures} of {attempts} attempts, did not reproduce"
    elif not passed:
        detail += f"; runner exit {case.get('returncode')}"
        if case.get("ending_problem"):
            detail += f"; wrong reaction: {case['ending_problem']}"
        if case.get("accepted_mutation"):
            detail += "; calculator kept sending data after the mutation (possible acceptance)"
        elif attempts > 1:
            detail += f"; reproduced on all {attempts} attempts"
    return name, EXPECT_PASS.get(probe, REJECT), detail, "flaky" if status == "flaky" else passed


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
    rows: list[tuple[str, str, str, bool | str | None]] = []
    for case in cases:
        if case.get("reproduction") or case.get("probe") in TIMING_PROBES or (
                case.get("probe") == "aead-baseline" and not case.get("audit")):
            continue   # summarised by the timing rows below
        rows.append(case_row(case))
    cca_state, cca_detail = split_state(cca_text)
    cpa_state, cpa_detail = split_state(cpa_text)
    for label, detail, state in (("Chosen-ciphertext timing (AES-GCM/CCM)", cca_detail, cca_state),
                                 ("Chosen-plaintext timing", cpa_detail, cpa_state)):
        rows.append((label, EXPECT_TIMING[label], detail, state))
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
            rows.append((f"Secret audit: {item.get('test')}", EXPECT_AUDIT[key], detail, grade))
    passed = sum(state is True or state == "flaky" for *_, state in rows)
    failed = any(state is False for *_, state in rows)
    complete = bool(info["planned"]) and len(cases) == info["planned"] and not info["filtered"]
    lines = [f"### {ICONS[not failed and complete]} Adversarial tests — {passed}/{len(rows)} passed", ""]
    if not complete:
        lines += [f"**Incomplete:** {len(cases)} of {info['planned']} planned cases reported "
                  f"from {info['files']} shard(s).", ""]
    lines += ["| Test | Passes if | Detail | Result |", "|---|---|---|---|"]
    lines += [f"| {md(name)} | {md(expected)} | {md(detail)} | {ICONS[state]} |"
              for name, expected, detail, state in rows]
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
