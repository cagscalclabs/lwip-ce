#!/usr/bin/env python3
"""Run isolated NETTEST suites or a separate TLS adversarial campaign.

``tests/net/run.py`` remains the per-suite engine.  Each invocation gets its
own Linux network namespace and ``cemu0`` TAP bridged to CEbox, so the fixed addresses,
ports, packet capture, host-control protocol, and grading code remain intact.

The default run builds and runs every network suite concurrently. The opt-in
``--adversarial-campaign smoke --suite tls`` mode runs a fixed TLS mutation
subset; ``--adversarial-campaign full`` runs every proxy probe (each against
the key-exchange profile it targets), the AES-GCM/CCM chosen-ciphertext and
chosen-plaintext timing screens, and secret-audit sessions that keep the
peer's key log and dump calculator RAM afterwards
(tests/security/secret_audit.py). ``--shard I/N`` runs one slice of it.
Both modes use the nested schema as ``run_acvp_tests.py``::

    [{"module": "net", "status": "pass", "units": [
        {"unit": "sockets", "status": "pass", "tests": [...]}
    ]}]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


SUITES = ("sockets", "raw", "tls", "records", "server", "perf", "timeouts")
PROGRAMS = {
    "sockets": "NETTEST",
    "raw": "NETRAW",
    "tls": "NETTLS",
    "records": "NETREC",
    "server": "NETSRV",
    "perf": "NETPERF",
    "timeouts": "NETTMO",
}


@dataclass(frozen=True)
class NetworkNamespace:
    name: str
    root_interface: str
    peer_interface: str
    subnet: str
    host_address: str
    peer_address: str


def command(args: list[str], *, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
    )


def namespace_for(index: int) -> NetworkNamespace:
    token = f"{os.getpid() % 100000:05d}{index}"
    octet = 220 + index
    return NetworkNamespace(
        name=f"lwn{token}",
        root_interface=f"lwh{token}",
        peer_interface=f"lwp{token}",
        subnet=f"10.240.{octet}.0/30",
        host_address=f"10.240.{octet}.1/30",
        peer_address=f"10.240.{octet}.2/30",
    )


def setup_namespace(ns: NetworkNamespace) -> None:
    netns_etc = Path("/etc/netns") / ns.name
    netns_etc.mkdir(parents=True, exist_ok=True)
    (netns_etc / "resolv.conf").write_text("nameserver 1.1.1.1\n", encoding="ascii")
    command(["ip", "netns", "add", ns.name])
    command(["ip", "link", "add", ns.root_interface, "type", "veth", "peer", "name", ns.peer_interface])
    command(["ip", "link", "set", ns.peer_interface, "netns", ns.name])
    command(["ip", "addr", "add", ns.host_address, "dev", ns.root_interface])
    command(["ip", "link", "set", ns.root_interface, "up"])

    inside = ["ip", "netns", "exec", ns.name]
    command([*inside, "ip", "link", "set", "lo", "up"])
    command([*inside, "ip", "addr", "add", ns.peer_address, "dev", ns.peer_interface])
    command([*inside, "ip", "link", "set", ns.peer_interface, "up"])
    command([*inside, "ip", "route", "add", "default", "via", ns.host_address.split("/")[0]])
    command([*inside, "ip", "tuntap", "add", "dev", "cemu0", "mode", "tap"])
    command([*inside, "ip", "addr", "add", "192.168.84.1/24", "dev", "cemu0"])
    command([*inside, "ip", "link", "set", "cemu0", "up"])
    command([*inside, "sysctl", "-qw", "net.ipv4.ip_forward=1"])
    command([*inside, "iptables", "-t", "nat", "-A", "POSTROUTING", "-s", "192.168.84.0/24",
             "-o", ns.peer_interface, "-j", "MASQUERADE"])
    command([*inside, "iptables", "-A", "FORWARD", "-i", "cemu0", "-j", "ACCEPT"])
    command([*inside, "iptables", "-A", "FORWARD", "-o", "cemu0", "-m", "conntrack",
             "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"])

    command(["iptables", "-t", "nat", "-A", "POSTROUTING", "-s", ns.subnet,
             "!", "-o", ns.root_interface, "-j", "MASQUERADE"])
    command(["iptables", "-I", "FORWARD", "-i", ns.root_interface, "-j", "ACCEPT"])
    command(["iptables", "-I", "FORWARD", "-o", ns.root_interface, "-m", "conntrack",
             "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"])


def kill_namespace_processes(ns: NetworkNamespace) -> list[str]:
    """Reset a namespace between cases: kill leftovers, drop blackhole rules.

    A case whose calculator hangs exits without the "end" request that stops
    its OpenSSL peer; that orphan keeps the peer port bound and every later
    case in the namespace then fails to start its server.
    """
    listed = command(["ip", "netns", "pids", ns.name], check=False, capture=True)
    pids = [pid for pid in (listed.stdout or "").split() if pid.isdigit()]
    if pids:
        command(["kill", "-9", *pids], check=False, capture=True)
    # The proxy's blackhole probes insert INPUT DROP rules for the calculator's
    # source port; every boot from the snapshot reuses that port, so a rule
    # left behind silently drops every later case. Setup never uses INPUT.
    command(["ip", "netns", "exec", ns.name, "iptables", "-F", "INPUT"], check=False, capture=True)
    # Likewise the raw suite's local NTP server keeps requests from leaving.
    command(["ip", "netns", "exec", ns.name, "iptables", "-t", "raw", "-F", "PREROUTING"],
            check=False, capture=True)
    return pids


def cleanup_namespace(ns: NetworkNamespace) -> None:
    commands = [
        ["iptables", "-D", "FORWARD", "-i", ns.root_interface, "-j", "ACCEPT"],
        ["iptables", "-D", "FORWARD", "-o", ns.root_interface, "-m", "conntrack",
         "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
        ["iptables", "-t", "nat", "-D", "POSTROUTING", "-s", ns.subnet,
         "!", "-o", ns.root_interface, "-j", "MASQUERADE"],
        ["ip", "netns", "del", ns.name],
    ]
    for args in commands:
        command(args, check=False, capture=True)
    netns_etc = Path("/etc/netns") / ns.name
    (netns_etc / "resolv.conf").unlink(missing_ok=True)
    try:
        netns_etc.rmdir()
    except OSError:
        pass


def status_from_grade(grade: object) -> str:
    value = str(grade).lower()
    if value == "pass":
        return "pass"
    if value == "fail":
        return "fail"
    return "skip"


def add_heap_stats(rows: list[dict], metrics: dict) -> None:
    peak = [value["value"] for key, value in metrics.items()
            if key.endswith("_heap_peak") and isinstance(value, dict) and "value" in value]
    parts = [f"heap peak {max(peak)} B"] if peak else []
    idle = metrics.get("heap_idle", {}).get("value")
    if idle is not None:
        parts.append(f"heap idle {idle} B")
    extra = "; ".join(parts)
    # Suite-wide figures: show them once, on the suite's first row.
    if extra and rows:
        rows[0]["stats"] = "; ".join(filter(None, (rows[0].get("stats", ""), extra)))


def nested_unit(suite: str, returncode: int, rows: list[dict], *, build_error: bool = False) -> dict:
    tests = []
    prefix = f"{suite.upper()} - "
    for row in rows:
        name = str(row.get("test", "Suite execution"))
        if name.startswith(prefix):
            name = name[len(prefix):]
        tests.append({
            "test": name,
            "description": name,
            "status": status_from_grade(row.get("grade")),
            # run.py keeps millisecond metrics in emulated_time; fold them in
            # so they reach the summary alongside throughput and heap stats.
            "stats": "; ".join(filter(None, (str(row.get("emulated_time", "")),
                                             str(row.get("stats", ""))))),
        })
    if not tests:
        name = "Suite build" if build_error else "Suite execution"
        tests.append({"test": name, "description": name,
                      "status": "fail" if returncode else "pass"})

    statuses = {test["status"] for test in tests}
    if returncode or "fail" in statuses:
        status = "fail"
    elif statuses == {"skip"}:
        status = "skip"
    else:
        status = "pass"
    result = {
        "unit": suite,
        "description": f"lwIP-CE networked suite {PROGRAMS[suite]}",
        "status": status,
        "tests": tests,
    }
    if build_error:
        result["build_error"] = True
    return result


def run_suite(args: argparse.Namespace, suite: str, ns: NetworkNamespace) -> tuple[dict, list[dict], dict, list[dict]]:
    suite_dir = args.artifacts_dir / suite
    suite_dir.mkdir(parents=True, exist_ok=True)
    build = command(["make", "-C", str(args.tests_dir), suite], check=False, capture=True)
    (suite_dir / "build.log").write_text(build.stdout or "", encoding="utf-8")
    if build.returncode:
        rows = [{"group": "NETTEST", "module": "NETTEST",
                 "test": f"{suite.upper()} - Suite build", "grade": "Fail"}]
        return nested_unit(suite, build.returncode, rows, build_error=True), rows, {}, []

    rows_path = suite_dir / "test-rows.json"
    metrics_path = suite_dir / "metrics.json"
    probes_path = suite_dir / "endpoint-probes.json"
    log_path = suite_dir / "host.log"
    run_py = (args.tests_dir / "run.py").resolve()
    child = [
        "ip", "netns", "exec", ns.name,
        "env", f"NETTEST_OUTPUT_DIR={suite_dir.resolve()}",
        sys.executable, str(run_py),
        "--suite", suite,
        "--pcap", str((suite_dir / f"{suite}.pcap").resolve()),
        "--rows", str(rows_path.resolve()),
        "--metrics", str(metrics_path.resolve()),
        "--endpoint-probes", str(probes_path.resolve()),
        "--timeout", str(args.timeout),
    ]
    # perf takes the signer when available so its WSS rate ramp can trust the local CA.
    if suite == "tls" or (suite == "perf" and args.truststore_signer and args.convbin):
        child.extend(["--truststore-signer", str(args.truststore_signer.resolve()),
                      "--convbin", str(args.convbin.resolve())])
    # server builds its "Enable Post-Quantum" lwIPCFG with convbin.
    if suite == "server" and args.convbin:
        child.extend(["--convbin", str(args.convbin.resolve())])
    if suite == "tls" and args.external_info:
        child.append("--external-info")
    if suite in ("tls", "server") and args.require_pq:
        child.append("--require-pq")
    try:
        run = subprocess.run(child, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             timeout=args.process_timeout)
        output = run.stdout or ""
        returncode = run.returncode
    except subprocess.TimeoutExpired as exc:
        partial = exc.stdout or ""
        if isinstance(partial, bytes):
            partial = partial.decode(errors="replace")
        output = partial + f"\n{suite}: host process timed out\n"
        returncode = 124
    log_path.write_text(output, encoding="utf-8")

    rows = json.loads(rows_path.read_text()) if rows_path.is_file() else []
    if not rows:
        rows = [{"group": "NETTEST", "module": "NETTEST",
                 "test": f"{suite.upper()} - Suite execution",
                 "grade": "Pass" if returncode == 0 else "Fail"}]
    metrics_doc = json.loads(metrics_path.read_text()) if metrics_path.is_file() else {}
    suite_metrics = metrics_doc.get(suite, metrics_doc)
    probes = json.loads(probes_path.read_text()) if probes_path.is_file() else []
    add_heap_stats(rows, suite_metrics)
    rows_path.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    return nested_unit(suite, returncode, rows), rows, metrics_doc, probes


# Timing sample sizes for the adversarial smoke campaign. The summary script
# (tls_adversary_summary.py) imports these to know which cases to expect.
AEAD_CCA_OFFSETS = (0, 7, 22)
AEAD_CCA_REPEATS = 8          # per cipher and offset: exact permutation p can reach ~2e-4
AEAD_CONTROL_REPEATS = 2      # untimed pass/fail controls
AEAD_CPA_RECORDS = 50_000     # one session; analysed in 20-batch (2,000-record) blocks


def case_id_of(case: dict) -> str:
    case_id = f"{case['probe']}-{case['cipher']}"
    if case.get("group", "classical") != "classical":
        case_id += f"-{case['group']}"
    if case["offset"] is not None:
        case_id += f"-offset-{case['offset']}"
    if case.get("audit"):
        case_id += "-audit"
    return case_id + f"-r{case['repeat']:02d}"


def aead_timing_cases(cipher: str) -> list[dict]:
    cases = [{"probe": "aead-baseline", "cipher": cipher, "offset": None, "repeat": repeat,
              "block": f"aead-{cipher}"} for repeat in range(1, AEAD_CONTROL_REPEATS + 1)]
    # Offsets are interleaved (repeat-major) so slow drift in runner speed
    # spreads over every offset instead of biasing whichever ran last.
    for repeat in range(1, AEAD_CCA_REPEATS + 1):
        for offset in AEAD_CCA_OFFSETS:
            cases.append({"probe": "aead-bitflip", "cipher": cipher, "offset": offset,
                          "repeat": repeat, "block": f"aead-{cipher}"})
    return cases


def smoke_cases() -> list[dict]:
    cases = [{"probe": probe, "cipher": "gcm", "offset": None, "repeat": 1}
             for probe in ("clienthello-flip", "app-c2s-flip", "app-s2c-flip")]
    for cipher in ("gcm", "ccm"):
        cases.extend(aead_timing_cases(cipher))
    cases.append({"probe": "aead-plaintext-timing", "cipher": "gcm",
                  "offset": None, "repeat": 1, "records": AEAD_CPA_RECORDS})
    return cases


def probe_group(probe: str) -> str:
    """The key-exchange profile a probe attacks (tests/net/run.py --adversarial-group)."""
    if probe in {"keyshare-flip", "keyshare-length"}:
        return "hybrid"
    if probe == "mlkem-ciphertext-flip":
        return "mlkem"
    if probe.startswith("hrr-"):
        return "p256-hrr"
    return "classical"


# Failed cases are re-run in a fresh boot up to this many attempts in all;
# one that later passes is reported as flaky instead of failing the campaign.
MAX_ATTEMPTS = 3
# Cases where the calculator is supposed to keep exchanging data.
CLEAN_PROBES = {"baseline", "split-record", "aead-baseline", "aead-plaintext-timing"}

# Mutations repeated over AES-CCM: the record layer differs per AEAD.
CCM_VARIANT_PROBES = ("serverhello-flip", "server-finished-flip", "app-c2s-flip", "app-s2c-flip",
                      "app-s2c-truncate", "app-s2c-flip-then-valid")
# Clean sessions whose key log and post-teardown memory feed the secret audit,
# one per key-exchange profile and AEAD.
AUDIT_SESSIONS = (("baseline", "gcm", "classical"), ("aead-baseline", "ccm", "classical"),
                  ("baseline", "gcm", "p256-hrr"), ("baseline", "gcm", "hybrid"),
                  ("baseline", "gcm", "mlkem"), ("split-record", "gcm", "classical"))


def full_cases(probes: set[str]) -> list[dict]:
    timing = {"aead-baseline", "aead-bitflip", "aead-plaintext-timing"}
    cases = []
    for probe in sorted(probes - timing):
        cases.append({"probe": probe, "cipher": "gcm", "offset": None, "repeat": 1,
                      "group": probe_group(probe), "memory": True})
    for probe in CCM_VARIANT_PROBES:
        cases.append({"probe": probe, "cipher": "ccm", "offset": None, "repeat": 1,
                      "group": probe_group(probe), "memory": True})
    for probe, cipher, group in AUDIT_SESSIONS:
        cases.append({"probe": probe, "cipher": cipher, "offset": None, "repeat": 1,
                      "group": group, "audit": True, "memory": True})
    for cipher in ("gcm", "ccm"):
        cases.extend(aead_timing_cases(cipher))
    cases.append({"probe": "aead-plaintext-timing", "cipher": "gcm", "offset": None,
                  "repeat": 1, "records": AEAD_CPA_RECORDS, "block": "cpa"})
    return cases


def case_cost(case: dict) -> float:
    if case["probe"] == "aead-plaintext-timing":
        return 1 + case.get("records", AEAD_CPA_RECORDS) / 2000
    cost = 3.0 if case["probe"].endswith("-repeat") else 1.0
    return cost + (0.5 if case.get("memory") else 0.0)


def select_shard(cases: list[dict], index: int, count: int) -> list[dict]:
    """Deterministic slice `index` (1-based) of `count`, balanced by estimated cost.

    A timing block (all trials of one AEAD screen) stays in one shard so its
    statistics compare trials from the same runner.
    """
    if count <= 1:
        return cases
    blocks: dict[str, list[dict]] = {}
    for position, case in enumerate(cases):
        blocks.setdefault(case.get("block") or f"case-{position}", []).append(case)
    loads = [0.0] * count
    owner: dict[str, int] = {}
    for name, members in sorted(blocks.items(), key=lambda item: (-sum(map(case_cost, item[1])), item[0])):
        target = min(range(count), key=lambda shard: (loads[shard], shard))
        owner[name] = target
        loads[target] += sum(map(case_cost, members))
    return [case for name, members in blocks.items() if owner[name] == index - 1 for case in members]


def run_adversarial_campaign(args: argparse.Namespace, ns: NetworkNamespace) -> tuple[dict, list[dict], dict, list[dict]]:
    """Run the TLS proxy mutation campaign (smoke or full) as its own CI campaign."""
    mode = args.adversarial_campaign
    if mode == "full":
        sys.path.insert(0, str((args.tests_dir / ".." / "security").resolve()))
        from tls_proxy import PROBES  # noqa: PLC0415
        cases = full_cases(set(PROBES))
    else:
        cases = smoke_cases()
    total_cases = len(cases)
    cases = select_shard(cases, *args.shard)
    if args.adversarial_filter:
        # Local debugging only: the summary marks a filtered campaign incomplete.
        pattern = re.compile(args.adversarial_filter)
        cases = [case for case in cases if pattern.search(case_id_of(case))]
    root = args.artifacts_dir / f"adversarial-{mode}"
    root.mkdir(parents=True, exist_ok=True)
    build = command(["make", "-C", str(args.tests_dir), "tls"], check=False, capture=True)
    (root / "build.log").write_text(build.stdout or "", encoding="utf-8")
    if build.returncode:
        rows = [{"group": "NETTEST", "module": "NETTEST",
                 "test": f"TLS - adversarial {mode} build", "grade": "Fail"}]
        return nested_unit("tls", build.returncode, rows, build_error=True), rows, {}, []

    run_py = (args.tests_dir / "run.py").resolve()
    # The summary owns the reaction classifier and the CCA statistics; the
    # shard uses the same code to decide whether a result needs reproducing.
    from tls_adversary_summary import (ALPHA, BLACKHOLE_PROBES, cca_comparisons,  # noqa: PLC0415
                                       cca_reaction, ending_problem, same_effect, wire_reactions)
    all_rows: list[dict] = []
    metrics: dict = {}
    campaign: list[dict] = []
    reproduction: dict[str, dict] = {}
    failed = False
    smoke_timeout_ms = min(args.timeout, 90_000)
    smoke_process_timeout = min(args.process_timeout, 180)

    def run_case(case: dict, suffix: str = "") -> tuple[dict, list[dict], dict]:
        """One emulator boot of `case`; `suffix` names a retry or reproduction trial."""
        probe = case["probe"]
        cipher = case["cipher"]
        offset = case["offset"]
        group = case.get("group", "classical")
        case_id = case_id_of(case)
        trial = root / (case_id + suffix)
        trial.mkdir(parents=True, exist_ok=True)
        rows_path = trial / "test-rows.json"
        metrics_path = trial / "metrics.json"
        endpoint_path = trial / "endpoint-probes.json"
        log_path = trial / "host.log"
        pcap_path = trial / "wire.pcap"
        if probe == "aead-plaintext-timing":
            # Emulated time: the calc sends ~1000 records per 38 s, so 10k
            # records need ~380 s; allow 60 ms/record plus 120 s of setup.
            # CEbox ran ~10x faster than real time; the wall-clock cap
            # (300 s + 10 ms/record) leaves ~2.5x headroom over that.
            case_timeout_ms = 120_000 + 60 * case["records"]
            case_process_timeout = 300 + case["records"] // 100
        elif mode == "full" and probe.endswith("-repeat"):
            # Repeat probes attack several consecutive sessions (blackholed
            # ones wait out the calculator's read timeout each time); the
            # local campaign runs them with 600 s.
            case_timeout_ms = 600_000
            case_process_timeout = 240
        elif mode == "full":
            case_timeout_ms = 120_000
            case_process_timeout = smoke_process_timeout
        else:
            case_timeout_ms = smoke_timeout_ms
            case_process_timeout = smoke_process_timeout
        environment = [f"NETTEST_OUTPUT_DIR={trial.resolve()}"]
        if mode == "full":
            # Ground truth for tests/security/secret_audit.py: the peer's key
            # log (every case), and calculator RAM + AppVars after teardown.
            environment.append("TLS_ADVERSARY_KEYLOG=1")
            if case.get("memory"):
                environment.append("NETTEST_MEMORY_DUMP=1")
        command_line = [
            "ip", "netns", "exec", ns.name,
            "env", *environment,
            sys.executable, str(run_py),
            "--suite", "tls", "--psk-only",
            "--adversarial-probe", probe,
            "--adversarial-group", group,
            "--adversarial-cipher", cipher,
            "--timeout", str(case_timeout_ms),
            "--pcap", str(pcap_path.resolve()),
            "--rows", str(rows_path.resolve()),
            "--metrics", str(metrics_path.resolve()),
            "--endpoint-probes", str(endpoint_path.resolve()),
        ]
        if offset is not None:
            command_line.extend(["--adversarial-offset", str(offset)])
        if probe == "aead-plaintext-timing":
            command_line.extend(["--adversarial-records", str(case["records"])])
        if group in {"hybrid", "mlkem"}:
            # The PQ key-exchange profiles need the PQ lwIPCFG, packaged by convbin.
            command_line.append("--require-pq")
            if args.convbin:
                command_line.extend(["--convbin", str(args.convbin.resolve())])
        if case.get("memory"):
            case_process_timeout += 120
        try:
            run = subprocess.run(command_line, text=True, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, timeout=case_process_timeout)
            output, returncode = run.stdout or "", run.returncode
        except subprocess.TimeoutExpired as exc:
            partial = exc.stdout or ""
            output = partial.decode(errors="replace") if isinstance(partial, bytes) else partial
            output += f"\nTLS adversarial {mode} process timed out\n"
            returncode = 124
        leftovers = kill_namespace_processes(ns)
        if leftovers:
            output += f"\nkilled {len(leftovers)} process(es) left running in {ns.name}\n"
        log_path.write_text(output, encoding="utf-8")
        timing_analysis_path = None
        if probe == "aead-plaintext-timing" and returncode == 0:
            timing_analysis_path = trial / "timing-analysis.json"
            analysis = subprocess.run([
                sys.executable, str(Path(__file__).with_name("tls_chosen_plaintext_timing.py")),
                str(pcap_path), "--records", str(case["records"]),
                "--output", str(timing_analysis_path),
            ], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            (trial / "timing-analysis.log").write_text(analysis.stdout or "", encoding="utf-8")
            if analysis.returncode:
                returncode = analysis.returncode
                output += "\nChosen-plaintext timing analysis failed; see timing-analysis.log\n"
                log_path.write_text(output, encoding="utf-8")
        rows = json.loads(rows_path.read_text()) if rows_path.is_file() else []
        if not rows:
            detail = output.strip().splitlines()[-1] if output.strip() else "no NETLOG rows produced"
            rows = [{"group": "NETTEST", "module": "NETTEST",
                     "test": f"TLS - adversarial probe {case_id} — runner exit {returncode}: {detail}",
                     "grade": "Fail"}]
        else:
            for row in rows:
                row["test"] = f"{row.get('test', 'TLS adversarial probe')} [{case_id}]"
        passed = returncode == 0 and all(row.get("grade") == "Pass" for row in rows)
        proxy_path = trial / "proxy-events.json"
        proxy = json.loads(proxy_path.read_text()) if proxy_path.is_file() else {}
        # Application data from the calculator after a mutation it received and
        # should have rejected: possible acceptance. Never retried away. Only a
        # server-to-calculator (s2c) mutation counts: after a c2s one (a flipped
        # client Finished, a duplicated ClientHello) the calculator never saw
        # the tampered bytes, so its next record is its normal flight and the
        # peer's rejection is graded by the probe itself.
        events = proxy.get("events") or []
        directions = {event.get("direction") for event in events if event.get("event") == "probe-applied"}
        # A blackhole drops the calculator's segments before the proxy reads
        # them, so for those probes only the capture can show acceptance.
        accepted = (probe not in CLEAN_PROBES and "s2c" in directions
                    and ("data-after-mutation" in wire_reactions(trial, events)
                         if probe in BLACKHOLE_PROBES
                         else cca_reaction(events, None)[0] == "data-after-mutation"))
        # The calculator-side checks only require that no echo got through,
        # which a hung calculator also satisfies. Require the RFC 8446
        # reaction on the wire too: a fatal alert where it can detect the
        # tampering, and a close (FIN/RST) in every case.
        problem = ending_problem(probe, trial, events) if returncode == 0 else None
        if problem:
            passed = False
            rows.append({"group": "NETTEST", "module": "NETTEST",
                         "test": f"TLS - probe {probe} wire reaction: {problem} [{case_id}]",
                         "grade": "Fail"})
        entry = {
            "probe": probe,
            "cipher": cipher,
            "group": group,
            "audit": bool(case.get("audit")),
            "offset": offset,
            "repeat": case["repeat"],
            "block": case.get("block"),
            "record_count": case.get("records"),
            "case_id": case_id + suffix,
            "status": "pass" if passed else "fail",
            "returncode": returncode,
            "accepted_mutation": accepted,
            "ending_problem": problem,
            "mutation_applied": proxy.get("mutation_applied", False),
            "pcap_bytes": pcap_path.stat().st_size if pcap_path.is_file() else 0,
            "evidence_directory": str(trial),
            "timing_analysis": str(timing_analysis_path) if timing_analysis_path and timing_analysis_path.is_file() else None,
        }
        if not passed:
            tail = "\n".join(output.strip().splitlines()[-16:]) or "no host output captured"
            print(f"TLS adversarial case {case_id + suffix} failed (exit {returncode}):\n{tail}", flush=True)
        metrics_doc = json.loads(metrics_path.read_text()) if metrics_path.is_file() else {}
        return entry, rows, metrics_doc

    def cpa_result(entry: dict) -> tuple[float, float] | None:
        analysis = json.loads(Path(entry["timing_analysis"]).read_text()) if entry.get("timing_analysis") else None
        if not analysis:
            return None
        block = analysis["blocked_comparison"]
        return block["two_sided_p_student_t"], block["mean_B_minus_A_ms_per_100_record_batch"]

    for position, case in enumerate(cases):
        # A failure is re-run in a fresh boot to tell an emulator/runner hiccup
        # from a real defect: it only fails the campaign if it reproduces.
        attempts: list[tuple[dict, list[dict], dict]] = []
        max_attempts = 2 if case["probe"] == "aead-plaintext-timing" else MAX_ATTEMPTS
        for attempt in range(1, max_attempts + 1):
            attempts.append(run_case(case, "" if attempt == 1 else f"-attempt{attempt}"))
            entry = attempts[-1][0]
            if entry["status"] == "pass" or entry["accepted_mutation"]:
                break
        entry, rows, metrics_doc = attempts[-1]
        failures = sum(item[0]["status"] != "pass" for item in attempts)
        accepted = any(item[0]["accepted_mutation"] for item in attempts)
        if accepted:
            entry["status"] = "fail"
        elif entry["status"] == "pass" and failures:
            entry["status"] = "flaky"
        entry.update(attempts=len(attempts), failed_attempts=failures, accepted_mutation=accepted,
                     attempt_directories=[item[0]["evidence_directory"] for item in attempts])
        if entry["case_id"] != case_id_of(case):
            entry["case_id"] = case_id_of(case)

        # Chosen-plaintext screen: a significant first session is repeated in
        # a fresh boot; only a significant repeat in the same direction counts.
        if case["probe"] == "aead-plaintext-timing" and entry["status"] != "fail":
            first = cpa_result(entry)
            if first and first[0] < ALPHA:
                repeat_entry, _, _ = run_case(case, "-repro")
                repeat_entry["reproduction"] = True
                campaign.append(repeat_entry)
                second = cpa_result(repeat_entry)
                reproduced = bool(second and second[0] < ALPHA and (second[1] > 0) == (first[1] > 0))
                reproduction["cpa"] = {"first_p": first[0], "first_delta_ms": first[1],
                                       "repeat_p": second[0] if second else None,
                                       "repeat_delta_ms": second[1] if second else None,
                                       "reproduced": reproduced}
                if reproduced:
                    entry["status"] = "fail"
                    rows = rows + [{"group": "NETTEST", "module": "NETTEST", "grade": "Fail",
                                    "test": f"TLS - chosen-plaintext timing difference reproduced [{entry['case_id']}]"}]

        failed |= entry["status"] == "fail"
        all_rows.extend(rows)
        metrics[entry["case_id"]] = metrics_doc
        campaign.append(entry)
        print(f"TLS adversarial {mode} {entry['case_id']}: {entry['status'].upper()}"
              + (f" ({failures}/{len(attempts)} attempts failed)" if failures else ""), flush=True)

        # Chosen-ciphertext screen: when this shard finishes an AEAD timing
        # block, a Holm-significant offset difference re-runs the whole block;
        # it fails only if the same comparison is significant again, same sign.
        block = case.get("block") or ""
        next_block = cases[position + 1].get("block") if position + 1 < len(cases) else None
        if block.startswith("aead-") and next_block != block:
            block_entries = [item for item in campaign if item.get("block") == block and not item.get("reproduction")]
            significant = [c for c in cca_comparisons(block_entries)[0] if c["holm"] < ALPHA]
            if significant:
                repeat_entries = []
                for repeat_case in (c for c in cases if c.get("block") == block and c["probe"] == "aead-bitflip"):
                    repeat_entry, _, _ = run_case(repeat_case, "-repro")
                    repeat_entry["reproduction"] = True
                    repeat_entries.append(repeat_entry)
                campaign.extend(repeat_entries)
                again = cca_comparisons(repeat_entries)[0]
                reproduced = [first for first in significant if any(same_effect(first, second) for second in again)]
                describe = lambda c: (f"{c['source']} [{c['cls']}] {c['left']} vs {c['right']} "
                                      f"Δ {c['delta']:+.3f} ms, Holm p={c['holm']:.4f}")
                best_again = min(again, key=lambda c: c["holm"]) if again else None
                reproduction[block] = {"first": "; ".join(map(describe, significant)),
                                       "repeat": describe(best_again) if best_again else "no comparable trials",
                                       "reproduced": bool(reproduced)}
                if reproduced:
                    failed = True
                    all_rows.append({"group": "NETTEST", "module": "NETTEST", "grade": "Fail",
                                     "test": f"TLS - chosen-ciphertext timing difference reproduced [{block}]"})

    (root / "campaign.json").write_text(json.dumps({
        "schema": "lwip-ce-tls-adversarial-smoke-v1",
        "mode": mode,
        "shard": f"{args.shard[0]}/{args.shard[1]}",
        "planned_case_count": total_cases,
        "filtered": bool(args.adversarial_filter),
        "status": "failed" if failed else "passed",
        "case_count": len(campaign),
        "timing_analysis": (f"CCA invalid-record timing uses {AEAD_CCA_REPEATS} interleaved repeats per offset; "
                            f"CPA uses one {AEAD_CPA_RECORDS:,}-record session with "
                            f"{max(10, AEAD_CPA_RECORDS // 2000)} blocked timing comparisons. "
                            "Exploratory CI data only."),
        "probes": campaign,
        "timing_reproduction": reproduction,
    }, indent=2) + "\n", encoding="utf-8")
    unit = nested_unit("tls", int(failed), all_rows)
    return unit, all_rows, {f"tls_adversarial_{mode}": metrics}, []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tests_dir", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rows", type=Path, required=True)
    parser.add_argument("--metrics", type=Path, required=True)
    parser.add_argument("--endpoint-probes", type=Path, required=True)
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--suite", action="append", choices=SUITES)
    parser.add_argument("--timeout", type=int, default=1_800_000)
    parser.add_argument("--process-timeout", type=int, default=3600)
    parser.add_argument("--truststore-signer", type=Path)
    parser.add_argument("--convbin", type=Path)
    parser.add_argument("--external-info", action="store_true")
    parser.add_argument("--require-pq", action="store_true",
                        help="fail (instead of skip) the hybrid ML-KEM checks when the "
                             "host openssl lacks X25519MLKEM768/SecP256r1MLKEM768")
    parser.add_argument("--adversarial-filter", metavar="REGEX",
                        help="with --adversarial-campaign, run only cases whose id matches (local debugging)")
    parser.add_argument("--adversarial-campaign", choices=("smoke", "full"),
                        help="run a TLS proxy mutation campaign instead of the suites (needs --suite tls)")
    parser.add_argument("--adversarial-smoke", action="store_const", const="smoke",
                        dest="adversarial_campaign", help="same as --adversarial-campaign smoke")
    parser.add_argument("--shard", default="1/1", metavar="I/N",
                        help="with --adversarial-campaign, run slice I of N (default 1/1)")
    args = parser.parse_args()
    try:
        index, count = (int(part) for part in args.shard.split("/"))
        if not 1 <= index <= count:
            raise ValueError
    except ValueError:
        parser.error("--shard must be I/N with 1 <= I <= N")
    args.shard = (index, count)

    rom = os.environ.get("CEBOX_ROM")
    if not rom or not Path(rom).is_file():
        parser.error("CEBOX_ROM must point to the calculator ROM")
    if os.geteuid() != 0:
        parser.error("network namespace isolation requires root")
    suites = args.suite or list(SUITES)
    required_paths = []
    if args.adversarial_campaign and suites != ["tls"]:
        parser.error("--adversarial-campaign requires exactly --suite tls")
    if "tls" in suites and not args.adversarial_campaign:
        required_paths.extend(((args.truststore_signer, "truststore signer"),
                               (args.convbin, "convbin")))
    for path, label in required_paths:
        if path is None:
            parser.error(f"--{label.replace(' ', '-')} is required for the TLS suite")
        if not path.is_file():
            parser.error(f"{label} does not exist: {path}")
    args.artifacts_dir.mkdir(parents=True, exist_ok=True)
    command(["sysctl", "-qw", "net.ipv4.ip_forward=1"])
    namespaces: dict[str, NetworkNamespace] = {}
    results = {}
    try:
        for index, suite in enumerate(suites):
            ns = namespace_for(index)
            namespaces[suite] = ns
            setup_namespace(ns)

        if args.adversarial_campaign:
            results["tls"] = run_adversarial_campaign(args, namespaces["tls"])
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(suites)) as pool:
                futures = {pool.submit(run_suite, args, suite, namespaces[suite]): suite
                           for suite in suites}
                for future in concurrent.futures.as_completed(futures):
                    suite = futures[future]
                    try:
                        results[suite] = future.result()
                    except Exception as exc:  # noqa: BLE001
                        text = f"{type(exc).__name__}: {exc}"
                        (args.artifacts_dir / suite / "host.log").write_text(text + "\n")
                        rows = [{"group": "NETTEST", "module": "NETTEST",
                                 "test": f"{suite.upper()} - Suite execution", "grade": "Fail"}]
                        results[suite] = (nested_unit(suite, 1, rows), rows, {}, [])
    finally:
        for ns in namespaces.values():
            cleanup_namespace(ns)

    units, rows, metrics, probes = [], [], {}, []
    for suite in suites:
        unit, suite_rows, suite_metrics, suite_probes = results[suite]
        units.append(unit)
        rows.extend(suite_rows)
        if suite_metrics:
            metrics.update(suite_metrics)
        else:
            metrics[suite] = {}
        probes.extend({"suite": suite, **probe} for probe in suite_probes)
        log_path = args.artifacts_dir / suite / "host.log"
        if log_path.is_file():
            print(f"\n===== {suite} =====\n{log_path.read_text()}", flush=True)

    module_status = "fail" if any(unit["status"] == "fail" for unit in units) else (
        "skip" if any(unit["status"] == "skip" for unit in units) else "pass"
    )
    report = [{
        "module": "net",
        "description": "Network subsystem tests",
        "status": module_status,
        "units": units,
    }]
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    args.rows.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    args.metrics.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    args.endpoint_probes.write_text(json.dumps(probes, indent=2) + "\n", encoding="utf-8")

    failed = sum(unit["status"] == "fail" for unit in units)
    print(f"Network tests: {len(units)} total, {len(units) - failed} non-failing, {failed} failed")
    return failed


if __name__ == "__main__":
    sys.exit(main())
