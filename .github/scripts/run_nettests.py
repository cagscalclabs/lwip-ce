#!/usr/bin/env python3
"""Run isolated NETTEST suites or a separate TLS adversarial smoke campaign.

``tests/net/run.py`` remains the per-suite engine.  Each invocation gets its
own Linux network namespace and ``cemu0`` TAP bridged to CEbox, so the fixed addresses,
ports, packet capture, host-control protocol, and grading code remain intact.

The default run builds and runs every network suite concurrently. The opt-in
``--adversarial-smoke --suite tls`` mode runs only a fixed TLS mutation subset.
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


def run_adversarial_smoke(args: argparse.Namespace, ns: NetworkNamespace) -> tuple[dict, list[dict], dict, list[dict]]:
    """Run a small, fixed TLS mutation set as its own opt-in CI campaign."""
    cases = [
        {"probe": probe, "cipher": "gcm", "offset": None, "repeat": 1}
        for probe in ("clienthello-flip", "app-c2s-flip", "app-s2c-flip")
    ]
    for cipher in ("gcm", "ccm"):
        for repeat in range(1, AEAD_CONTROL_REPEATS + 1):
            cases.append({"probe": "aead-baseline", "cipher": cipher,
                          "offset": None, "repeat": repeat})
        # Offsets are interleaved (repeat-major) so slow drift in runner speed
        # spreads over every offset instead of biasing whichever ran last.
        for repeat in range(1, AEAD_CCA_REPEATS + 1):
            for offset in AEAD_CCA_OFFSETS:
                cases.append({"probe": "aead-bitflip", "cipher": cipher,
                              "offset": offset, "repeat": repeat})
    cases.append({"probe": "aead-plaintext-timing", "cipher": "gcm",
                  "offset": None, "repeat": 1, "records": AEAD_CPA_RECORDS})
    if args.adversarial_filter:
        # Local debugging only: the summary marks a filtered campaign incomplete.
        pattern = re.compile(args.adversarial_filter)
        cases = [case for case in cases if pattern.search(
            f"{case['probe']}-{case['cipher']}"
            + (f"-offset-{case['offset']}" if case["offset"] is not None else "")
            + f"-r{case['repeat']:02d}")]
    root = args.artifacts_dir / "adversarial-smoke"
    root.mkdir(parents=True, exist_ok=True)
    build = command(["make", "-C", str(args.tests_dir), "tls"], check=False, capture=True)
    (root / "build.log").write_text(build.stdout or "", encoding="utf-8")
    if build.returncode:
        rows = [{"group": "NETTEST", "module": "NETTEST",
                 "test": "TLS - adversarial smoke build", "grade": "Fail"}]
        return nested_unit("tls", build.returncode, rows, build_error=True), rows, {}, []

    run_py = (args.tests_dir / "run.py").resolve()
    all_rows: list[dict] = []
    metrics: dict = {}
    campaign: list[dict] = []
    failed = False
    smoke_timeout_ms = min(args.timeout, 90_000)
    smoke_process_timeout = min(args.process_timeout, 180)
    for case in cases:
        probe = case["probe"]
        cipher = case["cipher"]
        offset = case["offset"]
        repeat = case["repeat"]
        case_id = f"{probe}-{cipher}"
        if offset is not None:
            case_id += f"-offset-{offset}"
        case_id += f"-r{repeat:02d}"
        trial = root / case_id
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
        else:
            case_timeout_ms = smoke_timeout_ms
            case_process_timeout = smoke_process_timeout
        command_line = [
            "ip", "netns", "exec", ns.name,
            "env", f"NETTEST_OUTPUT_DIR={trial.resolve()}",
            sys.executable, str(run_py),
            "--suite", "tls", "--psk-only",
            "--adversarial-probe", probe,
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
        try:
            run = subprocess.run(command_line, text=True, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, timeout=case_process_timeout)
            output, returncode = run.stdout or "", run.returncode
        except subprocess.TimeoutExpired as exc:
            partial = exc.stdout or ""
            output = partial.decode(errors="replace") if isinstance(partial, bytes) else partial
            output += "\nTLS adversarial smoke process timed out\n"
            returncode = 124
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
        failed |= not passed
        all_rows.extend(rows)
        metrics[case_id] = json.loads(metrics_path.read_text()) if metrics_path.is_file() else {}
        proxy_path = trial / "proxy-events.json"
        proxy = json.loads(proxy_path.read_text()) if proxy_path.is_file() else {}
        campaign.append({
            "probe": probe,
            "cipher": cipher,
            "offset": offset,
            "repeat": repeat,
            "record_count": case.get("records"),
            "case_id": case_id,
            "status": "pass" if passed else "fail",
            "returncode": returncode,
            "mutation_applied": proxy.get("mutation_applied", False),
            "pcap_bytes": pcap_path.stat().st_size if pcap_path.is_file() else 0,
            "evidence_directory": str(trial),
            "timing_analysis": str(timing_analysis_path) if timing_analysis_path and timing_analysis_path.is_file() else None,
        })
        if not passed:
            tail = "\n".join(output.strip().splitlines()[-16:]) or "no host output captured"
            print(f"TLS adversarial case {case_id} failed (exit {returncode}):\n{tail}", flush=True)
        print(f"TLS adversarial smoke {case_id}: {'PASS' if passed else 'FAIL'}", flush=True)

    (root / "campaign.json").write_text(json.dumps({
        "schema": "lwip-ce-tls-adversarial-smoke-v1",
        "status": "failed" if failed else "passed",
        "case_count": len(campaign),
        "timing_analysis": (f"CCA invalid-record timing uses {AEAD_CCA_REPEATS} interleaved repeats per offset; "
                            f"CPA uses one {AEAD_CPA_RECORDS:,}-record session with "
                            f"{max(10, AEAD_CPA_RECORDS // 2000)} blocked timing comparisons. "
                            "Exploratory CI smoke data only."),
        "probes": campaign,
    }, indent=2) + "\n", encoding="utf-8")
    unit = nested_unit("tls", int(failed), all_rows)
    return unit, all_rows, {"tls_adversarial_smoke": metrics}, []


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
                        help="with --adversarial-smoke, run only cases whose id matches (local debugging)")
    parser.add_argument("--adversarial-smoke", action="store_true",
                        help="run only a fixed NETTLS handshake and record-mutation smoke set")
    args = parser.parse_args()

    rom = os.environ.get("CEBOX_ROM")
    if not rom or not Path(rom).is_file():
        parser.error("CEBOX_ROM must point to the calculator ROM")
    if os.geteuid() != 0:
        parser.error("network namespace isolation requires root")
    suites = args.suite or list(SUITES)
    required_paths = []
    if args.adversarial_smoke and suites != ["tls"]:
        parser.error("--adversarial-smoke requires exactly --suite tls")
    if "tls" in suites and not args.adversarial_smoke:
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

        if args.adversarial_smoke:
            results["tls"] = run_adversarial_smoke(args, namespaces["tls"])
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
