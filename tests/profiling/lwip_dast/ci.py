#!/usr/bin/env python3
"""Run the DAST harness unattended against LWDAST on CEbox.

CEbox bridges the calc's emulated USB Ethernet adapter to a TAP interface, so
the probe runner reaches the emulated calc like a calc on a live network:

    sudo CEBOX_ROM=ce.rom python3 tests/profiling/lwip_dast/ci.py --iface cemu0

LWDAST is launched and left running; once it answers pings,
tools/dast/lwip-dast.py drives it over the control channel and writes
tests/dast.json. A probe that leaves the calc unresponsive is recorded as CRASH.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tests" / "common"))

from cebox import CALC, FRAMES_PER_SECOND, STOPS, Calculator, TapBridge


def wait_for_calc(ip: str, running: threading.Event, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and running.is_set():
        if subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True).returncode == 0:
            return True
        time.sleep(1)
    return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", default=CALC)
    ap.add_argument("--iface", default="cemu0")
    args = ap.parse_args()

    bridge = TapBridge(args.iface)
    calc = Calculator(log=HERE / "cebox.log")
    running = threading.Event()
    running.set()
    frames = [0]

    def emulate() -> None:
        try:
            while running.is_set():
                frames[0] += 30
                if calc.run(30) in STOPS:
                    print("LWDAST reset the calculator")
                    break
        finally:
            running.clear()

    try:
        calc.install_lwip()
        calc.send([HERE / "bin" / "LWDAST.8xp", ROOT / "tests" / "common" / "lwIPCERT.8xv"])
        calc.call("launch", program="LWDAST")
        calc.plug(bridge)
        thread = threading.Thread(target=emulate, daemon=True)
        thread.start()
        if not wait_for_calc(args.ip, running, 900):
            print(f"LWDAST never answered pings at {args.ip}")
            return 1
        start, before = time.monotonic(), frames[0]
        time.sleep(2)
        speed = (frames[0] - before) / FRAMES_PER_SECOND / (time.monotonic() - start)
        print(f"LWDAST is up at {args.ip}, running at {speed:.1f}x real time, starting probes")
        return subprocess.run([sys.executable, str(ROOT / "tools" / "dast" / "lwip-dast.py"),
                               "--ip", args.ip, "--iface", args.iface,
                               "--time-scale", f"{min(1.0, 1 / max(speed, 0.01)):.3f}"],
                              input="\n", text=True).returncode
    finally:
        running.clear()
        time.sleep(1)
        calc.close()
        bridge.close()


if __name__ == "__main__":
    sys.exit(main())
