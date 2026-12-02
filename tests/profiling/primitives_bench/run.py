#!/usr/bin/env python3

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "common"))

from cebox import Calculator


def main() -> int:
    output = HERE / "TLSBENCH.8xv"
    output.unlink(missing_ok=True)
    with Calculator(log=HERE / "cebox.log") as calc:
        calc.install_lwip()
        calc.send([HERE / "bin" / "XPBENCH.8xp"])
        calc.call("launch", program="XPBENCH")
        outcome = calc.run_until_archived("TLSBENCH", 900)
        if outcome != "done":
            print(f"XPBENCH {outcome} before archiving TLSBENCH", file=sys.stderr)
            return 1
        calc.save_appvar("TLSBENCH", output)
    print(f"saved {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
