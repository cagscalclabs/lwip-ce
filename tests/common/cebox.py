from __future__ import annotations

import fcntl
import json
import os
import select
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

COMMON = Path(__file__).resolve().parent
CEBOX = os.environ.get("CEBOX", "cebox")
FRAMES_PER_SECOND = 60
TUNSETIFF = 0x400454CA
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000
CALC = "192.168.84.2"
HOST = "192.168.84.1"
DNS = os.environ.get("CALC_DNS", "1.1.1.1")
STOPS = {"reset", "nmi"}
READ_LIMIT = 4096
APPVAR = 0x15
ARCHIVED = 0x80
ARCHIVE_HEADER = 10
ARCHIVE_VALID = "FC"


class CeboxError(RuntimeError):
    pass


def release_files(common: Path = COMMON) -> list[Path]:
    files = [common / "clibs.8xg", common / "lwip.8xv", common / "lwIPINST.8xp"]
    files += sorted(common.glob("LWIP.*.8xv"))
    missing = [str(path) for path in files if not path.is_file()]
    if missing:
        raise CeboxError("missing calculator files: " + ", ".join(missing))
    return files


class Calculator:
    def __init__(self, rom: str | None = None, log: Path | None = None) -> None:
        rom = rom or os.environ.get("CEBOX_ROM")
        state = os.environ.get("CEBOX_STATE")
        self.installed = bool(state) and Path(state).is_file()
        if not rom and not self.installed:
            raise CeboxError("set CEBOX_ROM to the calculator ROM")
        self.log = log.open("a", encoding="utf-8") if log else None
        self.process = subprocess.Popen(
            [CEBOX, "serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
        )
        self.next_id = 0
        if self.installed:
            self.call("open", state=str(Path(state).resolve()))
        else:
            self.call("open", rom=str(Path(rom).resolve()))

    def call(self, command: str, **arguments) -> dict:
        self.next_id += 1
        request = {"id": self.next_id, "command": command, "arguments": arguments}
        self.process.stdin.write(json.dumps(request) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            raise CeboxError(f"cebox serve exited during {command}")
        answer = json.loads(line)
        if self.log:
            self.log.write(f"{command} {json.dumps(arguments)} -> {line[:400]}")
            self.log.flush()
        if not answer.get("ok"):
            raise CeboxError(f"{command}: {answer.get('error')}")
        return answer["result"]

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        if self.log:
            self.log.close()

    def __enter__(self) -> "Calculator":
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def send(self, paths: list[Path]) -> None:
        self.call("send_file", paths=[str(Path(path).resolve()) for path in paths])

    def screen(self) -> list[str]:
        return self.call("screen_text")["lines"]

    def install_lwip(self, common: Path = COMMON) -> None:
        if self.installed:
            return
        self.send(release_files(common))
        self.call("launch", program="LWIPINST")
        found = self.call("wait_for_text", text="Successfully installed", frames=60 * FRAMES_PER_SECOND)
        if not found["found"]:
            raise CeboxError("lwIP installer did not finish: " + " | ".join(found["lines"]))
        self.call("press", keys=["left", "enter"])
        self.installed = True

    def plug(self, bridge: "TapBridge", dns: str = DNS) -> None:
        self.call("usb_attach", device="ethernet", bridge=bridge.address,
                  address=f"{CALC}/24", gateway=HOST, dns=dns)

    def run(self, frames: int) -> str:
        return self.call("run", frames=frames)["stopped"]

    def save_appvar(self, name: str, path: Path) -> None:
        variable = next(item for item in self.call("variables")["variables"]
                        if item["name"] == name and item["type"] == "appvar")
        address = int(variable["address"], 16)
        length = variable["size"] + 2
        data = b"".join(
            bytes.fromhex(self.call("read_memory", address=f"${address + offset:X}",
                                    length=min(READ_LIMIT, length - offset))["hex"])
            for offset in range(0, length, READ_LIMIT)
        )
        entry = (struct.pack("<HH", 13, length) + bytes([APPVAR])
                 + name.encode().ljust(8, b"\0") + bytes([0, ARCHIVED])
                 + struct.pack("<H", length) + data)
        header = b"**TI83F*\x1a\x0a\x00" + bytes(42) + struct.pack("<H", len(entry))
        Path(path).write_bytes(header + entry + struct.pack("<H", sum(entry) & 0xFFFF))

    def read_range(self, address: int, length: int) -> bytes:
        return b"".join(
            bytes.fromhex(self.call("read_memory", address=f"${address + offset:X}",
                                    length=min(READ_LIMIT, length - offset))["hex"])
            for offset in range(0, length, READ_LIMIT)
        )

    # Secret-residue audit: RAM where heap, BSS, stacks and the relocated
    # crypto scratch (cursorImage / 0xE30800 safe RAM) live.
    MEMORY_REGIONS = (("ram", 0xD00000, 0x65800), ("safe-ram", 0xE30800, 0x400))

    def dump_memory(self, directory: Path) -> dict:
        """Write every RAM region and every AppVar's raw bytes under `directory`."""
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        index = {"regions": [], "appvars": []}
        for label, address, length in self.MEMORY_REGIONS:
            (directory / f"{label}-{address:06X}.bin").write_bytes(self.read_range(address, length))
            index["regions"].append({"name": label, "address": address, "length": length})
        for variable in self.call("variables")["variables"]:
            if variable.get("type") != "appvar":
                continue
            data = self.read_range(int(variable["address"], 16), variable["size"] + 2)
            safe = "".join(ch if ch.isalnum() else "_" for ch in variable["name"])
            (directory / f"appvar-{safe}.bin").write_bytes(data)
            index["appvars"].append({"name": variable["name"], "size": variable["size"],
                                     "archived": bool(variable.get("archived"))})
        (directory / "index.json").write_text(json.dumps(index, indent=2) + "\n")
        return index

    def archived(self, name: str) -> bool:
        for variable in self.call("variables")["variables"]:
            if variable["name"] == name and variable["archived"]:
                status = int(variable["address"], 16) - ARCHIVE_HEADER - len(name)
                return self.call("read_memory", address=f"${status:X}", length=1)["hex"].upper() == ARCHIVE_VALID
        return False

    def run_until_archived(self, name: str, seconds: float, step: float = 0.5) -> str:
        frames = int(step * FRAMES_PER_SECOND)
        for _ in range(int(seconds / step)):
            if self.run(frames) in STOPS:
                return "reset"
            if self.archived(name):
                return "done"
        return "timeout"


class TapBridge:
    def __init__(self, interface: str) -> None:
        self.tap = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(self.tap, TUNSETIFF, struct.pack("16sH", interface.encode(), IFF_TAP | IFF_NO_PI))
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.address = "127.0.0.1:%d" % self.socket.getsockname()[1]
        self.peer = None
        self.running = True
        self.thread = threading.Thread(target=self._pump, daemon=True)
        self.thread.start()

    def _pump(self) -> None:
        while self.running:
            readable, _, _ = select.select([self.tap, self.socket], [], [], 0.2)
            if self.socket in readable:
                frame, self.peer = self.socket.recvfrom(4096)
                if frame:
                    try:
                        os.write(self.tap, frame)
                    except OSError:
                        pass
            if self.tap in readable:
                frame = os.read(self.tap, 4096)
                if self.peer:
                    self.socket.sendto(frame, self.peer)

    def close(self) -> None:
        self.running = False
        self.thread.join(2)
        os.close(self.tap)
        self.socket.close()


def prepare_state(output: Path) -> None:
    os.environ.pop("CEBOX_STATE", None)
    with Calculator() as calc:
        calc.install_lwip()
        calc.call("save_state", path=str(Path(output).resolve()))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: cebox.py STATE_OUTPUT")
    prepare_state(Path(sys.argv[1]))
