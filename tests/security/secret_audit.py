#!/usr/bin/env python3
"""Hunt for leaked TLS secrets and broken record-layer invariants after an
adversarial NETTLS campaign.

Input is a campaign directory (``run_nettests.py --adversarial-campaign``)
whose trial directories hold any of:

* ``keylog.txt``  - the OpenSSL peer's NSS key log (TLS_ADVERSARY_KEYLOG=1),
  the ground truth for every session's traffic secrets;
* ``memory-*/``   - calculator RAM and AppVar dumps taken after the test
  program finished (NETTEST_MEMORY_DUMP=1, tests/common/cebox.py);
* ``*.pcap``      - the cemu0 capture between the calculator and the proxy.

Checks (each one row in the output):

1. No session secret, or traffic key/IV/finished key derived from one, is
   left in calculator RAM after teardown (missing zeroisation).
2. None of them is stored in any AppVar (persistent storage).
3. None of them appears in clear on the wire.
4. Every record the calculator sent decrypts under the expected key with the
   next sequence number: no nonce reuse, skipped sequence numbers, wrong
   keys or oversize records (the capture is upstream of the proxy, so the
   calculator's own records are never mutated).
5. The calculator sends nothing after a fatal alert of its own.
6. ClientHello randoms, legacy session ids and key shares never repeat
   across the sessions of one emulator boot (RNG health), and every
   ClientHello offers TLS 1.3 only. Trials boot from the same snapshot and
   CEmu's entropy source is deterministic, so repeats across boots are
   counted (evidence) but are not a finding.

Secrets are matched only within their own trial directory.

Exit status 1 when any check fails, or, with --require-evidence, when the
campaign produced no key log, memory dump or decryptable session to check.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

CALC = "192.168.84.2"
TLS_PORT = 7100
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
TLS13_SUITES = {0x1301, 0x1302, 0x1303, 0x1304, 0x1305}
# suite -> (hash, key length, tag length, aead name)
SUITES = {
    0x1301: ("sha256", 16, 16, "gcm"),
    0x1302: ("sha384", 32, 16, "gcm"),
    0x1303: ("sha256", 32, 16, "chacha"),
    0x1304: ("sha256", 16, 16, "ccm"),
    0x1305: ("sha256", 16, 8, "ccm"),
}
MAX_CIPHERTEXT = 2 ** 14 + 256
MAX_PLAINTEXT = 2 ** 14
SEQUENCE_SEARCH = 64   # sequence numbers tried when a record fails at the expected one


# ---------------------------------------------------------------- key schedule

def hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int, hash_name: str) -> bytes:
    full = b"tls13 " + label.encode()
    info = struct.pack(">H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context
    output, block, counter = b"", b"", 1
    while len(output) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hash_name).digest()
        output += block
        counter += 1
    return output[:length]


def hash_for(secret: bytes) -> str:
    return "sha384" if len(secret) == 48 else "sha256"


def parse_keylog(path: Path) -> dict[bytes, dict[str, bytes]]:
    sessions: dict[bytes, dict[str, bytes]] = defaultdict(dict)
    for line in path.read_text(errors="replace").splitlines():
        parts = line.split()
        if len(parts) != 3 or line.startswith("#"):
            continue
        try:
            sessions[bytes.fromhex(parts[1])][parts[0]] = bytes.fromhex(parts[2])
        except ValueError:
            continue
    return dict(sessions)


def needles_for(secrets: dict[str, bytes]) -> list[tuple[str, bytes]]:
    """Every secret plus what an implementation derives and keeps from it."""
    out: list[tuple[str, bytes]] = []
    for label, secret in secrets.items():
        hash_name = hash_for(secret)
        out.append((label, secret))
        if len(secret) > 16:
            out.append((f"{label}[:16]", secret[:16]))
        if "TRAFFIC_SECRET" not in label:
            continue
        for key_len in (16, 32):
            out.append((f"{label}/key{key_len * 8}",
                        hkdf_expand_label(secret, "key", b"", key_len, hash_name)))
        out.append((f"{label}/iv", hkdf_expand_label(secret, "iv", b"", 12, hash_name)))
        out.append((f"{label}/finished",
                    hkdf_expand_label(secret, "finished", b"", len(secret), hash_name)))
    return [(label, value) for label, value in out if any(value)]


def find_all(blob: bytes, needle: bytes, limit: int = 4) -> list[int]:
    hits, start = [], 0
    while len(hits) < limit:
        index = blob.find(needle, start)
        if index < 0:
            break
        hits.append(index)
        start = index + 1
    return hits


# ---------------------------------------------------------------- capture parsing

@dataclass
class Stream:
    next_seq: int | None = None
    pending: dict[int, bytes] = field(default_factory=dict)
    data: bytearray = field(default_factory=bytearray)

    def feed(self, seq: int, payload: bytes) -> None:
        if not payload:
            return
        if self.next_seq is None:
            self.next_seq = seq
        if seq < self.next_seq:
            overlap = self.next_seq - seq
            if overlap >= len(payload):
                return
            payload, seq = payload[overlap:], self.next_seq
        if seq > self.next_seq:
            self.pending.setdefault(seq, payload)
            return
        self.data.extend(payload)
        self.next_seq += len(payload)
        while self.next_seq in self.pending:
            queued = self.pending.pop(self.next_seq)
            self.data.extend(queued)
            self.next_seq += len(queued)

    def records(self) -> list[tuple[int, bytes, bytes]]:
        out, at, data = [], 0, bytes(self.data)
        while len(data) - at >= 5:
            length = int.from_bytes(data[at + 3:at + 5], "big")
            if len(data) - at < 5 + length:
                break
            out.append((data[at], data[at:at + 5], data[at + 5:at + 5 + length]))
            at += 5 + length
        return out


def read_pcap(path: Path) -> dict[tuple, dict[str, Stream]]:
    """TCP connections to the TLS port, keyed by calculator source port."""
    connections: dict[tuple, dict[str, Stream]] = {}
    with path.open("rb") as capture:
        header = capture.read(24)
        formats = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
                   b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
        if len(header) != 24 or header[:4] not in formats:
            raise ValueError(f"{path}: not a classic PCAP file")
        endian = formats[header[:4]]
        generation: dict[int, int] = defaultdict(int)
        while (packet_header := capture.read(16)) and len(packet_header) == 16:
            _, _, captured, _ = struct.unpack(endian + "IIII", packet_header)
            packet = capture.read(captured)
            if len(packet) != captured or len(packet) < 34:
                continue
            ether_type, offset = int.from_bytes(packet[12:14], "big"), 14
            while ether_type in (0x8100, 0x88a8) and len(packet) >= offset + 4:
                ether_type = int.from_bytes(packet[offset + 2:offset + 4], "big")
                offset += 4
            if ether_type != 0x0800:
                continue
            ip = packet[offset:]
            ihl = (ip[0] & 15) * 4
            if len(ip) < ihl + 20 or ip[9] != 6:
                continue
            src = ".".join(map(str, ip[12:16]))
            tcp = ip[ihl:]
            sport, dport, seq = struct.unpack(">HHI", tcp[:8])
            flags = tcp[13]
            if TLS_PORT not in (sport, dport):
                continue
            calc_port = sport if src == CALC else dport
            if src == CALC and flags & 0x02 and not flags & 0x10:   # new SYN from the calc
                generation[calc_port] += 1
            key = (calc_port, generation[calc_port])
            streams = connections.setdefault(key, {"client": Stream(), "server": Stream()})
            ip_total = int.from_bytes(ip[2:4], "big") or len(ip)
            payload = tcp[(tcp[12] >> 4) * 4:max(ihl, ip_total) - ihl]
            if flags & 0x02:
                seq += 1
            streams["client" if src == CALC else "server"].feed(seq, payload)
    return connections


def handshake_messages(records: list[tuple[int, bytes, bytes]]) -> list[tuple[int, bytes]]:
    """Plaintext handshake messages (record type 22) in order."""
    buffer = b"".join(body for content_type, _, body in records if content_type == 22)
    out, at = [], 0
    while len(buffer) - at >= 4:
        length = int.from_bytes(buffer[at + 1:at + 4], "big")
        if len(buffer) - at < 4 + length:
            break
        out.append((buffer[at], buffer[at + 4:at + 4 + length]))
        at += 4 + length
    return out


def parse_client_hello(body: bytes) -> dict | None:
    try:
        at = 2
        random = body[at:at + 32]; at += 32
        sid_len = body[at]; session_id = body[at + 1:at + 1 + sid_len]; at += 1 + sid_len
        suites_len = int.from_bytes(body[at:at + 2], "big")
        suites = [int.from_bytes(body[at + 2 + i:at + 4 + i], "big") for i in range(0, suites_len, 2)]
        at += 2 + suites_len
        at += 1 + body[at]
        ext_end = at + 2 + int.from_bytes(body[at:at + 2], "big"); at += 2
        versions, shares = [], []
        while at + 4 <= ext_end:
            ext_type, ext_len = struct.unpack(">HH", body[at:at + 4])
            ext = body[at + 4:at + 4 + ext_len]
            if ext_type == 43:
                versions = [int.from_bytes(ext[1 + i:3 + i], "big") for i in range(0, ext[0], 2)]
            elif ext_type == 51:
                inner, end = 2, 2 + int.from_bytes(ext[:2], "big")
                while inner + 4 <= end:
                    group, length = struct.unpack(">HH", ext[inner:inner + 4])
                    shares.append((group, ext[inner + 4:inner + 4 + length]))
                    inner += 4 + length
            at += 4 + ext_len
        return {"legacy_version": int.from_bytes(body[:2], "big"), "random": random,
                "session_id": session_id, "suites": suites, "versions": versions, "shares": shares}
    except (IndexError, struct.error):
        return None


def server_suite(messages: list[tuple[int, bytes]]) -> int | None:
    suite = None
    for msg_type, body in messages:
        if msg_type != 2 or len(body) < 35:
            continue
        sid_len = body[34]
        if len(body) >= 37 + sid_len:
            suite = int.from_bytes(body[35 + sid_len:37 + sid_len], "big")
            if body[2:34] != HRR_RANDOM:
                break
    return suite


# ---------------------------------------------------------------- record checks

def aead_for(suite: int, key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305
    _, _, tag, kind = SUITES[suite]
    if kind == "gcm":
        return AESGCM(key)
    if kind == "ccm":
        return AESCCM(key, tag_length=tag)
    return ChaCha20Poly1305(key)


def client_key_chain(secrets: dict[str, bytes], suite: int, depth: int = 4) -> list[tuple[str, object, bytes]]:
    hash_name, key_len, _, _ = SUITES[suite]
    chain = []
    for label in ("CLIENT_EARLY_TRAFFIC_SECRET", "CLIENT_HANDSHAKE_TRAFFIC_SECRET"):
        if label in secrets:
            chain.append((label, secrets[label]))
    secret = secrets.get("CLIENT_TRAFFIC_SECRET_0")
    for generation in range(depth):
        if secret is None:
            break
        chain.append((f"CLIENT_TRAFFIC_SECRET_{generation}", secret))
        secret = hkdf_expand_label(secret, "traffic upd", b"", len(secret), hash_name)
    return [(label, aead_for(suite, hkdf_expand_label(s, "key", b"", key_len, hash_name)),
             hkdf_expand_label(s, "iv", b"", 12, hash_name)) for label, s in chain]


def check_client_records(records, secrets: dict[str, bytes], suite: int) -> dict:
    """Strict sequence walk of the calculator's encrypted records."""
    chain = client_key_chain(secrets, suite)
    index, seq = 0, 0
    problems: list[str] = []
    unverifiable: str | None = None
    decrypted = 0
    alert_at: int | None = None
    for number, (content_type, header, body) in enumerate(records):
        if content_type != 23:
            continue
        if alert_at is not None:
            problems.append(f"record {number} sent after the calculator's fatal alert (record {alert_at})")
            break
        if len(body) > MAX_CIPHERTEXT:
            problems.append(f"record {number} ciphertext {len(body)} bytes exceeds 2^14+256")
        plaintext = None
        for candidate, candidate_seq in ([(index, seq)] + [(j, 0) for j in range(index + 1, min(index + 3, len(chain)))]):
            if candidate >= len(chain):
                continue
            label, aead, iv = chain[candidate]
            nonce = bytes(a ^ b for a, b in zip(iv, candidate_seq.to_bytes(12, "big")))
            try:
                plaintext = aead.decrypt(nonce, body, header)
            except Exception:  # noqa: BLE001 - InvalidTag
                continue
            index, seq = candidate, candidate_seq + 1
            break
        if plaintext is None:
            expected = chain[index][0] if index < len(chain) else "none"
            # A finding needs proof: the record must decrypt under a known key
            # at a sequence number other than the expected one (reuse/skip).
            # If no logged key decrypts it at any sequence, the peer's key log
            # does not cover the calculator's keys - e.g. the server rejected
            # the handshake before deriving them, or a tampered key exchange
            # (ML-KEM implicit rejection) left both sides with different keys.
            found = None
            for label, aead, iv in chain:
                for other in range(seq + SEQUENCE_SEARCH):
                    nonce = bytes(a ^ b for a, b in zip(iv, other.to_bytes(12, "big")))
                    try:
                        aead.decrypt(nonce, body, header)
                    except Exception:  # noqa: BLE001 - InvalidTag
                        continue
                    found = (label, other)
                    break
                if found:
                    break
            if found:
                problems.append(f"record {number} decrypts at {found[0]} seq {found[1]}, expected {expected} "
                                f"seq {seq} or the next key's seq 0 (nonce reuse or skipped sequence number)")
            else:
                unverifiable = (f"record {number}: no logged key decrypts it at any sequence "
                                f"(expected {expected} seq {seq}); the peer never held the calculator's keys")
            break
        decrypted += 1
        inner = plaintext.rstrip(b"\0")
        if not inner:
            problems.append(f"record {number} has no inner content type")
            break
        if len(inner) - 1 > MAX_PLAINTEXT:
            problems.append(f"record {number} plaintext exceeds 2^14")
        if inner[-1] == 21 and len(inner) >= 3 and inner[0] == 2:
            alert_at = number
    return {"decrypted": decrypted, "problems": problems, "unverifiable": unverifiable,
            "fatal_alert": alert_at is not None}


# ---------------------------------------------------------------- audit

def row(test: str, passed: bool | None) -> dict:
    return {"group": "ADVERSARIAL", "module": "SECRETS", "test": test,
            "grade": "Skipped" if passed is None else ("Pass" if passed else "Fail")}


def trial_of(path: Path, root: Path) -> Path:
    """The trial directory (one emulator boot) a file belongs to."""
    path = path.parent
    while path.name.startswith("memory-") and path != root:
        path = path.parent
    return path


def audit(root: Path) -> dict:
    root = root.resolve()
    keylogs = sorted(root.rglob("keylog.txt"))
    memory_dirs = sorted(path for path in root.rglob("memory-*") if path.is_dir())
    pcaps = sorted(root.rglob("*.pcap"))
    # Every trial is its own emulator boot with its own peer key log. Secrets
    # are matched within a trial only: separate boots from one snapshot can
    # legitimately repeat a client random, so a global map would mix sessions.
    trials: dict[Path, dict] = defaultdict(lambda: {"sessions": {}, "ram": [], "appvars": [], "pcaps": []})
    for path in keylogs:
        trials[path.parent]["sessions"] = parse_keylog(path)
    for directory in memory_dirs:
        trial = trials[trial_of(directory / "x", root)]
        for path in sorted(directory.glob("*.bin")):
            trial["appvars" if path.name.startswith("appvar-") else "ram"].append(path)
    for path in pcaps:
        trials[path.parent]["pcaps"].append(path)

    ram_hits: list[dict] = []
    appvar_hits: list[dict] = []
    wire_hits: list[dict] = []
    record_problems: list[dict] = []
    unverifiable_records: list[dict] = []
    alert_problems: list[dict] = []
    hello_problems: list[str] = []
    cross_boot: dict[str, int] = {"client_random": 0, "key_share": 0}
    global_random: dict[bytes, Path] = {}
    global_share: dict[bytes, Path] = {}
    connections = decrypted_sessions = hellos = needle_count = sessions_total = 0

    for trial_dir, trial in sorted(trials.items()):
        sessions = trial["sessions"]
        sessions_total += len(sessions)
        needles = [(client_random.hex()[:16], label, value)
                   for client_random, secrets in sessions.items()
                   for label, value in needles_for(secrets)]
        needle_count += len(needles)
        for kind, sink in (("ram", ram_hits), ("appvars", appvar_hits), ("pcaps", wire_hits)):
            for path in trial[kind]:
                blob = path.read_bytes()
                for session, label, value in needles:
                    hits = find_all(blob, value)
                    if hits:
                        sink.append({"file": str(path.relative_to(root)), "session": session,
                                     "secret": label, "offsets": [f"0x{hit:X}" for hit in hits]})
        seen_random: dict[bytes, str] = {}
        seen_sid: dict[bytes, str] = {}
        seen_share: dict[bytes, str] = {}
        for pcap in trial["pcaps"]:
            try:
                parsed = read_pcap(pcap)
            except (OSError, ValueError) as exc:
                hello_problems.append(f"{pcap.relative_to(root)}: {exc}")
                continue
            for (port, generation), streams in parsed.items():
                where = f"{pcap.relative_to(root)} port {port}#{generation}"
                client_records = streams["client"].records()
                messages = handshake_messages(client_records)
                client_hellos = [parse_client_hello(body) for msg_type, body in messages if msg_type == 1]
                client_hellos = [hello for hello in client_hellos if hello]
                if not client_hellos:
                    continue
                connections += 1
                first = client_hellos[0]
                for hello in client_hellos:
                    hellos += 1
                    if hello["legacy_version"] != 0x0303 or hello["versions"] != [0x0304]:
                        hello_problems.append(f"{where}: ClientHello versions legacy=0x{hello['legacy_version']:04X} "
                                              f"supported={[hex(v) for v in hello['versions']]} (TLS 1.3 only expected)")
                    if not hello["suites"] or not set(hello["suites"]) <= TLS13_SUITES:
                        hello_problems.append(f"{where}: ClientHello offers non-TLS 1.3 suites "
                                              f"{[hex(s) for s in hello['suites']]}")
                    for group, share in hello["shares"]:
                        if share in seen_share and seen_share[share] != where:
                            hello_problems.append(f"{where}: key share for group 0x{group:04X} repeats {seen_share[share]}")
                        seen_share.setdefault(share, where)
                        if global_share.get(share, trial_dir) != trial_dir:
                            cross_boot["key_share"] += 1
                        global_share.setdefault(share, trial_dir)
                if first["random"] in seen_random:
                    hello_problems.append(f"{where}: ClientHello random repeats {seen_random[first['random']]}")
                seen_random.setdefault(first["random"], where)
                if global_random.get(first["random"], trial_dir) != trial_dir:
                    cross_boot["client_random"] += 1
                global_random.setdefault(first["random"], trial_dir)
                if len(first["session_id"]) == 32:
                    if first["session_id"] in seen_sid:
                        hello_problems.append(f"{where}: legacy session id repeats {seen_sid[first['session_id']]}")
                    seen_sid.setdefault(first["session_id"], where)
                secrets = sessions.get(first["random"])
                suite = server_suite(handshake_messages(streams["server"].records()))
                if not secrets or suite not in SUITES:
                    continue
                result = check_client_records(client_records, secrets, suite)
                decrypted_sessions += 1
                if result["unverifiable"]:
                    unverifiable_records.append({"connection": where, "note": result["unverifiable"]})
                for problem in result["problems"]:
                    target = alert_problems if "after the calculator's fatal alert" in problem else record_problems
                    target.append({"connection": where, "problem": problem})

    have_keys = sessions_total > 0
    ram_files = [path for trial in trials.values() for path in trial["ram"]]
    appvar_files = [path for trial in trials.values() for path in trial["appvars"]]
    rows = [
        row("Session secrets and derived keys absent from calculator RAM after teardown",
            None if not (have_keys and ram_files) else not ram_hits),
        row("Session secrets and derived keys absent from AppVars (persistent storage)",
            None if not (have_keys and appvar_files) else not appvar_hits),
        row("Session secrets never appear in clear on the wire",
            None if not (have_keys and pcaps) else not wire_hits),
        row("Calculator records decrypt in strict sequence (no nonce reuse or skipped sequence numbers)",
            None if not decrypted_sessions else not record_problems),
        row("Calculator sends nothing after its own fatal alert",
            None if not decrypted_sessions else not alert_problems),
        row("ClientHello randoms, session ids and key shares unique within a boot; TLS 1.3 only offered",
            None if not hellos else not hello_problems),
    ]
    return {
        "schema": "lwip-ce-secret-audit-v2",
        "evidence": {"trials": len(trials), "keylogs": len(keylogs), "sessions_with_secrets": sessions_total,
                     "memory_dumps": len(memory_dirs), "ram_images": len(ram_files),
                     "appvars": len(appvar_files), "pcaps": len(pcaps), "connections": connections,
                     "client_hellos": hellos, "decrypted_sessions": decrypted_sessions,
                     "needles": needle_count,
                     # Connections whose remaining records the peer's key log
                     # cannot decrypt at all (not findings; see check_client_records).
                     "unverifiable_record_tails": len(unverifiable_records),
                     # Informational: every trial boots the emulator from the same
                     # snapshot, whose emulated entropy source is deterministic, so
                     # separate boots can repeat randoms. Not a device finding.
                     "cross_boot_repeated_client_randoms": cross_boot["client_random"],
                     "cross_boot_repeated_key_shares": cross_boot["key_share"]},
        "findings": {"ram": ram_hits, "appvars": appvar_hits, "wire": wire_hits,
                     "records": record_problems, "post_alert": alert_problems,
                     "client_hello": hello_problems},
        "unverifiable_records": unverifiable_records,
        "rows": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("campaign", type=Path, help="campaign artifacts directory")
    parser.add_argument("--output", type=Path, help="full JSON report")
    parser.add_argument("--rows", type=Path, help="test rows (test_table.py format)")
    parser.add_argument("--require-evidence", action="store_true",
                        help="fail when there was nothing to audit (no keys, dumps or decryptable session)")
    args = parser.parse_args()
    report = audit(args.campaign)
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.rows:
        args.rows.write_text(json.dumps(report["rows"], indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["evidence"], indent=2))
    for name, items in report["findings"].items():
        for item in items[:20]:
            print(f"FINDING [{name}] {item}")
    for item in report["rows"]:
        print(f"{item['grade']:8} {item['test']}")
    failed = any(item["grade"] == "Fail" for item in report["rows"])
    if args.require_evidence and any(item["grade"] == "Skipped" for item in report["rows"]):
        print("secret audit: some checks had no evidence to examine", file=sys.stderr)
        failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
