#!/usr/bin/env python3
"""Extract chosen-plaintext AES record timing samples from a PCAP."""
from __future__ import annotations

import argparse
import json
import math
import statistics
import struct
from pathlib import Path


class TLSStream:
    def __init__(self) -> None:
        self.next_seq: int | None = None
        self.pending: dict[int, tuple[bytes, float]] = {}
        self.data = bytearray()
        self.base = 0
        self.parse_at = 0
        self.chunks: list[tuple[int, float]] = []
        self.records: list[dict] = []
        self.gaps = 0

    def _append(self, payload: bytes, timestamp: float) -> None:
        if not payload:
            return
        self.data.extend(payload)
        end = self.base + len(self.data)
        self.chunks.append((end, timestamp))
        while len(self.data) - self.parse_at >= 5:
            length = int.from_bytes(self.data[self.parse_at + 3:self.parse_at + 5], "big")
            total = 5 + length
            if length > 18432 or len(self.data) - self.parse_at < total:
                break
            absolute_end = self.base + self.parse_at + total
            while self.chunks and self.chunks[0][0] < absolute_end:
                self.chunks.pop(0)
            if not self.chunks:
                raise ValueError("record timestamp could not be matched to capture packet")
            end_time = self.chunks[0][1]
            self.records.append({"content_type": self.data[self.parse_at],
                                 "length": length, "end_time": end_time})
            self.parse_at += total
            while self.chunks and self.chunks[0][0] <= absolute_end:
                self.chunks.pop(0)
        if self.parse_at > 65536:
            del self.data[:self.parse_at]
            self.base += self.parse_at
            self.parse_at = 0

    def feed(self, seq: int, payload: bytes, timestamp: float) -> None:
        if not payload:
            return
        if self.next_seq is None:
            self.next_seq = seq
        if seq < self.next_seq:
            overlap = self.next_seq - seq
            if overlap >= len(payload):
                return
            payload = payload[overlap:]
            seq = self.next_seq
        if seq > self.next_seq:
            self.pending.setdefault(seq, (payload, timestamp))
            self.gaps += 1
            return
        self._append(payload, timestamp)
        self.next_seq += len(payload)
        while self.next_seq in self.pending:
            queued, queued_time = self.pending.pop(self.next_seq)
            self._append(queued, queued_time)
            self.next_seq += len(queued)


def parse_capture(path: Path) -> tuple[dict[str, TLSStream], int, float, float]:
    streams = {"client": TLSStream(), "server": TLSStream()}
    packets = 0
    first = last = None
    with path.open("rb") as capture:
        header = capture.read(24)
        if len(header) != 24:
            raise ValueError("truncated PCAP header")
        magic = header[:4]
        formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e6),
                   b"\xa1\xb2\xc3\xd4": (">", 1e6),
                   b"\x4d\x3c\xb2\xa1": ("<", 1e9),
                   b"\xa1\xb2\x3c\x4d": (">", 1e9)}
        if magic not in formats:
            raise ValueError("unsupported PCAP byte order or format")
        endian, precision = formats[magic]
        while packet_header := capture.read(16):
            if len(packet_header) != 16:
                break
            sec, fraction, captured, _ = struct.unpack(endian + "IIII", packet_header)
            packet = capture.read(captured)
            if len(packet) != captured:
                break
            timestamp = sec + fraction / precision
            first = timestamp if first is None else first
            last = timestamp
            packets += 1
            if len(packet) < 14:
                continue
            ether_type = int.from_bytes(packet[12:14], "big")
            offset = 14
            while ether_type in (0x8100, 0x88a8) and len(packet) >= offset + 4:
                ether_type = int.from_bytes(packet[offset + 2:offset + 4], "big")
                offset += 4
            if ether_type != 0x0800 or len(packet) < offset + 20:
                continue
            ip = packet[offset:]
            ihl = (ip[0] & 15) * 4
            if ip[9] != 6 or len(ip) < ihl + 20 or int.from_bytes(ip[6:8], "big") & 0x1fff:
                continue
            src = ".".join(str(byte) for byte in ip[12:16])
            dst = ".".join(str(byte) for byte in ip[16:20])
            tcp = ip[ihl:]
            sport, dport, seq = struct.unpack(">HHI", tcp[:8])
            if 7100 not in (sport, dport):
                continue
            tcp_header = (tcp[12] >> 4) * 4
            payload = tcp[tcp_header:]
            if src == "192.168.84.2" and dst == "192.168.84.1" and dport == 7100:
                streams["client"].feed(seq, payload, timestamp)
            elif src == "192.168.84.1" and dst == "192.168.84.2" and sport == 7100:
                streams["server"].feed(seq, payload, timestamp)
    return streams, packets, first or 0.0, last or 0.0


def stats(values: list[float]) -> dict:
    return {"n": len(values), "mean_ms": statistics.mean(values),
            "median_ms": statistics.median(values),
            "stdev_ms": statistics.stdev(values) if len(values) > 1 else 0.0,
            "variance_ms2": statistics.variance(values) if len(values) > 1 else 0.0}


def beta_continued_fraction(a: float, b: float, x: float) -> float:
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < 1e-300:
        d = 1e-300
    d = 1.0 / d
    h = d
    for m in range(1, 201):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < 1e-300:
            d = 1e-300
        c = 1.0 + aa / c
        if abs(c) < 1e-300:
            c = 1e-300
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < 1e-300:
            d = 1e-300
        c = 1.0 + aa / c
        if abs(c) < 1e-300:
            c = 1e-300
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 3e-14:
            break
    return h


def regularized_beta(x: float, a: float, b: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    factor = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                      + a * math.log(x) + b * math.log1p(-x))
    if x < (a + 1.0) / (a + b + 2.0):
        return factor * beta_continued_fraction(a, b, x) / a
    return 1.0 - factor * beta_continued_fraction(b, a, 1.0 - x) / b


def student_t_two_sided_p(value: float, degrees: int) -> float:
    x = degrees / (degrees + value * value)
    return regularized_beta(x, degrees / 2.0, 0.5)


def student_t_critical_975(degrees: int) -> float:
    low, high = 0.0, 10.0
    for _ in range(70):
        middle = (low + high) / 2.0
        if student_t_two_sided_p(middle, degrees) > 0.05:
            low = middle
        else:
            high = middle
    return (low + high) / 2.0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--records", type=int, required=True,
                        help="expected records in each direction; multiple of 10,000")
    args = parser.parse_args()
    if args.records < 10_000 or args.records % 10_000:
        parser.error("--records must be at least 10,000 and divisible by 10,000")
    batch_count = args.records // 100
    # Blocks of 20 batches (2,000 records), at least 10 blocks: the block
    # count, and so the t-test's degrees of freedom, grows with the run.
    block_count = max(10, batch_count // 20)
    block_size = batch_count // block_count
    streams, packet_count, capture_start, capture_end = parse_capture(args.pcap)
    client = [r["end_time"] for r in streams["client"].records
              if r["content_type"] == 23 and r["length"] == 23]
    # The OpenSSL PSK handshake can emit one short protected record before
    # application data. Start server counting at the first client app record.
    server = [r["end_time"] for r in streams["server"].records
              if r["content_type"] == 23 and r["length"] == 23 and
              r["end_time"] >= client[0]]
    if len(client) != args.records or len(server) != args.records:
        raise SystemExit(f"expected {args.records:,} application records each way; found {len(client)} client, {len(server)} server")

    state = 0x6a09e667
    class_times = {0: [], 1: []}
    class_rtt = {0: [], 1: []}
    blocked = []
    observations = []
    for batch in range(batch_count):
        state = (state * 1664525 + 1013904223) & 0xffffffff
        cls = state >> 31
        begin = client[batch * 100]
        sent = client[batch * 100 + 99]
        end = server[batch * 100 + 99]
        duration_ms = (sent - begin) * 1000
        round_trip_ms = (end - begin) * 1000
        class_times[cls].append(duration_ms)
        class_rtt[cls].append(round_trip_ms)
        observations.append({"batch": batch, "class": "B" if cls else "A",
                             "first_client_record_epoch_s": begin,
                             "last_client_record_epoch_s": sent,
                             "last_echo_record_epoch_s": end,
                             "wire_client_batch_ms": duration_ms,
                             "wire_round_trip_ms": round_trip_ms})
    # Remove slow environmental drift by comparing the two classes inside
    # each consecutive block of block_size randomized batches.
    for offset in range(0, batch_count, block_size):
        a = [observations[i]["wire_client_batch_ms"] for i in range(offset, offset + block_size)
             if observations[i]["class"] == "A"]
        b = [observations[i]["wire_client_batch_ms"] for i in range(offset, offset + block_size)
             if observations[i]["class"] == "B"]
        if not a or not b:
            raise ValueError(f"randomized block at batch {offset} lacks a plaintext class")
        blocked.append(statistics.mean(b) - statistics.mean(a))
    difference = statistics.mean(blocked)
    se = statistics.stdev(blocked) / math.sqrt(len(blocked))
    z = difference / se if se else 0.0
    t_critical = student_t_critical_975(len(blocked) - 1)
    result = {
        "schema": "lwip-ce-aes-chosen-plaintext-wire-timing-v1",
        "capture": str(args.pcap.resolve()),
        "packets": packet_count,
        "capture_duration_s": capture_end - capture_start,
        "cipher": "TLS_AES_128_GCM_SHA256",
        "connection_count_expected": 1,
        "chosen_plaintext": {"class_A": "AAAAA\n", "class_B": "ZZZZZ\n",
                             "schedule": "LCG top bit, seed 0x6a09e667, one class per 100-record batch",
                             "batch_size_records": 100, "batch_count": batch_count,
                             "verified_records_each_direction": args.records,
                             "encrypted_client_record_bits": args.records * 184},
        "tcp_reassembly": {name: {"sequence_gaps": stream.gaps,
                                   "unparsed_bytes": len(stream.data) - stream.parse_at,
                                   "records_parsed": len(stream.records)}
                           for name, stream in streams.items()},
        "per_class_client_batch_ms": {"A": stats(class_times[0]), "B": stats(class_times[1])},
        "per_class_echo_round_trip_ms": {"A": stats(class_rtt[0]), "B": stats(class_rtt[1])},
        "blocked_comparison": {
            "blocks": len(blocked), "class_order": "randomized within consecutive equal-sized blocks",
            "measure": "time from first to last outbound client TLS application record in each 100-record batch",
            "mean_B_minus_A_ms_per_100_record_batch": difference,
            # Blocked: the tested statistic. Unblocked: raw class means, which
            # slow runner drift can move without any plaintext effect.
            "percent_blocked_B_minus_A_vs_A": difference * 100 / statistics.mean(class_times[0]),
            "unblocked_B_minus_A_ms": statistics.mean(class_times[1]) - statistics.mean(class_times[0]),
            "percent_unblocked_B_minus_A_vs_A": (statistics.mean(class_times[1]) - statistics.mean(class_times[0])) * 100 / statistics.mean(class_times[0]),
            "class_A_batch": stats(class_times[0]), "class_B_batch": stats(class_times[1]),
            "standard_error_ms": se, "z_approx": z,
            "two_sided_normal_p_approx": math.erfc(abs(z) / math.sqrt(2)),
            "t_statistic": z, "degrees_of_freedom": len(blocked) - 1,
            "two_sided_p_student_t": student_t_two_sided_p(abs(z), len(blocked) - 1),
            "ci95_student_t_ms": [difference - t_critical * se, difference + t_critical * se],
            "block_mean_differences_ms": blocked,
        },
        "samples": observations,
        "interpretation_limit": "Network batch timing screen for the chosen plaintext classes. It does not recover key bits; results include calculator, proxy, OpenSSL, TCP, and emulator scheduling effects.",
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"packets": packet_count, "duration_s": result["capture_duration_s"],
                      "records_client": len(client), "records_server": len(server),
                      "class_A_client_batch": result["per_class_client_batch_ms"]["A"],
                      "class_B_client_batch": result["per_class_client_batch_ms"]["B"],
                      "blocked_comparison": result["blocked_comparison"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
