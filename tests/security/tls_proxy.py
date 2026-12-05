#!/usr/bin/env python3
"""One-shot TLS record-aware TCP proxy for authorized local adversarial trials."""
from __future__ import annotations

import json
import socket
import threading
import time
from datetime import datetime, timezone


PROBES = {
    "baseline", "split-record", "clienthello-flip", "clienthello-duplicate",
    "clienthello-truncate", "serverhello-flip", "serverhello-drop",
    "client-finished-flip", "server-finished-flip", "app-c2s-flip",
    "app-c2s-duplicate", "app-c2s-drop", "app-c2s-content-type",
    "app-c2s-reorder", "app-s2c-flip", "keyshare-flip",
    "mlkem-ciphertext-flip",
    "keyshare-length", "hrr-flip", "hrr-duplicate", "app-c2s-truncate",
    "app-s2c-drop", "app-s2c-duplicate", "app-s2c-reorder",
    "aead-baseline", "aead-bitflip", "aead-plaintext-timing",
}


def utc() -> str:
    return datetime.now(timezone.utc).isoformat()


class TLSProxy:
    """Forward TLS records as a byte stream, mutating one selected record once."""
    def __init__(self, listen: tuple[str, int], upstream: tuple[str, int], probe: str,
                 evidence_path: str, mutation_offset: int = -1):
        if probe not in PROBES:
            raise ValueError(f"unknown probe {probe}; choose from {sorted(PROBES)}")
        self.listen, self.upstream, self.probe = listen, upstream, probe
        self.path = evidence_path
        self.mutation_offset = mutation_offset
        self.events: list[dict] = []
        self.lock = threading.Lock()
        self.mutated = False
        self.conn_count = 0
        self.stop_event = threading.Event()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(listen)
        self.listener.listen(8)
        self.listener.settimeout(1)
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()
        self._save()

    def _save(self):
        with self.lock:
            data = {"probe": self.probe, "listen": f"{self.listen[0]}:{self.listen[1]}",
                    "upstream": f"{self.upstream[0]}:{self.upstream[1]}",
                    "mutation_offset": self.mutation_offset,
                    "mutation_applied": self.mutated, "events": list(self.events)}
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")

    def _event(self, **fields):
        with self.lock:
            self.events.append({"timestamp_utc": utc(), **fields})
        self._save()

    def _accept(self):
        while not self.stop_event.is_set():
            try:
                client, peer = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.conn_count += 1
                number = self.conn_count
            threading.Thread(target=self._connection, args=(client, peer, number), daemon=True).start()

    def _connection(self, client: socket.socket, peer, number: int):
        try:
            server = socket.create_connection(self.upstream, timeout=5)
        except OSError as exc:
            self._event(connection=number, event="upstream-connect-failed", error=str(exc))
            client.close()
            return
        self._event(connection=number, event="connection-open", client=str(peer))
        state = {"c2s_type23": 0, "s2c_type23": 0, "probe_forwarded_monotonic": None}
        threads = [threading.Thread(target=self._forward,
                                    args=(client, server, "c2s", number, state), daemon=True),
                   threading.Thread(target=self._forward,
                                    args=(server, client, "s2c", number, state), daemon=True)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        client.close()
        server.close()
        forwarded = state.get("probe_forwarded_monotonic")
        self._event(connection=number, event="connection-closed",
                    reaction_seconds=(round(time.monotonic() - forwarded, 6) if forwarded else None))

    def _forward(self, source: socket.socket, dest: socket.socket, direction: str,
                 connection: int, state: dict):
        pending = bytearray()
        try:
            while True:
                chunk = source.recv(65536)
                if not chunk:
                    forwarded = state.get("probe_forwarded_monotonic")
                    if direction == "c2s" and forwarded is not None:
                        # Orderly close (FIN) from the calculator after the mutation.
                        self._event(connection=connection, direction=direction, event="client-fin",
                                    reaction_seconds=round(time.monotonic() - forwarded, 6))
                    if pending and self.probe == "clienthello-truncate" and direction == "c2s" and not self.mutated:
                        self.mutated = True
                        self._event(connection=connection, direction=direction, event="truncated-stream",
                                    buffered_bytes=len(pending), expected="peer rejects incomplete ClientHello")
                    elif pending:
                        dest.sendall(pending)
                    try:
                        dest.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    break
                if direction == "c2s" and state.get("probe_forwarded_monotonic") is not None:
                    self._event(connection=connection, direction=direction,
                                event="client-bytes-after-mutation", byte_count=len(chunk),
                                first_byte=chunk[0],
                                reaction_seconds=round(time.monotonic() - state["probe_forwarded_monotonic"], 6))
                pending.extend(chunk)
                while len(pending) >= 5:
                    length = int.from_bytes(pending[3:5], "big")
                    total = length + 5
                    # A malformed length is forwarded intact; cap buffering to avoid unbounded memory.
                    if length > 18432:
                        self._event(connection=connection, direction=direction,
                                    event="oversize-tls-record", record_length=length)
                        dest.sendall(pending)
                        pending.clear()
                        break
                    if len(pending) < total:
                        break
                    record = bytes(pending[:total])
                    del pending[:total]
                    if direction == "c2s" and state.get("probe_forwarded_monotonic") is not None:
                        # Classify what the calculator sent after the mutation. TLS 1.3
                        # encrypts post-handshake alerts: outer type 23 with a 19-byte
                        # payload (2 alert bytes + inner type + 16-byte tag).
                        self._event(connection=connection, direction=direction,
                                    event="client-record-after-mutation",
                                    tls_content_type=record[0], payload_length=length,
                                    likely_alert=(record[0] == 21 or (record[0] == 23 and length == 19)),
                                    reaction_seconds=round(time.monotonic() - state["probe_forwarded_monotonic"], 6))
                    out, action = self._mutate(record, direction, connection, state)
                    if action:
                        self.mutated = True
                        self._event(connection=connection, direction=direction, event="probe-applied",
                                    probe=self.probe, tls_content_type=record[0], record_length=len(record),
                                    mutation_offset=self.mutation_offset if self.probe == "aead-bitflip" else None,
                                    action=action, expected="TLS peer rejects or aborts the altered stream")
                    if out:
                        if self.probe == "split-record" and not self.mutated:
                            for byte in out:
                                dest.sendall(bytes((byte,)))
                            self.mutated = True
                            self._event(connection=connection, direction=direction,
                                        event="probe-applied", probe=self.probe, action="TCP stream split into single-byte writes",
                                        record_length=len(record), expected="valid TLS succeeds across TCP segmentation")
                        else:
                            dest.sendall(out)
                    if action:
                        state["probe_forwarded_monotonic"] = time.monotonic()
                        self._event(connection=connection, direction=direction, event="probe-forwarded",
                                    byte_count=len(out), action=action)
                    if action and action.startswith("truncated "):
                        try:
                            dest.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        break
        except (OSError, ConnectionError) as exc:
            forwarded = state.get("probe_forwarded_monotonic")
            self._event(connection=connection, direction=direction, event="forward-error", error=str(exc),
                        reaction_seconds=(round(time.monotonic() - forwarded, 6) if forwarded else None))

    def _mutate(self, record: bytes, direction: str, connection: int, state: dict):
        ctype = record[0]
        if ctype == 23:
            key = f"{direction}_type23"
            state[key] += 1
            ordinal = state[key]
            if direction == "c2s" and ordinal >= 2:
                state["client_app_seen"] = True
        else:
            ordinal = 0
        if self.mutated or connection != 1 or self.probe in {"baseline", "aead-baseline"}:
            return record, None
        if self.probe == "split-record":
            return record, None
        if self.probe.startswith("clienthello-") and direction == "c2s" and ctype == 22:
            if self.probe == "clienthello-flip":
                changed = bytearray(record); changed[-1] ^= 1
                return bytes(changed), "flipped final byte of plaintext ClientHello record"
            if self.probe == "clienthello-duplicate":
                return record + record, "duplicated complete ClientHello TLS record"
            if self.probe == "clienthello-truncate":
                # Send half of the complete record, then terminate this direction.
                return record[:max(5, len(record) // 2)], "truncated ClientHello record"
        if self.probe in {"keyshare-flip", "keyshare-length"} and direction == "c2s" and ctype == 22:
            changed = bytearray(record)
            body = 5
            if len(changed) > body + 4 and changed[body] == 1:
                at = body + 4 + 2 + 32
                if at >= len(changed):
                    return record, None
                sid_len = changed[at]; at += 1 + sid_len
                if at + 2 > len(changed): return record, None
                cipher_len = int.from_bytes(changed[at:at + 2], "big"); at += 2 + cipher_len
                if at >= len(changed): return record, None
                comp_len = changed[at]; at += 1 + comp_len
                if at + 2 > len(changed): return record, None
                ext_len = int.from_bytes(changed[at:at + 2], "big"); at += 2
                end = min(len(changed), at + ext_len)
                while at + 4 <= end:
                    ext_type = int.from_bytes(changed[at:at + 2], "big")
                    ext_size = int.from_bytes(changed[at + 2:at + 4], "big")
                    ext_data = at + 4
                    ext_end = min(end, ext_data + ext_size)
                    if ext_type == 51 and ext_data + 2 <= ext_end:
                        entry = ext_data + 2
                        while entry + 4 <= ext_end:
                            group = int.from_bytes(changed[entry:entry + 2], "big")
                            key_len = int.from_bytes(changed[entry + 2:entry + 4], "big")
                            key_start, key_end = entry + 4, entry + 4 + key_len
                            if key_end <= ext_end and group in (0x11EC, 0x11EB):
                                if self.probe == "keyshare-flip":
                                    changed[key_end - 1] ^= 1
                                    return bytes(changed), f"flipped last byte of client key_share group 0x{group:04x}"
                                changed[entry + 2:entry + 4] = (key_len + 1).to_bytes(2, "big")
                                return bytes(changed), f"increased client key_share length for group 0x{group:04x} without adding a byte"
                            entry = key_end
                    at = ext_data + ext_size
        if self.probe == "mlkem-ciphertext-flip" and direction == "s2c" and ctype == 22:
            changed = bytearray(record)
            body = 5
            if len(changed) > body + 4 and changed[body] == 2:
                at = body + 4 + 2 + 32
                sid_len = changed[at]; at += 1 + sid_len
                at += 2 + 1  # cipher suite and legacy compression method
                if at + 2 <= len(changed):
                    ext_len = int.from_bytes(changed[at:at + 2], "big"); at += 2
                    end = min(len(changed), at + ext_len)
                    while at + 4 <= end:
                        ext_type = int.from_bytes(changed[at:at + 2], "big")
                        ext_size = int.from_bytes(changed[at + 2:at + 4], "big")
                        ext_data = at + 4
                        ext_end = min(end, ext_data + ext_size)
                        if ext_type == 51 and ext_data + 4 <= ext_end:
                            group = int.from_bytes(changed[ext_data:ext_data + 2], "big")
                            key_len = int.from_bytes(changed[ext_data + 2:ext_data + 4], "big")
                            key_end = ext_data + 4 + key_len
                            if key_end <= ext_end and group in (0x0200, 0x0201):
                                changed[key_end - 1] ^= 1
                                return bytes(changed), f"flipped last byte of server ML-KEM ciphertext, group 0x{group:04x}"
                        at = ext_data + ext_size
        if self.probe in {"hrr-flip", "hrr-duplicate"} and direction == "s2c" and ctype == 22:
            hrr_random = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
            if len(record) >= 44 and record[5] == 2 and record[11:43] == hrr_random:
                if self.probe == "hrr-duplicate":
                    return record + record, "duplicated HelloRetryRequest ServerHello record"
                changed = bytearray(record)
                at = 43
                sid_len = changed[at]; at += 1 + sid_len + 2 + 1
                ext_len = int.from_bytes(changed[at:at + 2], "big"); at += 2
                end = min(len(changed), at + ext_len)
                while at + 4 <= end:
                    ext_type = int.from_bytes(changed[at:at + 2], "big")
                    ext_size = int.from_bytes(changed[at + 2:at + 4], "big")
                    ext_data = at + 4
                    if ext_type == 51 and ext_size >= 2:
                        selected = int.from_bytes(changed[ext_data:ext_data + 2], "big")
                        changed[ext_data:ext_data + 2] = b"\xff\xff"
                        return bytes(changed), f"changed HRR selected group {selected} to unsupported 0xffff"
                    at = ext_data + ext_size
        if self.probe == "serverhello-flip" and direction == "s2c" and ctype == 22:
            changed = bytearray(record); changed[-1] ^= 1
            return bytes(changed), "flipped final byte of plaintext ServerHello record"
        if self.probe == "serverhello-drop" and direction == "s2c" and ctype == 22:
            return b"", "dropped plaintext ServerHello TLS record"
        if self.probe == "client-finished-flip" and direction == "c2s" and ctype == 23 and ordinal == 1:
            changed = bytearray(record); changed[-1] ^= 1
            return bytes(changed), "flipped encrypted client Finished record"
        if self.probe == "server-finished-flip" and direction == "s2c" and ctype == 23 and ordinal == 1:
            changed = bytearray(record); changed[-1] ^= 1
            return bytes(changed), "flipped first encrypted server handshake record"
        if self.probe == "app-s2c-flip" and direction == "s2c" and ctype == 23 and state.get("client_app_seen"):
            changed = bytearray(record); changed[-1] ^= 1
            return bytes(changed), "flipped first encrypted server application response after client data"
        if self.probe == "aead-bitflip" and direction == "s2c" and ctype == 23 and state.get("client_app_seen"):
            if 0 <= self.mutation_offset < len(record) - 5:
                changed = bytearray(record)
                changed[5 + self.mutation_offset] ^= 1
                return bytes(changed), f"flipped bit 0 at TLSCiphertext payload offset {self.mutation_offset}"
            return record, None
        if self.probe.startswith("app-s2c-") and direction == "s2c" and ctype == 23 and state.get("client_app_seen"):
            if self.probe == "app-s2c-drop":
                return b"", "dropped first encrypted server application response"
            if self.probe == "app-s2c-duplicate":
                return record + record, "duplicated first encrypted server application response"
            if self.probe == "app-s2c-reorder":
                changed = bytearray(record)
                if len(changed) > 8:
                    changed[6:-16] = bytes(reversed(changed[6:-16]))
                return bytes(changed), "reordered bytes inside first encrypted server application response"
        if self.probe.startswith("app-c2s-") and direction == "c2s" and ctype == 23 and ordinal == 2:
            if self.probe == "app-c2s-flip":
                changed = bytearray(record); changed[-1] ^= 1
                return bytes(changed), "flipped first client application-data record after Finished"
            if self.probe == "app-c2s-duplicate":
                return record + record, "duplicated first client application-data TLS record"
            if self.probe == "app-c2s-drop":
                return b"", "dropped first client application-data TLS record"
            if self.probe == "app-c2s-reorder":
                changed = bytearray(record)
                if len(changed) > 8:
                    changed[6:-16] = bytes(reversed(changed[6:-16]))
                return bytes(changed), "reordered bytes inside first client application-data record"
            if self.probe == "app-c2s-truncate":
                return record[:max(5, len(record) // 2)], "truncated client application-data TLS record"
        if self.probe == "app-c2s-content-type" and direction == "c2s" and ctype == 23 and ordinal == 2:
            changed = bytearray(record); changed[0] = 21
            return bytes(changed), "changed first client application-data outer content type 23 to alert 21"
        return record, None

    def result(self) -> dict:
        with self.lock:
            return {"probe": self.probe, "mutation_applied": self.mutated,
                    "connection_count": self.conn_count, "events": list(self.events)}

    def close(self):
        self.stop_event.set()
        self.listener.close()
        self.thread.join(timeout=2)
