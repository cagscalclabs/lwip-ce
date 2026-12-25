#!/usr/bin/env python3
"""Host side of the networked lwIP-CE suites in tests/net.

Serves every endpoint the calc suites talk to on the TAP gateway, answers
their control requests (UDP 7000), runs each suite's program in CEbox with its
emulated USB Ethernet adapter bridged to the TAP interface, and grades the
NETLOG appvar each suite saves.

    sudo CEBOX_ROM=ce.rom python3 tests/net/run.py [--suite sockets ...]

Root is needed for the TAP bridge, the IPv6 router advertisements, multicast
and ARP sniffing (scapy) used by the raw suite. The cemu0 TAP interface must
exist with 192.168.84.1/24, as .github/scripts/run_nettests.py sets it up.
"""

from __future__ import annotations

import argparse
import atexit
import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
import importlib.util

HERE = Path(__file__).resolve().parent
COMMON = HERE.parent / "common"
sys.path.insert(0, str(COMMON))

from cebox import Calculator, TapBridge

TLSProxy = None


def load_tls_proxy():
    """Load optional adversarial support only for explicitly requested probes."""
    path = HERE.parent / "security" / "tls_proxy.py"
    if not path.is_file():
        raise FileNotFoundError(f"TLS mutation proxy support is missing: {path}")
    name = "_lwip_ce_tls_proxy"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load TLS mutation proxy support: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

ARTIFACTS = Path(os.environ.get("NETTEST_OUTPUT_DIR", HERE)).resolve()
MANIFEST_PATH = (Path(os.environ["TLS_ADVERSARY_MANIFEST"]).resolve()
                 if os.environ.get("TLS_ADVERSARY_MANIFEST") else None)
SUITES = {"sockets": "NETTEST", "raw": "NETRAW", "tls": "NETTLS", "records": "NETREC",
          "server": "NETSRV", "perf": "NETPERF", "timeouts": "NETTMO"}
CALC = "192.168.84.2"
HOST = "192.168.84.1"
HOST6 = "fd00:84::1"
PORT_OCSP = 7015
RAMP_PROTO = 253  # RFC 3692 experimental IP protocol used by the perf rate ramp
IFACE = "cemu0"
CONTROL = None
BULK_BYTES = 262144
PSK = bytes(((i * 31) + (i >> 8)) & 0xFF for i in range(32))
PSK_IDENTITY = "lwip-ce-nettest"
CIPHERS = {"gcm": "TLS_AES_128_GCM_SHA256", "ccm": "TLS_AES_128_CCM_SHA256", "aes256": "TLS_AES_256_GCM_SHA384"}
GROUPS = {"x25519": "X25519", "p256": "P-256", "p384": "P-384",
          "x25519mlkem768": "X25519MLKEM768", "p256mlkem768": "SecP256r1MLKEM768",
          "mlkem512": "MLKEM512", "mlkem768": "MLKEM768"}
# Hybrid post-quantum groups (draft-ietf-tls-ecdhe-mlkem) need OpenSSL 3.5+.
PQ_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768")
# Standalone ML-KEM groups (draft-ietf-tls-mlkem), also OpenSSL 3.5+. Matched
# as KEM algorithm names: "MLKEM768" alone is a substring of the hybrid name.
MLKEM_KEMS = ("ML-KEM-512", "ML-KEM-768")
OPENSSL_GROUPS = {
    "x25519": "X25519",
    "x25519mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "mlkem512": "MLKEM512",
    "mlkem768": "MLKEM768",
    # s_server reports a standalone group as "Peer Temp Key: ML-KEM-768".
    "ml-kem-512": "MLKEM512",
    "ml-kem-768": "MLKEM768",
    "p-256": "P-256",
    "secp256r1": "P-256",
    "prime256v1": "P-256",
    "p-384": "P-384",
    "secp384r1": "P-384",
}
ENDPOINT_POOLS = {
    # Fungible smoke tests may use a different provider. Certificate-policy
    # tests only use alternatives that exercise the same CA and key type.
    "tls13": [("tls13.akamai.io", "/"), ("www.cloudflare.com", "/")],
    "rsa2048": [("valid.rootca1.demo.amazontrust.com", "/"),
                ("good.sca1a.amazontrust.com", "/")],
    "ecdsa256": [("valid.rootca3.demo.amazontrust.com", "/"),
                 ("good.sca3a.amazontrust.com", "/")],
    "body": [("raw.githubusercontent.com",
              "/lwip-tcpip/lwip/STABLE-2_2_1_RELEASE/src/core/udp.c"),
             ("www.amazontrust.com", "/")],
    "starfield": [("www.amazontrust.com", "/"),
                  ("valid.sfg2.demo.amazontrust.com", "/")],
    "p384": [("valid.rootca4.demo.amazontrust.com", "/"),
             ("good.sca4a.amazontrust.com", "/")],
    "wss": [("websocket-echo.com", "/")],
    "wss_long": [("echo.websocket.in", "/")],
}

_manifest_lock = threading.Lock()


def update_lab_manifest(update: dict) -> None:
    """Persist runtime identities before the next client-controlled action."""
    if MANIFEST_PATH is None:
        return
    with _manifest_lock:
        manifest = json.loads(MANIFEST_PATH.read_text())
        manifest.update(update)
        temporary = MANIFEST_PATH.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(manifest, indent=2) + "\n")
        temporary.replace(MANIFEST_PATH)


def record_lab_process(role: str, pid: int, **details) -> None:
    if MANIFEST_PATH is None:
        return
    with _manifest_lock:
        manifest = json.loads(MANIFEST_PATH.read_text())
        manifest.setdefault("observed_processes", []).append(
            {"role": role, "pid": int(pid), "observed_at_utc": datetime.now(timezone.utc).isoformat(),
             **details})
        temporary = MANIFEST_PATH.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(manifest, indent=2) + "\n")
        temporary.replace(MANIFEST_PATH)
ENDPOINT_PHASES = {
    "body": "body",
    "wss": "wss",
    "wss_long": "wss",
}
HTTPS_PATHS = {host: path for pool in ENDPOINT_POOLS.values() for host, path in pool}
HTTPS_FAILURE = re.compile(
    r"^FAIL https (?P<host>[A-Za-z0-9.-]+)(?: \([^)]*\))?"
    r"(?P<phase> answers HTTP| full body)?$"
)
SOCKET_STATUS = re.compile(r"^\s+\S+: status (\d+) err (\d+)(?: in \d+ ms)?$")


def pattern(start: int, n: int) -> bytes:
    return bytes(((i * 31) + (i >> 8)) & 0xFF for i in range(start, start + n))


def openssl_group_name(output: str, fallback: str) -> str:
    """Normalize the TLS 1.3 group reported by different OpenSSL releases."""
    negotiated = re.search(r"Negotiated TLS1\.3 group:\s*([^,\s]+)", output)
    if negotiated:
        name = negotiated.group(1)
        return OPENSSL_GROUPS.get(name.lower(), name)

    peer_key = re.search(r"Peer Temp Key:\s*([^\r\n]+)", output)
    if peer_key:
        # OpenSSL has emitted both "X25519, 253 bits" and
        # "ECDH, P-256, 256 bits". Select the recognized group token rather
        # than the generic key type at the start of the latter form.
        for token in (part.strip() for part in peer_key.group(1).split(",")):
            name = OPENSSL_GROUPS.get(token.lower())
            if name:
                return name
    return fallback


def log(msg: str) -> None:
    run_id = os.environ.get("TLS_ADVERSARY_RUN_ID")
    label = f" {run_id}" if run_id else ""
    print(f"[host{label} {datetime.now(timezone.utc).isoformat()}] {msg}", flush=True)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

class TCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class TCP6(TCP):
    address_family = socket.AF_INET6


class UDP(socketserver.ThreadingUDPServer):
    allow_reuse_address = True


class UDP6(UDP):
    address_family = socket.AF_INET6


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.serve()
        except (ConnectionError, OSError):
            pass

    def recv_exact(self, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = self.request.recv(n - len(data))
            if not chunk:
                raise ConnectionError
            data += chunk
        return data


class Echo(Handler):
    def serve(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


class Bulk(Handler):
    def serve(self):
        for off in range(0, BULK_BYTES, 8192):
            self.request.sendall(pattern(off, 8192))


class SizedBulk(Handler):
    """Client sends a 4-byte big-endian length, gets that many pattern bytes."""
    def serve(self):
        total = struct.unpack("!I", self.recv_exact(4))[0]
        for off in range(0, total, 8192):
            self.request.sendall(pattern(off, min(8192, total - off)))


class Sink(Handler):
    """Counts bytes until the client half-closes, then replies with the count."""
    def serve(self):
        total, bad = 0, 0
        while data := self.request.recv(65536):
            if data != pattern(total, len(data)):
                bad += 1
            total += len(data)
        self.request.sendall(f"{total} {'ok' if not bad else 'corrupt'}".encode())


class Hold(Handler):
    def serve(self):
        self.request.sendall(pattern(0, 32768))
        self.request.shutdown(socket.SHUT_WR)
        self.request.recv(1)


class HalfClose(Handler):
    def serve(self):
        total = 0
        while data := self.request.recv(4096):
            total += len(data)
        self.request.sendall(f"{total} bye".encode())


class Reset(Handler):
    def serve(self):
        self.request.recv(1)
        self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.request.close()


class Closer(Handler):
    def serve(self):
        self.request.sendall(b"bye")


class ExpectReset(Handler):
    outcomes: list[str] = []

    def serve(self):
        try:
            data = self.request.recv(64)
            self.outcomes.append("eof" if not data else "data")
        except ConnectionResetError:
            self.outcomes.append("rst")


class WebSocketEcho(Handler):
    GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    def serve(self):
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.request.recv(1024)
            if not chunk:
                return
            head += chunk
        key = re.search(rb"(?i)sec-websocket-key:\s*(\S+)", head)
        # /echo echoes every message; /sink (the perf rate ramp) discards data frames.
        sink = head.startswith(b"GET /sink ")
        if not key or not (sink or head.startswith(b"GET /echo ")):
            self.request.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return
        accept = base64.b64encode(hashlib.sha1(key.group(1) + self.GUID).digest())
        self.request.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                             b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        while True:
            b0, b1 = self.recv_exact(2)
            n = b1 & 0x7F
            if n == 126:
                n = int.from_bytes(self.recv_exact(2), "big")
            elif n == 127:
                n = int.from_bytes(self.recv_exact(8), "big")
            mask = self.recv_exact(4) if b1 & 0x80 else b"\0\0\0\0"
            opcode = b0 & 0x0F
            if sink and opcode < 8:
                self.recv_exact(n)
                continue
            payload = bytes(c ^ mask[i & 3] for i, c in enumerate(self.recv_exact(n)))
            if opcode == 8:
                self.request.sendall(b"\x88\x00")
                return
            if opcode == 9:
                opcode = 10
            header = bytes([0x80 | opcode]) + (bytes([n]) if n < 126 else b"\x7e" + n.to_bytes(2, "big"))
            self.request.sendall(header + payload)


class WebSocketTLS(WebSocketEcho):
    """WebSocketEcho behind TLS 1.3 with the runner-local ECDSA chain (WSS)."""
    context = None

    def handle(self):
        try:
            self.request = self.context.wrap_socket(self.request, server_side=True)
            self.serve()
        except (ConnectionError, OSError):
            pass


class Discard(Handler):
    def serve(self):
        while self.request.recv(65536):
            pass


class UDPDiscard(socketserver.BaseRequestHandler):
    def handle(self):
        pass


class UDPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class UDPLength(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(str(len(data)).encode(), self.client_address)


class Broadcast(socketserver.BaseRequestHandler):
    got = ""

    def handle(self):
        data, _ = self.request
        Broadcast.got = data.decode(errors="replace")


class TLSBad(Handler):
    context = None
    outcomes: list[str] = []

    def serve(self):
        import ssl
        try:
            with self.context.wrap_socket(self.request, server_side=True) as tls:
                tls.recv(1)
                self.outcomes.append("handshake completed")
        except ssl.SSLError as e:
            self.outcomes.append(e.reason or str(e))


class OCSPResponder(Handler):
    """Runner-local HTTP transport for pre-signed OCSP responses."""

    def serve(self):
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 8192:
            data = self.request.recv(1024)
            if not data:
                return
            head += data
        header, _, body = head.partition(b"\r\n\r\n")
        length = re.search(rb"(?im)^Content-Length:\s*(\d+)\s*$", header)
        if not header.startswith(b"POST /ocsp HTTP/") or not length:
            self.request.sendall(
                b"HTTP/1.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
            )
            return
        remaining = int(length.group(1)) - len(body)
        if remaining < 0 or remaining > 65535:
            return
        if remaining:
            body += self.recv_exact(remaining)
        control = CONTROL
        if control is None or control.ocsp_mode not in control.ocsp_responses:
            self.request.sendall(
                b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
            )
            return
        control.ocsp_requests += 1
        response = control.ocsp_responses[control.ocsp_mode]
        self.request.sendall(
            b"HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\n"
            + f"Content-Length: {len(response)}\r\nConnection: close\r\n\r\n".encode()
            + response
        )




def local_ca_fixtures(
    tmp: Path,
) -> tuple[dict[str, tuple[Path, Path]], dict[str, bytes]]:
    """Create an ephemeral CA and locally signed RSA/ECDSA server leaves."""
    ca_key = tmp / "local-ca-key.pem"
    ca_cert = tmp / "local-ca-cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256",
         "-nodes", "-days", "2", "-subj", "/CN=lwIP-CE runner-local test CA",
         "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-addext", "subjectKeyIdentifier=hash",
         "-keyout", str(ca_key), "-out", str(ca_cert)],
        check=True, capture_output=True,
    )

    ext = tmp / "server.ext"
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName=IP:{HOST}\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        f"authorityInfoAccess=OCSP;URI:http://{HOST}:{PORT_OCSP}/ocsp\n"
    )
    fixtures: dict[str, tuple[Path, Path]] = {}
    for serial, key_type in enumerate(("ecdsa", "rsa"), start=100):
        key = tmp / f"local-{key_type}-key.pem"
        csr = tmp / f"local-{key_type}.csr"
        cert = tmp / f"local-{key_type}-cert.pem"
        if key_type == "ecdsa":
            subprocess.run(
                ["openssl", "req", "-new", "-newkey", "ec",
                 "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-subj", f"/CN={HOST}", "-keyout", str(key), "-out", str(csr)],
                check=True, capture_output=True,
            )
        else:
            subprocess.run(
                ["openssl", "req", "-new", "-newkey", "rsa:2048", "-sha256",
                 "-nodes", "-subj", f"/CN={HOST}",
                 "-keyout", str(key), "-out", str(csr)],
                check=True, capture_output=True,
            )
        subprocess.run(
            ["openssl", "x509", "-req", "-in", str(csr), "-sha256",
             "-CA", str(ca_cert), "-CAkey", str(ca_key),
             "-set_serial", str(serial), "-days", "2",
             "-extfile", str(ext), "-out", str(cert)],
            check=True, capture_output=True,
        )
        fixtures[key_type] = (cert, key)
    fixtures["ca"] = (ca_cert, ca_key)

    request = tmp / "ocsp-request.der"
    subprocess.run(
        ["openssl", "ocsp", "-issuer", str(ca_cert),
         "-cert", str(fixtures["ecdsa"][0]), "-reqout", str(request)],
        check=True, capture_output=True,
    )
    responses: dict[str, bytes] = {}
    revoked_at = datetime.now(timezone.utc).strftime("%y%m%d%H%M%SZ")
    for status, index_line in {
        "good": f"V\t351231235959Z\t\t64\tunknown\t/CN={HOST}\n",
        "revoked": f"R\t351231235959Z\t{revoked_at}\t64\tunknown\t/CN={HOST}\n",
    }.items():
        index = tmp / f"ocsp-{status}.index"
        response = tmp / f"ocsp-{status}.der"
        index.write_text(index_line)
        subprocess.run(
            ["openssl", "ocsp", "-index", str(index), "-CA", str(ca_cert),
             "-rsigner", str(ca_cert), "-rkey", str(ca_key),
             "-reqin", str(request), "-respout", str(response), "-ndays", "1"],
            check=True, capture_output=True,
        )
        responses[status] = response.read_bytes()

    return fixtures, responses


def local_server_context(tmp: Path, fixtures: dict[str, tuple[Path, Path]]):
    cert, key = fixtures["ecdsa"]
    ca_cert, _ = fixtures["ca"]
    chain = tmp / "local-ecdsa-chain.pem"
    chain.write_bytes(cert.read_bytes() + ca_cert.read_bytes())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(chain, key)
    return ctx


def openssl_kems() -> str:
    try:
        return subprocess.run(["openssl", "list", "-kem-algorithms"],
                              capture_output=True, text=True, check=False).stdout
    except OSError:
        return ""


def openssl_supports_pq() -> bool:
    """True when the host openssl offers both hybrid ML-KEM TLS groups."""
    out = openssl_kems()
    return all(group in out for group in PQ_GROUPS)


def openssl_supports_mlkem() -> bool:
    """True when the host openssl offers ML-KEM-512 and ML-KEM-768 (and so the
    MLKEM512 / MLKEM768 TLS groups)."""
    out = openssl_kems()
    return all(re.search(r"(?<![\w-])" + re.escape(kem) + r"(?![\w-])", out) for kem in MLKEM_KEMS)


def build_test_config(enabled: bool, output: Path, convbin: Path, pq: bool = False,
                      mlkem: bool = False) -> None:
    """Package only the tagged settings consumed during bootstrap: OCSP (13)
    and, when asked, Enable Post-Quantum (17) and the standalone groups Pure
    ML-KEM-512 (18) and Pure ML-KEM-768 (19)."""
    settings = bytes((13, 1, int(enabled)))
    if pq:
        settings += bytes((17, 1, 1))
    if mlkem:
        settings += bytes((18, 1, 1, 19, 1, 1))
    payload = b"LWCF" + bytes((1, 8, len(settings), 0)) + settings
    raw = output.with_suffix(".bin")
    raw.write_bytes(payload)
    subprocess.run(
        [str(convbin), "-i", str(raw), "-o", str(output),
         "-j", "bin", "-k", "8xv", "-n", "lwIPCFG", "-r"],
        check=True, capture_output=True,
    )


# ---------------------------------------------------------------------------
# openssl PSK peers
# ---------------------------------------------------------------------------

class OpenSSL:
    def __init__(self, args: list[str], cwd: Path, ready: str | None):
        self.output = ""
        self.proc = subprocess.Popen(["openssl", *args], cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
        role = f"openssl_{args[0]}" if args else "openssl_peer"
        port = None
        for option in ("-accept", "-connect"):
            if option in args and args.index(option) + 1 < len(args):
                port = args[args.index(option) + 1].rsplit(":", 1)[-1]
                break
        record_lab_process(role, self.proc.pid, port=port)
        self.ready = threading.Event()
        self.marker = ready
        threading.Thread(target=self.pump, daemon=True).start()

    def pump(self):
        for out in self.proc.stdout:
            self.output += out
            if self.marker and self.marker in out:
                self.ready.set()

    def send(self, text: str):
        try:
            self.proc.stdin.write(text)
            self.proc.stdin.flush()
        except (BrokenPipeError, ValueError):
            pass

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()


def psk_args(cipher: str, group: str, key: bytes = PSK, identity: str = PSK_IDENTITY) -> list[str]:
    return ["-tls1_3", "-psk", key.hex(), "-psk_identity", identity, "-ciphersuites", CIPHERS[cipher],
            "-groups", GROUPS[group]]


def host_mac() -> str:
    out = subprocess.run(["ip", "-o", "link", "show", "dev", IFACE], capture_output=True, text=True).stdout
    return re.search(r"link/ether ([0-9a-f:]{17})", out).group(1)


def link_local() -> str:
    out = subprocess.run(["ip", "-6", "-o", "addr", "show", "dev", IFACE, "scope", "link"],
                         capture_output=True, text=True).stdout
    m = re.search(r"inet6 (fe80::[0-9a-f:]+)/", out)
    return m.group(1) if m else "fe80::1"


# ---------------------------------------------------------------------------
# Control server
# ---------------------------------------------------------------------------

class Control:
    def __init__(self, tmp: Path, fixtures: dict[str, tuple[Path, Path]],
                 local_trust: bool, ocsp_responses: dict[str, bytes], adversarial_probe: str | None = None,
                 adversarial_offset: int = -1, adversarial_records: int = 1_000_000):
        self.tmp = tmp
        self.fixtures = fixtures
        self.local_trust = local_trust
        self.ocsp_responses = ocsp_responses
        self.ocsp_mode = "good"
        self.ocsp_requests = 0
        self.test_mode = "local"
        self.adversarial_probe = adversarial_probe
        self.adversarial_records = adversarial_records
        self.adversarial_group = "classical"
        self.tls_proxy = None
        if adversarial_probe:
            self.tls_proxy = TLSProxy((HOST, 7100), (HOST, 7101), adversarial_probe,
                                      str(ARTIFACTS / "proxy-events.json"),
                                      adversarial_offset)
            update_lab_manifest({"traffic_manipulator": {
                "kind": "record-aware TCP stream proxy", "listen": f"{HOST}:7100",
                "upstream": f"{HOST}:7101", "probe": adversarial_probe,
                "pid": os.getpid(), "status": "active"}})
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", 7000))
        self.peer: OpenSSL | None = None
        self.connect_results: list[str] = []
        self.sniffed: list[str] = []
        self.claimed: set[str] = set()
        self.last: dict[str, str] = {}
        self.last_request = ""
        self.endpoint_selected: dict[str, tuple[str, str]] = {}
        self.last_group = "-"
        self.socket_tls_result: str | None = None
        self.socket_tls_thread: threading.Thread | None = None
        self.ramp: dict[tuple[str, int], dict] = {}
        self.ramp_lock = threading.Lock()
        self.ramp_sniffing = False
        (tmp / "bulk.bin").write_bytes(pattern(0, 131072))
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        inflight: set[str] = set()
        while True:
            data, addr = self.sock.recvfrom(512)
            cmd = data.decode(errors="replace").strip()
            # Requests carry a per-run sequence number; a new run starts at "1 begin".
            if cmd.startswith("1 begin "):
                self.last.clear()
            # The calc retries requests it has no answer for yet; never run one twice.
            if cmd in self.last:
                self.sock.sendto(self.last[cmd].encode(), addr)
            elif cmd not in inflight:
                inflight.add(cmd)
                threading.Thread(target=self.answer, args=(cmd, addr, inflight), daemon=True).start()

    def answer(self, cmd: str, addr, inflight: set[str]):
        words = cmd.split()[1:]
        self.last_request = " ".join(words)
        try:
            reply = getattr(self, "cmd_" + words[0].replace("-", "_"))(*words[1:])
        except Exception as e:  # noqa: BLE001
            reply = f"ERR {type(e).__name__}: {e}"
        reply = reply if reply.startswith(("OK", "ERR")) else f"OK {reply}"
        reply = f"{cmd.split()[0]} {reply}"[:95]
        self.last[cmd] = reply
        inflight.discard(cmd)
        log(f"{cmd} -> {reply}")
        self.sock.sendto(reply.encode(), addr)

    # -- generic ------------------------------------------------------------

    def cmd_begin(self, suite: str) -> str:
        self.sniffed.clear()
        return "OK"

    def cmd_end(self) -> str:
        if self.peer:
            self.peer.stop()
        return "OK"

    def cmd_hello(self) -> str:
        return f"{link_local()} {host_mac()} {int(time.time())}"

    def cmd_time(self) -> str:
        return str(int(time.time()))

    def cmd_local_trust(self) -> str:
        return "1" if self.local_trust else "0"

    def cmd_test_mode(self) -> str:
        return self.test_mode

    def cmd_probe_name(self) -> str:
        return self.adversarial_probe or "none"

    def cmd_probe_group(self) -> str:
        return {"classical": "x25519", "p256-hrr": "p256", "hybrid": "x25519mlkem768",
                "mlkem": "mlkem768"}.get(self.adversarial_group, "x25519")

    def cmd_probe_cipher(self) -> str:
        return getattr(self, "adversarial_cipher", "gcm")

    def cmd_probe_offset(self) -> str:
        return str(getattr(self, "adversarial_offset", -1))

    def cmd_probe_count(self) -> str:
        return str(self.adversarial_records)

    def cmd_probe_result(self) -> str:
        if not self.tls_proxy:
            return "ERR no traffic manipulator"
        result = self.tls_proxy.result()
        if self.peer:
            log("adversarial OpenSSL peer output:\n" + self.peer.output)
        return f"{result['probe']} applied={int(result['mutation_applied'])} connections={result['connection_count']}"

    def cmd_ocsp_mode(self, mode: str) -> str:
        if mode not in self.ocsp_responses:
            return f"ERR unknown OCSP mode {mode!r}"
        self.ocsp_mode = mode
        self.ocsp_requests = 0
        return "OK"

    def cmd_ocsp_count(self) -> str:
        return str(self.ocsp_requests)

    def cmd_endpoint_pick(self, test: str) -> str:
        pool = ENDPOINT_POOLS.get(test)
        if not pool:
            return f"ERR unknown endpoint pool {test}"
        phase = ENDPOINT_PHASES.get(test, "tls")
        failures = []
        for host, path in pool:
            if phase == "wss":
                ok, issue, detail = host_wss_probe(host, path)
            else:
                ok, issue, detail = host_https_probe(host, phase, path=path)
            log(f"endpoint probe {test} {host}{path}: {detail}")
            if ok:
                self.endpoint_selected[test] = (host, path)
                return host
            failures.append(f"{host}:{issue}")
        return "ERR no healthy endpoint: " + ",".join(failures)

    def cmd_endpoint_path(self, test: str) -> str:
        selected = self.endpoint_selected.get(test)
        return selected[1] if selected else f"ERR no endpoint selected for {test}"

    def cmd_connect(self, port: str, count: str) -> str:
        self.connect_results = []
        threading.Thread(target=self.connect_to_calc, args=(int(port), int(count)), daemon=True).start()
        return "OK"

    def connect_to_calc(self, port: int, count: int):
        deadline = time.monotonic() + 60
        sent = 0
        while sent < count and time.monotonic() < deadline:
            try:
                with socket.create_connection((CALC, port), timeout=5) as s:
                    msg = f"lwip-ce-server-{sent}".encode()[:16]
                    s.sendall(msg)
                    echo = b""
                    while len(echo) < len(msg):
                        chunk = s.recv(64)
                        if not chunk:
                            break
                        echo += chunk
                    self.connect_results.append("ok" if echo == msg else repr(echo))
                    sent += 1
            except OSError:
                time.sleep(0.5)

    def cmd_connect_result(self, count: str = "3") -> str:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and len(self.connect_results) < int(count):
            time.sleep(0.2)
        return f"{self.connect_results.count('ok')}/{len(self.connect_results)}"

    def cmd_tls_bad_result(self) -> str:
        return ",".join(TLSBad.outcomes) or "none"

    def cmd_suite_server(self, cipher: str, key_type: str = "ecdsa",
                         chain: str = "full") -> str:
        """Serve a runner-local CA-signed chain with a forced TLS 1.3 suite.

        chain "leaf" omits the CA certificate, so the client anchors the leaf
        directly to its truststore root.
        """
        if cipher not in CIPHERS:
            return f"ERR unknown cipher {cipher!r}"
        if key_type not in ("ecdsa", "rsa"):
            return f"ERR unknown certificate key type {key_type!r}"
        if chain not in ("full", "leaf"):
            return f"ERR unknown chain {chain!r}"
        if self.peer:
            self.peer.stop()
        cert, key = self.fixtures[key_type]
        ca_cert, _ = self.fixtures["ca"]
        port = "7101" if self.adversarial_probe else "7100"
        args = ["s_server", "-accept", port, "-naccept", "1",
                "-cert", str(cert), "-key", str(key)]
        if chain == "full":
            args += ["-cert_chain", str(ca_cert)]
        args += ["-tls1_3", "-ciphersuites", CIPHERS[cipher]]
        self.peer = OpenSSL(args, self.tmp, "ACCEPT")
        if not self.peer.ready.wait(10):
            return f"ERR suite s_server did not start: {self.peer.output[-80:]}"
        return "OK"

    def cmd_suite_result(self) -> str:
        """Return the runner-local certificate handshake outcome."""
        out = self.wait_peer_exit()
        log("suite s_server output:\n" + out)
        if re.search(r"unknown CA|unknown_ca|tlsv13 alert unknown ca", out, re.I):
            return "UNKNOWN_CA"
        if re.search(r"certificate revoked|alert number 44", out, re.I):
            return "CERTIFICATE_REVOKED"
        if re.search(r"decrypt.error|bad.record.mac|handshake.failure", out, re.I):
            m = re.search(r"error[^\n]{0,120}", out, re.I)
            return f"CRYPTO_ERROR {m.group(0)[:80] if m else ''}"
        if re.search(r"CIPHER is|Ciphersuite:", out):
            return "handshake completed"
        return f"ERR no recognisable outcome: {out[-120:]!r}"

    def cmd_rst_result(self) -> str:
        time.sleep(1)
        return ",".join(ExpectReset.outcomes) or "none"

    def cmd_bcast_result(self) -> str:
        time.sleep(0.5)
        return Broadcast.got or "none"

    def cmd_ping(self, count: str = "3") -> str:
        r = subprocess.run(["ping", "-c", count, "-w", "20", CALC], capture_output=True, text=True)
        m = re.search(r"(\d+) received", r.stdout)
        return f"{m.group(1) if m else 0}/{count}"

    def cmd_pingburst(self, seconds: str = "10") -> str:
        """Ping the calc for a while without blocking the requesting suite.

        Used by the timeout suite: the point is that unrelated traffic is on
        the wire while a socket is expected to time out.
        """
        limit = max(1, min(30, int(seconds)))

        def racer():
            deadline = time.monotonic() + limit
            while time.monotonic() < deadline:
                subprocess.run(["ping", "-c", "1", "-W", "1", CALC],
                               capture_output=True, text=True)
                time.sleep(0.2)

        threading.Thread(target=racer, daemon=True).start()
        return "OK"

    def cmd_ping6(self, addr: str, count: str = "3") -> str:
        addr = addr.lower()
        target = f"{addr}%{IFACE}" if addr.startswith("fe80") else addr
        r = subprocess.run(["ping", "-6", "-c", count, "-w", "20", target], capture_output=True, text=True)
        m = re.search(r"(\d+) received", r.stdout)
        return f"{m.group(1) if m else 0}/{count}"

    def cmd_udp_unreach(self, port: str) -> str:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.connect((CALC, int(port)))
            s.send(b"anyone?")
            try:
                s.recv(16)
                return "ERR answered"
            except ConnectionRefusedError:
                return "refused"
            except socket.timeout:
                return "ERR no ICMP port unreachable"

    def cmd_frag_send(self, size: str, port: str) -> str:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(pattern(0, int(size)), (CALC, int(port)))
        return "OK"

    def cmd_frag6_send(self, addr: str, size: str, port: str) -> str:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.sendto(pattern(0, int(size)), (addr, int(port), 0, socket.if_nametoindex(IFACE)))
        return "OK"

    def cmd_mcast4(self, group: str, port: str) -> str:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(HOST))
            for _ in range(3):
                s.sendto(b"lwip-ce-mcast4", (group, int(port)))
                time.sleep(0.2)
        return "OK"

    def cmd_mcast6(self, group: str, port: str) -> str:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, socket.if_nametoindex(IFACE))
            for _ in range(3):
                s.sendto(b"lwip-ce-mcast6", (group, int(port), 0, socket.if_nametoindex(IFACE)))
                time.sleep(0.2)
        return "OK"

    # -- scapy ----------------------------------------------------------------

    def start_sniffer(self):
        from scapy.all import ARP, AsyncSniffer, Ether, sendp
        from scapy.contrib.igmp import IGMP

        def record(pkt):
            if pkt.haslayer("TCP") and pkt["TCP"].sport == 7100:
                self.server_hello_group(bytes(pkt["TCP"].payload))
            elif IGMP in pkt:
                self.sniffed.append(f"igmp {pkt[IGMP].type:#x} {pkt[IGMP].gaddr}")
            elif pkt.haslayer("ICMPv6MLReport2"):
                for rec in pkt["ICMPv6MLReport2"].records:
                    self.sniffed.append(f"mld {rec.rtype} {rec.dst}")
            elif pkt.haslayer("ICMPv6MLReport"):
                self.sniffed.append(f"mld 1 {pkt['ICMPv6MLReport'].mladdr}")
            elif pkt.haslayer("ICMPv6MLDone"):
                self.sniffed.append(f"mld done {pkt['ICMPv6MLDone'].mladdr}")
            elif ARP in pkt and pkt[ARP].op == 1 and pkt[ARP].psrc == "0.0.0.0":
                self.sniffed.append(f"acd-probe {pkt[ARP].pdst}")
                if pkt[ARP].pdst in self.claimed:
                    mac = "02:84:ce:00:00:77"
                    sendp(Ether(src=mac, dst=pkt[ARP].hwsrc) /
                          ARP(op=2, hwsrc=mac, psrc=pkt[ARP].pdst, hwdst=pkt[ARP].hwsrc, pdst=pkt[ARP].pdst),
                          iface=IFACE, verbose=False)

        AsyncSniffer(iface=IFACE, prn=record, store=False, filter="igmp or ip6 or arp or tcp src port 7100").start()
        AsyncSniffer(iface=IFACE, prn=self.ramp_record, store=False,
                     filter=f"src host {CALC} and ((tcp and (dst port 7004 or dst port 7052 or dst port 7053 "
                            f"or dst port 7100)) or (udp and dst port 7051) or ip proto {RAMP_PROTO})").start()
        self.ramp_sniffing = True

    @staticmethod
    def ramp_state() -> dict:
        return {"total": [0, 0, 0], "marks": {}, "windows": {}, "base": None, "end": 0, "last": 0.0}

    def ramp_record(self, pkt):
        """Counts the calc's rate-ramp traffic per (kind, port).

        Datagrams are counted per window from the window number in payload
        byte 0. TCP keeps running totals of segments, bytes and
        retransmissions, which cmd_ramp_mark snapshots at each window start;
        a data segment that starts below the highest sequence already seen
        on its connection is a retransmission."""
        from scapy.all import IP, TCP, UDP
        if IP not in pkt:
            return
        ip = pkt[IP]
        if ip.proto == RAMP_PROTO:
            key, payload = ("raw", 0), bytes(ip.payload)
        elif UDP in pkt:
            key, payload = ("udp", pkt[UDP].dport), bytes(pkt[UDP].payload)
        elif TCP in pkt:
            key, payload = ("tcp", pkt[TCP].dport), None
        else:
            return
        with self.ramp_lock:
            c = self.ramp.setdefault(key, self.ramp_state())
            c["last"] = time.monotonic()
            if payload is not None:
                if payload:
                    window = c["windows"].setdefault(payload[0], [0, 0, 0])
                    window[0] += 1
                    window[1] += len(payload)
                return
            seg = pkt[TCP]
            size = ip.len - ip.ihl * 4 - seg.dataofs * 4
            if seg.flags.S or c["base"] is None:
                c["base"], c["end"] = seg.seq + (1 if seg.flags.S else 0), 0
            if size <= 0:
                return
            start = (seg.seq - c["base"]) & 0xFFFFFFFF
            if start < c["end"]:
                c["total"][2] += 1
            c["end"] = max(c["end"], start + size)
            c["total"][0] += 1
            c["total"][1] += size

    def server_hello_group(self, data: bytes):
        """Records the key_share group of a plaintext ServerHello from the PSK peer."""
        if len(data) < 44 or data[0] != 0x16 or data[5] != 0x02:
            return
        at = 9 + 2 + 32
        at += 1 + data[at]
        at += 3
        end = at + 2 + int.from_bytes(data[at:at + 2], "big")
        at += 2
        while at + 4 <= min(end, len(data)):
            kind, size = int.from_bytes(data[at:at + 2], "big"), int.from_bytes(data[at + 2:at + 4], "big")
            if kind == 0x33 and size >= 2:
                group = int.from_bytes(data[at + 4:at + 6], "big")
                self.last_group = {0x1d: "X25519", 0x17: "P-256", 0x18: "P-384"}.get(group, hex(group))
            at += 4 + size

    def cmd_sniffed(self, kind: str, what: str) -> str:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            hits = [s for s in self.sniffed if s.startswith(kind) and what in s]
            if hits:
                return hits[-1]
            time.sleep(0.2)
        return f"ERR no {kind} {what} seen ({len(self.sniffed)} captured)"

    def cmd_sntp_lab(self) -> str:
        """Answer the calc's NTP requests, and the DNS lookups that lead to
        them, here instead of letting them out.

        The first request meets silence, the second only forged replies, and
        every later one the genuine reply. A client that accepts a forgery is
        satisfied for an hour, so its clock stays a year ahead."""
        from scapy.all import AsyncSniffer
        self.sntp_requests: list[str] = []
        atexit.register(self.sntp_lab_stop)
        for port in ("53", "123"):
            subprocess.run(["iptables", "-t", "raw", "-I", "PREROUTING", *self.SNTP_DROP, port], check=True)
        ready = threading.Event()
        self.sntp_sniffer = AsyncSniffer(iface=IFACE, prn=self.sntp_answer, store=False,
                                         filter=f"src host {CALC} and udp and (dst port 53 or dst port 123)",
                                         started_callback=ready.set)
        self.sntp_sniffer.start()
        return "OK" if ready.wait(10) else "ERR sniffer did not start"

    SNTP_DROP = ["-i", IFACE, "-p", "udp", "-j", "DROP", "--dport"]

    def sntp_answer(self, pkt):
        from scapy.all import DNS, DNSRR, IP, UDP, Ether, Raw, sendp
        if DNS in pkt:
            # N.pool.ntp.org lives at 198.18.0.N, any other name at .255.
            name = pkt[DNS].qd[0].qname
            host = int(name[:1]) if name[:1].isdigit() else 255
            answer = DNS(id=pkt[DNS].id, qr=1, rd=1, ra=1, qd=pkt[DNS].qd,
                         an=DNSRR(rrname=name, ttl=300, rdata=f"198.18.0.{host}"))
            sendp(Ether(src=pkt[Ether].dst, dst=pkt[Ether].src) / IP(src=pkt[IP].dst, dst=CALC) /
                  UDP(sport=53, dport=pkt[UDP].sport) / answer, iface=IFACE, verbose=False)
            return
        self.sntp_requests.append(pkt[IP].dst)
        count = len(self.sntp_requests)
        if count == 1:
            return
        nonce = bytes(pkt[UDP].payload)[40:48]
        other = bytes([nonce[0] ^ 1]) + nonce[1:]
        ntp_now = int(time.time()) + 2208988800
        wrong = ntp_now + 365 * 86400

        def reply(when: int, echo: bytes = nonce, flags: int = 0x24, stratum: int = 2,
                  src: str = pkt[IP].dst, sport: int = 123):
            body = struct.pack("!BBbbIII8x8sII4s4x", flags, stratum, 6, -20, 0, 0, 0, echo,
                               when & 0xFFFFFFFF, 0, struct.pack("!I", when & 0xFFFFFFFF))
            return (Ether(src=pkt[Ether].dst, dst=pkt[Ether].src) / IP(src=src, dst=CALC) /
                    UDP(sport=sport, dport=pkt[UDP].sport) / Raw(body))

        forged = [
            reply(wrong, echo=other), reply(wrong, echo=bytes(8)),
            reply(wrong, echo=other, stratum=0),  # Kiss-o'-Death
            reply(wrong, src="198.51.100.7"), reply(wrong, sport=124),
            reply(wrong, flags=0xE4)]             # server not synchronized
        sendp(forged if count == 2 else reply(ntp_now), iface=IFACE, verbose=False)

    def sntp_lab_stop(self):
        atexit.unregister(self.sntp_lab_stop)
        for port in ("53", "123"):
            subprocess.run(["iptables", "-t", "raw", "-D", "PREROUTING", *self.SNTP_DROP, port], check=False)

    def cmd_sntp_lab_result(self) -> str:
        self.sntp_lab_stop()
        self.sntp_sniffer.stop()
        servers = " ".join(self.sntp_requests)
        return ("OK " if len(set(self.sntp_requests)) >= 2 else "ERR ") + f"asked {servers or 'nobody'}"

    def cmd_acd_claim(self, ip: str) -> str:
        self.claimed.add(ip)
        return "OK"

    def cmd_ra(self, prefix: str) -> str:
        from scapy.all import ICMPv6ND_RA, ICMPv6NDOptPrefixInfo, ICMPv6NDOptSrcLLAddr, IPv6, Ether, sendp
        mac = host_mac()
        ra = (Ether(src=mac, dst="33:33:00:00:00:01") / IPv6(src=link_local(), dst="ff02::1") /
              ICMPv6ND_RA(routerlifetime=1800) / ICMPv6NDOptSrcLLAddr(lladdr=mac) /
              ICMPv6NDOptPrefixInfo(prefix=prefix, prefixlen=64, L=1, A=1, validlifetime=3600,
                                    preferredlifetime=1800))
        for _ in range(3):
            sendp(ra, iface=IFACE, verbose=False)
            time.sleep(0.5)
        return "OK"

    # -- TLS peers ------------------------------------------------------------

    def cmd_tls12_server(self) -> str:
        """Start a deterministic TLS 1.2-only peer for version rejection."""
        if self.peer:
            self.peer.stop()
        args = [
            "s_server", "-accept", "7100", "-tls1_2", "-nocert", "-naccept", "1",
            "-psk", PSK.hex(), "-psk_identity", PSK_IDENTITY,
            "-cipher", "PSK-AES128-GCM-SHA256",
        ]
        self.peer = OpenSSL(args, self.tmp, "ACCEPT")
        if not self.peer.ready.wait(10):
            return f"ERR TLS 1.2 s_server did not start: {self.peer.output[-80:]}"
        return "OK"

    def cmd_psk_server(self, cipher: str, group: str, mode: str, key: str = "good", ident: str = "good",
                       naccept: str = "1") -> str:
        if self.peer:
            self.peer.stop()
        self.last_group = "-"
        port = "7101" if self.adversarial_probe else "7100"
        args = ["s_server", "-accept", port, "-nocert", "-naccept", naccept]
        args += psk_args(cipher, group, PSK if key == "good" else bytes(32),
                         PSK_IDENTITY if ident == "good" else "someone-else")
        args += {"rev": ["-rev"], "www": ["-WWW"], "www4k": ["-WWW", "-max_send_frag", "4096"], "plain": [],
                 "alpn": ["-rev", "-alpn", "lwip/1,http/1.1"]}[mode]
        if self.adversarial_probe and os.environ.get("TLS_ADVERSARY_KEYLOG"):
            # Test-only ground truth: lets the capture's encrypted alerts be
            # decrypted offline to check their keys, sequence numbers and codes.
            args += ["-keylogfile", str(ARTIFACTS / "keylog.txt")]
        self.peer = OpenSSL(args, self.tmp, "ACCEPT")
        if not self.peer.ready.wait(10):
            return f"ERR s_server did not start: {self.peer.output[-80:]}"
        return "OK"

    def wait_peer_exit(self) -> str:
        """s_server buffers some of its report until it exits (-naccept reached)."""
        if not self.peer:
            return ""
        try:
            self.peer.proc.wait(5)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.3)
        return self.peer.output

    def cmd_psk_result(self) -> str:
        out = self.wait_peer_exit()
        cipher = re.search(r"(?:CIPHER is|Ciphersuite:) (\S+)", out)
        alpn = re.search(r"ALPN protocols selected: (\S+)", out)
        if cipher:
            name = openssl_group_name(out, self.last_group)
            return f"{cipher.group(1)} {name} {alpn.group(1) if alpn else '-'}"
        errors = re.findall(r"(?:error|alert)[^\n]{0,70}", out)
        log("s_server output:\n" + out)
        return f"ERR {errors[-1] if errors else 'no handshake'}"

    def cmd_psk_send(self, text: str) -> str:
        self.peer.send(text + "\n")
        return "OK"

    def cmd_psk_seen(self, text: str) -> str:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.peer and text in self.peer.output:
                return "OK"
            time.sleep(0.2)
        return f"ERR {text!r} not received"

    def cmd_psk_count(self, char: str) -> str:
        deadline = time.monotonic() + 20
        last = -1
        while time.monotonic() < deadline:
            count = self.peer.output.count(char) if self.peer else 0
            if count == last:
                break
            last = count
            time.sleep(1)
        return str(last)

    def cmd_keyupdate(self, kind: str) -> str:
        # s_server discards the rest of the stdin read that carried K/k (and its
        # confirmation line is block-buffered), so give it time to consume the
        # command alone before the next psk-send is written.
        self.peer.send("K\n" if kind == "requested" else "k\n")
        time.sleep(0.5)
        return "OK"

    def cmd_pq_peer(self) -> str:
        return "1" if openssl_supports_pq() else "0"

    def cmd_mlkem_peer(self) -> str:
        return "1" if openssl_supports_mlkem() else "0"

    def cmd_psk_client_badkey(self, port: str) -> str:
        return self.cmd_psk_client(port, "gcm", "x25519", bytes(32))

    def cmd_psk_client(self, port: str, cipher: str, group: str, key: bytes = PSK) -> str:
        peer = OpenSSL(["s_client", "-connect", f"{CALC}:{port}", *psk_args(cipher, group, key), "-quiet"],
                       self.tmp, None)
        peer.send("lwip-ce psk server check\n")
        deadline = time.monotonic() + 60
        while (time.monotonic() < deadline and "lwip-ce psk server check" not in peer.output
               and peer.proc.poll() is None):
            time.sleep(0.2)
        peer.stop()
        return "echo" if "lwip-ce psk server check" in peer.output else f"ERR {peer.output[-70:]!r}"

    def cmd_cert_client(self, port: str, suite: str = "server") -> str:
        """Connect to calc acting as a cert-authenticated TLS 1.3 server.
        Trust the exact self-signed certificate generated for this suite."""
        if suite not in {"server", "sockets"}:
            return f"ERR invalid certificate suite {suite!r}"
        ca_file = HERE / suite / "lwIPSCRT.pem"
        peer = OpenSSL(["s_client", "-connect", f"{CALC}:{port}",
                        "-tls1_3", "-CAfile", str(ca_file),
                        "-verify_return_error", "-quiet"],
                       self.tmp, None)
        peer.send("lwip-ce cert server check\n")
        deadline = time.monotonic() + 60
        while (time.monotonic() < deadline and "lwip-ce cert server check" not in peer.output
               and peer.proc.poll() is None):
            time.sleep(0.2)
        peer.stop()
        if "lwip-ce cert server check" in peer.output:
            return "echo"
        log("certificate s_client output:\n" + peer.output)
        return f"ERR {peer.output[-70:]!r}"

    def cmd_socket_tls_start(self, mode: str, port: str) -> str:
        """Start a TLS client without blocking the calculator's control call.

        The calculator must return from host_call() so it can accept the socket
        peer and echo the application bytes through lwip_socket_*.
        """
        if mode not in {"psk", "cert"}:
            return f"ERR invalid socket TLS mode {mode!r}"
        if self.socket_tls_thread and self.socket_tls_thread.is_alive():
            return "ERR previous socket TLS client still running"
        self.socket_tls_result = None

        def run() -> None:
            try:
                if mode == "psk":
                    result = self.cmd_psk_client(port, "gcm", "x25519")
                else:
                    result = self.cmd_cert_client(port, "sockets")
            except Exception as exc:  # noqa: BLE001
                result = f"ERR {type(exc).__name__}: {exc}"
            self.socket_tls_result = result

        self.socket_tls_thread = threading.Thread(target=run, daemon=True)
        self.socket_tls_thread.start()
        return "OK"

    def cmd_socket_tls_result(self) -> str:
        # Longer than cmd_cert_client's own 60 s wait plus its 2 s settle:
        # reporting early would fail a handshake that is still progressing.
        deadline = time.monotonic() + 75
        while self.socket_tls_result is None and time.monotonic() < deadline:
            time.sleep(0.1)
        return self.socket_tls_result or "ERR socket TLS client did not finish"

    # -- perf -----------------------------------------------------------------

    def cmd_udp_blast(self, count: str, size: str, port: str, gap_us: str) -> str:
        def blast():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                for i in range(int(count)):
                    s.sendto(struct.pack("!I", i) + pattern(0, int(size) - 4), (CALC, int(port)))
                    time.sleep(int(gap_us) / 1e6)
        threading.Thread(target=blast, daemon=True).start()
        return "OK"

    def cmd_ramp_mark(self, kind: str, port: str, window: str) -> str:
        """Start rate-ramp window `window` for (kind, port); window 0 starts a new ramp."""
        if not self.ramp_sniffing:
            return "ERR no sniffer (needs root and scapy)"
        with self.ramp_lock:
            key = (kind, int(port))
            c = self.ramp.setdefault(key, self.ramp_state())
            if window == "0":
                # Keep the TCP sequence tracking; a ramp may reuse a connection.
                fresh = self.ramp_state()
                fresh["base"], fresh["end"] = c["base"], c["end"]
                c = self.ramp[key] = fresh
            c["marks"][int(window)] = list(c["total"])
        return "OK"

    def cmd_ramp_result(self, kind: str, port: str, window: str) -> str:
        """Report window `window`'s "<packets> <bytes> <retransmits>".

        The calc asks only after its last window, and keeps its clock running
        while it waits; emulated time runs far ahead of wall time, so wait
        just until the sniffer has been idle briefly, and only the first
        query of a ramp ever waits at all."""
        key, n = (kind, int(port)), int(window)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            with self.ramp_lock:
                idle = time.monotonic() - self.ramp.get(key, self.ramp_state())["last"]
            if idle >= 0.2:
                break
            time.sleep(0.05)
        with self.ramp_lock:
            c = self.ramp.get(key, self.ramp_state())
            if kind != "tcp":
                counts = c["windows"].get(n, [0, 0, 0])
            elif n not in c["marks"]:
                return f"ERR window {n} was never marked"
            else:
                end = c["marks"].get(n + 1, c["total"])
                counts = [b - a for a, b in zip(c["marks"][n], end)]
        return "{} {} {}".format(*counts)


def setup_interface():
    subprocess.run(["ip", "link", "set", IFACE, "up"], check=True)
    subprocess.run(["ip", "-4", "addr", "replace", f"{HOST}/24", "dev", IFACE],
                   check=True)
    subprocess.run(["sysctl", "-qw", f"net.ipv6.conf.{IFACE}.disable_ipv6=0"], capture_output=True)
    subprocess.run(["ip", "-6", "addr", "add", f"{HOST6}/64", "dev", IFACE, "nodad"], capture_output=True)


def serve(server, port: int, handler):
    srv = server(("::" if server in (TCP6, UDP6) else "0.0.0.0", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ---------------------------------------------------------------------------
# Suite runner
# ---------------------------------------------------------------------------

def suite_files(suite: str, truststore: Path | None = None,
                config: Path | None = None) -> list[Path]:
    program = SUITES[suite]
    suite_dir = HERE / suite
    preinstalled = re.compile(
        r"^(?:clibs\.8xg|fileioc\.8xv|libload\.8xv|usbdrvce\.8xv|"
        r"lwIPINST\.8xp|LWIP\.\d+\.8xv|lwip\.8xv)$",
        re.I,
    )
    common = [f for f in COMMON.glob("*.8x*")
              if not f.name.startswith(".") and not preinstalled.fullmatch(f.name)
              and (truststore is None or f.name != "lwIPCERT.8xv")
              and (config is None or f.name != "lwIPCFG.8xv")]
    return ([suite_dir / "bin" / f"{program}.8xp"]
            + sorted(common)
            + ([truststore] if truststore else [])
            + ([config] if config else [])
            + sorted(suite_dir.glob("*.8xv")))


def read_log(path: Path) -> str:
    data = path.read_bytes()
    length = int.from_bytes(data[0x48:0x4A], "little")
    return data[0x4A:0x4A + length].decode("latin-1")


def host_https_probe(host: str, phase: str, timeout: float = 15.0,
                     path: str | None = None) -> tuple[bool, str, str]:
    """Probe a failed public HTTPS endpoint with the runner's TLS stack."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    try:
        if phase == "tls":
            with socket.create_connection((host, 443), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=host):
                    pass
        else:
            connection = http.client.HTTPSConnection(host, 443, timeout=timeout, context=context)
            try:
                method = "GET" if phase == "body" else "HEAD"
                connection.request(method, path or HTTPS_PATHS.get(host, "/"), headers={
                    "Host": host,
                    "Connection": "close",
                    "User-Agent": "lwip-ce-host-corroboration",
                })
                response = connection.getresponse()
                if phase == "body":
                    response.read()
            finally:
                connection.close()
        return True, "ok", "runner completed the equivalent probe"
    except socket.gaierror as exc:
        return False, "dns", f"DNS failure: {exc}"
    except (TimeoutError, socket.timeout) as exc:
        return False, "timeout", f"timeout: {exc}"
    except ConnectionResetError as exc:
        return False, "reset", f"connection reset: {exc}"
    except ssl.SSLCertVerificationError as exc:
        return False, "certificate", f"certificate verification failed: {exc.verify_message}"
    except ssl.SSLEOFError as exc:
        return False, "closed", f"TLS peer closed unexpectedly: {exc}"
    except ssl.SSLError as exc:
        return False, "tls", f"TLS failure: {exc.reason or exc}"
    except (ConnectionAbortedError, ConnectionRefusedError, BrokenPipeError, EOFError) as exc:
        return False, "closed", f"connection closed: {exc}"
    except http.client.HTTPException as exc:
        return False, "http", f"HTTP failure: {exc}"
    except OSError as exc:
        return False, "connect", f"connection failure: {exc}"


def host_wss_probe(host: str, path: str, timeout: float = 15.0) -> tuple[bool, str, str]:
    """Verify that a candidate completes a TLS 1.3 WebSocket upgrade."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    try:
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                tls.settimeout(timeout)
                request = (
                    f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
                    "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                )
                tls.sendall(request.encode())
                response = b""
                while b"\r\n\r\n" not in response and len(response) < 8192:
                    chunk = tls.recv(1024)
                    if not chunk:
                        break
                    response += chunk
                status = response.split(b"\r\n", 1)[0]
                if b" 101 " not in status:
                    return False, "http", f"WebSocket upgrade returned {status[:80]!r}"
        return True, "ok", "runner completed TLS 1.3 WebSocket upgrade"
    except socket.gaierror as exc:
        return False, "dns", f"DNS failure: {exc}"
    except (TimeoutError, socket.timeout) as exc:
        return False, "timeout", f"timeout: {exc}"
    except ssl.SSLCertVerificationError as exc:
        return False, "certificate", f"certificate verification failed: {exc.verify_message}"
    except ssl.SSLError as exc:
        return False, "tls", f"TLS failure: {exc.reason or exc}"
    except (ConnectionError, OSError, http.client.HTTPException) as exc:
        return False, "connect", f"connection failure: {exc}"


def cemu_failure_issue(lines: list[str], index: int, phase: str) -> str:
    if phase != "tls":
        return "http"
    for line in reversed(lines[max(0, index - 3):index]):
        match = SOCKET_STATUS.match(line)
        if not match:
            continue
        status, error = map(int, match.groups())
        if status == 7:
            return "reset"
        if status == 3 and error == 0:
            return "timeout"
        if status == 2 or error == 5:
            return "dns"
        return "connect"
    return "connect"


def similar_endpoint_issue(cemu_issue: str, host_issue: str) -> bool:
    similar = {
        "dns": {"dns"},
        "reset": {"reset", "closed"},
        "timeout": {"timeout"},
        "connect": {"reset", "closed", "timeout", "connect", "tls", "certificate"},
        "http": {"reset", "closed", "timeout", "connect", "tls", "certificate", "http"},
    }
    return host_issue in similar.get(cemu_issue, set())


def corroborate_external_https_failures(text: str, probe=host_https_probe) -> tuple[str, int, list[dict]]:
    """Turn only host-reproduced public HTTPS failures into explicit skips."""
    lines = text.splitlines()
    rendered: list[str] = []
    records: list[dict] = []
    skipped = 0
    for index, line in enumerate(lines):
        match = HTTPS_FAILURE.match(line)
        if not match:
            rendered.append(line)
            continue
        host = match.group("host")
        suffix = match.group("phase") or ""
        phase = "http" if suffix == " answers HTTP" else "body" if suffix == " full body" else "tls"
        cemu_issue = cemu_failure_issue(lines, index, phase)
        host_ok, host_issue, detail = probe(host, phase)
        corroborated = not host_ok and similar_endpoint_issue(cemu_issue, host_issue)
        records.append({
            "test": line[5:],
            "host": host,
            "phase": phase,
            "cemuIssue": cemu_issue,
            "hostIssue": host_issue,
            "hostDetail": detail,
            "skipped": corroborated,
        })
        if corroborated:
            skipped += 1
            rendered.append(
                f"SKIP {line[5:]} - endpoint issue/latency; host reproduced "
                f"{host_issue} after CEbox reported {cemu_issue}"
            )
            rendered.append(f"  host probe: {detail}")
        else:
            rendered.append(line)
            rendered.append(
                f"  host probe: {'passed; CEbox failure remains authoritative' if host_ok else detail}"
            )
    return "\n".join(rendered) + ("\n" if text.endswith("\n") else ""), skipped, records


def run_suite(suite: str, bridge: TapBridge, timeout_ms: int,
              *, run_name: str | None = None,
              truststore: Path | None = None,
              config: Path | None = None) -> tuple[bool, str, dict, list[dict]]:
    run_name = run_name or suite
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    log_path = ARTIFACTS / "NETLOG.8xv"
    log_path.unlink(missing_ok=True)
    started = time.monotonic()
    with Calculator(log=ARTIFACTS / f"cebox-{run_name}.log") as calc:
        record_lab_process("cebox_calculator", calc.process.pid, run_name=run_name)
        calc.install_lwip()
        calc.send(suite_files(suite, truststore, config))
        update_lab_manifest({"virtual_usb_link": {
            "kind": "CEbox virtual CDC-ECM Ethernet device",
            "status": "attachment_requested",
            "bridge_address": bridge.address,
            "tap_interface": IFACE,
            "calc_address": CALC,
            "host_address": HOST
        }})
        calc.call("launch", program=SUITES[suite])
        calc.plug(bridge)
        update_lab_manifest({"virtual_usb_link": {
            "kind": "CEbox virtual CDC-ECM Ethernet device",
            "status": "attached",
            "bridge_address": bridge.address,
            "tap_interface": IFACE,
            "calc_address": CALC,
            "host_address": HOST
        }})
        outcome = calc.run_until_archived("NETLOG", timeout_ms / 1000)
        if outcome == "done":
            calc.save_appvar("NETLOG", log_path)
            if os.environ.get("NETTEST_MEMORY_DUMP"):
                # Secret-residue audit (tests/security/secret_audit.py): let the
                # program finish tearing down, then dump RAM and every AppVar.
                calc.run(3 * 60)
                calc.dump_memory(ARTIFACTS / f"memory-{run_name}")
        else:
            calc.call("screenshot", path=str(ARTIFACTS / f"screen-{run_name}.png"))
    wall = time.monotonic() - started
    if not log_path.exists():
        what = "reset" if outcome == "reset" else "hung"
        return False, (f"{SUITES[suite]}: calc {what} after host request "
                       f"{CONTROL.last_request!r}"), {}, []
    raw_text = read_log(log_path)
    log_path.replace(ARTIFACTS / f"NETLOG-{run_name}.8xv")
    metrics = {m.group(1): {"value": int(m.group(2)), "unit": m.group(3)}
               for m in re.finditer(r"^METRIC (\S+) (\d+) (\S+)$", raw_text, re.M)}
    metrics["host_wall_time"] = {"value": round(wall), "unit": "s"}
    done = re.search(r"DONE pass (\d+) fail (\d+)", raw_text)
    text, skipped, probes = corroborate_external_https_failures(raw_text)
    if done:
        effective_failures = max(0, int(done.group(2)) - skipped)
        text += (f"HOST-GRADE pass {done.group(1)} fail {effective_failures} "
                 f"skip {skipped}\n")
    else:
        effective_failures = 1
    metrics["host_skipped_endpoint_failures"] = {"value": skipped, "unit": "tests"}
    ok = bool(done) and effective_failures == 0 and int(done.group(1)) > 0
    return ok, text, metrics, probes


RAMP_STABLE = re.compile(r"^ramp_\w+_stable$")
RAMP_LIMITED = re.compile(r"^ramp_\w+_limited$")
RAMP_DROP = re.compile(r"^ramp_\w+?_(\d+)k_drop$")


def metric_stat(name: str, value: str, unit: str) -> str:
    """Render a non-millisecond METRIC for the summary's stats cell."""
    if RAMP_STABLE.match(name):
        return f"stable till {value} {unit}"
    if RAMP_LIMITED.match(name):
        return f"no loss; sender-limited at {value} {unit}"
    drop = RAMP_DROP.match(name)
    if drop and unit == "pct_x100":
        return f"{drop.group(1)} kbps: {int(value) // 100}.{int(value) % 100:02d}% drop"
    if name.endswith("heap_peak") or name.endswith("heap_idle"):
        return f"heap {name.rsplit('_', 1)[-1]} {value} B"
    if unit.startswith("of") and unit[2:].isdigit():
        return f"{value}/{unit[2:]} received"
    if "/" in unit:  # a rate (KiB/s): the row already says what moved
        return f"{value} {unit}"
    if unit == "bytes":
        unit = "B"
    return f"{name.replace('_', ' ')} {value} {unit}"


def build_test_rows(results: list[tuple[str, bool, str]]) -> list[dict[str, str]]:
    rows = []
    for suite, ok, text in results:
        suite_rows = 0
        last_test_row = None
        last_metric_name = None
        for line in text.splitlines():
            verdict, separator, test = line.partition(" ")
            if verdict == "METRIC" and separator and last_test_row is not None:
                parts = test.rsplit(" ", 2)
                if len(parts) == 3 and parts[2] != "ms":
                    stat = metric_stat(*parts)
                    last_test_row["stats"] = "; ".join(filter(None, (last_test_row.get("stats"), stat)))
                elif len(parts) == 3:
                    name, value, unit = parts
                    timing = f"{value} {unit}"
                    if last_test_row.get("emulated_time"):
                        previous = last_test_row["emulated_time"]
                        if ";" not in previous:
                            previous_label = last_metric_name.removesuffix("_ms").rsplit(
                                "_", 1
                            )[-1]
                            previous = f"{previous_label}: {previous}"
                        label = name.removesuffix("_ms").rsplit("_", 1)[-1]
                        last_test_row["emulated_time"] = f"{previous}; {label}: {timing}"
                    else:
                        last_test_row["emulated_time"] = timing
                    last_metric_name = name
                continue
            if verdict not in {"PASS", "FAIL", "SKIP"} or not separator:
                continue
            last_test_row = {
                "group": "NETTEST",
                "module": "NETTEST",
                "test": f"{suite.upper()} - {test}",
                "grade": {"PASS": "Pass", "FAIL": "Fail", "SKIP": "Skipped"}[verdict],
            }
            last_metric_name = None
            rows.append(last_test_row)
            suite_rows += 1
        if not suite_rows:
            detail = " ".join(text.strip().split())
            if len(detail) > 240:
                detail = detail[:237] + "..."
            rows.append({"group": "NETTEST", "module": "NETTEST",
                         "test": f"{suite.upper()} - Suite execution: {detail or 'no test output'}",
                         "grade": "Pass" if ok else "Fail"})
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", action="append", choices=list(SUITES))
    ap.add_argument("--timeout", type=int, default=1800000)
    ap.add_argument("--psk-only", action="store_true",
                    help="run only NETTLS external-PSK and key-exchange-group cases; skip certificate/OCSP cases")
    ap.add_argument("--metrics", default=str(ARTIFACTS / "metrics.json"))
    ap.add_argument("--endpoint-probes", default=str(ARTIFACTS / "endpoint-probes.json"))
    ap.add_argument("--rows", default=str(ARTIFACTS / "test-rows.json"))
    ap.add_argument("--pcap", help="capture the TAP interface to this file (needs root and scapy)")
    ap.add_argument("--external-info", action="store_true",
                    help="run public HTTPS/WSS probes as non-gating informational checks")
    ap.add_argument("--truststore-signer", type=Path,
                    help="production TRUSTSTORE_SIGNER key used to sign a runner-local test truststore")
    ap.add_argument("--require-pq", action="store_true",
                    help="fail instead of skipping the hybrid and standalone ML-KEM checks "
                         "when the host openssl lacks the groups or convbin is missing")
    ap.add_argument("--adversarial-probe", metavar="PROBE",
                    help="run one named, one-shot TLS mutation through the local TCP proxy")
    ap.add_argument("--adversarial-group", choices=("classical", "p256-hrr", "hybrid", "mlkem"),
                    default="classical", help="client configuration for the key-share mutation probe")
    ap.add_argument("--adversarial-cipher", choices=("gcm", "ccm"), default="gcm")
    ap.add_argument("--adversarial-offset", type=int, default=-1,
                    help="zero-based byte offset inside the TLSCiphertext payload for aead-bitflip")
    ap.add_argument("--adversarial-records", type=int, default=1_000_000,
                    help="chosen-plaintext request/response record count (multiple of 10,000)")
    ap.add_argument("--convbin", type=Path, default=shutil.which("convbin"),
                    help="convbin executable used to package the temporary TLS truststore")
    args = ap.parse_args()

    if args.adversarial_probe:
        try:
            adversarial_support = load_tls_proxy()
        except (FileNotFoundError, ImportError) as exc:
            ap.error(str(exc))
        if args.adversarial_probe not in adversarial_support.PROBES:
            ap.error(f"unknown adversarial probe {args.adversarial_probe!r}; choose from "
                     f"{sorted(adversarial_support.PROBES)}")
        global TLSProxy
        TLSProxy = adversarial_support.TLSProxy

    requested_suites = args.suite or list(SUITES)
    if args.psk_only and requested_suites != ["tls"]:
        ap.error("--psk-only can only be used with --suite tls")
    if args.psk_only and args.external_info:
        ap.error("--psk-only cannot be combined with --external-info")
    if "tls" in requested_suites and args.truststore_signer is None and not args.psk_only and not args.adversarial_probe:
        ap.error("the tls suite requires --truststore-signer")
    if args.truststore_signer is not None and args.convbin is None:
        ap.error("--truststore-signer requires --convbin when convbin is not on PATH")
    if args.truststore_signer is not None and not args.convbin.is_file():
        ap.error(f"convbin executable does not exist: {args.convbin}")
    if ("tls" in requested_suites and args.external_info
            and not (COMMON / "lwIPCERT.8xv").is_file()):
        ap.error("--external-info requires the production tests/common/lwIPCERT.8xv")

    if args.require_pq and ({"tls", "server"} & set(requested_suites)):
        if not openssl_supports_pq():
            ap.error("--require-pq: host openssl lacks " + "/".join(PQ_GROUPS)
                     + " (needs OpenSSL 3.5+)")
        if not openssl_supports_mlkem():
            ap.error("--require-pq: host openssl lacks " + "/".join(MLKEM_KEMS)
                     + " (needs OpenSSL 3.5+)")
        if args.convbin is None or not Path(args.convbin).is_file():
            ap.error("--require-pq: convbin is needed to package the PQ lwIPCFG")
    if args.adversarial_probe == "keyshare-flip" and args.adversarial_group != "classical" and not args.require_pq:
        ap.error("keyshare-flip with hybrid/mlkem requires --require-pq for explicit capability checks")
    if args.adversarial_probe == "aead-bitflip" and args.adversarial_offset < 0:
        ap.error("aead-bitflip requires --adversarial-offset")
    if args.adversarial_probe == "aead-plaintext-timing" and (
            args.adversarial_records < 10_000 or args.adversarial_records % 10_000):
        ap.error("aead-plaintext-timing requires --adversarial-records >= 10,000 and divisible by 10,000")

    record_lab_process("tls_test_controller", os.getpid(), suites=requested_suites)
    bridge = TapBridge(IFACE)
    setup_interface()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        fixtures, ocsp_responses = local_ca_fixtures(tmp)
        local_trust = args.truststore_signer is not None
        local_truststore = tmp / "lwIPCERT-local.8xv"
        config_off = tmp / "lwIPCFG-off.8xv"
        config_on = tmp / "lwIPCFG-on.8xv"
        config_pq = tmp / "lwIPCFG-pq.8xv"
        config_mlkem = tmp / "lwIPCFG-mlkem.8xv"
        config_server = tmp / "lwIPCFG-server.8xv"
        pq_peer = openssl_supports_pq()
        mlkem_peer = openssl_supports_mlkem()
        have_convbin = args.convbin is not None and Path(args.convbin).is_file()
        if local_trust:
            subprocess.run(
                [sys.executable, str(HERE / "generate_test_truststore.py"),
                 "--certificate", str(fixtures["ca"][0]),
                 "--signer", str(args.truststore_signer),
                 "--output", str(local_truststore),
                 "--convbin", str(args.convbin)],
                check=True,
            )
            build_test_config(False, config_off, args.convbin)
            build_test_config(True, config_on, args.convbin)
        # The PQ pass needs only the lwIPCFG (PSK handshakes, no truststore).
        if pq_peer and have_convbin:
            build_test_config(False, config_pq, args.convbin, pq=True)
        # Standalone ML-KEM only, hybrid off: the pure groups must stand alone.
        if mlkem_peer and have_convbin:
            build_test_config(False, config_mlkem, args.convbin, mlkem=True)
        # NETSRV runs its hybrid and standalone checks in one boot.
        if (pq_peer or mlkem_peer) and have_convbin:
            build_test_config(False, config_server, args.convbin, pq=pq_peer, mlkem=mlkem_peer)
        TLSBad.context = WebSocketTLS.context = local_server_context(tmp, fixtures)
        for server, port, handler in [
            (TCP6, 7001, Echo), (UDP6, 7002, UDPEcho), (TCP, 7004, WebSocketEcho), (TCP, 7005, TLSBad),
            (TCP, 7006, Bulk), (TCP, 7007, Sink), (TCP, 7008, Hold), (TCP, 7009, HalfClose),
            (TCP, 7010, Reset), (TCP, 7011, Closer), (TCP, 7012, ExpectReset), (UDP, 7013, Broadcast), (UDP6, 7014, UDPLength),
            (TCP6, 7016, SizedBulk), (UDP, 7051, UDPDiscard), (TCP, 7052, Discard), (TCP, 7053, WebSocketTLS),
            (TCP, PORT_OCSP, OCSPResponder),
        ]:
            serve(server, port, handler)
        global CONTROL
        control = CONTROL = Control(tmp, fixtures, local_trust, ocsp_responses,
                                    adversarial_probe=args.adversarial_probe,
                                    adversarial_offset=args.adversarial_offset,
                                    adversarial_records=args.adversarial_records)
        control.adversarial_group = args.adversarial_group
        control.adversarial_cipher = args.adversarial_cipher
        control.adversarial_offset = args.adversarial_offset
        capture = None
        capture_log = None
        if os.geteuid() == 0:
            try:
                control.start_sniffer()
                if args.pcap:
                    capture_log = (ARTIFACTS / "tcpdump.log").open("w")
                    Path(args.pcap).parent.mkdir(parents=True, exist_ok=True)
                    capture = subprocess.Popen(
                        ["tcpdump", "-U", "-i", IFACE, "-w", str(Path(args.pcap).resolve())],
                        stdout=subprocess.DEVNULL, stderr=capture_log)
                    time.sleep(0.2)
                    if capture.poll() is not None:
                        raise RuntimeError(f"tcpdump exited during startup: {capture.returncode}")
                    update_lab_manifest({"packet_capture": {
                        "status": "started",
                        "interface": IFACE,
                        "path": str(Path(args.pcap).resolve()),
                        "format": "PCAP",
                        "timestamp_precision": "libpcap capture timestamps",
                        "started_at_utc": datetime.now(timezone.utc).isoformat(),
                        "direction": "deduced from source/destination IP on isolated interface"
                    }})
            except ImportError:
                log("scapy missing: multicast, ACD and IPv6 router checks will fail")

        results, metrics, endpoint_probes = [], {}, []
        informational = []
        for suite in requested_suites:
            log(f"running {SUITES[suite]}")
            # perf's WSS rate ramp needs the CA too, but only when a signer was given.
            truststore = local_truststore if suite == "tls" and local_trust else None
            if suite == "perf" and local_trust:
                truststore = local_truststore
            config = config_off if suite == "tls" and local_trust else None
            if suite == "tls" and args.adversarial_probe and args.adversarial_group == "hybrid":
                config = config_pq
            elif suite == "tls" and args.adversarial_probe and args.adversarial_group == "mlkem":
                config = config_mlkem
            if suite == "server" and config_server.is_file():
                # Post-quantum key exchange has no API: NETSRV's hybrid and
                # standalone ML-KEM checks need the "Enable Post-Quantum" and
                # "Pure ML-KEM-512/768" settings on (each built only when the
                # host openssl supports its groups; otherwise those checks skip).
                config = config_server
            control.test_mode = "adversarial" if args.adversarial_probe else ("psk-only" if args.psk_only else "local")
            ok, text, values, probes = run_suite(
                suite, bridge, args.timeout,
                truststore=truststore, config=config,
            )
            metrics[suite] = values
            endpoint_probes.extend({"suite": suite, **probe} for probe in probes)
            suite_ok = ok
            suite_text = text
            print(text, flush=True)
            time.sleep(3)

            if suite == "tls":
                for mode in (() if args.psk_only or args.adversarial_probe else ("ocsp-good", "ocsp-revoked")):
                    control.test_mode = mode
                    log(f"running NETTLS {mode} with OCSP-enabled lwIPCFG")
                    mode_ok, mode_text, mode_values, mode_probes = run_suite(
                        suite, bridge, args.timeout,
                        run_name=f"tls-{mode}", truststore=truststore,
                        config=config_on,
                    )
                    metrics[f"tls_{mode.replace('-', '_')}"] = mode_values
                    endpoint_probes.extend(
                        {"suite": f"tls-{mode}", **probe}
                        for probe in mode_probes
                    )
                    suite_ok = suite_ok and mode_ok
                    suite_text += mode_text
                    print(mode_text, flush=True)
                    time.sleep(3)

                if config_pq.is_file() and not args.adversarial_probe:
                    control.test_mode = "pq"
                    log("running NETTLS pq with Enable Post-Quantum lwIPCFG")
                    pq_ok, pq_text, pq_values, pq_probes = run_suite(
                        suite, bridge, args.timeout,
                        # PSK only: boot with the production truststore so the
                        # pass does not depend on the runner-local CA signer.
                        run_name="tls-pq", truststore=None,
                        config=config_pq,
                    )
                    metrics["tls_pq"] = pq_values
                    endpoint_probes.extend({"suite": "tls-pq", **probe} for probe in pq_probes)
                    suite_ok = suite_ok and pq_ok
                    suite_text += pq_text
                    print(pq_text, flush=True)
                    time.sleep(3)
                elif not args.adversarial_probe:
                    reason = ("openssl lacks X25519MLKEM768/SecP256r1MLKEM768 (needs 3.5+)"
                              if not pq_peer else "no convbin to package lwIPCFG")
                    log(f"skipping NETTLS pq: {reason}")
                    informational.append(("tls-pq", False, f"skipped: {reason}"))

                if config_mlkem.is_file() and not args.adversarial_probe:
                    control.test_mode = "mlkem"
                    log("running NETTLS mlkem with Pure ML-KEM-512/768 lwIPCFG (hybrid off)")
                    ml_ok, ml_text, ml_values, ml_probes = run_suite(
                        suite, bridge, args.timeout,
                        run_name="tls-mlkem", truststore=None,
                        config=config_mlkem,
                    )
                    metrics["tls_mlkem"] = ml_values
                    endpoint_probes.extend({"suite": "tls-mlkem", **probe} for probe in ml_probes)
                    suite_ok = suite_ok and ml_ok
                    suite_text += ml_text
                    print(ml_text, flush=True)
                    time.sleep(3)
                elif not args.adversarial_probe:
                    reason = ("openssl lacks ML-KEM-512/ML-KEM-768 (needs 3.5+)"
                              if not mlkem_peer else "no convbin to package lwIPCFG")
                    log(f"skipping NETTLS mlkem: {reason}")
                    informational.append(("tls-mlkem", False, f"skipped: {reason}"))

            results.append((suite, suite_ok, suite_text))

            if suite == "tls" and args.external_info:
                # Boot a fresh calculator with the unmodified production
                # truststore.  Public endpoint observations never contribute
                # to the gating result above.
                control.test_mode = "external"
                log("running NETTLS external observations with production truststore")
                info_ok, info_text, info_values, info_probes = run_suite(
                    suite, bridge, args.timeout,
                    run_name="tls-external",
                )
                metrics["tls_external"] = info_values
                endpoint_probes.extend({"suite": "tls_external", **probe}
                                       for probe in info_probes)
                informational.append(("tls-external", info_ok, info_text))
                print(info_text, flush=True)

        if capture:
            capture.send_signal(signal.SIGINT)
            capture.wait(timeout=15)
            capture_log.close()
            update_lab_manifest({"packet_capture": {
                "status": "saved",
                "interface": IFACE,
                "path": str(Path(args.pcap).resolve()),
                "format": "PCAP",
                "tcpdump_exit_code": capture.returncode,
                "timestamp_precision": "libpcap capture timestamps",
                "stopped_at_utc": datetime.now(timezone.utc).isoformat(),
                "direction": "deduced from source/destination IP on isolated interface"
            }})
        if control.tls_proxy:
            # Removes any blackhole iptables rule still pending its timer.
            control.tls_proxy.close()

    Path(args.metrics).write_text(json.dumps(metrics, indent=2) + "\n")
    Path(args.endpoint_probes).write_text(json.dumps(endpoint_probes, indent=2) + "\n")
    table_rows = build_test_rows(results)
    Path(args.rows).write_text(json.dumps(table_rows, indent=2) + "\n")
    for suite, ok, _ in results:
        print(f"{SUITES[suite]}: {'PASS' if ok else 'FAIL'}")
    for suite, ok, _ in informational:
        print(f"{suite.upper()}: INFORMATIONAL ({'completed' if ok else 'incomplete'})")
    return 0 if all(ok for _, ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
