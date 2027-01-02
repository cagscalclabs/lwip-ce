# Assembly conversion: what was done and what it gained

Branch `feature/convert-asm`, compared with master `15cc91771` (v4.0.4, LTO).
Same exports, same ABI, same 11 LWIP appvars.

This is a targeted conversion, not a rewrite of the whole tree in assembly.
Profiles decided what to change. Most of the TCP gain came from fixing
C that compiled into library calls, not from assembly.

## Results

CEbox, OS 5.4.0. NETPERF: three full runs of each build, all passing.

| Network | Before | After |
|---|---|---|
| TCP download | 26 KiB/s | 36 KiB/s |
| TCP download, raw API | 32 KiB/s | 39 KiB/s |
| TCP upload | 27 KiB/s | 33-34 KiB/s |
| TCP loopback (no host involved) | 27 KiB/s | 37-38 KiB/s |
| TLS download, AES-GCM | 6 KiB/s | 13-14 KiB/s |
| TLS download, AES-CCM | 5 KiB/s | 9 KiB/s |
| TLS upload, 64 KiB send loop (one run each) | 10.4 s | 5.2 s |
| WebSocket echo, 1 KiB messages | 1 KiB/s | 7 KiB/s |

The emulator runs faster than real time, so host delays look longer than they
are. That inflates the WebSocket gain in particular; expect a smaller ratio on
hardware. None of this has been run on a calculator yet.

| Primitive (XPBENCH, 8 KiB in 4 KiB calls) | Before | After | |
|---|---|---|---|
| AES-128-GCM encrypt + tag | 880 ms | 302 ms | 2.9x |
| AES-128-GCM verify | 549 ms | 146 ms | 3.8x |
| AES-128-CBC encrypt | 252 ms | 166 ms | 1.5x |

| Size | Before | After |
|---|---|---|
| .text | 500,165 | 500,519 (+354) |
| All LWIP appvars | 704,061 | 705,031 (+970) |
| .data, .bss | | unchanged |

## Changes by file

| File | Change |
|---|---|
| `src/tls/core/primitives/aes.s` | AES encryption merges SubBytes, ShiftRows and MixColumns, using a second 256-byte table (`xtime` of the S-box). GHASH uses 4-bit tables and runs from fast RAM. The CTR loop is in assembly. |
| `src/tls/core/primitives/ghash_wide.s` | GHASH with 8-bit tables, for 512 bytes or more. |
| `src/tls/core/primitives/x25519_base.s` | X25519 public keys from a table of multiples of the base point. |
| `src/tls/core/primitives/aes.c` | Passes whole blocks to the assembly. Builds the GHASH tables on entry and wipes them on exit. |
| `tools/build/meta/linker_script_lwip.ld` | Fast-RAM overlay member for GHASH, with size and alignment checks at link time. |
| `src/arch/chksum.s` | The whole Internet checksum, plus a 16-bit one's-complement add. Replaces `src/arch/chksum.c`. |
| `src/arch/sys_now.s`, `sys_arch.c` | `sys_now()` in 24-bit arithmetic when the last call was under 0.5 s ago. Longer gaps use the original C. |
| `src/core/inet_chksum.c`, `src/include/lwipopts.h` | Pseudo-header sums in 16 bits instead of 32. IPv4 header checksum over the finished header. |
| `src/drivers/mem.c` | Still C. Avoids divides, variable shifts and repeated limit calculations per allocation; small helpers are inlined. |
| `src/lwIP.c` | Still C. No variable shift when polling socket events. |
| `src/apps/altcp_ws/altcp_ws.c` | Still C. Nagle is off while a frame longer than one segment is sent. Masking works four bytes at a time. |

`src/core/inet_chksum.c` and `lwipopts.h` are the only changes that touch
upstream lwIP behaviour or configuration.

## What did not help, or got worse

- **TLS handshakes are no faster** (about 6.0 s with PSK and X25519, before and
  after). They are almost all X25519, which was already assembly.
- **AES-CBC decryption costs about 6,300 cycles (0.13 ms) more per call**, a
  fixed cost, not per byte. TLS here does not use CBC.
- **TCP upload peaks about 600 bytes higher on the heap** (5.6-6.2 KB before,
  6.2-6.9 KB after). TCP download peaks about 1 KB lower.
- UDP throughput and round-trip times did not change measurably.
- Turning Nagle off for whole WebSocket connections was tried and dropped:
  more than 32 small messages in a burst then failed with `LWIP_ERR_MEM`.

## Why not everything

After these changes no function takes more than about 13 % of a TCP transfer,
and only the checksum is above 7 %. The rest is spread over hundreds of small
functions. The parsers and the TLS state machine take little time, handle
untrusted input, and would lose their host tests, fuzzing and static analysis.

## Testing

| Check | Result |
|---|---|
| Calculator unit suites | 25 of 25 pass |
| ACVP (`tests/acvp-fast`) | 27 of 27 pass |
| Network: sockets, server, records, timeouts | all pass |
| Network: raw | 3 host-ping rows fail in the local Docker setup, on master too. External DNS rows came and went on both builds. |
| Network: TLS | all 100 distinct rows pass, over two runs (below) |
| NETPERF | 3 of 3 pass |
| Constant-time cycle test, AES and tag rows | no difference between input classes; the deliberate leak is detected |
| Fuzzing, `ws` and `tls` | 40 s each, no findings |
| Host tests | pass, except `cert_converter`, which fails on master on the same machine |
| Independent review | crypto: no findings. Network and memory: the Nagle problem above, fixed |

ACVP and the constant-time test ran on the final AES code; the constant-time
run was one build earlier, before the last WebSocket edit.

The TLS suite needs the truststore signing key, which is not available
locally. One run used the normal build. The other used a private copy that
trusts a throwaway key, for the rows that need a local CA.

**Not tested:** real hardware, the gcc build, and peak stack use. AES
encryption now keeps 224 bytes of round state on the stack.

### Coverage of the new assembly

No fuzz target compiled any of the converted functions, so none was lost.
`tests/unit/asm_ref` is new: it runs the shipped assembly on the calculator
against plain C, with random data, lengths and chunk sizes, and covers clock
and AES-CTR counter wrap-around. It was checked with two planted bugs and
caught both.

## Still open

- `docs/tls-specifications.xml`, FIPS 197 side-channel entry, still names
  `_gf128_mul` and "no T-tables". Not edited here because CI blocks ledger
  changes in pull requests.
- A TLS connection waits for SNTP. If the first DNS or NTP reply is lost, SNTP
  may not succeed before a 30 s connect deadline, and the connection fails
  without a packet being sent to the server. Master does the same.
