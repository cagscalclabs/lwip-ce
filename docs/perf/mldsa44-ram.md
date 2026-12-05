# ML-DSA-44 RAM usage on the TI-84 Plus CE

Covers `src/tls/core/mldsa.c` (key generation, signing and verification)
and its eZ80 kernels in `src/tls/core/primitives/mldsa.s` (NTT, inverse NTT,
pointwise Montgomery multiply-accumulate, sparse challenge products, and the
packing, rounding and rejection-sampling steps). ML-DSA
keeps nothing in BSS except a 3-byte pointer. Keygen, sign `final()` and
verify `final()` each take one workspace with `tls_crypto_ws_acquire` (the
lwIP heap, through the custom allocator; it is larger than the block a TLS
handshake reserves, so it never borrows that) for the duration of the call,
and wipe and free it before returning. Verify and keygen take a shorter
prefix of the workspace than sign. Everything else is on the stack or in the
caller's buffers.

Sizes come from the eZ80 object file (`llvm-size -A`). The stack figures are
a static analysis of the eZ80 assembly made before the 2026-12-04
restructure (see Performance) and have not been redone since; that change
removed the 64-bit `__llmulu`/`__llrems` helpers from these paths and did
not add large locals, but the figures are not re-measured.

## Worst case

| | verify (one-shot) | verify (streaming) | sign (one-shot) | keygen |
|---|---:|---:|---:|---:|
| Workspace (heap, held only during the call) | 6,340 B | 6,340 B | 7,876 B | 6,340 B |
| Permanent BSS | 3 B | 3 B | 3 B | 3 B |
| Caller context | in frame | 224 B (caller's) | in frame | none |
| Stack, deepest chain (static analysis, pre-restructure) | ~420 B | ~170 B | ~495 B | ~210 B |
| Stack bound with margin for runtime helpers | ≤ 520 B | ≤ 260 B | ≤ 620 B | ≤ 300 B |
| **Worst-case total** | **≤ 6,860 B** | **≤ 6,824 B** | **≤ 8,496 B** | **≤ 6,640 B** |
| Budget | not specified | not specified | not specified | not specified |

Overall worst case: **≤ 8,496 B** (one-shot sign), of which 7,876 B is a
transient heap allocation. None of it is held between calls. If the heap
cannot supply the workspace, the call fails closed (sign and keygen zero
their outputs). The host test checks this with an allocator that fails on
demand, and also checks that no allocation outlives a call. The task's RAM budget was
left as a placeholder (`<RAM_BUDGET>`), so this table has nothing to compare
against yet. For reference, ML-KEM's budget was 4,096 B, and this exceeds it.

Keys, signatures and messages are caller-owned and not counted above: pk
1,312 B, sk 2,560 B, sig 2,420 B.

### Deepest chains

- sign: `tls_mldsa44_sign` (218 B locals: the streaming context) →
  `tls_mldsa44_sign_final` (118 B; `sign_core` is inlined) →
  `matrix_row_mul` (33 B) → `tls_shake128_squeeze` → `tls_keccak_squeeze`
  (16 B) → `tls_keccak_f1600` (asm: IX/IY plus a few pushes).
- verify: `tls_mldsa44_verify` (218 B) → `tls_mldsa44_verify_final` (37 B;
  `verify_core` inlined) → `matrix_row_mul` → SHAKE128 squeeze → Keccak.
  Streaming callers keep the 224-byte context in their own storage, so the
  library frames drop to about 170 B.

## Workspace (eZ80, heap)

Coefficients are stored canonical in [0, q) as 3-byte `uint24_t` (q < 2^23),
so one polynomial is 768 B.

| Field | Bytes | Use |
|---|---:|---|
| `vhat[4][256]` | 3,072 | NTT(z) in verify, NTT(y) in sign, NTT(s1) in keygen; sign scratch once z is formed |
| `apoly[256]` | 768 | one entry A[i][j]; unpacked t1 / s1 rows |
| `xbuf` | 192 | XOF squeeze blocks, w1Encode of one row |
| `c[256]` int8 | 256 | challenge c from SampleInBall |
| `cpos`, `csgn` | 78 | sparse c |
| `xof` (SHA-3 context) | 204 | RejNTTPoly, SampleInBall, ExpandMask, RejBoundedPoly |
| `mu`, `rhopp`, `seed`, `ctilde2`, `signs` | 234 | small buffers |
| `w[0..1]` | 1,536 | row accumulator; verify's c·t1 row (all operations) |
| `w[2..3]` | 1,536 | rest of the w vector (sign only) |
| **verify / keygen** | **6,340** | |
| **sign** | **7,876** | |

How the workspace stays this small:

- **Matrix A is never stored.** Each entry A[i][j] is sampled from rho with
  SHAKE128 (RejNTTPoly) into `apoly` and multiply-accumulated into the row.
- **Only NTT(z) (or NTT(y)) is kept**, because every row needs it.
- **c·t1 (verify) and c·s1, c·s2, c·t0 (sign) are sparse integer products**,
  since c has 39 non-zero ±1 coefficients and the other operand is small
  (|c·t0| ≤ 39·2^12). No NTT(c), NTT(t1), ŝ1, ŝ2 or t̂0 is stored; signing
  unpacks s1/s2/t0 one polynomial at a time from the packed sk. Verify
  scales c·t1 by 2^13 mod q per coefficient. The host test checks these
  against the literal NTT formulas of FIPS 204 Algorithms 7 and 8.
- **Sign keeps w for the whole attempt** (A is expanded once per attempt, not
  twice) and recovers y = NTT^-1(NTT(y)) in place to form z = y + c·s1
  (the matrix rows do not modify NTT(y)), so ExpandMask runs once per
  attempt. z and the hint go straight into the caller's signature buffer.
- Verify hashes each UseHint'd row as it is produced. Keygen streams s1/s2
  into sk and computes t one row at a time.

The workspace is wiped and freed at the end of every public call.
`init()`/`update()` only use the caller's context, so several streaming
operations can be in progress at once. Only one `final()` or keygen can hold
the workspace at a time; a nested call is refused (it fails closed).

## Placement

lwIP-CE's `bss` region used to be 8 KiB (0xD052C6 to 0xD072C6), carved out of
the client program's default BSS/heap window, and it had 2 bytes free. A
static 5,901 B workspace could not link once anything referenced ML-DSA, and
a crypto-scratch overlay member would have grown the region by about 3.1 KB.
The workspace is therefore a one-shot heap allocation. That costs the
program's heap 6.3 KB (verify, keygen) or 7.9 KB (sign) only while the call
is running.

The same change was then made to P-256, P-384, ML-KEM and RSA/HKDF (see
`src/tls/core/ecc_ws.c` and the linker script), which brought the region down
to 6 KiB (0xD052C6 to 0xD06AC6, 6,014 B used). TLS handshakes reserve one
shared block for those workspaces up front (`src/tls/core/crypto_ws.c`).

## Code size

6,507 B of C (`-Oz`, `obj/src/tls/core/mldsa.c.o`) plus, from
`primitives/mldsa.s`, 1,203 B of normal code (entry stubs and the
coefficient kernels), the 768 B Montgomery zetas table and the 864 B overlay
image (NTT, multiply and sparse kernels plus their scratch tail; the linker
asserts it fits the 1 KiB cursorImage window): 9,342 B in all, against
11,298 B for the first portable C version. Each C function has its own section and the link
uses `--gc-sections`; the library exports keygen, sign and verify
(`lwip/cryptography/mldsa.h`), so all of it is linked.

## Performance

Measured in CEbox (OS 5.4 ROM; `clock()` ticks at 32,768 Hz, ~1,465 CPU
cycles each at 48 MHz). "Before" is the CI algorithm benchmark for the first
portable C implementation. Sign is hedged, so its rejection loop runs a
random number of times (4.25 attempts on average); the deterministic sign
row uses one fixed key and mu, so both builds run the same attempts.

| | before | after |
|---|---:|---:|
| keygen (benchmark, dylib) | ~16 s | 2.96 s |
| verify (benchmark, dylib) | ~21 s | 2.91 s |
| sign (benchmark, dylib, one hedged sample) | ~16 min | 22.6 s |
| sign (deterministic, standalone, from RAM) | — | 16.0 s |

The first assembly version measured 3.6 s / 3.6 s / 28 s / 19.2 s on the
same rows; the packing and rounding kernels and the R = 2^23 multiply
below took it to the figures above.

What made the difference:

- The old sign re-unpacked each packed s1/s2/t0 coefficient bit by bit for
  every one of the 39 challenge terms (variable 32-bit shifts, all library
  calls on the eZ80). That alone was most of the 16 minutes.
- `int64_t` products with `%` (64-bit library multiply and divide) became
  the Montgomery kernels in `mldsa.s`. q = 2^23 - 2^13 + 1, so with
  R = 2^23, q^-1 mod R = 1 + 2^13: m is one 16-bit add on the low product
  bytes, and t = (P >> 23) + (m >> 10) + k - m, where k is that add's carry
  out of bit 23. Only the 23×23-bit product needs MLT (nine of them).
  `mont_mul()` in mldsa.c is the same computation and is checked on the host.
- ez80-clang compiles even constant shifts, `&` and small multiplies of a
  24-bit `int` into library calls, and turns the mask selects of
  `add_q`/`to_q`/`centered` into conditional branches. So every
  coefficient-wise step runs in assembly: BitPack/BitUnpack (bit-serial,
  constant time), Decompose (an exact multiply-shift, (11x + (3x >> 8)) >> 10,
  instead of a division), Power2Round, the rejection-sampling parsers, the
  norm checks and the mod-q adds. These kernels branch only on public values.
  The C versions in mldsa.c are the host reference, checked against the
  literal algorithms for every input.
- Sign stores w instead of expanding A and running NTT^-1 twice per attempt,
  and recovers y with one NTT^-1 instead of re-running ExpandMask.
- Sparse products are plain integer scatter-adds in assembly (≈20 ms each,
  was 112 ms as modular C).

Where the time goes now (standalone profile, per operation):

| | cost |
|---|---:|
| Keccak-f[1600] (`keccak.s`) | 21 ms per permutation |
| NTT / NTT^-1 / pointwise | 32 / 38 / 7.3 ms per polynomial |
| RejNTTPoly (one A entry, 5 permutations) | 108 ms |
| sparse challenge product | 20 ms |
| BitUnpack / BitPack, 18-bit z | 6.4 / 5.6 ms per polynomial |
| Decompose | 3.1 ms per polynomial |

Keccak is now about 60% of every operation: verify does 88 permutations,
keygen 102, and each sign attempt about 110. RejNTTPoly alone (16 A
entries) is 1.7 s of keygen's 3 s.
