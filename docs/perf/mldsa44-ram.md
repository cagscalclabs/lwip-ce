# ML-DSA-44 RAM usage on the TI-84 Plus CE

Covers `src/tls/core/mldsa.c`: the portable C implementation of key
generation, signing and verification. ML-DSA keeps nothing in BSS except a
3-byte pointer. Keygen, sign `final()` and verify `final()` each take one
workspace with `tls_crypto_ws_acquire` (the lwIP heap, through the custom
allocator; it is larger than the block a TLS handshake reserves, so it never
borrows that) for the duration of the call, and wipe and free it before
returning. Everything
else is on the stack or in the caller's buffers.

Sizes come from the eZ80 object file (`z80-none-elf-size -A`). Stack sizes are a static analysis of the eZ80 assembly
(`obj/src/tls/core/mldsa.c.s`, `sha3.c.s`, `primitives/keccak.s`). For each
frame on the deepest call chain they add the `__frameset` locals, the 3-byte
return address, the saved IX and the pushed arguments, then add a margin for
runtime-library helpers (`__llmulu`, `__llrems`). The stack has not yet been
measured on a calculator: no ROM was available for this step.

## Worst case

| | verify (one-shot) | verify (streaming) | sign (one-shot) | keygen |
|---|---:|---:|---:|---:|
| Workspace (heap, held only during the call) | 5,901 B | 5,901 B | 5,901 B | 5,901 B |
| Permanent BSS | 3 B | 3 B | 3 B | 3 B |
| Caller context | in frame | 224 B (caller's) | in frame | none |
| Stack, deepest chain (static analysis) | ~420 B | ~170 B | ~495 B | ~210 B |
| Stack bound with margin for runtime helpers | ≤ 520 B | ≤ 260 B | ≤ 620 B | ≤ 300 B |
| **Worst-case total** | **≤ 6,421 B** | **≤ 6,385 B** | **≤ 6,521 B** | **≤ 6,201 B** |
| Budget | not specified | not specified | not specified | not specified |

Overall worst case: **≤ 6,521 B** (one-shot sign), of which 5,901 B is a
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

## Workspace (5,901 B on eZ80, heap)

| Field | Bytes | Use |
|---|---:|---|
| `vhat[4][256]` int32 | 4,096 | NTT(z) in verify, NTT(y) in sign, NTT(s1) in keygen |
| `acc[256]` int32 | 1,024 | one row: w'Approx then w1' / w / t |
| `c[256]` int8 | 256 | challenge c from SampleInBall |
| `cpos`, `csgn` | 78 | sparse c (sign) |
| `xof` (SHA-3 context) | 204 | RejNTTPoly, SampleInBall, ExpandMask, RejBoundedPoly |
| `mu`, `rhopp`, `seed`, `ctilde2`, `signs`, `buf` | 243 | small buffers |

How the workspace stays this small:

- **Matrix A is never stored.** Each row is generated from rho with SHAKE128
  (RejNTTPoly). Each accepted coefficient is multiply-accumulated immediately
  into `acc`, so not even a single entry of A is buffered.
- **Only NTT(z) (or NTT(y)) is kept**, because every row needs it.
- **c·t1·2^d (verify) and c·s1, c·s2, c·t0 (sign) are sparse products in
  R_q**, since c has 39 non-zero ±1 coefficients. So no NTT(c), NTT(t1), ŝ1,
  ŝ2 or t̂0 is stored. Signing reads s1/s2/t0 straight from the packed sk.
  The host test checks these products against the literal NTT formulas of
  FIPS 204 Algorithms 7 and 8.
- **No w1, z or h vector is kept.** Verify hashes each UseHint'd row as it is
  produced. Sign writes z and the hint straight into the caller's signature
  buffer, regenerates y from rho″, and recomputes each row of w from NTT(y).
- Keygen streams s1/s2 into sk and computes t one row at a time.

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
program's heap 5.9 KB only while a keygen, sign or verify is running.

The same change was then made to P-256, P-384, ML-KEM and RSA/HKDF (see
`src/tls/core/ecc_ws.c` and the linker script), which brought the region down
to 6 KiB (0xD052C6 to 0xD06AC6, 6,014 B used). TLS handshakes reserve one
shared block for those workspaces up front (`src/tls/core/crypto_ws.c`).

## Code size

9,806 B of eZ80 code plus the 1,024 B `zetas` table (`-Oz`, from
`z80-none-elf-size -A`). Each function has its own section and the link
uses `--gc-sections`. So a build that references only verification links
about 5.0 KB of code plus the table, and drops keygen and sign. The library
exports keygen, sign and verify (`lwip/cryptography/mldsa.h`), so all of it is
linked: 11,298 B of `.text` and `.rodata` in `obj/src/tls/core/mldsa.c.o` as
of the 4.0.0 build.
