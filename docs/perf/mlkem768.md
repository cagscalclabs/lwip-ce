# ML-KEM-768 (and ML-KEM-512) performance on the TI-84 Plus CE

Measured on CEmu (TI-84 Plus CE ROM) with `tests/unit/tls_mlkem768`
(`XMLKEMH`, both parameter sets), linked against the release `lwip.lib`. The
unchanged ML-KEM-512 test `tests/unit/tls_mlkem` (`XMLKEM`) still passes 8/8
on the generalized library, measuring 48,195 k / 57,828 k / 72,652 k. Cycles come from timer 1 clocked by
the CPU (`TIMER_CPU`), from the last of 10 random keygen/encaps/decaps
roundtrips per parameter set. Wall-clock times assume the 48 MHz CPU clock.

## Cycle counts

| Operation | ML-KEM-512 | ML-KEM-768 | 768 at 48 MHz |
|---|---:|---:|---:|
| KeyGen | 48,215 k | 75,251 k | 1.57 s |
| Encaps | 57,848 k | 91,394 k | 1.90 s |
| Decaps | 72,671 k | 112,081 k | 2.34 s |

ML-KEM-512 compared with the single-parameter-set implementation from the
previous step (48,012 k / 58,093 k / 74,231 k):

| Operation | before | after generalization | change |
|---|---:|---:|---:|
| KeyGen | 48,012 k | 48,215 k | +0.4 % |
| Encaps | 58,093 k | 57,848 k | −0.4 % |
| Decaps | 74,231 k | 72,671 k | −2.1 % |

All three are within the 5 % budget. Extra work from the generalization
(12-bit packing of y-hat and unpacking inside the base-case multiply) is
offset by inlining `Compress`/`Decompress` with constant widths.

ML-KEM-768 costs about 1.55× ML-KEM-512. The matrix has k² = 9 entries
instead of 4, and SampleNTT plus the NTTs scale with k. Keccak (SHAKE128
matrix expansion, SHAKE256 PRF, SHA3 hashes) is still the largest single
cost, so it is the next optimization target.

## Peak RAM

| | ML-KEM-512 | ML-KEM-768 |
|---|---:|---:|
| Static workspace (BSS crypto-scratch overlay) | 2,766 B | 2,766 B |
| Stack high water (painted-stack measurement) | 245 B | 245 B |
| **Total** | **3,011 B** | **3,011 B** |
| Budget | 4,096 B | 4,096 B |

- The workspace is sized for k = 3. Both parameter sets share it, and it adds
  no BSS. It is a member of the crypto-scratch overlay that P-256, P-384,
  RSA and X25519 also use, and P-384's 2,780 B member is still the largest.
  A linker `ASSERT` keeps it that way.
- Matrix A is never stored: each entry is sampled into one polynomial and
  consumed immediately.
- NTT-domain vectors are kept 12-bit packed (384 B per polynomial instead
  of 512 B): s-hat inside the caller's dk, y-hat in the workspace. The
  base-case multiply (C and eZ80 asm) unpacks them on the fly, which is what
  lets k = 3 fit in the existing overlay.
- Keys, ciphertexts and shared secrets are caller-owned buffers (ek 1,184 B,
  dk 2,400 B, ct 1,088 B for ML-KEM-768). The library makes no heap calls.
- The NTT, inverse NTT and base-case multiply kernels are copied into the
  0xE30800 cursorImage code overlay per call (0x3EF of 0x400 bytes, checked
  by the linker).

## Validation

- Host (`tests/host/mlkem768/run.py`; the original `tests/host/mlkem` still
  passes unchanged): NIST ACVP keyGen 25/25, encapsulation
  25/25, decapsulation 10/10, and both key checks (10/10 each) for **both**
  ML-KEM-512 and ML-KEM-768. Also 1000 random roundtrips per set, the
  malformed-ek, tampered-ciphertext and corrupted-dk tests per set, and a
  size assertion (768: ek 1184, dk 2400, ct 1088).
- Calculator: per set, 5 ACVP decapsulation vectors (valid and invalid
  ciphertexts), 4 key-check vectors, 10 roundtrips, and the
  malformed-ek / tampered-ciphertext / corrupted-dk tests. Result: 15/15
  pass.
