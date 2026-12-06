# TLS Timing Test

Manual timing-constancy smoke test for selected primitives.

Every row counts **CPU cycles** on hardware timer 3, with interrupts
disabled around each call (timer 1 is `clock()`/`sys_now`, timer 2 belongs to
usbdrvce once the network is up). Each sample is one call. The 32-bit counter
wraps after about 89 s at 48 MHz; the slowest call (P-384) takes a few
seconds. All row names end in `-CYC`, so they stay separate from the
`clock()`-tick rows (32768 Hz, about 1465 cycles per tick) of v4.0 and
earlier captures.

Each primitive takes 32 samples from each of the `best`, `worst`, `random`
and `edge` input classes, and compares each class with `best`:

- a two-sided **permutation test on the difference of means** (`p`), and
- a **permutation-calibrated two-sample Kolmogorov–Smirnov test** (`ks_p`),
  which compares whole distributions.

Both use the same random relabelings of the pooled samples, so they make no
normality assumption and are exact for tied integer cycle counts. (A
difference-of-medians permutation test is not used: with deterministic, tied
cycle counts a relabeling usually splits both medians across the clusters,
so it missed even the positive control. The median difference is still
reported as the effect size.) Each p-value is a Besag–Clifford sequential
Monte Carlo estimate: a test stops once 20 permutations reach the observed
statistic (`p = 20 / permutations`), or after 19,999 (`p = (hits + 1) /
20,000`, smallest 0.00005). Null comparisons stop after a few dozen
permutations; only flagged ones run the full count.

The final screen applies Holm–Bonferroni over every test of the run's graded
rows (two per class pair; the positive control is its own family) and lists
the rows to investigate. The host reports repeat that per capture and mark a
row **reproducible** only when a second capture rejects the same class pair
in the same direction.

The legacy MAD check is still computed and logged for historical
comparison: `median`, `MAD`, `sigma = 1.4826 * MAD`, accepted deviation
`D = max(c, sigma * c)` with `c=6` and `c=4`, and a class fails when at least
75% of its samples (24 of 32) exceed `D` on the same side.

`TLSTMLOG` (newline-delimited text, for host-side processing) holds:

- `tls_timing,start,...,unit=cycles,perm_max=19999,perm_h=20`
- per row: `primitive=`, the legacy `robust`/`robust4`/`class`/`class4`
  lines, then one line per class pair:

  ```
  cmp,<row>,<A>,<B>,mean_a=,mean_b=,median_a=,median_b=,mad_a=,mad_b=,ks_dn=,mean_ge=,mean_n=,ks_ge=,ks_n=,p=,ks_p=
  ```

  `ks_dn` is the KS statistic times the per-class sample count;
  `mean_ge`/`ks_ge` permutations reached the observed statistic out of
  `mean_n`/`ks_n`. Every field is `key=value` and parsers ignore keys they do
  not know, so adding a row, a class or a field needs no schema change.

Current primitives, in run order (the name is the capture label):
- `BYTES-CYC`: `tls_bytes_compare`
- `AESGCM-E-CYC` / `AESGCM-DV-CYC`: AES-128-GCM encrypt, decrypt/verify
- `AESCBC-E-CYC` / `AESCBC-D-CYC`: AES-128-CBC encrypt, decrypt
- `AESCCM-E-CYC` / `AESCCM-D-CYC`: AES-128-CCM encrypt, decrypt
- `X25519-CYC`: X25519 shared secret
- `P256-KG-CYC` / `P256-DH-CYC` / `P256-SG-CYC`: P-256 key generation, ECDH, signing
- `P384-KG-CYC` / `P384-DH-CYC` / `P384-SG-CYC`: P-384 key generation, ECDH, signing
- `MLKEM768-D-CYC`: ML-KEM-768 decapsulation. The classes are a valid ciphertext
  (`best`), and three implicit-rejection ciphertexts: the first byte flipped
  (`worst`), random bytes (`random`), and the last byte flipped (`edge`).
  FIPS 203 requires these to be indistinguishable.
- `HYB-FIN-CYC`: `tls_x25519mlkem768_client_finish` (decaps + X25519 + combine),
  with the same ciphertext classes and a fixed X25519 half
- `SHA3-256-CYC`: SHA3-256 over 272 bytes (two rate blocks)
- `MLKEM512-D-CYC`: ML-KEM-512 decapsulation, with the same four ciphertext
  classes as `MLKEM768-D-CYC`. It is also the cost of the standalone MLKEM512 TLS
  group's client finish (a length check, then this decapsulation); the
  standalone MLKEM768 group's finish is `MLKEM768-D-CYC`.
- `MLDSA44-KG-CYC`: ML-DSA-44 key generation (`tls_mldsa44_keygen_internal`)
  from one fixed seed per class: `00..00` (`best`), `FF..FF` (`worst`), a fixed
  patterned seed (`random`), and `00..00` with its last byte flipped (`edge`).
  **Informational, not gated.** ExpandA and ExpandS reject out-of-range
  samples, so the number of SHAKE blocks they squeeze depends on the seed.
  FIPS 204 allows this, because the rejected bytes are discarded. Each class
  is a different seed, so the classes differ by design; the row records how
  large that spread is. The summarizer shows it as "Informational" and leaves
  it out of the pass rate, and `check_timing_stats.py` never fails on it.
  Signing is not timed: its rejection loop draws fresh randomness on every
  call, so its run time varies by design. Verification takes only public
  inputs.
  Builds produce 23 rows: the 19 above, then the four tag and compare rows
  below.

### Tag and compare rows

- `BYTES16-CYC`: `tls_bytes_compare` on 16 bytes, the tag comparison.
- `LEAKCTL-CYC`: **positive control.** A deliberately leaky early-exit
  compare built into this test program only, never into the library. It must
  FAIL: if the harness cannot flag it, passes on the other rows prove nothing.
  `check_timing_stats.py` fails the gate if any profile does not flag it, and
  leaves it out of the pass-rate totals.
- `GCMTAG-CYC` / `CCMTAG-CYC`: `tls_aes_verify` on a 7-byte TLS 1.3 record
  (`"eborp\n"` + inner type) with an invalid tag.

For the compare and tag rows every class is an **invalid** tag (a rejected
record's validity is public: the peer sees the alert), and only the first
mismatch moves: byte 0 (`best`, the baseline), byte 15 (`worst`), a random
byte (`random`), all 16 bytes (`edge`). An early-exit compare differs between
byte 0 and byte 15; `edge` matches `best` because both fail at byte 0.

CEbox run of the tag rows (`make CYC_ONLY=1`; the emulator is cycle-exact,
so the clean rows are identical across classes):

| Row | best | worst | random | edge | p (means) / KS p, worst and random |
|---|---|---|---|---|---|
| `LEAKCTL-CYC` | 879 | 4104 | 2814 | 879 | <0.0001 / <0.0001 (detected) |
| `BYTES16-CYC` | 2877 | 2877 | 2877 | 2877 | 1 / 1 |
| `GCMTAG-CYC` | 267654 | 267654 | 267654 | 267654 | 1 / 1 |
| `CCMTAG-CYC` | 167822 | 167822 | 167822 | 167822 | 1 / 1 |

`make CYC_ONLY=1` builds only the tag and compare rows, for a quick local
check.

### Host-side reports

`tools/summarize_timing_stats.py` (the Statistics workflow's report),
`tests/host/tls_timing/check_timing_stats.py` (its gate) and the whitepaper's
timing appendix (`docs/whitepaper/scripts/generate_docs_data.py`) all parse
captures with the summarizer's per-row parser. Every row is validated, graded
and reported on its own, so a capture may hold any subset of rows in any
order: older 14- to 27-row `clock()` captures, current 23-row cycle captures
and `CYC_ONLY` captures can sit side by side, and each primitive is summarized
over the captures that measured it. The row table (`ROWS` in the summarizer)
gives each row its role:

- graded: rows captured with comparisons are **no difference detected**,
  **investigate** (a Holm-rejected test in one capture; the gate warns) or
  **reproducible** (the same class pair rejected in the same direction in
  two or more captures; the gate fails). Rows only captured before the
  comparisons existed keep the legacy grade: fail when the differential test
  failed or a class reached 75% over at c=6, warn above 50% or on a failed
  c=4 check;
- control (`LEAKCTL-CYC`): must be detected in every capture that has it;
- informational (`MLDSA44-KG-CYC`, `MLDSA44-KG`): reported, never graded.

A row the table does not know yet is still reported and graded like any
other row; add it to `ROWS` to give it a description or another role. A
malformed or duplicated row is skipped and listed under "Rejected input",
and the rest of its capture is still used; the gate and the report then exit
non-zero.

Run:
```sh
make -C tests/profiling/tls_timing clean all
```

Host-side timing captures should live under:

- input AppVars: `tests/profiling/tls_timing/captures`
- parsed reports: `tests/profiling/tls_timing/reports`

To convert a captured `TLSTMLOG.8xv` into CSV:

```sh
python3 tests/common/scripts/parse_timing_appvar.py \
  tests/profiling/tls_timing/captures/TLSTMLOG.8xv \
  -o tests/profiling/tls_timing/reports/TLSTMLOG.csv
```

## Statistics analysis

JSON reports produced by the CagsCalcLabs CTStats capture are published to
`ctstats/` on the orphan `statistics` branch, with names ending in
`_ctstats.json`; each row's `cmp` lines become its `comparisons` list. The
timing workflow validates every report and gates on the comparison verdicts
(legacy captures: the c=6 / c=4 differential-pass decisions). Timing reports are not part of the RNG statistics
publishing workflow.

Generate the same outputs locally from a checkout of that branch:

```sh
git fetch origin statistics
git worktree add statistics statistics
python3 tests/profiling/tls_timing/tools/summarize_timing_stats.py \
  --stats-dir statistics/ctstats \
  --output-dir build/statistics/timing
```
