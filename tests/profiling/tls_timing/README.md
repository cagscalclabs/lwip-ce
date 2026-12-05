# TLS Timing Test

Manual timing-constancy smoke test for selected primitives.

Each primitive runs two checks with 32 samples from each of the `best`,
`worst`, `random`, and `edge` input classes:
- Stability calibration uses the `best` class as its baseline and computes:
  - `m = median(T1..Tn)`
  - `MAD = median(|Ti - m|)`
  - `sigma = 1.4826 * MAD`
  - accepted cycle deviation `D = max(c, sigma * c)`, with standard `c=6`
    and rigorous `c=4`
- Differential: compare the other input classes against the `best` baseline.
  A primitive fails only if a class exceeds `D` with directional consistency
  in >=75% of samples (at least 24 of 32).

`md` in test output is the raw maximum pairwise median cycle delta observed.
It is not 75%-filtered, so `md` can exceed a threshold while differential still passes.

The test also writes a newline-delimited raw timing log AppVar:
- name: `TLSTMLOG`
- format: text lines (`sample,...`, `robust,...`, `class,...`)
- intended for host-side post-processing (not calculator-side viewing).

Current primitives, in run order (the name is the capture label):
- `BYTES`: `tls_bytes_compare`
- `AESGCM-E` / `AESGCM-DV`: AES-128-GCM encrypt, decrypt/verify
- `AESCBC-E` / `AESCBC-D`: AES-128-CBC encrypt, decrypt
- `AESCCM-E` / `AESCCM-D`: AES-128-CCM encrypt, decrypt
- `X25519`: X25519 shared secret
- `P256-KG` / `P256-DH` / `P256-SG`: P-256 key generation, ECDH, signing
- `P384-KG` / `P384-DH` / `P384-SG`: P-384 key generation, ECDH, signing
- `MLKEM768-D`: ML-KEM-768 decapsulation. The classes are a valid ciphertext
  (`best`), and three implicit-rejection ciphertexts: the first byte flipped
  (`worst`), random bytes (`random`), and the last byte flipped (`edge`).
  FIPS 203 requires these to be indistinguishable.
- `HYB-FIN`: `tls_x25519mlkem768_client_finish` (decaps + X25519 + combine),
  with the same ciphertext classes and a fixed X25519 half
- `SHA3-256`: SHA3-256 over 272 bytes (two rate blocks)
- `MLKEM512-D`: ML-KEM-512 decapsulation, with the same four ciphertext
  classes as `MLKEM768-D`. It is also the cost of the standalone MLKEM512 TLS
  group's client finish (a length check, then this decapsulation); the
  standalone MLKEM768 group's finish is `MLKEM768-D`.
- `MLDSA44-SG`: hedged ML-DSA-44 signing (`tls_mldsa44_sign`, 32-byte
  message). The classes are key A with a fixed message (`best`), key B with
  the same message (`worst`), key A with a random message (`random`), and key
  A with the message's last byte flipped (`edge`). Signing loops until a
  candidate passes its bounds checks, with fresh randomness each call, so its
  time varies by design (FIPS 204 allows this: the loop count depends only on
  rejected candidates). The MAD baseline absorbs that spread, so the row
  checks that the key and the message do not shift the distribution.
  Verification takes only public inputs and is not timed.
  This row is opt-in: one signature takes several minutes on the calculator,
  so its 136 signatures take many hours. Build it with
  `make -C tests/profiling/tls_timing clean` followed by
  `make -C tests/profiling/tls_timing MLDSA=1`.
  Default builds produce 26 rows (18 plus the 8 `-CYC` rows).

### CPU-cycle rows (`-CYC`)

The rows above use `clock()`, which ticks at 32768 Hz: about 1465 CPU cycles
at 48 MHz, too coarse to see a tag-compare leak of a few hundred cycles. The
`-CYC` rows, appended last, run the same classes and grading but count CPU
cycles on hardware timer 3 (timer 1 is `clock()`/`sys_now`, timer 2 belongs
to usbdrvce once the network is up), with interrupts disabled around each
call. The timer is started and stopped around the measured call and read only
while stopped. On CEmu/CEbox the remaining noise is about 10 to 60 cycles MAD,
from emulated memory contention.

- `BYTES16-CYC`: `tls_bytes_compare` on 16 bytes, the tag comparison.
- `LEAKCTL-CYC`: **positive control.** A deliberately leaky early-exit
  compare built into this test program only, never into the library. It must
  FAIL: if the harness cannot flag it, passes on the other rows prove nothing.
  `check_timing_stats.py` fails the gate if any profile does not flag it, and
  leaves it out of the pass-rate totals.
- `GCMTAG-CYC` / `CCMTAG-CYC`: `tls_aes_verify` on a 7-byte TLS 1.3 record
  (`"eborp\n"` + inner type) with an invalid tag.
- `AESGCM-E-CYC`, `AESGCM-DV-CYC`, `AESCCM-E-CYC`, `AESCCM-D-CYC`: the
  existing AEAD rows (plaintext classes) in cycles.

For the compare and tag rows every class is an **invalid** tag (a rejected
record's validity is public: the peer sees the alert), and only the first
mismatch moves: byte 0 (`best`, the baseline), byte 15 (`worst`), a random
byte (`random`), all 16 bytes (`edge`). An early-exit compare differs between
byte 0 and byte 15; `edge` matches `best` because both fail at byte 0.

First CEbox run (median cycles; best / worst / random / edge):

| Row | best | worst | random | edge | Result |
|---|---|---|---|---|---|
| `LEAKCTL-CYC` | 956 | 4423 | 3045 | 956 | flagged (100% / 94% over) |
| `BYTES16-CYC` | 2917 | 2938 | 2943 | 2943 | pass (accept ±160) |
| `GCMTAG-CYC` | 270852 | 270864 | 270839 | 270820 | pass (accept ±534) |
| `CCMTAG-CYC` | 171634 | 171714 | 171554 | 171651 | pass (accept ±552) |

`make CYC_ONLY=1` builds only the `-CYC` rows, for a quick local check. Its
captures do not match a known row layout, so do not commit them to
`statistics/timing/`.

The post-quantum rows are appended after `P384-SG`, `MLKEM512-D` after
`SHA3-256`, and `MLDSA44-SG` last, so reports captured before they existed
(14, 17 or 18 primitives) are a prefix of the 19-row reports that the
`TLS_TIMING_MLDSA` build produces.
`tools/summarize_timing_stats.py` accepts both and summarizes each primitive
over the profiles that measured it.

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

JSON reports produced by the CagsCalcLabs CTStats capture belong in
`statistics/timing/` with names ending in `_ctstats.json`. The timing workflow
validates every report and gates standard (`c=6`) and rigorous (`c=4`)
differential-pass decisions. Timing reports are not part of the RNG statistics
publishing workflow.

Generate the same outputs locally with:

```sh
python3 tests/profiling/tls_timing/tools/summarize_timing_stats.py \
  --stats-dir statistics/timing \
  --output-dir build/statistics/timing
```
