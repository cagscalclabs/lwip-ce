# Hybrid key exchange performance on the TI-84 Plus CE

Measured in CEbox (TI-84 Plus CE ROM) with `tests/profiling/primitives_bench`
(`XPBENCH`), linked against the release `lwip.lib`. Values are `clock()`
ticks (32,768 per second), one operation each. Wall-clock times follow
directly from the tick counts.

## Per-step cost

| Step | X25519MLKEM768 (0x11EC) | SecP256r1MLKEM768 (0x11EB) |
|---|---:|---:|
| Client keygen (ML-KEM-768 key pair) | 52,010 (1.59 s) | 52,006 (1.59 s) |
| Server respond (ek check + encaps + ECDH) | 198,948 (6.07 s) | 214,255 (6.54 s) |
| Client finish (decaps + ECDH + combine) | 212,401 (6.48 s) | 227,707 (6.95 s) |
| Handshake secret from the 64-byte input | 2,449 (0.07 s) | 2,449 (0.07 s) |

The client's ECDH key pair is generated separately, as for the classical
groups, so it is not included in client keygen.

## ML-KEM alone

| Operation | ML-KEM-512 | ML-KEM-768 |
|---|---:|---:|
| KeyGen | 33,337 (1.02 s) | 52,786 (1.61 s) |
| Encaps | 39,980 (1.22 s) | 63,920 (1.95 s) |
| Decaps | 50,226 (1.53 s) | 78,218 (2.39 s) |

## End to end

The NETTLS `pq` pass measures external-PSK handshakes against OpenSSL 3.5.4
in CEbox:

| Server group | Handshake |
|---|---:|
| X25519 (classical; HRR from the hybrid ClientHello) | 11.3 s |
| X25519MLKEM768 (direct) | 13.7 s |
| SecP256r1MLKEM768 (HRR) | 16.5 s |

## Timing

`XTIMING` rows `MLKEM768-D` and `HYB-FIN` compare a valid ciphertext with
three implicit-rejection ciphertexts. All classes have the same median to
within 1 tick (decaps 78,219; client finish 213,147), with 0 % of samples
over the c = 6 and c = 4 thresholds.
