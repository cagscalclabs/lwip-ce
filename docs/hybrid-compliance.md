# Hybrid ML-KEM key exchange compliance map

The spec is `docs/rfc/draft-ietf-tls-ecdhe-mlkem-05.txt` (IETF
draft-ietf-tls-ecdhe-mlkem-05, May 2026). It was fetched from the IETF archive
because the repository had no `docs/rfc/` directory. This page maps every
normative statement (MUST / SHOULD / REQUIRED) in that text, plus the fixed
values the implementation takes from it, to the code and the test that cover
it.

The draft defines three groups. Two are implemented:

- X25519MLKEM768 (0x11EC)
- SecP256r1MLKEM768 (0x11EB)

SecP384r1MLKEM1024 is not implemented (see the end of this page). Requirements
written "for all groups" are mapped for both implemented groups.

`docs/tls-specifications.xml` (the ledger) is not modified.

Code lives in:

- `src/tls/includes/hybrid.h` and `src/tls/core/hybrid.c`: key shares and
  checks. One table-driven implementation serves both groups. Each group
  records its ECDH share size and whether ML-KEM or ECDH comes first.
- `src/tls/core/handshake.c`: the state machine, under `#ifdef TLS_HYBRID_KEX`.
- `src/tls/core/hkdf.c`: `tls_key_schedule_handshake_secret`.
- `src/apps/altcp_tls/altcp_tls_ce.c`: the hybrid policy (see
  [Policy](#policy-enable-post-quantum)).

Tests are listed under [Test coverage](#test-coverage).

## Fixed values (Sections 4.1, 4.2, 4.3 and 6)

| Draft text | Value used | Code | Test |
|---|---|---|---|
| §6 IANA: X25519MLKEM768 = 4588 (0x11EC), SecP256r1MLKEM768 = 4587 (0x11EB) | `TLS_NAMED_GROUP_X25519MLKEM768 0x11EC`, `TLS_NAMED_GROUP_SECP256R1MLKEM768 0x11EB` | `hybrid.h` | prim `sizes`; calc unit `XHYBRID` constants; state: group bytes in CH, HRR and SH |
| §4.1 X25519MLKEM768 client share = ML-KEM-768 ek ‖ X25519 share, 1216 = 1184 + 32 | `TLS_X25519MLKEM768_CLIENT_SHARE_LEN`; `tls_x25519mlkem768_client_share` | `hybrid.c` | prim: `cshare[0..1184] == ek`, `cshare[1184..] == X25519 pub`; state: CH2 key_len == 1216 |
| §4.1 SecP256r1MLKEM768 client share = uncompressed P-256 point ‖ ek, 1249 = 65 + 1184 | `TLS_SECP256R1MLKEM768_CLIENT_SHARE_LEN`; `tls_secp256r1mlkem768_client_share` | `hybrid.c` | prim: `cshare[0..65] == P-256 pub`, `cshare[65..] == ek`; state: CH2 key_len == 1249 |
| §4.1 ordering: the ML-KEM part comes first for X25519MLKEM768, and the ECDH part comes first for SecP256r1MLKEM768 | `hybrid_groups[].mlkem_first`, used by `client_share`, `server_respond` and `combine` | `hybrid.c` | prim and calc unit: layout checks for both groups |
| §4.2 server share: X25519MLKEM768 = ct ‖ X25519 (1120 = 1088 + 32); SecP256r1MLKEM768 = point ‖ ct (1153 = 65 + 1088) | `TLS_*_SERVER_SHARE_LEN`; `tls_hybrid_server_respond` | `hybrid.c`; ServerHello builder in `tls_server_recv_client_hello` | prim and calc unit: the ECDH half of the server share equals the server public key; state: SH key_len and total SH length |
| §4.3 shared secret: X25519MLKEM768 = ML-KEM ss ‖ X25519 ss; SecP256r1MLKEM768 = ECDH x-coordinate ‖ ML-KEM ss; 64 bytes each | `combine()`; `ctx->ecdhe_shared[64]` | `hybrid.c`; `tls_derive_handshake_keys` passes 64 bytes | prim and calc unit: the ECDH half equals an independent X25519 or P-256 computation, and the client and server secrets are equal; state: client and server `ecdhe_shared` agree |
| RFC 8446 §7.1 with the 64-byte (EC)DHE input | `tls_key_schedule_handshake_secret(hash, psk, dhe, 64)` | `hkdf.c` | prim: the handshake secret from fixed component secrets equals a hashlib/hmac reference for SHA-256 and SHA-384, for both groups. These use the test-only `*_handshake_secret_derand` helpers. The classical 32-byte input is unchanged. The ACVP TLS-v1.3 KDF unit drives the same function. |

## Normative requirements

| § | Requirement | Code | Test |
|---|---|---|---|
| 2 | Boilerplate: MUST, SHOULD and so on are read per BCP 14. | n/a | n/a |
| 4.2 | "the server MUST perform the encapsulation key check described in Section 7.2 of [NIST-FIPS-203] on the client's encapsulation key, and abort with an illegal_parameter alert if it fails" | `tls_hybrid_server_respond`: `tls_mlkem768_check_ek` on the ek at the group's offset returns 0x2F, and `tls_server_recv_client_hello` sends that alert | prim and calc unit: coefficient 4095 in either group gives 0x2F; state `test_server_rejects`; ACVP: encapsulationKeyCheck (NIST vectors 20/20, corpus) |
| 4.2 | "the client MUST check if the ciphertext length matches the selected group, and abort with an illegal_parameter alert if it fails" | `tls_hybrid_client_finish`: a length other than the group's server share size returns 0x2F; `tls_recv_server_hello` sends the alert | prim and calc unit: off-by-one lengths and the other group's size give 0x2F; state: SH shares of 1119/1121 (0x11EC) and 1152/1154 (0x11EB) give the alert |
| 4.2 | (server side, by symmetry) a client share of the wrong length is illegal_parameter | `server_respond`: a length other than the group's client share size returns 0x2F | prim and calc unit: off-by-one lengths and the other group's size; state: 1215/1217 and 1248/1250 give the alert |
| 4.2 | "If ML-KEM decapsulation fails for any other reason, the connection MUST be aborted with an internal_error alert." | `client_finish`: a `tls_mlkem768_decaps` failure (the dk hash check on our own key) returns 0x50, which `tls_recv_server_hello` sends | Code review: the path cannot be reached from the wire, because a tampered ciphertext gives the implicit-rejection key, not a failure. prim and calc unit check the tampered case: no alert, the ML-KEM half differs, and the ECDH half is unchanged. |
| 4.2 | "both client and server MUST process the ECDH part as described in Section 4.2.8.2 of [RFC8446], including all validity checks, and abort with an illegal_parameter alert if it fails" | X25519: keys are fixed 32-byte strings. P-256: `tls_p256_secret` requires the 0x04 uncompressed prefix, x, y < p, the point on the curve, and a non-infinity result. A failure returns 0x2F on both sides. | prim: X25519 u = 0; P-256 0x02 prefix, off-curve, x ≥ p, server off-curve and identity give 0x2F. Calc unit: X25519 u = 0, P-256 off-curve and compressed prefix. |
| 4.3 | "both client and server MUST calculate the ECDH part of the shared secret as described in Section 7.4.2 of [RFC8446], including the all-zero shared secret check for X25519, and abort the connection with an illegal_parameter alert if it fails" | `tls_x25519_secret` rejects an all-zero result (`x25519.s` `.checkNonzero`). The P-256 shared secret is the x-coordinate of a validated non-infinity point. The hybrid paths map a failure to 0x2F. | prim: low-order (u = 0) shares give 0x2F and the secret is zeroed |

## Policy: Enable Hybrid ML-KEM

Only the end user decides. The system setting **Enable Hybrid ML-KEM**
("Hybrid Post-Quantum KEX") is a toggle in the lwIP-CE settings app, stored as `pq_enabled` in `lwIPCFG`
(tagged setting id 17, default off):

- on gives `TLS_HYBRID_PREFERRED` for every TLS config, client and server;
- off gives `TLS_HYBRID_OFF`, and the handshake is exactly as in previous
  builds.

There is deliberately no application API. A per-config override would let an
application weaken the key exchange the user chose.

Code: `altcp_tls_ce_hybrid_mode()` in `altcp_tls_ce.c`, `LWIP_CFG_ID_PQ_ENABLED`
in `app_config.c`, and `ROW_PQ_ENABLED` in `src/main.c`.

Tests: the NETTLS `pq` pass (client) and the NETSRV hybrid checks (server)
both boot with an `lwIPCFG` that has only id 17 on.

The non-hybrid algorithms have their own, separate setting, **Enable Pure
ML-KEM/DSA** ("Post-Quantum KEX and Signing", lwIPCFG ids 18 and 19, both set
or both clear, default off). It enables the standalone MLKEM768 and MLKEM512
groups and ML-DSA-44 signatures; it has no effect on the hybrid groups.

## TLS 1.3 integration (RFC 8446, as applied to the new groups)

| Topic | Behaviour | Code | Test |
|---|---|---|---|
| Default unchanged | With the mode OFF, the ClientHello is byte-identical to the previous build: same supported_groups (x25519, secp256r1) and an X25519 share. | `tls_send_client_hello`; `tls_handshake_init_common` resets the policy | state `test_default_unchanged`; the existing `tests/host/tls_signatures` suite passes unchanged |
| supported_groups | With hybrid on, the list is 0x11EC, 0x11EB, x25519, secp256r1. | `hybrid_first_groups` | state: `groups_are(hybrid_groups)` |
| key_share generation | PREFERRED sends the 1216-byte X25519MLKEM768 share in ClientHello1. ENABLED advertises the groups and sends X25519. A SecP256r1MLKEM768 share (after an HRR) needs the P-256 key pair from `tls_handshake_p256_step`; without it the client fails with `LWIP_E031A`. The client's ML-KEM state (dk, which embeds ek) is heap-allocated and freed after ServerHello, after an HRR away from hybrid, or at cleanup. | `tls_send_client_hello`; `tls_handshake_keyshares_step` (waits for 192-bit RNG strength) | state: CH1 and CH2 shares; `hybrid_state` released |
| key_share parsing (client) | The server may select only the group the latest ClientHello carried. A different one gets illegal_parameter (`LWIP_E031B` when X25519 is picked against a hybrid share). | `tls_recv_server_hello` | state: X25519 selected when only the hybrid share was sent gives the alert |
| key_share parsing (server) | A duplicate entry for either hybrid group is illegal_parameter. Hybrid shares are used only when hybrid is on and the group is advertised. Preference order: X25519MLKEM768 share, then SecP256r1MLKEM768 share, then X25519. | `tls_server_recv_client_hello` (`hy_groups`, `hy_adv`, `hy_share`) | state `test_default_unchanged`, `test_direct_and_client_rejects`, direct 0x11EB in `test_hrr_to_p256_hybrid`; NETSRV against OpenSSL `s_client` |
| HRR to a hybrid group | A server in PREFERRED mode with certificates asks for 0x11EC when it was advertised without a share, otherwise for 0x11EB. The client accepts and sends the 1216- or 1249-byte share in ClientHello2. The server computes its P-256 public key only when 0x11EB is selected. | `tls_server_recv_client_hello` HRR builder; client HRR validation; altcp HRR P-256 prep | state `test_hrr_to_hybrid`, `test_hrr_to_p256_hybrid` (end to end, 64-byte secrets agree); NETTLS `pq`: OpenSSL server restricted to SecP256r1MLKEM768 |
| HRR from a hybrid group | A classical server asks for X25519. The client (PREFERRED) sends a 32-byte X25519 share in ClientHello2 and frees its ML-KEM state. | client HRR validation (`hrr_group_ok`) | state `test_hrr_from_hybrid`; NETTLS `pq`: OpenSSL server restricted to X25519 |
| HRR validity (RFC 8446 §4.1.4) | The group must be offered and must not be the one already sent. An HRR repeating 0x11EC, or naming an unoffered group, gets illegal_parameter. After an HRR to a hybrid group, a ClientHello2 without that share gets illegal_parameter. | client HRR validation; server `requested_share` | state: HRR 0x11EC repeat, HRR 0x0018, and CH2 without the requested share |
| Buffer sizing | ClientHello is sized by its own size query: 1363 B at most, with a SecP256r1MLKEM768 share. The server ServerHello buffer grows from 133 to 1254 B only when hybrid is on. Handshake reassembly (16 KiB) and the 8 KiB ring already cover both. | `altcp_tls_ce_server_hello` `hello_cap` (uses `TLS_HYBRID_SERVER_SHARE_MAX`) | state prints `BUFFERS:` (client peak 3763 B, ServerHello 1211 B, both ≤ 4096) |

## Test coverage

| Layer | What runs | Covers |
|---|---|---|
| Host | `tests/host/tls_hybrid/run.py`. **prim** uses the real `hybrid.c`, `mlkem.c`, `sha3.c`, `hkdf.c`, `hmac.c`, `hash.c` and a portable P-256 reference (`p256_ref.c`, checked against RFC 5903). **state** runs functions extracted from `handshake.c`. | All rows above |
| Host | `tests/host/mlkem/run.py`, `tests/host/mlkem768/run.py` | ML-KEM-512/768 against the NIST ACVP vectors |
| Calculator unit (CEbox) | `tests/unit/tls_hybrid` (`XHYBRID`), public API only | Both groups: sizes, roundtrips with layout and an independent ECDH check, rejections, implicit rejection, cycles and peak stack |
| ACVP fast (CEbox) | `tests/acvp-fast/test_mlkem` (`AVMLKEM`), `test_tls13_kdf` (`AVTLSKDF`) | ML-KEM encapDecap (decapsulation, both key checks); TLS-v1.3 KDF (RFC8446: DHE / PSK / PSK-DHE, SHA2-256/384, all 8 secrets) |
| ACVP live | ML-KEM and TLS-v1.3 KDF registered in `tests/acvp-live/capabilities.json` and handled by the shared client | Run locally through `run_acvp_live_tests.py` with the NIST ML-KEM vectors: 60/60 match NIST's expected results |
| Timing (`XTIMING`) | `MLKEM768-D`, `HYB-FIN`, `SHA3-256` | A valid ciphertext against three implicit-rejection ciphertexts, which FIPS 203 requires to be indistinguishable |
| Benchmark (`XPBENCH`) | ML-KEM-512/768 keygen, encaps and decaps; client keygen, server respond and client finish for both groups; 64-byte handshake secret | Cost per step |
| Network (CEbox + TAP) | NETTLS `pq` pass (client) and NETSRV hybrid server checks against OpenSSL `s_server` / `s_client` | Real interop for both groups and the HRR paths. Needs OpenSSL 3.5+ on the host; skipped otherwise (Ubuntu 24.04's 3.0 lacks the groups). |

## Not covered here

- SecP384r1MLKEM1024 (draft §4) is not implemented, and its codepoint is not
  offered. ML-KEM-1024 is not available, and P-384 is already too slow on the
  calculator for an interactive handshake.
- Server-side HRR in external-PSK mode is not sent, as for classical groups.
  The second binder over the replaced transcript is not implemented.
