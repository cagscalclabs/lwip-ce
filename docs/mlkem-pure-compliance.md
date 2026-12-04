# Standalone ML-KEM groups (MLKEM512, MLKEM768): draft compliance map

This document maps each normative requirement in **draft-ietf-tls-mlkem-11**
("ML-KEM Post-Quantum Key Agreement for TLS 1.3", published 2026-09-17, in the
RFC Editor queue) to the lwIP-CE code that implements it and the test that
checks it. It covers the standalone (non-hybrid) groups only. For the hybrid
groups X25519MLKEM768 and SecP256r1MLKEM768, see draft-ietf-tls-ecdhe-mlkem
and `src/tls/includes/hybrid.h`.

The requirement wording comes from the draft text. Codepoints, encodings,
lengths and alerts all come from the draft (Sections 3, 4.1, 4.2 and 6). None
of them were filled in from memory.

## Scope

| Item | Value | Where |
|---|---|---|
| Groups implemented | `mlkem512` (0x0200), `mlkem768` (0x0201) | `src/tls/includes/hybrid.h` (`TLS_NAMED_GROUP_MLKEM512/768`) |
| Not implemented | `mlkem1024` (0x0202). It is never offered and an unknown group is treated as unsupported | `prim.c` checks that `tls_kem_group_supported(0x0202)` is false |
| Default policy | **Off.** Both groups are off unless the end user enables them per group in the lwIP-CE settings app. Applications have no API to enable them | `lwip_app_config_t.mlkem_groups`, `altcp_tls_ce_apply_mlkem_policy()` |
| Preference | Hybrid groups first, then MLKEM768, then MLKEM512, then X25519 and P-256, for both client offers and server selection | `pq_group_order[]` and `hy_groups[]` in `handshake.c` |

Tests: `tests/host/tls_mlkem_pure/run.py` (with `prim.c` and `state.c`). CI picks
it up automatically through the `tests/host/*/run.py` glob. "prim" below means
`prim.c` and "state" means `state.c`. All lines cited are on branch
`feature/pure-pqc`.

## Normative requirements

The draft has four uppercase requirement statements, all in Section 4.2. The
Section 2 conventions paragraph defines the BCP 14 keywords and imposes
nothing. No uppercase SHOULD, SHOULD NOT, RECOMMENDED, MAY or OPTIONAL appears
in the body. "Recommended" occurs only as an IANA registry column name
(Section 6).

| # | Draft text (Section 4.2) | Implementation | Verified by |
|---|---|---|---|
| R1 | "For all parameter sets, the server **MUST** perform the encapsulation key check described in Section 7.2 of [FIPS203] on the client's encapsulation key, and abort with an illegal_parameter alert if it fails." | `tls_hybrid_server_respond()` (`src/tls/core/hybrid.c:252`) runs the parameter set's `check_ek` (`tls_mlkem512_check_ek` / `tls_mlkem768_check_ek`, the FIPS 203 7.2 type and modulus check) before encapsulating, and returns `0x2F`. A wrong-length key fails the 7.2 type check and also returns `0x2F` (`hybrid.c` length test just above). The server fails the handshake with that alert at `handshake.c:7283` (`alert = hy_alert; goto fail`). | prim `run_set`: coefficient 4095 and exactly q at the first, middle and last t-hat positions, plus the other parameter set's key, all give `illegal_parameter` (7/7 per set); wrong or missing lengths give 16/16 with outputs zeroed. state `test_pure_server_rejects`: ek±1, malformed ek, and an ek under the other codepoint each produce an `illegal_parameter` alert. |
| R2 | "...the client **MUST** check if the ciphertext length matches the selected parameter set, and abort with an illegal_parameter alert if it fails." | `tls_hybrid_client_finish()` (`hybrid.c:213`) compares `server_share_len` with the group's `ct_len` (768 or 1088) and returns `0x2F`. The client sends the alert and enters `TLS_STATE_ERROR` (`handshake.c:4726`). | prim: 0, 1, ct±1, the other set's ct, ct+32 and ct+65 are all `illegal_parameter`. state `test_client_rejects`: a ServerHello with ct±1 makes the client send `illegal_parameter` and abort. |
| R3 | "If ML-KEM decapsulation fails for any other reason, the connection **MUST** be aborted with an internal_error alert." | `tls_hybrid_client_finish()` (`hybrid.c:222`) returns `0x50` when `decaps` fails. Decaps fails only when the client's own dk fails the FIPS 203 7.3 hash check. A ciphertext that does not re-encrypt yields the implicit-rejection key as FIPS 203 requires, and the handshake then fails at Finished. The client sends `internal_error`, aborts, and wipes and frees its ML-KEM state (`handshake.c:4726`). | prim: a corrupted dk gives `0x50` with the secret zeroed, and a tampered ct gives no alert and a different secret. state `test_client_rejects`: a corrupted dk makes the client send `internal_error`, enter `TLS_STATE_ERROR`, and release its state. |
| R4 | "Implementations **MUST NOT** reuse randomness in the generation of ML-KEM ciphertexts; it follows that ML-KEM ciphertexts also **MUST NOT** be reused." | Each `encaps` (`hybrid.c:258` → `src/tls/core/mlkem.c` `encaps`) draws a fresh 32-byte `m` from the DRBG (`tls_random_bytes_ex` at the parameter set's strength: 128 bits for 512, 192 for 768) and wipes the workspace afterwards. The TLS layer never caches a ciphertext: every ServerHello encapsulates again. Client key pairs come from the same DRBG (`tls_kem_client_keygen`). | prim: 25 pairs of encapsulations to the same ek give different ciphertexts and secrets (25/25 per set). state `test_fresh_ciphertexts`: two ServerHellos answering the same ClientHello carry different ciphertexts, for both groups. |

## Other draft provisions (descriptive, not keyword requirements)

| Draft provision | Implementation | Verified by |
|---|---|---|
| 4.1 codepoints: `mlkem512(0x0200)`, `mlkem768(0x0201)` (IANA, Section 6: 512, 513) | `TLS_NAMED_GROUP_MLKEM512/768` in `hybrid.h`; descriptor table at `hybrid.c:57` | prim checks the constants and the hybrid/standalone classification |
| 4.2 encoding: the client's `key_exchange` is the KeyGen output `pk`, the server's is the Encaps output `ct`, each "directly encoded with fixed lengths as in [FIPS203]" | Standalone descriptors have `ecdh_len = 0`. `tls_hybrid_client_share` copies the bare ek out of the dk, and `tls_hybrid_server_respond` writes the bare ct. | prim: exact lengths 800/768 and 1184/1088, with sentinel tails proving nothing is written past the share or past the 32-byte secret. state `test_hrr_to`: the ClientHello2 share bytes equal the ek embedded in the client dk, and the ServerHello share is exactly ct_len. |
| 3 / FIPS 203 Table 3 sizes: ek 800/1184, ct 768/1088, ss 32 | `mlkem_sets[]` in `hybrid.c`; `TLS_MLKEM*_*_SHARE_LEN` | prim length table |
| 4.3: the shared secret "is inserted into the TLS 1.3 key schedule in place of the (EC)DHE shared secret" | `combine()` (`hybrid.c:116`) yields just the 32-byte ss for `ecdh_len = 0`. The handshake stores it in `ecdhe_shared` and feeds 32 bytes as the (EC)DHE input (`handshake.c:5922`: `hybrid_negotiated ? 64 : 32`, and the standalone groups set `mlkem_negotiated`, not `hybrid_negotiated`). | prim: `tls_mlkem_group_handshake_secret_derand()` (test build only, `TLS_HYBRID_TEST`) gives the RFC 8446 7.1 handshake_secret computed independently in Python for a fixed 32-byte ss, under SHA-256 and SHA-384, for both groups. state: the client and server 32-byte secrets agree after each HRR handshake, and the run prints "key schedule (EC)DHE input 32 B". |
| 5: the key schedule commits to the encapsulation key and ciphertext through the transcript | Both shares travel as ordinary KeyShareEntry values inside the transcript-hashed ClientHello and ServerHello. No special handling is needed. | All state tests use the real transcript code |
| 5: encapsulation randomness discloses raw RNG output to the peer; follow the FIPS 203 / RFC 9846 RNG guidance | All randomness goes through the project DRBG at the FIPS 203 3.3 strength for the parameter set. Key generation waits until the RNG reports that strength (`tls_kem_rng_strength`, `handshake.c:3254`). | R4 tests; `tests/host/tls_random/*` |

## Behaviour required by RFC 8446 for the new groups

| Behaviour | Implementation | Verified by |
|---|---|---|
| supported_groups lists only what is enabled; a default ClientHello is unchanged | `pq_group_order[]` (`handshake.c:3528`), filtered by `tls_kem_mode` | state `test_default_client_hello`: default lwIPCFG gives `0x001D 0x0017` with neither 0x0200 nor 0x0201; hybrid-only stays `0x11EC 0x11EB 0x001D 0x0017`; enabling both through a persisted lwIPCFG TLV, then `parse_serialized_config`, then `altcp_tls_ce_apply_mlkem_policy` gives `0x0201 0x0200 0x001D 0x0017` |
| HRR to a new group (4.1.4) | Server: `hy_groups[]` selection (`handshake.c:6734`) asks for a KEM group the client advertised without a share. Client: CH2 carries the requested share (`handshake.c:3592`). | state `test_hrr_to` for each group |
| HRR away from a new group | The client drops and wipes its ML-KEM state when the HRR picks a classical group | state `test_hrr_from` for each group |
| HRR between the two parameter sets | `tls_kem_state_prepare` (`handshake.c:467`) generates a new key pair when the parameter set changes | state `test_hrr_between` |
| A client may only accept the group whose share it sent, and an HRR only for a group it offered and has not already sent | `handshake.c:4703` (ServerHello) and the HRR check gated by `tls_kem_mode` | state `test_client_rejects` and `test_client_rejects_unoffered_hrr` |
| After an HRR, ClientHello2 must carry the requested share | Server retry check | state `test_pure_server_rejects` (CH2 without the share gives `illegal_parameter`) |
| Order alongside the hybrid groups | Hybrids first, then 768, then 512 | state `test_order_with_hybrid` |

## Interoperability (OpenSSL 3.5+)

`tests/net` runs both groups against OpenSSL on the emulated calculator. The
host skips these checks when its openssl lacks ML-KEM-512/768, and fails them
under `--require-pq`.

| Run | lwIPCFG | Peer | Covers |
|---|---|---|---|
| NETTLS `tls-mlkem` | settings 18 and 19 on, hybrid (17) off | `s_server -groups MLKEM768`, then `MLKEM512`, then `X25519` (PSK) | CH1 offers both groups with a classical share, so the server must HRR to 0x0201 or 0x0200. The session is keyed by the 32-byte ML-KEM secret alone, and X25519 still works beside them. |
| NETSRV ML-KEM checks | 17, 18 and 19 on | `s_client -groups MLKEM768`, then `MLKEM512` | The calc server selects the standalone group the client sent and answers with its ciphertext |

## Resource use (calculator sizes)

The host run prints the following and checks it against `RAM_BUDGET` (4096 B by
default):

* Largest handshake buffer: ClientHello2 with the MLKEM768 share, 1296 B. The
  server's ServerHello buffer cap is 1254 B, the same as for the hybrid groups,
  because the standalone ct (1088 B) is smaller than the largest hybrid share.
* Client peak handshake RAM: 1296 B ClientHello plus a 2400 B ML-KEM state,
  3696 B in total. That is within the 4096 B budget and below the hybrid path's
  3763 B.
* ML-KEM workspace: 2766 B, static and shared with the existing ML-KEM code. No
  new RAM.
* Heap: the KEM layer (`hybrid.c`, `mlkem.c`) calls no allocator; `nm` on the
  objects shows no allocator symbols. The handshake keeps the client's 2400 B
  ML-KEM state in the custom allocator for one handshake, exactly as for the
  hybrid groups, which accounts for 1 of the 5 allocator calls the run counts.
  The other 4 are pre-existing handshake allocations: the transcript copy and
  the server scratch.
* `.bss`: unchanged (0x1368). The two settings bits share the RAM byte of the
  vestigial `log_enabled` field.

## Files

* `src/tls/includes/hybrid.h`, `src/tls/core/hybrid.c`: standalone descriptors
  (`ecdh_len = 0`) and the per-parameter-set table, reusing the hybrid key-share
  code.
* `src/tls/core/handshake.c`, `src/tls/includes/handshake.h`: per-group policy
  (`mlkem512_mode`, `mlkem768_mode`), supported_groups, key_share, HRR, and the
  `mlkem_negotiated` flag.
* `src/include/lwip/app_config.h`, `src/core/app_config.c`: `mlkem_groups`,
  persisted as lwIPCFG settings 18 and 19, off by default.
* `src/apps/altcp_tls/altcp_tls_ce.c`: maps the user settings onto the
  handshake policy.
* `src/main.c`: the "Pure ML-KEM-768" and "Pure ML-KEM-512" settings toggles.
