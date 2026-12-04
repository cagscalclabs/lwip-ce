# X25519MLKEM768 compliance map

The spec is `docs/rfc/draft-ietf-tls-ecdhe-mlkem-05.txt` (IETF
draft-ietf-tls-ecdhe-mlkem-05, May 2026). It was fetched from the IETF archive
because the repository had no `docs/rfc/` directory. This page maps every
normative statement (MUST / SHOULD / REQUIRED) in that text, plus the fixed
values the implementation takes from it, to the code and the test that cover
it. The draft defines three groups, but only X25519MLKEM768 is implemented.
Requirements written "for all groups" are mapped for that group.

`docs/tls-specifications.xml` (the ledger) is not modified.

Code lives in:

- `src/tls/includes/hybrid.h` and `src/tls/core/hybrid.c`: key shares and checks.
- `src/tls/core/handshake.c`: the state machine, under `#ifdef TLS_HYBRID_KEX`.
- `src/tls/core/hkdf.c`: `tls_key_schedule_handshake_secret`.

Tests live in:

- `tests/host/tls_hybrid/run.py`, which builds two binaries:
  - **prim** covers the key shares and the key schedule, using the real
    `hybrid.c`, `mlkem.c`, `sha3.c`, `hkdf.c`, `hmac.c` and `hash.c`.
  - **state** covers the TLS state machine, using functions extracted from
    `handshake.c` and linked against the real hybrid and ML-KEM code.
- `tests/host/mlkem768/run.py`: ML-KEM-768 itself.

## Fixed values (Sections 4.1, 4.2, 4.3 and 6)

| Draft text | Value used | Code | Test |
|---|---|---|---|
| §6 IANA: X25519MLKEM768 = 4588 (0x11EC) | `TLS_NAMED_GROUP_X25519MLKEM768 0x11EC` | `hybrid.h` | prim `sizes` (asserts 4588); state: group bytes in CH, HRR and SH |
| §4.1 client share = ML-KEM-768 ek ‖ X25519 share, 1216 = 1184 + 32 | `TLS_X25519MLKEM768_CLIENT_SHARE_LEN`; `tls_x25519mlkem768_client_share` | `hybrid.c` | prim: layout check `cshare[0..1184] == ek`, `cshare[1184..] == X25519 pub`; state: CH2 key_len == 1216 |
| §4.1 note: the ML-KEM part comes first for this group | concatenation order in `client_share`, `server_respond` and `combine` | `hybrid.c` | prim: layout check on all three |
| §4.2 server share = ML-KEM ct ‖ X25519 share, 1120 = 1088 + 32 | `TLS_X25519MLKEM768_SERVER_SHARE_LEN`; `tls_x25519mlkem768_server_respond` | `hybrid.c`; ServerHello builder in `tls_server_recv_client_hello` | prim: `sshare[1088..] == server pub`; state: SH key_len == 1120, total SH length |
| §4.3 shared secret = ML-KEM ss ‖ X25519 ss, 64 bytes | `combine()`; `ctx->ecdhe_shared[64]`, `hybrid_negotiated` | `hybrid.c`; `tls_derive_handshake_keys` passes 64 bytes | prim: `csec[32..64] == X25519(c,s)`, client and server secrets equal; state: client and server `ecdhe_shared` agree (64 bytes) |
| RFC 8446 §7.1 with the 64-byte (EC)DHE input | `tls_key_schedule_handshake_secret(hash, psk, dhe, 64)` | `hkdf.c`; used by `tls_derive_handshake_keys` | prim: handshake_secret from fixed component secrets (test build only, `tls_x25519mlkem768_handshake_secret_derand`) equals a hashlib/hmac reference for SHA-256 and SHA-384; the classical 32-byte input is unchanged |

## Normative requirements

| § | Requirement | Code | Test |
|---|---|---|---|
| 2 | Boilerplate: MUST, SHOULD and so on are read per BCP 14. | n/a | n/a |
| 4.2 | "the server MUST perform the encapsulation key check described in Section 7.2 of [NIST-FIPS-203] on the client's encapsulation key, and abort with an illegal_parameter alert if it fails" | `tls_x25519mlkem768_server_respond`: `tls_mlkem768_check_ek` returns 0x2F, and `tls_server_recv_client_hello` sends that alert (`goto fail`) | prim: ek coefficient 4095 gives 0x2F; state `test_server_rejects`: malformed ek gives the illegal_parameter alert; mlkem768 host test: ACVP encapsulationKeyCheck 10/10 |
| 4.2 | "the client MUST check if the ciphertext length matches the selected group, and abort with an illegal_parameter alert if it fails" | `tls_x25519mlkem768_client_finish`: length != 1120 returns 0x2F; `tls_recv_server_hello` sends the alert | prim: server shares of 0, 1088, 1119, 1121 and 1152 bytes give 0x2F; state: SH shares of 1119 and 1121 give the alert |
| 4.2 | (server side, by symmetry) a client share of the wrong length is illegal_parameter | `server_respond`: length != 1216 returns 0x2F | prim: 0, 1184, 1215, 1217 and 1248 give 0x2F; state: CH shares of 1215 and 1217 give the alert |
| 4.2 | "If ML-KEM decapsulation fails for any other reason, the connection MUST be aborted with an internal_error alert." | `client_finish`: a `tls_mlkem768_decaps` failure (the dk hash check on our own key) returns 0x50, which `tls_recv_server_hello` sends | Code review: the path cannot be reached from the wire, because a tampered ciphertext gives the implicit-rejection key, not a failure. prim checks the tampered case: no alert, the ML-KEM half differs, and the handshake then fails at Finished. |
| 4.2 | "both client and server MUST process the ECDH part as described in Section 4.2.8.2 of [RFC8446], including all validity checks, and abort with an illegal_parameter alert if it fails" | X25519 keys are fixed 32-byte strings; the length is enforced by the share-length checks. A failed X25519 returns 0x2F on both sides (`client_finish`, `server_respond`). | prim: an X25519 public of u = 0 in the client share and in the server share gives 0x2F |
| 4.3 | "both client and server MUST calculate the ECDH part of the shared secret as described in Section 7.4.2 of [RFC8446], including the all-zero shared secret check for X25519, and abort the connection with an illegal_parameter alert if it fails" | `tls_x25519_secret` rejects an all-zero result (`x25519.s` `.checkNonzero`; host reference `x25519_ref.c`). The hybrid paths map that to 0x2F. | prim: low-order (u = 0) shares give 0x2F and the secret is zeroed |

## TLS 1.3 integration (RFC 8446, as applied to the new group)

| Topic | Behaviour | Code | Test |
|---|---|---|---|
| Default unchanged | `hybrid_mode` defaults to `TLS_HYBRID_OFF`. The ClientHello is then byte-identical to the previous build: same supported_groups (x25519, secp256r1) and an X25519 share. The key_share header is now generated, but produces the same bytes. | `tls_send_client_hello`; `tls_handshake_init_common` resets the policy | state `test_default_unchanged`; existing `tests/host/tls_signatures` suite passes unchanged |
| supported_groups | With hybrid enabled the list is 0x11EC, x25519, secp256r1. | `hybrid_first_groups` | state: `groups_are(hybrid_groups)` |
| key_share generation | PREFERRED sends the 1216-byte share in ClientHello1. ENABLED advertises the group and sends X25519. The client's ML-KEM state (dk, which embeds ek) is heap-allocated and freed after ServerHello, after an HRR away from hybrid, or at cleanup. | `tls_send_client_hello`; `tls_handshake_keyshares_step` (waits for 192-bit RNG strength) | state: CH1 and CH2 shares; `hybrid_state` released |
| key_share parsing (client) | The server may select only the group the latest ClientHello carried. A different one gets illegal_parameter. | `tls_recv_server_hello` | state: X25519 selected when only the hybrid share was sent gives the alert |
| key_share parsing (server) | A duplicate hybrid entry is illegal_parameter. The hybrid share is preferred when the server has hybrid enabled; otherwise it is ignored. | `tls_server_recv_client_hello` | state `test_default_unchanged`; `test_direct_and_client_rejects` (direct hybrid) |
| HRR to the hybrid group | Server (PREFERRED, certificate mode) asks for 0x11EC when it was advertised without a share. Client (ENABLED) accepts and sends the 1216-byte share in ClientHello2. | `tls_server_recv_client_hello` HRR builder; client HRR validation | state `test_hrr_to_hybrid` (end to end, 64-byte secrets agree) |
| HRR from the hybrid group | A classical server asks for X25519. The client (PREFERRED) sends a 32-byte X25519 share in ClientHello2 and frees its ML-KEM state. | client HRR validation (`hrr_group_ok`) | state `test_hrr_from_hybrid` |
| HRR validity (RFC 8446 §4.1.4) | The group must be offered and must not be the one already sent. An HRR repeating 0x11EC, or naming an unoffered group, gets illegal_parameter. After HRR(0x11EC), a ClientHello2 without that share gets illegal_parameter. | client HRR validation; server `requested_share` | state: HRR 0x11EC repeat, HRR 0x0018, and CH2 without the requested share |
| Buffer sizing | ClientHello is sized by its own size query (1328 B with hybrid). The server ServerHello buffer grows from 133 to 1221 B only when hybrid is configured. Handshake reassembly (16 KiB) and the 8 KiB ring already cover both. | `altcp_tls_ce_server_hello` `hello_cap` | state prints `BUFFERS:` (client peak 3728 B, server 1221 B, both ≤ 4096) |
| API | `altcp_tls_configure_hybrid_kex(conf, ALTCP_TLS_HYBRID_*)` | `altcp_tls_ce.c` | Exercised by the host tests through `ctx->hybrid_mode` |

## Not covered here

- SecP256r1MLKEM768 and SecP384r1MLKEM1024 (draft §4) are not implemented, and
  their codepoints are not offered.
- Server-side HRR in external-PSK mode is not sent, as for classical groups.
  The second binder over the replaced transcript is not implemented.
