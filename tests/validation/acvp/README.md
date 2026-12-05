# ACVP validation harness

This harness processes ACVP 1.0 vector-set JSON on the host and forwards only
primitive operations over private CEbox networks to the programs under
`tests/acvp/test_<algorithm>`, which call the cryptographic APIs exported by
the shipping `lwip.lib`.

The host owns JSON parsing, capability policy, ACVTS session state and (when
live service support is added) mutual-TLS credentials. No ACVTS credential or
general-purpose JSON parser is placed on the calculator.

Implemented ACVP adapters:

- `SHA2-256`, `SHA2-384`, and `SHA2-512` revision 1.0 AFT and standard MCT groups
- `SHA3-256` and `SHA3-512` revision 2.0 AFT and MCT groups, both the
  `standard` and `alternate` MCT versions, from seeds of any byte length (the
  fast self-test corpus carries AFT only; one MCT seed costs ~36 minutes)
- `SHAKE-128` and `SHAKE-256` revisions FIPS202 and 1.0, AFT and VOT groups
  (byte-oriented, per-test `outLen`, outputs up to 8180 bytes per request).
  FIPS202 is the revision libacvp registers and has no MCT; revision 1.0 MCT
  is not implemented
- `HMAC-SHA2-256`, `HMAC-SHA2-384`, and `HMAC-SHA2-512` revision 1.0 and 2.0 AFT groups
- `HMAC-SHA3-256` and `HMAC-SHA3-512` revision 1.0 and 2.0 AFT groups, through
  the generic HMAC and hash front ends (block size = SHA-3 rate)
- `ACVP-AES-CBC` AFT and MCT, plus `ACVP-AES-GCM` and `ACVP-AES-CCM` AFT
- PBKDF2-HMAC-SHA-256 and SP 800-56C rev. 1 KDA/HKDF-SHA-256
- RSA PSS and PKCS#1 v1.5 signature verification with SHA2-256 and e=65537
- P-256 ECDSA verification, deterministic ECDSA generation, and CDH component
- X25519 shared-secret computation (`XECDH` SSC)
- `ML-DSA` revision FIPS204 for ML-DSA-44: `keyGen` from a 32-byte seed,
  `sigVer` through the external, pure interface with contexts up to 255 bytes,
  and deterministic `sigGen` (external, pure, rnd = 0^32) through the public
  `tls_mldsa44_sign_deterministic()`. Hedged signing (`tls_mldsa44_sign()`,
  rnd from the RNG) has no known answer, so non-deterministic sigGen is not
  registered. Expected answers come from the pure-Python FIPS 204 reference in
  `mldsa_ref.py`, which needs no `cryptography` support for ML-DSA

The exact length and mode bounds are in `capabilities.json`. All private-key
generation for ACVP asymmetric AFTs occurs inside the calculator service using
the shipping RNG; private material is zeroized after use. Hash_DRBG is not
advertised: the production RNG intentionally has no API for injecting ACVP's
deterministic entropy, nonce, and reseed strings.

The `TLS-v1.3` / `KDF` capability is temporarily omitted from the offline and
live registrations and the fast calculator test matrix. Its implementation
and standalone validation remain available; PBKDF2 and KDA/HKDF stay registered.

`fixtures/prompt.json` remains a small parser smoke test. The workflow uses
`generate_vectors.py` to build a 388-vector self-test corpus (16 vectors per
primitive by default; pass `--samples N` to change). Formal NIST validation
runs separately via the live ACVP workflow in `tests/acvp-live/`. It covers MCT,
both cipher directions, valid and invalid authentication/signature cases,
boundary lengths, and all generated-key operations. The CI orchestrator runs
each registered primitive/mode unit concurrently. Each gets its own filtered vector
document, RPC handler, CEbox instance, and isolated `cemu0`. The runner maps
each RPC connection to the algorithm selected for that worker, while the
calculator binary independently rejects operations from other primitives.
The active worker count is capped at `os.cpu_count()`; additional primitives
remain queued until a CEbox worker releases a CPU slot.
`run.py` remains the single-unit transport and validation handler. `summary.py`
merges the per-unit responses and writes per-primitive counts and results for
the consolidated test table and validation artifact. The `acvp-validation`
workflow artifact contains one self-contained,
JSON-encoded `acvp-validation.vectors` evidence bundle with the known-answer
vectors, expected results, calculator results, and validation results.
Generated-key cases record semantic expectations and the independent
server-side test material because their valid calculator outputs are not fixed
in advance.
`capabilities.json` is the exact byte-aligned capability subset implemented by
the current host and calculator pair; it is a template for the algorithms
portion of a live ACVTS registration. Its generated-key entries use the
`"same"` DRBG prerequisite as a placeholder. A live client must replace that
with an applicable validated-DRBG prerequisite, or omit those entries, and
must refuse registration while the placeholder remains.

The binary transport is deliberately not ACVP itself. Each request and response
has a 12-byte network-order header:

```
magic[4] | operation/status[1] | reserved[1] | request_id[2] | payload_len[4]
```

Request magic is `ACV1`; response magic is `ACR1`. Payloads are capped at 8192
bytes and are processed synchronously, which bounds calculator memory and makes
request/response ordering explicit.

Live ACVTS Demo login, vector retrieval and response upload remain host-side
work to add when Demo credentials are available. The deterministic workflow
does not claim a formal NIST validation.
