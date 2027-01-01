
# lwIP-CE

**lwIP** is a small networking stack built for low-resource embedded systems, maintained by [nonGNU](https://github.com/lwip-tcpip/lwip). **lwIP-CE** is a fork of it targeting the Texas Instruments TI-84+ CE graphing calculator, shipped as a dynamic library (libload) with a TLS 1.3 client stack, a USB CDC-ECM/NCM Ethernet driver, Wi-Fi through an ESP32-S3 or ESP32-P4 bridge (firmware in [`wifi_bridge/`](./wifi_bridge)), and an app-facing socket API. The original upstream readme is [here](./README-ORIG.md).

**Truststore Latest (required for TLS connections):** **https://github.com/cagscalclabs/lwip-ce/releases/tag/truststore-latest**

**Full documentation, API reference, and getting-started guide:** **https://cagscalclabs.github.io/lwip-ce/index.html**

**Whitepaper** (architecture, threat model, validation methodology): **https://github.com/cagscalclabs/lwip-ce/releases/tag/whitepaper-latest**
*It's long so prepare yourself. But I wanted a descriptive, forward facing document for technical auditing.*

USB internet sharing for macOS, Linux and Windows is covered in the [ACM bridge setup guide](tools/bridge/README.md).

## Quick orientation

- Programs link against lwIP-CE as a libload dynamic library, not by compiling `src/` in. See [Getting Started](https://cagscalclabs.github.io/lwip-ce/getting-started.html) for installation and [API Guide: Basics](https://cagscalclabs.github.io/lwip-ce/developing.html) for the required init sequence (`lwip_start()` → `lwip_network_up()` → socket API).
- The app-facing API is `lwip_socket_*` (create/connect/read/write/close) — a small, fixed verb set over TCP/UDP/TLS. Lower-level lwIP primitives (raw `tcp_*`/`udp_*` PCB callbacks) are still available for advanced use; see `lwip.h` and the doc site for both layers.
- TLS, the custom allocator, the USB Ethernet driver, and the truststore/CI validation pipeline are all covered in depth in the whitepaper and the doc site — this README intentionally stays short.

## TLS 1.3 overview

- **Cipher suites:** TLS_AES_128_GCM_SHA256 (`0x1301`), TLS_AES_256_GCM_SHA384 (`0x1302`), TLS_AES_128_CCM_SHA256 (`0x1304`). PSK/resumption offers only the SHA-256 suites (binder hash binding).
- **Key exchange:** X25519 (preferred) and secp256r1/P-256 via HelloRetryRequest. The P-384 ECDHE primitives exist, but the secp384r1 group (`0x0018`) is not offered.
- **Signatures:** RSA-PKCS#1 v1.5 and RSA-PSS-SHA256, ECDSA P-256/SHA-256, and ECDSA P-384/SHA-384 (`ecdsa_secp384r1_sha384`, `0x0503`, offered last / least preferred). With **Enable Pure ML-KEM/DSA** on, ML-DSA-44 (`mldsa44`, `0x0904`, draft-ietf-tls-mldsa) is offered first and accepted in CertificateVerify.
- **Hashes:** SHA-256, SHA-384, and SHA-512 are implemented and available through the hash, HMAC, HKDF, PBKDF2, and MGF1 APIs. TLS 1.3 negotiates SHA-256 or SHA-384 per cipher suite; no RFC 8446 suite uses SHA-512.
- **Truststore roots:** RSA, EC P-256, and EC P-384 anchors are accepted (P-384 added as `alg_id` 3); chain links verify RSA/SHA-256, ECDSA P-256/SHA-256, and ECDSA P-384/SHA-384. With **Enable Pure ML-KEM/DSA** on, ML-DSA-44 (RFC 9881, `alg_id` 4) is accepted everywhere in the chain: leaf and intermediate keys, link signatures, truststore anchors, and OCSP responses. With it off, an ML-DSA-44 certificate key is rejected with `unsupported_certificate`.
- **Keys API:** `tls_key_import` accepts RSA, P-256, and P-384 keys; `tls_key_sign`/`tls_key_verify` support ECDSA P-256/P-384 (RFC 6979, raw `r||s` or DER) and pure ML-DSA-44 (`TLS_ALG_MLDSA44`, 2420-byte signature, empty context; ML-DSA keys are not PEM-importable). RSA private signing is not implemented.

## Related media

- First Beta Test: https://www.youtube.com/watch?v=fD2n7CzFeZU
- TCP and TLS Chat test: https://youtu.be/rX79owIVM-o
- Curated DAST test suite: https://www.youtube.com/shorts/APBYBo0O6sg
- IRC demo: https://www.youtube.com/watch?v=40q8J8R70nE

## Contributors

Special thanks to:

- commandblockguy (initial lwIP porting)
- beckadamtheinventor (SHA-256 assembly rewrite)
- jacobly (RSA-2048)
- _PT (X25519 ECDHE)
- calc84maniac (AES optimization, assembly rewrite)
- alessiodam ([ARMAccel-CE](https://github.com/alessiodam/ARMAccel-CE), WiFi drivers, custom PCB and firmware)
- TIny_Hacker (fasmg to GAS conversion help)
- Zeroko (entropy analysis)
- acagliano (CDC Ethernet driver, memory subsystem, TLS implementation, RFC compliance)

And thanks to Adriweb for making weird sporadic CEmu feature additions to help me debug this insanity without wanting to fling myself (or my computer or calculator) out my window (though I can't confirm that didn't almost happen anyway).