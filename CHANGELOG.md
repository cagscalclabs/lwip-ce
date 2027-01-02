## v1.0-rc2

- Completely removes the old SPKI pinning trust store, now implements a curated trust store derived from Certificate material in /etc/certs: Subject, SKI, expiry, key algorithm, and public key.
- Due to, at present, limited coverage for existing certificate chain signature algorithms (only RSA-2048), unsupported algorithm during verification throw ALERT("unsupported algorithm - pass") and proceed anyway. This is temporary behavior and will become fail closed once P-256 and/or larger RSA is added.
- Due to, at present, limited coverage for signature algorithms (only RSA-2048), our trust store includes only 46 roots out of ~150. At present, if a chain ends in a root we do not have, ALERT("root not in store") is thrown and the handshake proceeds. Again, this is temporary until P-256 and/or larger RSA is added.
- A transcript hashing bug in PSK session resumption was fixed.
Users can now disable TLS completely through the app config wizard, for any uncomfortable with connecting to secure stuff with their calculator.

## v1.0-rc3

- Stack initialization is now a bit different. Instead of `lwip_init_runtime` and then `lwip_start`, it's now just `lwip_start`. This dynamically-links into the APP, inits its runtime, syncs the imports table, then starts the non-network components of the stack (mainly timers and memory subsystem). Initializing the network requires a call to `lwip_network_up`. This allows people to use the stack for a memory system or for its async-API without using the network.
- A new "network-applications" release tag is created. I'll place services into this release that work with lwip. So far, an IRC client is there. (yes, Codex had a heavy hand in that--I just wanted something to test with quickly, and it turned out to work nicely).

## v1.0-rc4

- TLS now resolves a bug where the connection state would break when the server would send CertificateRequest. I forgot this step existed, so obviously on skip the transcript hash would become invalid.
- Adds an error traceback system.

## v1.0-stable

- Post TLS handshake bug with close notify and KeyUpdate silently dropped is now resolved.
- An additional size-guard for signature_len == key_len on rsa_pss is now included.
- Uninitialized function jumps in lwip.8xv now initialize to a defined no-op in the lib that sets an error state, instead of remaining jp $0, and possibly faulting.
- DAST testing now expands to exercise: (1) proper TLS ECDHE connect, (2) TLS PSK connect, (3) TLS invalid transcript (missing Record), (4) TLS CertificateVerify bad signature.

## v1.1-stable

- Implement Certificate expiry checks, hostname checks, SNI checks.
- Implement RTC auto-set to first build time/date.
- calc84maniac's AES eZ80 rewrite/optimization (PR #49)
- Adding parsers for XML, JSON, and urlencode/decode.
- **TLS certificate chain verification:** Replaced SPKI pinning with full adjacent-link chain signature verification. Each link is verified against the next certificate's public key using RSA-2048/SHA-256 (PKCS#1 v1.5). An unsupported signature algorithm emits an ALERT and accepts; a failed RSA verification aborts with ERROR. The topmost certificate's issuer is looked up in the truststore by subject name and, if RSA, verified for real — a bad signature aborts. Non-RSA or absent root emits ALERT and accepts (interim behavior until P-256 lands).
- **PSK/ticket session cache rewrite:** In-memory cache with up to 8 tickets, RTC-based expiry, and a single load/save at `tls_init`/`tls_cleanup` using the `lwIPPSKC` appvar. Replaces the previous per-ticket `lwIPPSKI` scheme.
- **AES-GCM chunked CTR fix:** Fixed an off-by-one (`idx <= blocks` vs `idx < blocks`) and a `size_t` underflow in the chunked CTR keystream path that caused AEAD decryption to desync on multi-block records. Validated against PyCryptodome test vectors.
- **TCP SYN retransmit hardening:** `TCP_SYNMAXRTX` raised from 2 to 6 to prevent premature connection abort on intermittently lossy links.
- **USB-Ethernet unplug fix:** Fixed a use-after-free crash when the USB adapter was unplugged while a bulk RX transfer was in flight. The disconnect path now sets a dead flag, counts in-flight transfers, and defers the device free until all callbacks have returned.
- **DHCP on link-up fix:** Bulk RX was being armed before the network link was confirmed up, causing the transfer to error and disable itself. RX arming is now gated on `netif_is_link_up()` and triggered from the link callback, fixing a bug where DHCP would stall in SELECTING indefinitely.
- **Connection inactivity watchdog:** The connect/handshake timeout is now an inactivity watchdog that resets on received frames and fires only on a completely dead line. Configurable via `lwip_conn_set_connect_timeout`. Covers WAITING, RESOLVING, and CONNECTING states.
- **Unified debug/logging API:** Single `lwip_set_event_cb()` shared callback replaces per-module debug structs and the old `tls_debug.h`. Debug events carry module, state, error code, line, and depth fields.
- **ClientHello deferred-send:** `altcp_write` `ERR_MEM` on ClientHello is now non-fatal; the record is cached and retried via `lower_recv_process` without regenerating (which would corrupt the transcript hash).
- **CI/CD:** Fan-out test pipeline with parallel unit tests, CAVP vectors, timing analysis, SAST (Semgrep + CodeQL), and DAST. Dylib-level unit tests run on real CEmu with hash-gated screen verification.

## v1.2-stable

- **Socket server API:** `lwip_conn_listen`, `lwip_conn_accept`, and associated types added to the high-level socket API, enabling TCP server applications. Includes an httpd example with file-serving and a JSON stats endpoint.
- **Parser improvements:** XML, JSON, and URL parsers promoted to the v1.2 release with additional fixes and API refinements from post-v1.1 development.

## v1.3-stable

- **XML parser rewrite:** Ring-buffered streaming pull parser with lax/HTML mode. New API: `xml_init`, `xml_take`, `xml_next`, `xml_finish`, `xml_get_attr`, `xml_decode_entity`. Supports chunked input (feeds bytes in, pops complete events out), void element auto-close (`<br>` → START + synthesized END), boolean attributes, unquoted attribute values, case folding, `&nbsp;` and other HTML entities, and `<!DOCTYPE>` skip. Replaces the old slice-based batch parser.
- **JSON parser refinements:** Simplified public API; improved handling of nested structures and edge cases in streaming context.
- **URL encoder/decoder refinements:** API cleanup.
- A PCAP interface

## v2.0-stable

- Significant API changes to cryptography: keys, x509.
- TLS bug in `HelloRetryRequest` handling resolved.
- Implement IP-based SAN verification; Omit SNI for IP literals.
- DAST certificates now include the runner control-source IPv4 address.
- Stabilize RTC locale behavior.

## v2.1-stable

- Fix bug in AES-GCM where 0-length AAD was not handled correctly (CAVP-identified).
- Fix bug where `tls_crypto_guard_disable()` was not freeing the intended stack frames.
- Make `HelloRetryRequest` RFC-compliant.
- Implement USB callback chaining.

## v2.1.1-stable

- TLS handshakes build static portions via memcpy and dynamic portions dynamically
- tls_algorithms.h include file added for easy oid inclusion, and easy reference within project

## v2.1.2-stable

**TLS 1.3 RFC-compliance and security hardening pass by Codex/Daybreak Blue, reviewed against RFC 8446, RFC 5280, RFC 7748, RFC 9525. Incorporates the following changes:**
- **Strict record and handshake framing:** Validate TLS record versions, non-zero and bounded record lengths, nested handshake lengths, empty handshake messages, record-spanning messages, and unexpected inner content types. Large Certificate messages remain streamed so the stricter parser does not require a contiguous certificate-chain allocation.
- **Correct receive failure semantics:** Once encrypted-record input has been consumed, allocation or processing failure is fatal rather than retryable, preventing partially consumed ciphertext from being reparsed as a new record.
- **ClientHello construction and retry safety:** ClientHello is sized before allocation, supports variable-length SNI, ALPN, PSK, and HelloRetryRequest cookies, remains cached across retryable `altcp_write` failures, and advances protocol state only after the serialized flight is accepted for transmission.
- **HelloRetryRequest corrections:** Validate HRR framing, cipher suite, compression, supported version, allowed and duplicate extensions, cookie encoding, and the prohibition on a second HRR. ClientHello2 uses the correct record version, carries the HRR cookie, preserves the permitted X25519 share, performs the RFC 8446 `message_hash` transcript replacement, and computes PSK binders over `message_hash(ClientHello1) || HRR || Truncate(ClientHello2)`.
- **PSK binder and ticket-age corrections:** Derive binder keys using `Transcript-Hash("")`, truncate ClientHello before the complete binders vector, distinguish external and resumption binder labels, and calculate the obfuscated ticket age from elapsed time. Zero-lifetime tickets are discarded, ticket fields are bounded, and persisted PSK-cache entries are validated before use.
- **ServerHello and key-exchange validation:** Enforce required and unique ServerHello extensions, reject unoffered PSK identities and unsupported selections, and reject the all-zero X25519 shared secret required by RFC 7748.
- **ALPN support:** Add application-configurable ALPN offers, strict server-selection validation, negotiated-protocol tracking, a public `tls-alpn.h` header containing common registered identifiers, and ownership-safe copying/freeing of configured protocol lists.
- **EncryptedExtensions handling:** Validate extension framing and duplicates, accept valid informational `supported_groups` contents including unknown/private-use groups, validate an ALPN selection against the offered list, and reject unsolicited or malformed selections with the appropriate alert.
- **CertificateRequest handling:** Parse and transcript-hash TLS 1.3 CertificateRequest messages, require an empty main-handshake request context and `signature_algorithms`, validate supported extension structures and duplicates, reject CertificateRequest during PSK authentication, and send the required empty client Certificate flight when no client certificate is configured.
- **X.509 path validation:** Bind every child certificate's encoded issuer name to the next certificate's subject name; validate CA `basicConstraints`, `pathLenConstraint`, `keyCertSign`, leaf `digitalSignature`, and server-auth EKU; reject duplicate security-relevant extensions and unknown critical extensions; and enforce critical `directoryName` and `dNSName` name constraints across all applicable subordinate subject and SAN names while rejecting unsupported constraint forms.
- **Service-identity verification:** Require a non-empty hostname and verify identities exclusively through `subjectAltName`, including strict DNS wildcard and binary IPv4/IPv6 matching. Common Name fallback is removed per RFC 9525, and IP literals continue to omit SNI.
- **Certificate signature policy:** Invalid signatures for algorithms the platform supports fail closed. As a temporary compatibility/testing exception, structurally valid but unsupported signature algorithms and structurally compatible signatures issued by RSA keys larger than 2048 bits emit a warning and proceed; malformed signatures and signature/key width mismatches remain fatal.
- **Truststore validation:** Reset per-session trust state before loading, propagate malformed/version/hash/signature failures from `tls_init`, expose verified-store metadata, reject roots outside their validity window, and warn when the signed truststore is older than 180 days. A missing truststore/root remains a temporary warn-and-proceed compatibility exception.
- **Alert and shutdown behavior:** Send alerts under the correct plaintext, handshake, or application epoch; use the corresponding sequence number; require two-byte incoming alerts; ignore `user_canceled` as recommended; surface `close_notify` as orderly EOF after queued plaintext drains; and reject all other unexpected alerts/content.
- **Compatibility CCS validation:** Ignore only the exact TLS 1.3 middlebox-compatibility ChangeCipherSpec payload in the permitted handshake window instead of accepting arbitrary plaintext CCS records.
- **Traffic-key and sequence-number correctness:** Increment transmit sequence numbers only after successful writes, keep handshake and application counters independent, reset counters when traffic keys change, process KeyUpdate under the old key before ratcheting, respond when requested, cap peer-driven updates, and initiate a write-key update before the AES-GCM record-use limit.
- **Component-scoped initialization failures:** `lwip_start()` keeps the base stack, parsers, and deterministic cryptographic primitives available when TLS initialization fails. Entropy readiness gates randomness-consuming operations and TLS handshakes at request time, while an invalid existing truststore gates TLS initialization/connections without breaking unrelated APIs. Client randoms and ephemeral X25519 private keys use the checked random-request path.
- **256-bit Hash_DRBG instantiation:** Condition 952 health-tested raw-bit observations into each full SHA-256 contribution; instantiate with separate 256-bit entropy-input and nonce collections; and replenish later 256-bit reseeds with one collection. Compile-time checks prevent the configured entropy policy or nonce width from silently falling below the claimed strength. The claim excludes physical or privileged state-compromise resistance because the calculator provides no isolated state, secure storage, rollback protection, or guaranteed secure erasure.
- **Safer generic client API:** `altcp_tls_create_config_client()` now returns `NULL` because that lwIP-compatible entry point has no hostname parameter and therefore cannot perform RFC 9525 service-identity verification; callers must use the hostname-aware CE client factory.

## v3.0.0-rc1

- secp256r1 ECDHE and ECDSA now implemented, with signing over this curve now supported by the key API.
- CSPRNG now uses a slightly modified version of the old tap-selection system. It uses min(ones, sample-ones) and choses the source closest to half as a candidate, then runs APT/RCT, and lag-1 through lag-4 tests before accepting a candidate as an entropy tap. Collecting entropy uses a Hash_DRBG seeded to a 192-bit security strength, H of ~0.26, 952 samples, SHA-256. Each entropy collection runs APT/RCT, and the lag-N checks before accepting the collection. If a collection fails those checks, tap selection falls back to cached candidates, or re-runs tap selection.
- RSA optimized and now supports up to 4096-bits.
- Alessio's WiFi bridge protocols now added; lwIP-CE can offload cryptographic acceleration to a USB-connected device that supports them. It's flag based so it shouldn't break existing crypto. [PR #59]
- Alessio rewrote the config menu UI from my garbage earlier design.
- Alessio ran a sideloaded networking bootstrap, assisted by Claude, to look for networking stack performance issues and map them to the code for possible fixes [PR #63].
- I implemented 3 Claude "agents": A cryptographer, ez80-optimizer, and an auditor. The first two were involved in the production of: (1) An RSA-4096 implementation that almost matched the speed of the pre-existing RSA-2048, and (2) The earlier mentioned secp256r1 implementation that is probably the fastest "slow" algorithm in the implementation.
- There is a full RFC compliance accountability document now located here (https://cagscalclabs.github.io/lwip-ce/tls-specifications.html) that documents major RFC, special publication, FIPS and other rules and grades us against them.
- Certificate chain verification now runs asynchronously to avoid long-time crypto TCP socket timeouts. TLDR, we validate the leaf certificate synchronously, then enqueue a timer that continues to walk the Certificate chain per iteration while also continuing to dispatch network activity and handshake records. Certificate link failures still fail closed, and client will not Finish until full chain is verified.
- Client key-share generation now runs as a pre-connect pseudo-handshake: preferred P-256 is generated first, X25519 follows on a separate dispatcher turn, and TCP starts only after the two-share readiness mask is complete.
- Users can enable PCAP in the config UI explicitly; users can enable textual logging explicitly in the config UI. PCAPs have a hard size limit, configurable by the user. Log files cap at 16 KB and can rotate up to a user configured log count.

## v3.0.0-rc2

- Remaining RFC deviations are either justified or resolved.
- TLS alerts now echo to log rather than being silently lost.

## v3.0.0-rc3

- An AI-assisted workflow was used to generate an RFC compliance ledger based on all cryptographic publications and to perform initial triage on the implementation. This was followed by a manual code review that yielded the following fixes/tightening:
  - Switch from RFC 6066 `max_fragment_length` to RFC 8449 `record_size_limit`.
  - Add *NIST SP 800-90A Rev. 1, 9.1 / 9.3.1: prediction_resistance_flag* via new function `tls_random_bytes_pr()`.
  - reduce peer public key mod p before ladder (RFC 7748 §5) (P-256)
  - Previously *verify before encrypt* was a suggested policy; `tls_aes_decrypt()` is now locked until tag verification on authenticating cipher modes. This enforces RFC compliance rather than suggesting it.
- Additional fixes identified by above review:
  - Advertise X25519 and secp256r1 while sending only the X25519 share in ClientHello1. TCP is gated only on X25519; P-256 is generated speculatively when bridge offload is available, or on demand when a conforming HelloRetryRequest selects it. ClientHello2 then carries exactly the requested P-256 share.
  - Fix CAVP identitied AES-GCM failures for IV lengths > 128 bits.
  - Run key-bearing AES public operations under `tls_crypto_guard`, preserving the caller's interrupt state and scrubbing completed implementation frames.
  - Clear all process-local truststore decisions and cached lookup state during TLS teardown; truststore failure remains scoped to TLS sessions while general cryptography stays available.
  - Upgrade the signed truststore to schema v3, replacing truncated-CN anchor identity with SHA-256 over the complete DER subject Name. AKI/SKI selection and the AKI-absent fallback now both require the topmost issuer Name to match the trust anchor before its key can terminate the path.
- Fix issue where missing truststore would de-init the RNG.
- Streamlined the event logging system: corrected some classifications, removed noisy events.
- Fix a double free when the application could not take decrypted data yet: the TLS and WebSocket layers had already freed the received TCP pbuf but reported it refused, so TCP freed it again.
- Socket API no longer stalls on data larger than its receive ring (for example a 16 KiB TLS record from a server that ignores `record_size_limit`); the rest waits and is copied in as the application reads.
- Closing a TLS listener no longer trips the `tcp_poll` LISTEN assertion.
- Implement the TLS 1.3 server role for external PSKs (`altcp_tls_create_config_psk_server`): psk_dhe_ke with X25519, AES-128-GCM or AES-128-CCM, binder verification and ALPN selection.

## v3.0.0

- (Fix) P-256 RFC 6979 retry deriving from clobbered state.
- (Optimization/Speed) Handshake only offers an X25519 key_share upfront, generates P-256 is `HelloRetryRequest` asks for it.
- (Optimization/Heap Use) Record decryption now done in place (verify-then-decrypt policy still enforced).
- (Optimization/Speed) Some memory subsystem optimizations.
- (Optimization/BSS Use) Traceback ring no longer duplicated in .bss.
- (Optimization/Speed) Cryptoguard defers stack scrub until the outermost guarded call preventing multiple unnecessary multi-kilobyte zeroing operations.
- `src/tls/INFO.md` and `src/tls/TODO.md` rewritten: they still described the pre-ECDHE PSK-only state.
- (Optimization/Speed) P-256 hot loops relocated to `cursorImage`.
- (Debugging) Handshake emits `INFO` events at every handshake phase. If logging enabled, this can reveal timings as well due to timestamps.
- (Feature) mTLS implemented, Certificate Server mode implemented for TLS.
- (Feature) TTY registration function, used currently only for password input.
- (Feature/Crypto) SHA-384 and SHA-512 added to the hash API and shared with HMAC, HKDF, PBKDF2, and MGF1. SHA-384 is the transcript/PRF hash for `TLS_AES_256_GCM_SHA384` (0x1302); SHA-512 is API-only because RFC 8446 defines no SHA-512 cipher suite.
- (Feature/TLS) `TLS_AES_256_GCM_SHA384` (0x1302) offered and negotiated end to end (transcript, key schedule, Finished, AES-256-GCM records). Non-PSK ClientHello offers 0x1301, 0x1302, 0x1304; PSK remains SHA-256 only.
- (Feature/Crypto) P-384 (secp384r1) ECDHE and ECDSA (RFC 6979) primitives. P-384 ECDSA is wired into CertificateVerify (`ecdsa_secp384r1_sha384`, 0x0503), certificate chain links, and truststore anchors. P-384 is advertised last in the signature lists, and its ECDHE group (0x0018) is not offered; local identity (mTLS) signing remains P-256.
- (Feature/Truststore) The truststore generator and runtime accept EC P-384 roots (`alg_id` 3, 97-byte uncompressed point, OID 1.2.840.10045.4.3.3) alongside RSA and P-256.
- (Fix/Keys API) `tls_key_verify` now accepts the raw `r||s` ECDSA signatures produced by `tls_key_sign` (as well as DER), so sign/verify round-trips for P-256 and P-384. Added P-256/P-384 PKCS#8 import, sign, verify, and tamper-rejection tests.
- (CI) The prepared CEmu image now waits for the installer's completion screen instead of fixed delays, preventing half-installed images from breaking dylib unit tests.

## v3.1.0

- Implement SHA-512 and SHA-384.
- Expose `aes-256-gcm-sha384` as a viable ciphersuite.
- Implement `secp384r1` sign, verify, keygen, and ecdhe. This curve is only exposed as a Certificate/CertificateVerify algorithm and it's last in list. It is also exposed in the keys API as a sign/verify algorithm. It is NOT exposed as an ECDHE key share or an mTLS signing algorithm.

## v3.2.0

- (Feature/TLS) OCSP certificate revocation checking (RFC 6960), opt-in via the app config (`ocsp_enabled`, default off). Each presented certificate with an OCSP responder URL is checked over HTTP while the handshake waits, including the topmost certificate, whose issuer is its truststore root. Responses must be signed by the issuer or a delegated responder and be fresh. A certificate that names no OCSP responder is not revocation-checked; some public CAs no longer run one. Checking fails closed: a revoked certificate aborts with `certificate_revoked`; an unknown, invalid, oversized or unreachable response aborts with `bad_certificate`. CRL checking is out of scope because of CRL payload sizes.
- OCSP runs asyncronously similarly to certificate-chain link verification; job queue can grow up the implementation's max chain depth of 8.
- (Breaking/Truststore) The truststore format is now v4: each root entry carries the SHA-1 of its subject Name, used to build OCSP requests. **Update `lwIPCERT` together with this release.** v3.2.0 rejects a v3 truststore, and older releases reject a v4 truststore.
- (Fix/Memory) `mem_free(NULL)` is now a no-op, as in libc and upstream lwIP's heap allocator.

## v3.2.1

- (Feature/Wi-Fi) Crypto offload now covers ECDSA P-384 (`ecdsa_secp384r1_sha384`) for CertificateVerify, certificate chain links, and truststore anchors, run in parallel like the P-256 and RSA checks. Needs a bridge firmware that advertises `LWIP_WIFI_CAP_P384`; older firmware falls back to local code.
- (Feature/Wi-Fi) `lwip_wifi_sha384()` and `lwip_wifi_sha512()` hash up to `LWIP_WIFI_SHA_MAX` bytes on the bridge. `lwip_wifi_crypto_caps()` reports them as `LWIP_WIFI_CAP_SHA512`, and P-384 as `LWIP_WIFI_CAP_P384`.
- Added an ACM bridge for use with Linux and MacOS.

## v3.2.2

- Version string now matches release version (fell behind in last few).
- Every ERROR/WARN site is now mapped to a fixed 4 digit error ID in a large enum. Next to the defined numerical error code there is a comment explaining what the error or warning means, what category of issue it is evidence for, and the confidence level it asserts for that category. This allows the cagscalclabs bug reporter to fetch the logging.h file to map the event id to a specific description, category, and confidence.
- **Crash-detection signal** lwIPLgMD gains a fourth byte, set by lwip_log_file_start() and cleared by lwip_log_file_stop(). If it is still set at the next start, the previous session never stopped (crash/NMI reset, RAM clear, or exiting without stopping the log), and the new log opens with TBK: e030f lwip log_file.c:…. A crash loses the in-RAM log, so this is the only trace the crashed session leaves. Old 3-byte metadata files read as "not open".
- TCP retransmissions and give ups now hit logs
- PCAPs now carry timestamps per emitted packet.
- Zip now carries truststore-latest. Users are still encouraged to update it from the tag occassionally.

## v3.2.3

- Timestamps in logs and PCAPS now in HH:ii:ss format using `boot_GetTime()`.
- Fix issue #113.
- SNTP now writes to log when setting system time as a forced INFO-level write.
- Forced INFO-level *Session Start* write when lwip-ce inits, containing version string and current time.

## v3.2.4

- Fixed a bug where `os_MemChk()` was used to delimit max heap; `os_MemChk()` describes usermem (where TI-OS saves variables), not heap. Heap max is now passed to lwip by subtracting `bss_high` from `bssheap_top` at link time. Incidentally, this explained some previously unexplainable behavior -- a lot of variables in RAM caused "heap" limitations; heap reporting a lot of headroom, while lwip grew sluggish.
- Because the correctly-computed heap max tends to be lower than the wrongly-computed result of `os_MemChk()`, lwip-ce tends to OOM earlier and become sluggish. To alleviate this, a *swap space* system was added -- A user can enable the user of swap space and set its size, which causes, when lwip-ce runs out of heap, `InsertMem` to be run, inserting the memory into the program's runtime. lwip-ce then uses that region until base heap falls enough. Defaults to 16 KiB and can be raised or lowered in 2 KiB intervals.

## v3.3.0

- Added LZSS compression under parsers (`lwip/parsers/lzss.h`): one-shot `lzss_compress()` / `lzss_decompress()` and streaming `lzss_encoder_*` / `lzss_decoder_*` objects that emit through a callback. Byte-aligned format with a 4 KiB window and matches of 3–18 bytes. The per-token loops are eZ80 assembly that runs from the 0xE30800 fast-RAM window, so they must not be called from inside a crypto operation. The compressor disables interrupts while its core runs. `tools/lzss/lzss.py` is the bit-exact host reference and can compress or decompress files for the calculator.
- Archived logs are now compressed. When the active log (`lwIPLog`, 16 KiB) fills, it is compressed into a new archive slot instead of being renamed. Log text typically shrinks to 15–35%. The *Archive slots* setting is replaced by *Log archive size*: a budget of 16–240 KiB (16 KiB steps, default 32). The oldest slots are deleted while the archive exceeds it, so the same flash now holds several times more history. A saved slot count carries over as slots × 16 KiB. Slots written before this version still display. `lzss.py log` extracts the text of a slot pulled off the calculator.

## v3.3.1

- Port `altcp_proxyconnect` to platform
- Extend OCSP responder to use the same proxy as the connection that spawned it.

## v3.3.2

- (Fix) Security: Wipe proxy credentials off heap.
- (Fix) Cleanup: A failed `lwip_socket_set_proxy()` now fails without leaving a dangling state.

## v3.4.0

- Added SHA-3 (FIPS 202) under cryptography (`lwip/cryptography/sha3.h`): Keccak-f[1600] in eZ80 assembly, SHA3-256, SHA3-512, SHAKE128 and SHAKE256. The update, digest and squeeze functions return `false` on misuse (for example, adding input after output has started).
- SHA3-256 and SHA3-512 are available through the generic hash front end as `TLS_HASH_SHA3_256` and `TLS_HASH_SHA3_512`, so HMAC, HKDF, PBKDF2 and MGF1 accept them too. The SHA-2 algorithms gain the alias names `TLS_HASH_SHA2_256`, `TLS_HASH_SHA2_384` and `TLS_HASH_SHA2_512`; the existing names keep working. TLS cipher suites are unchanged.
- Added ML-KEM (FIPS 203) under cryptography (`lwip/cryptography/mlkem.h`): ML-KEM-512 and ML-KEM-768 key generation, encapsulation, decapsulation with implicit rejection, and the encapsulation/decapsulation key checks. ML-KEM-768 decapsulation takes about 2.4 s.
- Added hybrid post-quantum key exchange for TLS 1.3 (draft-ietf-tls-ecdhe-mlkem-05): X25519MLKEM768 (0x11EC) and SecP256r1MLKEM768 (0x11EB), client and server, including HelloRetryRequest to and from the hybrid groups. SecP384r1MLKEM1024 is not supported.
- New *Enable Post-Quantum* setting in the configuration wizard (off by default). When on, TLS connections offer the hybrid groups and send an X25519MLKEM768 share first; servers without hybrid support fall back to a classical group. Only the user controls this; applications cannot override it.
- The TLS 1.3 key schedule's handshake-secret step is exported as `tls_key_schedule_handshake_secret()` (`lwip/cryptography/hkdf.h`).

## v4.0.0
- **Breaking, Fatal** Removes 7 hybrid key-share functions exported in v3.4.0 that users shouldn't need to use and one header (`lwip/cryptography/hybrid.h`) is no longer shipped; ML-KEM itself remains available through `lwip/cryptography/mlkem.h`. **Update the dylib and the LWIP.8xv stub together.**
- (**Breaking, Non-Fatal, Wasted Heap**) lwIP-CE's reserved BSS window shrinks from 8 KiB to 6 KiB, so programs should now link with `BSSHEAP_LOW = 0xD06AC6` and get 2 KiB of heap back. The old value `0xD072C6` still works, but 2 KiB of heap space go missing.
- ML-KEM, P-256, P-384 and RSA/HKDF working memory is no longer in BSS. A TLS handshake reserves one shared block (about 2.8 KB, counted under TLS memory, with 3x retry 2s apart) before its first crypto operation and holds it until the handshake finishes, so a handshake cannot fail for lack of scratch memory halfway through. This is what shrank the app BSS window under 6 KiB.
- Adds Post Quantum `ML-KEM-512`, `ML-KEM-768`, `ML-DSA-44`. All operations take ~2-3 seconds except for signing which takes ~51s in emulation and is still being investigated. New algorithms available by UI Configuration Wizard (Hybrid PQ/Pure PQ setters), and within the `tls_key_sign/verify` API.
- (Bug / TLS alert on abort fails to send): Fixed a bug where an aborted connection due to bad decryption or bad mac would abort and drop the RFC-required TLS alert (the alert would be emitted by the altcp layer, but dropped at the TCP layer which had already closed).
- (Bug / TLS record overflow dropped after recv): Fixed a reject-ordering bug where a TLS record overflow would parse the record and then reject. Rejection is now upfront.
- Local adversarial wire-traffic penetration test, AI-assisted (with a rule-based variant added to CI), checking TLS state manipulation and applying common CVEs to the connection. Chosen plaintext and chosen ciphertest analysis hedging ran against 50,000 records for on-wire timing analysis. Summary in `/tests/profiling/tls_adversary/<date>.md`.

## v4.0.1
Fixes a bug specific to app initialization where code that never ran was copied into memory that couldn't fit it.

## v4.0.2
Bugfix: lwip_stop() now unconditionally runs ei.

## v4.0.3
Correct lagging in-app version string.

## v4.0.4
Fixes from a Claude Mythos/Opus audit of the TLS stack:
- Handshake receive buffering is capped at one record; a malicious server can no longer exhaust the heap.
- Fixed 24-bit length wraparound in ServerHello framing.
- Server certificates are capped at 8 KiB each (may go to 12 KiB if larger ML* algorithms are added).
- EC private-key import checks scalar length and curve against the public key.
- `tls_cipher_decrypt` validates blob IV/tag lengths for the algorithm.
- Signing runs inside the crypto guard; ML-KEM keygen no longer uses 1.2 KB of stack.
- Optimized X25519, P-256, and P-384 assembly using faster field arithmetic, shared multiplication and squaring kernels, precomputed tables, and improved fast-RAM utilization, reducing X25519 ECDH runtime by ~42%, P-256 verification by ~18%, and P-384 verification by ~24%, while preserving constant-time execution for secret-bearing operations. Optimizations by Claude Mythos/Opus workflows, and GPT 6.3 Astra. Constant time profiling, ACVP testing, and unit tests remain green.

## v4.0.5
- (Fix) Time sync no longer depends on one NTP server answering. lwIP-CE uses `0.pool.ntp.org` through `3.pool.ntp.org`, moves to the next one after 15 seconds of silence, and backs off once all of them have failed (RFC 4330). Previously one unresponsive server could leave the clock unset, and TLS connections waiting for it failed.
- (Fix) Security: NTP replies must echo a random 64-bit value from the request. Forged, replayed and late replies are ignored, including forged Kiss-o'-Death packets, as are replies from servers that report an unsynchronized clock.
- (Fix) A DNS answer that arrives after SNTP has stopped no longer restarts it.
- Faster networking, measured in emulation: TCP download 26 to 36 KiB/s, TCP upload 27 to 33 KiB/s, TLS download 6 to 13 KiB/s with AES-GCM and 5 to 9 KiB/s with AES-CCM. TLS handshake times are unchanged.
- Faster AES: AES-128-GCM encryption is 2.9x faster, GCM verification 3.8x, and CBC encryption 1.5x. Details in `CONVERSION.md`.
- WebSocket frames longer than one TCP segment are sent without Nagle delays.
- The library is now built with link-time optimization.

## v4.0.6
- The ACM bridge no longer calls `tcdrain()` after each frame write. Frames are written non-blocking with a partial-write loop; a 2-second deadline raises an error only if the serial output buffer stays full for the entire window. This eliminates per-frame write serialization and significantly improves throughput to the calculator.
- The ACM bridge no longer clamps TCP MSS to 360 bytes. Full-MTU TCP frames work now that the calculator reassembles them from the byte stream using the length-prefix framing added in v4.0.4.

## v4.0.7
- Added background ACM bridge installers for Linux (systemd), macOS (LaunchAgent) and Windows (experimental sign-in task). Linux can use the socket proxy with `--userspace`.
- The macOS ACM bridge now proxies TCP and UDP using ordinary sockets. It respects the calculator's TCP segment size and receive window, retains unacknowledged data for retransmission, and allows more time for slow acknowledgments.
- In USB device mode, lwIP can service several pending USB packets per application update. The receiver now handles padding even when serial writes are split or combined. The Wi-Fi bridge wire format is unchanged.

## v4.1.0

- On TI-84 Plus CE Python models with ARMAccel installed, the built-in ARM coprocessor now computes AES, SHA-2, SHA-3, PBKDF2, RSA, X25519, P-256, P-384, ML-KEM and ML-DSA. lwIP-CE looks for it when the network starts; nothing changes on other models. Random numbers still come from the calculator, and short messages stay on the main processor. The configuration wizard has an *ARMAccel* setting, and programs can opt out with `lwip_use_armaccel(false)`. They cannot turn it on when the user has switched the setting off.
- ARMAccel no longer takes memory from the network. Its 9 KB library went into lwIP's heap, which could leave too little for the USB link, DHCP, sockets or TLS. It now goes into spare user RAM, whether or not *Enable swap* is on. At least twice its size has to be free there; otherwise the calculator does the crypto itself. Loading it moves the variables in RAM, so programs must fetch pointers into them (`ti_GetDataPtr()`) again after `lwip_network_up()` or `lwip_use_armaccel(true)`. It also starts before USB, so that waiting for the chip does not hold up the link.
- (Fix) A TLS server no longer drops a client whose first message arrives while the server's key is still being computed by the ARM coprocessor or the Wi-Fi bridge.
- The installer program is now called `LWIPINST` on the calculator instead of `INSTALL`. The file is still `lwIPINST.8xp`. Scripts that start `prgmINSTALL` need the new name.
- The ACM bridge sends the calculator fewer, fuller packets: acknowledgments wait up to 40 ms to travel with data, and a nearly full receive window is no longer filled a few bytes at a time. It also wakes as soon as traffic arrives instead of checking on a timer.
- (Fix) The macOS ACM bridge finds the calculator's serial port again when macOS leaves it out of the short USB device listing.
- (Fix) Reinstalling the macOS ACM bridge service waits for the old one to quit, so the new one starts reliably.
- (Fix) The ACM bridge no longer drops the calculator's USB link when the computer is offline; the one connection is refused instead.
- (Fix) Security: the ACM bridge's socket proxy accepts UDP replies only from the server the calculator contacted, and drops replies too large for the link, which used to garble the traffic after them.
- (Fix) The ACM bridge tells the calculator when a server resets a connection or an idle one has expired, instead of reporting a normal end or staying silent.
- The network core now includes upstream lwIP's fixes up to 2026-12-04 (`af676ca4`). Most are security fixes for malformed or hostile traffic:
  - TCP: a crafted FIN can no longer corrupt the receive window, out-of-order data is trimmed to the window, and a new server connection checks sequence numbers before it is accepted.
  - IPv4, IPv6, ARP and UDP-Lite: packets too short for their headers are dropped before they are read.
  - IPv6: neighbor discovery options are length-checked, and a "packet too big" message can no longer force the packet size below 1280 bytes.
  - DHCP: an option spread over several buffers is no longer read out of bounds.
  - The bundled lwIP apps that are not part of the library (HTTP, MQTT, SMTP, TFTP, SNMP, mDNS and others) have their upstream fixes in the source tree.
- Built with CEdev v16.0, which makes the app 27 KB smaller. The build now checks the compiled code for a compiler bug (in v15.0 and v16.0) that can read memory again after it has changed.
- (Fix) Programs built with CEdev v16.0 agree with the library on the layout of `struct netif`, `struct tcp_pcb` and other structures. With earlier lwIP-CE headers, v16.0 places some fields at the wrong offset, so rebuild those programs with the 4.1.0 headers.
- The library version is now 8. Programs built for 4.1.0 ask for 4.1.0 or newer; existing programs keep working.
- `make dylib-release` is reproducible: the same source, CEdev version and root certificate store always give the same `lwip.zip`.
- In the release, the ACM bridge is now documented in its `tools/bridge/` folder, where v4.0.7 moved it.

## Unreleased

- Faster TLS on every calculator, measured in emulation without ARMAccel:
  - X25519 public keys take 0.64 s instead of 2.0 s. They come from a table of multiples of the base point (6 KB) instead of the ladder. A PSK handshake drops from about 4.9 to 3.5 s.
  - Each record is decrypted and authenticated in one pass. AES-CCM downloads go from 11.4 to 16 KiB/s. A record that fails authentication is wiped, and nothing of it reaches the application.
  - AES-GCM hashes 512 bytes or more with 8-bit tables. They take 4.9 KB of heap while a record is processed; without that memory it uses the 4-bit tables as before. With the single pass, downloads go from 15.8 to 18.4 KiB/s.
  - Finding a root certificate no longer hashes the whole truststore again, which took 2.7 s. It checks only the parts that it reads, against SHA-256 states kept from startup (480 bytes of heap).
- Faster TLS with ARMAccel. The gains below need ARMAccel 0.5.0, firmware and library; older ones keep working:
  - A record that fits one job (4096 bytes) is sealed or opened by the coprocessor in one go, which also checks the tag. Longer ones cross the link once instead of two or three times. In emulation, downloads with 4 KiB records go from 18 to 33 KiB/s, uploads from 24 to 40 KiB/s. A real calculator reaches 31 and 42 KiB/s over the ACM bridge.
  - P-384 public keys and signatures use the coprocessor.
  - P-256 and P-384 signature checks run in the background, so the network and the program continue meanwhile.
- With ARMAccel firmware 0.3.0 or newer, the ARM coprocessor also collects noise from its own supply voltage and sends 24 bytes of it, hashed, to the random number generator: once after the generator is seeded, and after each key exchange key it makes. They are mixed in as SP 800-90A additional input, are never counted as entropy and do not postpone a reseed, so a faulty coprocessor cannot make random numbers predictable. The calculator keeps collecting its own entropy as before.
