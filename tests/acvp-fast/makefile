TESTS = test_sha2_256 test_sha2_384 test_sha2_512 \
        test_hmac_sha2_256 test_hmac_sha2_384 test_hmac_sha2_512 \
        test_aes_cbc test_aes_gcm test_aes_ccm test_pbkdf test_hkdf \
        test_rsa_sigver test_ecdsa_sigver test_detecdsa_siggen \
        test_x25519_ssc test_kas_ecc_cdh \
        test_sha3_256 test_sha3_512 test_shake_128 test_shake_256 \
        test_mlkem test_tls13_kdf \
        test_hmac_sha3_256 test_hmac_sha3_512 \
        test_mldsa_keygen test_mldsa_sigver test_mldsa_siggen

.PHONY: all clean $(TESTS)

all: $(TESTS)

$(TESTS):
	$(MAKE) -C $@

clean:
	$(foreach test,$(TESTS),$(MAKE) -C $(test) clean &&) true
