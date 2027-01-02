MEMORY
{
    prgm : ORIGIN = LOAD_ADDR, LENGTH = 0x400000
    bss  : ORIGIN = BSSHEAP_LOW, LENGTH = BSSHEAP_HIGH - BSSHEAP_LOW
}

SECTIONS
{
    . = LOAD_ADDR;

    .header :
    {
        KEEP (*(.header))
        PROVIDE_HIDDEN (___icon_optional = .);
        KEEP (*(.header.icon))
    } >prgm

    /* Fixed dylib descriptor ABI:
     *
     * The installed flash app has a CE application container before the
     * linker image. The libload bootstrap computes that linked-image base
     * from app metadata at runtime, then adds this fixed offset to reach the
     * export table. Keep the table early and fail the build if the app header
     * ever grows into this reserved slot.
     */
    PROVIDE(__lwip_dylib_descriptor_off = 0x40);
    ASSERT(. <= LOAD_ADDR + __lwip_dylib_descriptor_off,
           "Error: lwIP app header exceeds fixed dylib descriptor offset")

    .lwip_dylib LOAD_ADDR + __lwip_dylib_descriptor_off :
    {
        KEEP(*(.fn_exports))
    } >prgm

    ASSERT(_fn_exports_table == LOAD_ADDR + __lwip_dylib_descriptor_off,
           "Error: lwIP export table is not at fixed dylib descriptor offset")

    /* Stable, relocation-free version string for host tools. Keep it separate
     * from the legacy table header at 0x40 so existing stubs remain valid. */
    PROVIDE(__lwip_version_off = 0x1000);
    ASSERT(. <= LOAD_ADDR + __lwip_version_off,
           "Error: lwIP export table exceeds fixed version offset")

    .lwip_version LOAD_ADDR + __lwip_version_off :
    {
        KEEP(*(.libify_version))
    } >prgm

    ASSERT(_libify_version == LOAD_ADDR + __lwip_version_off,
           "Error: lwIP version string is not at fixed version offset")

    .init :
    {
        *(.init)
    } >prgm

    .text :
    {
        *(.text.unlikely .text.*_unlikely .text.unlikely.*)
        *(.text.exit .text.exit.*)
        *(.text.startup .text.startup.*)
        *(.text.hot .text.hot.*)
        *(SORT(.text.sorted.*))
        *(.text .stub .text.* .gnu.linkonce.t.*)
        *(.gnu.warning)
    } >prgm

    /* P-384 fast-RAM image.
     *
     * Unlike the self-contained leaf blocks in the OVERLAY below, this image
     * contains hot paths which call back into ordinary dylib text.  Give the
     * image its real program VMA so convbin records those relocations against
     * the unique flash image rather than an ambiguous shared 0xE30800 VMA.
     * P-384 copies the already-relocated bytes to 0xE30800 in one LDIR and
     * calls run-address aliases defined by p384.s.
     */
    .p384.mul.reloc :
    {
        _p384_mul_reloc_load_start = .;
        KEEP(*(.p384.mul.reloc))
        KEEP(*(.p384.mul.reloc.*))
        _p384_mul_reloc_load_end = .;
    } >prgm

    .rodata :
    {
        *(.rodata .rodata.* .gnu.linkonce.r.*)
    } >prgm

    .init_array :
    {
        PROVIDE_HIDDEN (__init_array_start = .);
        KEEP (*(.preinit_array))
        KEEP (*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP (*(.init_array))
        PROVIDE_HIDDEN (__init_array_end = .);
    } >prgm

    .fini_array :
    {
        PROVIDE_HIDDEN (__fini_array_start = .);
        KEEP (*(SORT_BY_INIT_PRIORITY(.fini_array.*)))
        KEEP (*(.fini_array))
        PROVIDE_HIDDEN (__fini_array_end = .);
    } >prgm

    .data :
    {
        ___data_vma = .;
        ___data_lma = . + (LOADADDR(.data) - ADDR(.data));
        *(.data .data.* .gnu.linkonce.d.*)
        SORT(CONSTRUCTORS)
        *(.data1)
        ___data_vma_end = .;
    } >bss AT>prgm
    ___data_len = ___data_vma_end - ___data_vma;

    .bss (NOLOAD) :
    {
        ___bss_low = .;
        *(.dynbss)
        *(.bss .bss.* .gnu.linkonce.b.*)
        *(COMMON)
    } >bss :NONE

    /* General TLS scratch overlay. Each primitive owns a distinct input
     * section, so the linker—not matching hand-written aliases—enforces that
     * their mutually exclusive working sets occupy the same BSS address.
     * Only small, hot state lives here: P-256/P-384 keep their routine state
     * and multiply buffers in it and take their large point/scalar arrays
     * from the heap per call (ecc_ws.c); ML-KEM, ML-DSA and RSA/HKDF use
     * per-call heap buffers only. X25519 retains its low-byte addressing
     * alignment inside its member, which makes it the largest. */
    OVERLAY : NOCROSSREFS
    {
        .crypto_scratch.p384
        {
            KEEP(*(.crypto_scratch.p384))
            KEEP(*(.crypto_scratch.p384.*))
        }
        .crypto_scratch.p256
        {
            KEEP(*(.crypto_scratch.p256))
            KEEP(*(.crypto_scratch.p256.*))
        }
        .crypto_scratch.x25519
        {
            . = ALIGN(0x100) + 0xC0;
            KEEP(*(.crypto_scratch.x25519))
            KEEP(*(.crypto_scratch.x25519.*))
            _x25519_data_end = .;
        }
        .crypto_scratch.x25519_base
        {
            . = ALIGN(0x100);
            KEEP(*(.crypto_scratch.x25519_base))
        }
    } >bss

    ___bss_high = .;
    ___bss_len = ___bss_high - ___bss_low;

    /* C-visible aliases for the .bss/.data bounds. crt0 (assembly) reads
     * the three-underscore symbols directly, but lwip_init_runtime_internal
     * is C: the compiler prepends a leading underscore, so its `extern
     * ___bss_low` resolves to the object symbol ____bss_low (four). Provide
     * those four-underscore names as aliases. This only matters because the
     * function is now retained (the export table references it); when the
     * table was being garbage-collected, lwip_init_runtime_internal and its
     * undefined references were stripped and the mismatch stayed hidden. */
    PROVIDE(____bss_low  = ___bss_low);
    PROVIDE(____bss_len  = ___bss_len);
    PROVIDE(____data_vma = ___data_vma);
    PROVIDE(____data_lma = ___data_lma);
    PROVIDE(____data_len = ___data_len);

    ASSERT(ADDR(.crypto_scratch.p384) == ADDR(.crypto_scratch.p256),
           "Error: P-384 and P-256 scratch are not overlaid")
    ASSERT(ADDR(.crypto_scratch.p384) == ADDR(.crypto_scratch.x25519),
           "Error: P-384 and X25519 scratch are not overlaid")
    /* X25519 sizes the overlay; the ECC members (P-384 carries its fe_add /
     * fe_sub RAM image) must stay within it so ___bss_high does not move. */
    ASSERT(SIZEOF(.crypto_scratch.p384) <= SIZEOF(.crypto_scratch.x25519),
           "Error: .crypto_scratch.p384 exceeds the X25519 overlay member")
    ASSERT(SIZEOF(.crypto_scratch.p256) <= SIZEOF(.crypto_scratch.x25519),
           "Error: .crypto_scratch.p256 exceeds the X25519 overlay member")

    ASSERT(SIZEOF(.crypto_scratch.x25519_base) <= SIZEOF(.crypto_scratch.x25519),
           "Error: .crypto_scratch.x25519_base exceeds the X25519 overlay member")

    ASSERT(. <= BSSHEAP_HIGH, "Error: BSS exceed BSSHEAP_HIGH limit")

    ___heap_low = .;
    . = BSSHEAP_HIGH;
    ___heap_high = .;

    /* Map/debug alias for the fixed export-table ABI. */
    PROVIDE(__lwip_fn_table_off = _fn_exports_table);

    /* Safe-RAM scratch overlay (0xE30800, ti.cursorImage).
     *
     * Consumers share this address window, never live at the same
     * instant — it is deliberately reused as quick scratch:
     *   - .x25519.reloc : the X25519 hot loop, copied here at the start of
     *     each call (it has a load image in prgm) and run at this VMA.
     *   - .powmod.reloc : the RSA modexp hot loop, same deal (load image in
     *     prgm, copied + run here; relocated because it self-modifies).
     *   - .sha256.reloc : the compact SHA-256 compression-round loop. The
     *     RNG/SHA scratch starts above its reserved 384-byte prefix so these
     *     two members can be live together.
     *   - .saferam.rng  : the RNG entropy/SHA scratch. No load image — it
     *     is written in place; this member only reserves the VMA span so
     *     the linker knows the window size and flags a collision if either
     *     consumer outgrows it.
     *
    */
    OVERLAY 0xE30800 : AT ( LOADADDR(.data) + SIZEOF(.data) )
    {
        .x25519.reloc
        {
            _x25519_reloc_run_start = .;
            /* Relocatable load-image pointer — same fix as .powmod.reloc below:
             * `. + (LOADADDR - ADDR)` is a prgm-section-relative symbol the
             * installer patches, vs a bare LOADADDR() (absolute, never patched
             * → x25519.s copy loop would ldir from the link-time LMA garbage). */
            _x25519_reloc_load_start = . + (LOADADDR(.x25519.reloc) - ADDR(.x25519.reloc));
            KEEP(*(.x25519.reloc))
            KEEP(*(.x25519.reloc.*))
            _x25519_reloc_run_end = .;
        }
        .aes.encrypt.reloc
        {
            _aes_encrypt_reloc_run_start = .;
            /* Relocatable load-image pointer — same fix as .powmod.reloc below:
             * `. + (LOADADDR - ADDR)` is a prgm-section-relative symbol the
             * installer patches, vs a bare LOADADDR() (absolute, never patched
             * → aes.s copy loop would ldir from the link-time LMA garbage). */
            _aes_encrypt_reloc_load_start = . + (LOADADDR(.aes.encrypt.reloc) - ADDR(.aes.encrypt.reloc));
            KEEP(*(.aes.encrypt.reloc))
            KEEP(*(.aes.encrypt.reloc.*))
            _aes_encrypt_reloc_run_end = .;
        }
        .ghash.reloc
        {
            /* GHASH column code (patches itself per block). Its two 256-byte
             * tables are built at 0xE309FC by aes_prepare_ghash. */
            _ghash_reloc_run_start = .;
            _ghash_reloc_load_start = . + (LOADADDR(.ghash.reloc) - ADDR(.ghash.reloc));
            KEEP(*(.ghash.reloc))
            KEEP(*(.ghash.reloc.*))
            _ghash_reloc_run_end = .;
        }
        .ghash.wide.reloc
        {
            /* GHASH with 8-bit tables (patches itself per block). */
            _ghash_wide_reloc_run_start = .;
            _ghash_wide_reloc_load_start = . + (LOADADDR(.ghash.wide.reloc) - ADDR(.ghash.wide.reloc));
            KEEP(*(.ghash.wide.reloc))
        }
        .aes.decrypt.reloc
        {
            _aes_decrypt_reloc_run_start = .;
            /* Relocatable load-image pointer — same fix as .powmod.reloc below:
             * `. + (LOADADDR - ADDR)` is a prgm-section-relative symbol the
             * installer patches, vs a bare LOADADDR() (absolute, never patched
             * → aes.s copy loop would ldir from the link-time LMA garbage). */
            _aes_decrypt_reloc_load_start = . + (LOADADDR(.aes.decrypt.reloc) - ADDR(.aes.decrypt.reloc));
            KEEP(*(.aes.decrypt.reloc))
            KEEP(*(.aes.decrypt.reloc.*))
            _aes_decrypt_reloc_run_end = .;
        }
        /* P-256 field-multiply image (MAC block + looped column engines
         * for multiply and squaring) as ONE member, copied in once per
         * public entry by p256_di (and again after RFC 6979 in
         * tls_p256_sign), like the P-384 image above. */
        .p256.mul.reloc
        {
            _p256_mul_reloc_load_start = . + (LOADADDR(.p256.mul.reloc) - ADDR(.p256.mul.reloc));
            KEEP(*(.p256.mul.reloc))
        }
        /* Constant-time binary-GCD kernels (k^-1 mod n for ECDSA signing,
         * ecc_curve.inc ECC_CT_BINGCD), one per curve.  Copied in by
         * pNNN_ct_bingcd, which reloads the curve's multiply image right
         * after; all of their data lives in the heap workspace. */
        .p256.bingcd.reloc
        {
            _p256_bingcd_reloc_load_start = . + (LOADADDR(.p256.bingcd.reloc) - ADDR(.p256.bingcd.reloc));
            KEEP(*(.p256.bingcd.reloc))
        }
        .p384.bingcd.reloc
        {
            _p384_bingcd_reloc_load_start = . + (LOADADDR(.p384.bingcd.reloc) - ADDR(.p384.bingcd.reloc));
            KEEP(*(.p384.bingcd.reloc))
        }
        .powmod.reloc
        {
            _powmod_reloc_run_start = .;
            /* Relocatable load-image pointer. Anchoring (LOADADDR - ADDR) to a
             * section-relative `.` (the .data trick) makes this a prgm-section-
             * relative symbol that convbin records and the installer PATCHES to
             * the real installed flash base. A bare `LOADADDR(.powmod.reloc)`
             * outside any section is an ABSOLUTE symbol (no reloc record), so
             * the trampoline's ldir reads the link-time LMA (~0x04127A, garbage
             * in low/OS flash) instead of base+offset — the powmod crash. */
            _powmod_reloc_load_start = . + (LOADADDR(.powmod.reloc) - ADDR(.powmod.reloc));
            KEEP(*(.powmod.reloc))
            KEEP(*(.powmod.reloc.*))
            _powmod_reloc_run_end = .;
        }
        .sha256.reloc
        {
            _sha256_reloc_run_start = .;
            _sha256_reloc_load_start = . + (LOADADDR(.sha256.reloc) - ADDR(.sha256.reloc));
            KEEP(*(.sha256.reloc))
            KEEP(*(.sha256.reloc.*))
            _sha256_reloc_run_end = .;
        }
        .sha384.reloc
        {
            _sha384_reloc_run_start = .;
            _sha384_reloc_load_start = . + (LOADADDR(.sha384.reloc) - ADDR(.sha384.reloc));
            KEEP(*(.sha384.reloc))
            KEEP(*(.sha384.reloc.*))
            _sha384_reloc_run_end = .;
        }
        .keccak.reloc
        {
            /* Keccak-f[1600] round code (copied per permutation) followed by
             * its scratch tail, which the copy does not cover. */
            _keccak_reloc_run_start = .;
            _keccak_reloc_load_start = . + (LOADADDR(.keccak.reloc) - ADDR(.keccak.reloc));
            KEEP(*(.keccak.reloc))
            KEEP(*(.keccak.reloc.*))
            _keccak_reloc_run_end = .;
        }
        .keccak.tx.reloc
        {
            /* Keccak state <-> slice transposes, copied before round 1 and
             * after round 24 (followed by their scratch tail). */
            _keccak_tx_run_start = .;
            _keccak_tx_load_start = . + (LOADADDR(.keccak.tx.reloc) - ADDR(.keccak.tx.reloc));
            KEEP(*(.keccak.tx.reloc))
            KEEP(*(.keccak.tx.reloc.*))
            _keccak_tx_run_end = .;
        }
        .keccak.slow.reloc
        {
            /* Compact in-place Keccak-f[1600], used only when the heap
             * cannot supply the fast path's slice buffers. */
            _keccak_slow_run_start = .;
            _keccak_slow_load_start = . + (LOADADDR(.keccak.slow.reloc) - ADDR(.keccak.slow.reloc));
            KEEP(*(.keccak.slow.reloc))
            KEEP(*(.keccak.slow.reloc.*))
            _keccak_slow_run_end = .;
        }
        .mlkem.reloc
        {
            /* ML-KEM NTT / inverse NTT / base-case multiply kernels (copied
             * per call) followed by their scratch tail. */
            _mlkem_reloc_run_start = .;
            _mlkem_reloc_load_start = . + (LOADADDR(.mlkem.reloc) - ADDR(.mlkem.reloc));
            KEEP(*(.mlkem.reloc))
            KEEP(*(.mlkem.reloc.*))
            _mlkem_reloc_run_end = .;
        }
        .mldsa.reloc
        {
            /* ML-DSA NTT / inverse NTT / pointwise Montgomery kernels
             * (copied per call) followed by their scratch tail. */
            _mldsa_reloc_run_start = .;
            _mldsa_reloc_load_start = . + (LOADADDR(.mldsa.reloc) - ADDR(.mldsa.reloc));
            KEEP(*(.mldsa.reloc))
            KEEP(*(.mldsa.reloc.*))
            _mldsa_reloc_run_end = .;
        }
        .saferam.rng
        {
            /* Reserve the first 384 bytes for the SHA-256 compression loop.
             * Other overlay consumers may still reuse the whole window. */
            . = . + 0x180;
            _sprng_entropy_pool = .;
            . = . + 520;   /* total RNG scratch: see virtuals.inc */
        }
        .p384.fast.scratch
        {
            /* P-384 owns this overlay member by itself.  Leave room for its
             * copied code at the window base, then place the secret field
             * multiply/square working set (incl. mm_out) directly in the
             * remaining fast tail.  The mod-n mont_core state lives in
             * .crypto_scratch.p384. */
            . = . + SIZEOF(.p384.mul.reloc);
            _p384_fast_scratch_start = .;
            KEEP(*(.p384.fast.scratch))
            KEEP(*(.p384.fast.scratch.*))
            _p384_fast_scratch_end = .;
        }
        .p256.fast.scratch
        {
            /* P-256's field-multiply working set (nobits), directly after
             * its copied .p256.mul.reloc image; wiped by p256_wipe and
             * zeroed by every p256_reloc_load. */
            . = . + SIZEOF(.p256.mul.reloc);
            _p256_fast_scratch_start = .;
            KEEP(*(.p256.fast.scratch))
            KEEP(*(.p256.fast.scratch.*))
            _p256_fast_scratch_end = .;
        }
    }

    /* Back-compat aliases for the X25519 copy loop in x25519.s.
     * NOTE: _x25519_reloc_load_start is defined INSIDE the .x25519.reloc block
     * above (not here) so it is a relocatable/patched symbol, not an absolute
     * LOADADDR. See the comment there. */
    _x25519_reloc_len        = SIZEOF(.x25519.reloc);
    ASSERT(SIZEOF(.mlkem.reloc) <= 0x400, "Error: ML-KEM overlay exceeds the 1 KiB cursorImage window")
    ASSERT(SIZEOF(.keccak.reloc) <= 1020, "Error: Keccak overlay exceeds the 1020-byte fastMem window")
    ASSERT(SIZEOF(.keccak.tx.reloc) <= 1020, "Error: Keccak transpose overlay exceeds the 1020-byte fastMem window")
    ASSERT(SIZEOF(.keccak.slow.reloc) <= 1020, "Error: Keccak fallback overlay exceeds the 1020-byte fastMem window")
    ASSERT(SIZEOF(.mldsa.reloc) <= 0x400, "Error: ML-DSA overlay exceeds the 1 KiB cursorImage window")

    /* Back-compat aliases for the P-256 MAC-block copy loop in p256.s. */
    _p256_mul_reloc_len      = SIZEOF(.p256.mul.reloc);
    _p256_bingcd_reloc_len   = SIZEOF(.p256.bingcd.reloc);
    _p384_bingcd_reloc_len   = SIZEOF(.p384.bingcd.reloc);

    /* P-384 owns the same whole fast-RAM window while active, but its source
     * image has a unique program VMA so cross-section relocations are
     * unambiguous.  Its secret field multiply/square working set occupies the
     * otherwise unused tail immediately after the copied code. */
    _p384_mul_reloc_run_start = 0xE30800;
    ASSERT((_p384_mul_reloc_run_start & 0xFF) == 0, "Error: P-384 mac-slot low-byte patching requires a page-aligned fast window")
    _p384_mul_reloc_len       = SIZEOF(.p384.mul.reloc);
    _p384_fast_scratch_len    = _p384_fast_scratch_end - _p384_fast_scratch_start;

    /* Back-compat aliases for the AES copy loop in aes.s. */
    _aes_encrypt_reloc_len   = SIZEOF(.aes.encrypt.reloc);
    _aes_decrypt_reloc_len   = SIZEOF(.aes.decrypt.reloc);
    _ghash_reloc_len         = SIZEOF(.ghash.reloc);
    _ghash_wide_reloc_len    = SIZEOF(.ghash.wide.reloc);

    /* Copy-loop symbols for the powmod trampoline in rsa.s (RSA modexp
     * relocated to writable RAM because it self-modifies). Shares the
     * 0xE30800 overlay VMA with X25519/RNG — sequential, never co-resident.
     * NOTE: _powmod_reloc_load_start is defined INSIDE the .powmod.reloc block
     * above (not here), for the same reason. */
    _powmod_reloc_len        = SIZEOF(.powmod.reloc);
    _sha256_reloc_len        = SIZEOF(.sha256.reloc);
    _sha384_reloc_len        = SIZEOF(.sha384.reloc);

    /* SHA-512/384 fast-RAM scratch — 93 bytes in the overlay tail after the
     * Sigma reloc code.  Never live at the same time as any other consumer. */
    _sha512_work_vma  = _sha384_reloc_run_end;
    _sha512_t1_vma    = _sha384_reloc_run_end + 64;
    _sha512_t2_vma    = _sha384_reloc_run_end + 73;
    _sha512_tmp_vma   = _sha384_reloc_run_end + 82;
    _sha512_outer_vma = _sha384_reloc_run_end + 91;
    _sha512_sched_vma = _sha384_reloc_run_end + 92;

    /* Guard: no consumer may outgrow the 1020-byte shared window. */
    /* .p256.mul.reloc is reloaded unconditionally at every public entry
     * and after RFC 6979 (no byte-0 skip test any more), so like the P-384
     * relocation image it only has to fit the 1020-byte window. */
    ASSERT(SIZEOF(.p256.mul.reloc) <= 1020,
           "Error: .p256.mul.reloc exceeds safe-RAM overlay window")
    ASSERT(__p256_fast_scratch_start == _p256_fast_scratch_start,
           "Error: P-256 fast scratch does not follow its relocated code")
    ASSERT(__p256_fast_scratch_end == _p256_fast_scratch_end,
           "Error: P-256 fast scratch linker bounds disagree")
    ASSERT(SIZEOF(.p256.fast.scratch) <= 1020,
           "Error: P-256 code plus fast scratch exceeds safe-RAM overlay window")
    ASSERT(SIZEOF(.p256.bingcd.reloc) <= 1020,
           "Error: .p256.bingcd.reloc exceeds safe-RAM overlay window")
    ASSERT(SIZEOF(.p384.bingcd.reloc) <= 1020,
           "Error: .p384.bingcd.reloc exceeds safe-RAM overlay window")
    ASSERT(__p384_fast_scratch_start == _p384_fast_scratch_start,
           "Error: P-384 fast scratch does not follow its relocated code")
    ASSERT(__p384_fast_scratch_end == _p384_fast_scratch_end,
           "Error: P-384 fast scratch linker bounds disagree")
    ASSERT(_p384_fast_scratch_len == 179,
           "Error: unexpected P-384 fast scratch size")
    ASSERT(SIZEOF(.p384.fast.scratch) <= 1020,
           "Error: P-384 code plus fast scratch exceeds safe-RAM overlay window")
    ASSERT(SIZEOF(.x25519.reloc) <= 1020,
           "Error: .x25519.reloc exceeds the documented 1020-byte cursorImage")
    /* X25519 layout invariants the relocated code depends on (x25519.s):
     *   - the member starts at the window base and nothing it places (code
     *     block A, window data, code block B) reaches 0xE30BFC..0xE30BFF;
     *   - _BigIntMulFold stops its loop when `inc l` wraps to 0, so the
     *     64-byte product must end on a 256-byte boundary inside the member. */
    ASSERT(ADDR(.x25519.reloc) == 0xE30800,
           "Error: .x25519.reloc is not at the cursorImage base")
    ASSERT(_x25519_reloc_run_end <= 0xE30BFC,
           "Error: X25519 reloc code/data reaches past the 1020-byte cursorImage")
    ASSERT((_x25519_product_end & 0xFF) == 0,
           "Error: X25519 _product does not end on a 256-byte boundary")
    ASSERT(_x25519_product_end - 64 >= _x25519_reloc_run_start && _x25519_product_end <= _x25519_reloc_run_end,
           "Error: X25519 _product is not inside the .x25519.reloc member")
    /* _a.._f are the last 0xC0 bytes of the 256-byte X25519 scratch and are
     * addressed by their low byte only, so they must share one 256-byte page.
     * The first check proves the scratch really is the end of its overlay
     * member (x25519.s assembled with X25519_STANDALONE unset or 0). */
    ASSERT(_x25519_scratch_end == _x25519_data_end,
           "Error: X25519 scratch is not the end of .crypto_scratch.x25519 (X25519_STANDALONE set?)")
    ASSERT((_x25519_data_end & 0xFF) == 0xC0,
           "Error: X25519 scratch _a.._f do not share one 256-byte page")
    ASSERT((ADDR(.ghash.reloc) & 0xFF) == 0,
           "Error: .ghash.reloc must be page-aligned (its loops compare low bytes)")
    ASSERT(SIZEOF(.ghash.reloc) <= 0x1FC,
           "Error: .ghash.reloc overlaps its tables at window + 0x1FC")
    ASSERT(SIZEOF(.ghash.wide.reloc) <= 1020,
           "Error: .ghash.wide.reloc exceeds safe-RAM overlay window")
    ASSERT(SIZEOF(.aes.encrypt.reloc) <= 1020,
           "Error: .aes.encrypt.reloc exceeds safe-RAM overlay window")
    ASSERT(SIZEOF(.aes.decrypt.reloc) <= 0x400,
           "Error: .aes.decrypt.reloc exceeds safe-RAM overlay window")
    ASSERT(SIZEOF(.saferam.rng) <= 0x400,
           "Error: .saferam.rng exceeds safe-RAM overlay window")
    ASSERT(SIZEOF(.powmod.reloc) <= 0x400,
           "Error: .powmod.reloc exceeds safe-RAM overlay window")
    ASSERT(SIZEOF(.sha256.reloc) <= 0x180,
           "Error: SHA-256 hot loop exceeds its 384-byte fastMem budget")
    ASSERT(SIZEOF(.sha384.reloc) <= 1020,
           "Error: SHA-384 schedule loop exceeds the 1020-byte fastMem window")
    ASSERT(_sha384_reloc_run_end + 93 <= 0xE30800 + 1020,
           "Error: SHA-512 fast-RAM scratch overflows overlay tail")
    ASSERT(SIZEOF(.saferam.rng) <= 1020,
           "Error: SHA-256 code plus RNG scratch exceeds 1020-byte fastMem")

        /* Debug info (kept out of loadable memory) */
    .debug_info 0 : { KEEP(*(.debug_info .debug_info.*)) }
    .debug_abbrev 0 : { KEEP(*(.debug_abbrev .debug_abbrev.*)) }
    .debug_line 0 : { KEEP(*(.debug_line .debug_line.*)) }
    .debug_line_str 0 : { KEEP(*(.debug_line_str .debug_line_str.*)) }
    .debug_str 0 : { KEEP(*(.debug_str .debug_str.*)) }
    .debug_str_offsets 0 : { KEEP(*(.debug_str_offsets .debug_str_offsets.*)) }
    .debug_addr 0 : { KEEP(*(.debug_addr .debug_addr.*)) }
    .debug_aranges 0 : { KEEP(*(.debug_aranges .debug_aranges.*)) }
    .debug_ranges 0 : { KEEP(*(.debug_ranges .debug_ranges.*)) }
    .debug_rnglists 0 : { KEEP(*(.debug_rnglists .debug_rnglists.*)) }
    .debug_loc 0 : { KEEP(*(.debug_loc .debug_loc.*)) }
    .debug_loclists 0 : { KEEP(*(.debug_loclists .debug_loclists.*)) }
    .debug_frame 0 : { KEEP(*(.debug_frame .debug_frame.*)) }
    .debug_macro 0 : { KEEP(*(.debug_macro .debug_macro.*)) }
    .debug_macinfo 0 : { KEEP(*(.debug_macinfo .debug_macinfo.*)) }
    .debug_names 0 : { KEEP(*(.debug_names .debug_names.*)) }
    .debug_pubnames 0 : { KEEP(*(.debug_pubnames .debug_pubnames.*)) }
    .debug_pubtypes 0 : { KEEP(*(.debug_pubtypes .debug_pubtypes.*)) }
    .debug_types 0 : { KEEP(*(.debug_types .debug_types.*)) }
    .debug_sup 0 : { KEEP(*(.debug_sup .debug_sup.*)) }
    .debug_cu_index 0 : { KEEP(*(.debug_cu_index .debug_cu_index.*)) }
    .debug_tu_index 0 : { KEEP(*(.debug_tu_index .debug_tu_index.*)) }
    .gdb_index 0 : { KEEP(*(.gdb_index)) }
    .debug_gdb_scripts 0 : { KEEP(*(.debug_gdb_scripts)) }

    .debug_abbrev.dwo 0 : { KEEP(*(.debug_abbrev.dwo .debug_abbrev.dwo.*)) }
    .debug_info.dwo 0 : { KEEP(*(.debug_info.dwo .debug_info.dwo.*)) }
    .debug_line.dwo 0 : { KEEP(*(.debug_line.dwo .debug_line.dwo.*)) }
    .debug_loclists.dwo 0 : { KEEP(*(.debug_loclists.dwo .debug_loclists.dwo.*)) }
    .debug_macro.dwo 0 : { KEEP(*(.debug_macro.dwo .debug_macro.dwo.*)) }
    .debug_rnglists.dwo 0 : { KEEP(*(.debug_rnglists.dwo .debug_rnglists.dwo.*)) }
    .debug_str.dwo 0 : { KEEP(*(.debug_str.dwo .debug_str.dwo.*)) }
    .debug_str_offsets.dwo 0 : { KEEP(*(.debug_str_offsets.dwo .debug_str_offsets.dwo.*)) }

    .eh_frame 0 : { KEEP(*(.eh_frame)) }
    .eh_frame_hdr 0 : { KEEP(*(.eh_frame_hdr)) }

    /DISCARD/ :
    {
        *(.runprgm.reloc)
        *(.comment)
        *(.note*)
    }
}
