/* Standalone crypto scratch for the static P-256 tests.
 *
 * - .crypto_scratch.p256 : P-256's small BSS state (the production linker
 *   script overlays it with the other primitives' members). Its large arrays
 *   live in a heap workspace that main.c allocates.
 * - .p256.reloc : the fast-RAM copy of the field-multiply MAC blocks. The
 *   production script overlays it at 0xE30800 (ti.cursorImage); here the same
 *   VMA is used with the load image placed right after .data, exactly like
 *   the shipped build. NOLOAD for the scratch so nothing is written to the
 *   .8xp. */
SECTIONS
{
    .crypto_scratch (NOLOAD) : ALIGN(4)
    {
        KEEP(*(.crypto_scratch.p256))
    } > bss

    .p256.mul.reloc 0xE30800 : AT (LOADADDR(.sha256.reloc) + SIZEOF(.sha256.reloc))
    {
        KEEP(*(.p256.mul.reloc))
    }
    _p256_mul_reloc_load_start = LOADADDR(.p256.mul.reloc);
    _p256_mul_reloc_len = SIZEOF(.p256.mul.reloc);
}
