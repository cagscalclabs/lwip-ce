;--------------------------------------------
; AES eZ80 implementation
; Author: calc84maniac
;--------------------------------------------

	.assume adl=1

	.equ AES_BLOCK_SIZE, 16
	; must be consistent with struct tls_aes_context in aes.h
	.equ CTX_KEYSIZE_OFFSET, 1
	.equ CTX_ROUNDKEYS_OFFSET, 4

	; fast-RAM layout next to the code images (bounds checked in the linker script)
	.equ _ghash_m, _ghash_chain + 0x1FC
	.equ _ghash_m4, _ghash_m + 256

	.equ ti.frameset0, 000130h
	.extern __frameset0

	.section .text,"ax",@progbits
	.global _aes_xor_buf
	.type _aes_xor_buf,@function
_aes_xor_buf:
	pop	iy
	pop	hl
	pop	de
	pop	bc
	push	bc
	push	de
	push	hl

	ld	b, c
	inc	b
	srl	b
	jr	nc, .Lxor_buf_start
	ret	z
.Lxor_buf_loop:
	ld	a, (de)
	xor	a, (hl)
	ld	(de), a
	inc	hl
	inc	de
.Lxor_buf_start:
	ld	a, (de)
	xor	a, (hl)
	ld	(de), a
	inc	hl
	inc	de
	djnz	.Lxor_buf_loop
	jp	(iy)

	.section .text,"ax",@progbits
	.global _aes_prepare_encrypt
	.type _aes_prepare_encrypt,@function
_aes_prepare_encrypt:
	ld	hl, _aes_encrypt_reloc_load_start
	ld	de, _aes_encrypt_reloc_run_start
	ld	bc, _aes_encrypt_reloc_len
	ldir
	ret

; void aes_ctr_blocks(struct tls_aes_context *ctx, const uint8_t *in,
;                     uint8_t *out, size_t blocks, uint8_t *ctr, uint8_t *ks)
; out = in ^ E(ctr++) for whole blocks; in == out is allowed. blocks != 0.
; The counter is the 32-bit big-endian word at the end of ctr. ks receives
; each keystream block. Needs aes_prepare_encrypt.
	.section .text,"ax",@progbits
	.global _aes_ctr_blocks
	.type _aes_ctr_blocks,@function
_aes_ctr_blocks:
	push	ix
	ld	ix, 0
	add	ix, sp
.Lctr_block:
	ld	hl, (ix + 6)
	push	hl	; ctx
	ld	hl, (ix + 21)
	push	hl	; ks
	ld	hl, (ix + 18)
	push	hl	; ctr
	call	_aes_encrypt_block
	pop	hl	; HL = ctr
	pop	de	; DE = ks
	pop	bc
	; increment the counter word; the carry chain is over public data
	ld	bc, 15
	add	hl, bc
	inc	(hl)
	jr	nz, .Lctr_inc_done
	dec	hl
	inc	(hl)
	jr	nz, .Lctr_inc_done
	dec	hl
	inc	(hl)
	jr	nz, .Lctr_inc_done
	dec	hl
	inc	(hl)
.Lctr_inc_done:
	; out = in ^ ks
	ld	hl, (ix + 9)
	ld	iy, (ix + 12)
	.set	i, 0
	.rept	16
	ld	a, (de)
	xor	a, (hl)
	ld	(iy + i), a
	inc	hl
	inc	de
	.set	i, i + 1
	.endr
	ld	(ix + 9), hl
	lea	iy, iy + 16
	ld	(ix + 12), iy
	ld	hl, (ix + 15)
	ld	de, -1
	add	hl, de
	ld	(ix + 15), hl
	add	hl, de	; carry unless HL was 0
	jp	c, .Lctr_block
	pop	ix
	ret

; void aes_prepare_ghash(const uint8_t *h)
; Loads the GHASH code into fast RAM and builds its two tables from H:
;   M[n]  = n * H          (nibble n, bit 3 = x^0)
;   M4[n] = n * H * x^4
; The tables are key material: aes_ghash_wipe must follow the last use.
	.section .text,"ax",@progbits
	.global _aes_prepare_ghash
	.type _aes_prepare_ghash,@function
_aes_prepare_ghash:
	ld	hl, _ghash_reloc_load_start
	ld	de, _ghash_reloc_run_start
	ld	bc, _ghash_reloc_len
	ldir
	ld	hl, 3
	add	hl, sp
	ld	hl, (hl)
	ld	de, _ghash_m + 8 * 16
	ld	c, 16
	ldir
	; entries 4, 2, 1 of M, then 8, 4, 2, 1 of M4
	.irp	src_dst, 8, 4, 2
	ld	hl, _ghash_m + \src_dst * 16
	ld	de, _ghash_m + \src_dst * 8
	call	_ghash_mulx
	.endr
	ld	hl, _ghash_m + 1 * 16
	ld	de, _ghash_m4 + 8 * 16
	call	_ghash_mulx
	.irp	src_dst, 8, 4, 2
	ld	hl, _ghash_m4 + \src_dst * 16
	ld	de, _ghash_m4 + \src_dst * 8
	call	_ghash_mulx
	.endr
	ld	hl, _ghash_m
	call	_ghash_fill
	ld	hl, _ghash_m4
	jp	_ghash_fill

; void aes_ghash_wipe(void)
; Clears the tables and the nibble offsets patched into the column code.
	.section .text,"ax",@progbits
	.global _aes_ghash_wipe
	.type _aes_ghash_wipe,@function
_aes_ghash_wipe:
	ld	hl, _ghash_m
	ld	de, _ghash_m + 1
	ld	bc, 2 * 256 - 1
	ld	(hl), 0
	ldir
	ld	hl, _ghash_reloc_run_start
	ld	de, _ghash_reloc_run_start + 1
	ld	bc, 16 * 6 - 1
	ld	(hl), 0
	ldir
	ret

	.section .text,"ax",@progbits
	.global _aes_prepare_decrypt
	.type _aes_prepare_decrypt,@function
_aes_prepare_decrypt:
	ld	hl, _aes_decrypt_reloc_load_start
	ld	de, _aes_decrypt_reloc_run_start
	ld	bc, _aes_decrypt_reloc_len
	ldir
	ret

	.section .text,"ax",@progbits
	.global _aes_key_schedule
	.type _aes_key_schedule,@function
_aes_key_schedule:
	call	__frameset0
	ld	de, (ix + 6)	; DE = round_keys
	ld	hl, (ix + 9)	; HL = key
	ld	bc, (ix + 12)	; BC = key_len
	ld	a, c
	push	de
	; copy key to round_keys
	ldir

	rrca
	ld	c, a	; C = key_len / 2
	rrca		; A = key_len / 4
	ld	l, a
	inc	l	; L = key_len / 4 + 1
	ld	h, $8D	; H = 1 / x in galois field
	ex	(sp), hl	; HL = start of round keys

	add	a, c
	add	a, 28
	ld	ixl, a	; IXL = key_len * 3 / 4 + 28

	push	de
	pop	iy	; IY = round_keys + key_len
	; load previous word into BC:DE
	ld	de, (iy - 4)
	ld	bc, (iy - 2)

	; first word is always at the mod point
.Lkey_schedule_next_mod:
	ex	(sp), iy
	; IYH = previous round constant
	; IYL = key_len / 4 + 1, plus $80 if 256-bit and current word
	;       index is not a multiple of 8
	push	hl
	; SBox Word
	ld	hl, _aes_sbox + (8 + 1)
	ld	a, iyl
	cp	a, l	; check if key is 256-bit (IYL == $09 or IYL == $89)
	; replace each byte of the previous word using the SBox
	ld	l, e
	ld	e, (hl)
	ld	l, d
	ld	d, (hl)
	ld	l, c
	ld	c, (hl)
	ld	l, b
	ld	b, (hl)
	jr	c, .Lkey_schedule_not_256
	; 256-bit key case
	sub	a, $80	; check and track whether word index is is a multiple of 8
	ld	iyl, a
	ld	a, 4 + 1	; next word mod is always in 4 words
.Lkey_schedule_not_256:
	ld	ixh, a	; IXH = number of words until next mod, plus 1
	; if 256-bit and not a multiple of 8, skip rotation and round constant
	jr	nc, .Lkey_schedule_no_con
	; multiply previous round constant by x in galois field
	ld	a, iyh
	add	a, a
	ld	l, a
	sbc	a, a
	and	a, $1B
	xor	a, l
	ld	iyh, a
	; rotate left, and XOR round constant
	xor	a, d
	ld	d, c
	ld	c, b
	ld	b, e
	ld	e, a
.Lkey_schedule_no_con:
	pop	hl
	ex	(sp), iy

.Lkey_schedule_loop:
	; check if next mod has arrived
	dec	ixh
	jr	z, .Lkey_schedule_next_mod

	; XOR word from (key_len / 4) words ago
	ld	a, (hl)
	xor	a, e
	ld	e, a
	inc	hl
	ld	a, (hl)
	xor	a, d
	ld	d, a
	inc	hl
	ld	a, (hl)
	xor	a, c
	ld	c, a
	inc	hl
	ld	a, (hl)
	xor	a, b
	ld	b, a
	inc	hl

	; write to next word
	ld	(iy + 0), de
	ld	(iy + 2), c
	ld	(iy + 3), b
	lea	iy, iy + 4

	; check if all words have been processed
	dec	ixl
	jr	nz, .Lkey_schedule_loop
	pop	hl
	pop	ix
	ret

	.section .aes.encrypt.reloc, "ax", @progbits

_aes_encrypt_reloc_run_start:

	; must be first in the section, assumes 256-byte alignment
_aes_sbox:
	.db 0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76
	.db 0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0
	.db 0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15
	.db 0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75
	.db 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84
	.db 0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF
	.db 0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8
	.db 0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2
	.db 0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73
	.db 0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB
	.db 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79
	.db 0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08
	.db 0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A
	.db 0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E
	.db 0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF
	.db 0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16

	; must directly follow the S-box: xtime, i.e. 2 * i in GF(2^8)
_aes_xtime:
	.db 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0E, 0x10, 0x12, 0x14, 0x16, 0x18, 0x1A, 0x1C, 0x1E
	.db 0x20, 0x22, 0x24, 0x26, 0x28, 0x2A, 0x2C, 0x2E, 0x30, 0x32, 0x34, 0x36, 0x38, 0x3A, 0x3C, 0x3E
	.db 0x40, 0x42, 0x44, 0x46, 0x48, 0x4A, 0x4C, 0x4E, 0x50, 0x52, 0x54, 0x56, 0x58, 0x5A, 0x5C, 0x5E
	.db 0x60, 0x62, 0x64, 0x66, 0x68, 0x6A, 0x6C, 0x6E, 0x70, 0x72, 0x74, 0x76, 0x78, 0x7A, 0x7C, 0x7E
	.db 0x80, 0x82, 0x84, 0x86, 0x88, 0x8A, 0x8C, 0x8E, 0x90, 0x92, 0x94, 0x96, 0x98, 0x9A, 0x9C, 0x9E
	.db 0xA0, 0xA2, 0xA4, 0xA6, 0xA8, 0xAA, 0xAC, 0xAE, 0xB0, 0xB2, 0xB4, 0xB6, 0xB8, 0xBA, 0xBC, 0xBE
	.db 0xC0, 0xC2, 0xC4, 0xC6, 0xC8, 0xCA, 0xCC, 0xCE, 0xD0, 0xD2, 0xD4, 0xD6, 0xD8, 0xDA, 0xDC, 0xDE
	.db 0xE0, 0xE2, 0xE4, 0xE6, 0xE8, 0xEA, 0xEC, 0xEE, 0xF0, 0xF2, 0xF4, 0xF6, 0xF8, 0xFA, 0xFC, 0xFE
	.db 0x1B, 0x19, 0x1F, 0x1D, 0x13, 0x11, 0x17, 0x15, 0x0B, 0x09, 0x0F, 0x0D, 0x03, 0x01, 0x07, 0x05
	.db 0x3B, 0x39, 0x3F, 0x3D, 0x33, 0x31, 0x37, 0x35, 0x2B, 0x29, 0x2F, 0x2D, 0x23, 0x21, 0x27, 0x25
	.db 0x5B, 0x59, 0x5F, 0x5D, 0x53, 0x51, 0x57, 0x55, 0x4B, 0x49, 0x4F, 0x4D, 0x43, 0x41, 0x47, 0x45
	.db 0x7B, 0x79, 0x7F, 0x7D, 0x73, 0x71, 0x77, 0x75, 0x6B, 0x69, 0x6F, 0x6D, 0x63, 0x61, 0x67, 0x65
	.db 0x9B, 0x99, 0x9F, 0x9D, 0x93, 0x91, 0x97, 0x95, 0x8B, 0x89, 0x8F, 0x8D, 0x83, 0x81, 0x87, 0x85
	.db 0xBB, 0xB9, 0xBF, 0xBD, 0xB3, 0xB1, 0xB7, 0xB5, 0xAB, 0xA9, 0xAF, 0xAD, 0xA3, 0xA1, 0xA7, 0xA5
	.db 0xDB, 0xD9, 0xDF, 0xDD, 0xD3, 0xD1, 0xD7, 0xD5, 0xCB, 0xC9, 0xCF, 0xCD, 0xC3, 0xC1, 0xC7, 0xC5
	.db 0xFB, 0xF9, 0xFF, 0xFD, 0xF3, 0xF1, 0xF7, 0xF5, 0xEB, 0xE9, 0xEF, 0xED, 0xE3, 0xE1, 0xE7, 0xE5

	.global _aes_encrypt_block
	.type _aes_encrypt_block,@function
; void aes_encrypt_block(const uint8_t *in, uint8_t *out, struct tls_aes_context *ctx)
;
; Each middle round merges SubBytes, ShiftRows, MixColumns and AddRoundKey.
; For a column with S-box outputs s0..s3 and round key k:
;   out[r] = xtime(s[r] ^ s[r+1]) ^ s[r+1] ^ s[r+2] ^ s[r+3] ^ k[r]
; Every table lookup is a byte read from the two fast-RAM pages holding the
; S-box and xtime; there is no data cache, so their time does not depend on
; the index, and nothing branches on data.
; The states of all rounds are written one after another into a stack buffer
; (scrubbed by tls_crypto_guard_disable), so no round copies its state.
_aes_encrypt_block:
	call	ti.frameset0	; app __frameset0 does not currently relocate properly
	ld	hl, -14 * AES_BLOCK_SIZE
	add	hl, sp
	ld	sp, hl
	push	hl
	pop	iy	; IY = state
	ex	de, hl	; DE = state

	ld	hl, (ix + 6)	; HL = in
	ld	bc, (ix + 9)
	push	bc	; out
	ld	ix, (ix + 12)	; IX = context
	push	hl
	ld	hl, (ix + CTX_KEYSIZE_OFFSET)	; HL = keysize
	add	hl, hl
	add	hl, hl
	add	hl, hl
	ld	a, h	; A = keysize / 32 (4, 6, or 8)
	add	a, 5	; A = middle rounds (9, 11, or 13)
	ld	c, a
	pop	hl

	; initial AddRoundKey
	ld	b, AES_BLOCK_SIZE
.Lencrypt_first_key:
	ld	a, (hl)
	xor	a, (ix + CTX_ROUNDKEYS_OFFSET)
	ld	(de), a
	inc	hl
	inc	de
	inc	ix
	djnz	.Lencrypt_first_key

	lea	ix, ix + CTX_ROUNDKEYS_OFFSET	; IX = round key 1
	ld	a, c
	ld	hl, _aes_sbox
.Lencrypt_round:
	push	af
	.set	col, 0
	.rept	4
	ld	l, (iy + col)
	ld	b, (hl)	; s0
	ld	l, (iy + ((col + 5) & 15))
	ld	c, (hl)	; s1
	ld	l, (iy + ((col + 10) & 15))
	ld	d, (hl)	; s2
	ld	l, (iy + ((col + 15) & 15))
	ld	e, (hl)	; s3
	inc	h	; HL -> xtime
	ld	a, b
	xor	a, c
	ld	l, a
	ld	a, (hl)
	xor	a, c
	xor	a, d
	xor	a, e
	xor	a, (ix + col)
	ld	(iy + 16 + col), a
	ld	a, c
	xor	a, d
	ld	l, a
	ld	a, (hl)
	xor	a, d
	xor	a, e
	xor	a, b
	xor	a, (ix + col + 1)
	ld	(iy + 17 + col), a
	ld	a, d
	xor	a, e
	ld	l, a
	ld	a, (hl)
	xor	a, e
	xor	a, b
	xor	a, c
	xor	a, (ix + col + 2)
	ld	(iy + 18 + col), a
	ld	a, e
	xor	a, b
	ld	l, a
	ld	a, (hl)
	xor	a, b
	xor	a, c
	xor	a, d
	xor	a, (ix + col + 3)
	ld	(iy + 19 + col), a
	dec	h	; HL -> S-box
	.set	col, col + 4
	.endr
	lea	iy, iy + AES_BLOCK_SIZE
	lea	ix, ix + AES_BLOCK_SIZE
	pop	af
	dec	a
	jp	nz, .Lencrypt_round

	; last round: SubBytes, ShiftRows, AddRoundKey
	pop	de	; DE = out
	.set	i, 0
	.rept	AES_BLOCK_SIZE
	ld	l, (iy + ((i * 5) & 15))
	ld	a, (hl)
	xor	a, (ix + i)
	ld	(de), a
	inc	de
	.set	i, i + 1
	.endr
	ld	hl, 14 * AES_BLOCK_SIZE
	add	hl, sp
	ld	sp, hl
	pop	ix
	ret

; GHASH over whole blocks, run from fast RAM.
;
; X * H is computed as a 31-byte carry-less product, one byte column at a
; time, from the top down. Column k is the XOR over i of
;   M[X[i] >> 4][k - i] ^ M4[X[i] & 15][k - i]
; For a given block the address of term i moves by one byte per column, so its
; offset (16 * nibble - i - 113, always within a signed byte) is patched into
; the chain once and only IX and IY move. Columns 30..16 use the first terms of
; the chain, columns 15..0 the last ones. Bytes above x^128 are folded back
; with x^128 = 1 + x + x^2 + x^7 as they are produced.
; Work and addresses' pages are the same for every input; only the offsets
; inside the uncached tables depend on data.
	.section .ghash.reloc, "ax", @progbits

_ghash_reloc_run_start:
	; must be first in the section, assumes 256-byte alignment
_ghash_chain:
	.rept	16
	xor	a, (ix + 0)
	xor	a, (iy + 0)
	.endr
	ret
.Lghash_jp_hl:
	jp	(hl)

; void ghash_blocks(uint8_t acc[16], const uint8_t *data, size_t blocks)
; blocks != 0. Needs aes_prepare_ghash.
	.global _ghash_blocks
	.type _ghash_blocks,@function
_ghash_blocks:
	push	ix
	ld	iy, 0
	add	iy, sp
	push	iy
.Lghash_block:
	; patch the chain with the nibbles of acc ^ data, term i = 15 first
	ld	hl, (iy + 9)
	ld	bc, 16
	add	hl, bc
	ld	(iy + 9), hl
	dec	hl
	ld	de, (iy + 6)
	ex	de, hl
	ld	c, 15
	add	hl, bc
	ex	de, hl
	ld	ix, _ghash_chain
	ld	c, -128
.Lghash_patch:
	ld	a, (de)
	xor	a, (hl)
	dec	hl
	dec	de
	ld	b, a
	and	a, $F0
	add	a, c
	ld	(ix + 2), a
	ld	a, b
	add	a, a
	add	a, a
	add	a, a
	add	a, a
	add	a, c
	ld	(ix + 5), a
	lea	ix, ix + 6
	inc	c
	ld	a, c
	cp	a, -112
	jr	nz, .Lghash_patch

	; columns 30..16
	ld	hl, 16
	add	hl, de
	ex	de, hl	; DE = acc + 15
	xor	a, a
	ld	(de), a
	ld	ix, _ghash_m + 113 + 30
	ld	iy, _ghash_m4 + 113 + 30
	ld	hl, _ghash_chain + 6
.Lghash_high:
	ld	(hl), $C9	; ret
	xor	a, a
	call	_ghash_chain
	ld	(hl), $DD	; back to xor a, (ix + d)
	ex	de, hl
	ld	c, a
	add	a, a
	ld	b, a
	xor	a, c
	rrca
	rrca
	and	a, $C0
	xor	a, b
	ld	b, a	; B = the part that lands one byte lower in power
	xor	a, (hl)
	ld	(hl), a
	dec	hl
	ld	a, c
	rlca
	xor	a, c
	ld	c, a
	rrca
	rrca
	xor	a, c
	xor	a, b
	ld	(hl), a
	ex	de, hl
	dec	ix
	dec	iy
	ld	bc, 6
	add	hl, bc
	ld	a, l
	cp	a, 16 * 6
	jr	nz, .Lghash_high

	; columns 15..0
	ld	hl, 15
	add	hl, de
	ex	de, hl
	ld	hl, _ghash_chain
.Lghash_low:
	ld	a, (de)
	call	.Lghash_jp_hl
	ld	(de), a
	dec	de
	dec	ix
	dec	iy
	add	hl, bc
	ld	a, l
	cp	a, 16 * 6
	jr	nz, .Lghash_low

	pop	iy
	push	iy
	ld	hl, (iy + 12)
	ld	de, -1
	add	hl, de
	ld	(iy + 12), hl
	add	hl, de	; carry unless HL was 0
	jp	c, .Lghash_block
	pop	iy
	pop	ix
	ret

; DE[16] = HL[16] * x
_ghash_mulx:
	push	de
	ld	b, 16
	or	a, a
.Lmulx_loop:
	ld	a, (hl)
	rra
	ld	(de), a
	inc	hl
	inc	de
	djnz	.Lmulx_loop
	pop	hl
	sbc	a, a
	and	a, $E1
	xor	a, (hl)
	ld	(hl), a
	ret

; Fill table HL: entry 0 = 0, entry a + b = entry a ^ entry b, given 1, 2, 4, 8
_ghash_fill:
	push	ix
	push	hl
	xor	a, a
	ld	b, 16
.Lfill_zero:
	ld	(hl), a
	inc	hl
	djnz	.Lfill_zero
	pop	hl
	.irp	p, 2, 4, 8
	push	hl
	ld	bc, 16
	add	hl, bc
	ex	de, hl	; DE = entry 1, 2, ...
	pop	hl
	push	hl
	ld	bc, \p * 16
	add	hl, bc	; HL = entry p
	ld	c, \p - 1
	call	.Lfill_group
	pop	hl
	.endr
	pop	ix
	ret
.Lfill_group:
	push	hl
	pop	ix
	lea	ix, ix + 16	; IX = entry p + 1, ...
.Lfill_entry:
	push	hl
	ld	b, 16
.Lfill_byte:
	ld	a, (de)
	xor	a, (hl)
	ld	(ix + 0), a
	inc	de
	inc	hl
	inc	ix
	djnz	.Lfill_byte
	pop	hl
	dec	c
	jr	nz, .Lfill_entry
	ret

	.section .aes.decrypt.reloc, "ax", @progbits

_aes_decrypt_reloc_run_start:

	; must be first in the section, assumes 256-byte alignment
_aes_invsbox:
	.db 0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB
	.db 0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB
	.db 0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E
	.db 0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25
	.db 0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92
	.db 0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84
	.db 0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06
	.db 0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B
	.db 0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73
	.db 0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E
	.db 0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B
	.db 0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4
	.db 0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F
	.db 0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF
	.db 0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61
	.db 0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D

	.global _aes_decrypt_block
	.type _aes_decrypt_block,@function
_aes_decrypt_block:
	call	ti.frameset0	; app __frameset0 does not currently relocate properly

	; copy in block to out block (works for in-place decrypt)
	ld	hl, (ix + 6)	; HL = in
	ld	iy, (ix + 9)	; IY = out
	lea	de, iy + 0
	ld	bc, AES_BLOCK_SIZE
	ldir

	ld	ix, (ix + 12)	; IX = context
	ld	hl, (ix + CTX_KEYSIZE_OFFSET)	; HL = keysize
	add	hl, hl
	add	hl, hl
	add	hl, hl
	ld	a, h	; A = keysize / 32 (4, 6, or 8)
	add	a, 6	; A = number of rounds (10, 12, or 14)
	push	af
	ld	b, a
	ld	c, AES_BLOCK_SIZE
	mlt	bc
	add	ix, bc	; IX = pointer to last round key (minus 4)

	; AddRoundKey
	lea	hl, ix + 16 + CTX_ROUNDKEYS_OFFSET	; HL = pointer past end of last round key
	ld	b, AES_BLOCK_SIZE / 4
.Ldecrypt_add_last_round_key:
	.rept	4
	dec	hl
	dec	de
	ld	a, (de)
	xor	a, (hl)
	ld	(de), a
	.endr
	djnz	.Ldecrypt_add_last_round_key

	jr	.Ldecrypt_start

.Ldecrypt_loop:
	push	af

	; InvMixColumns
	ld	b, AES_BLOCK_SIZE / 4
.Linv_mix_columns:
	ld	hl, (iy + 0)	; L = a, H = b
	ld	de, (iy + 2)	; E = c, D = d

	ld	a, l
	xor	a, h
	xor	a, e
	xor	a, d
	ld	d, a	; D = (a+b+c+d)
	add	a, a
	ld	c, a
	sbc	a, a
	and	a, $1B
	xor	a, c	; A = (a+b+c+d)*x
	xor	a, l
	xor	a, e
	ld	e, a	; E = (a+b+c+d)*x + (a+c)
	add	a, a
	ld	c, a
	sbc	a, a
	and	a, $1B
	xor	a, c	; A = (a+b+c+d)*x^2 + (a+c)*x
	xor	a, l
	xor	a, h
	ld	c, a	; C = (a+b+c+d)*x^2 + (a+c)*x + (a+b)
	add	a, a
	ld	h, a
	sbc	a, a
	and	a, $1B
	xor	a, h	; A = (a+b+c+d)*x^3 + (a+c)*x^2 + (a+b)*x
	xor	a, d	; A = (a+b+c+d)*x^3 + (a+c)*x^2 + (a+b)*x + (a+b+c+d)
	xor	a, l
	ld	l, a	; L = (a+b+c+d)*x^3 + (a+c)*x^2 + (a+b)*x + (b+c+d)

	xor	a, c
	ld	h, a	; H = (a+b+c+d)*x^3 + (b+d)*x^2 + (b+c)*x + (a+c+d)

	ld	a, l	; A = (a+b+c+d)*x^3 + (a+c)*x^2 + (a+b)*x + (b+c+d)
	xor	a, e	; A = (a+b+c+d)*x^3 + (a+c)*x^2 + (c+d)*x + (a+b+d)

	ld	(iy + 0), hl
	ld	(iy + 2), a
	xor	a, c	; A = (a+b+c+d)*x^3 + (b+d)*x^2 + (a+d)*x + (d)
	xor	a, d	; A = (a+b+c+d)*x^3 + (b+d)*x^2 + (a+d)*x + (a+b+c)
	ld	(iy + 3), a

	lea	iy, iy + 4
	djnz	.Linv_mix_columns
	lea	iy, iy - 16

.Ldecrypt_start:
	; InvSubBytes
	lea	hl, iy + 0
	ld	de, _aes_invsbox + (AES_BLOCK_SIZE / 4)
	ld	b, e
.Ldecrypt_subbytes:
	.rept	4
	ld	e, (hl)
	ld	a, (de)
	ld	(hl), a
	inc	hl
	.endr
	djnz	.Ldecrypt_subbytes

	; InvShiftRows
	pea	ix - AES_BLOCK_SIZE	; advance IX to previous round key

	; load rows 1-3 of all 4 columns into HL, DE, BC, IX
	; registers will be stored back rotated right by 3 columns,
	; so the rows in each register will be rotated relative to that
	ld	hl, (iy + 0*4 + 1)
	ld	de, (iy + 1*4 + 1)
	ld	bc, (iy + 2*4 + 1)
	ld	ix, (iy + 3*4 + 1)

	; rotate row 1 left by 2 columns (will be stored rotated right by 1)
	ld	a, ixl
	ld	ixl, e
	ld	e, a
	ld	a, c
	ld	c, l
	ld	l, a

	; rotate row 1 left by 1 column (will be stored rotated right by 2)
	ld	a, h
	ld	h, d
	ld	d, b
	ld	b, ixh
	ld	ixh, a

	; store all 3 rows rotated right by 3 columns
	ld	(iy + 0*4 + 1), de
	ld	(iy + 1*4 + 1), bc
	ld	(iy + 2*4 + 1), ix
	ld	(iy + 3*4 + 1), hl
	pop	ix

	; AddRoundKey
	lea	hl, iy + 0
	lea	de, ix + CTX_ROUNDKEYS_OFFSET
	ld	b, AES_BLOCK_SIZE / 4
.Ldecrypt_add_round_key:
	.rept	4
	ld	a, (de)
	xor	a, (hl)
	ld	(hl), a
	inc	hl
	inc	de
	.endr
	djnz	.Ldecrypt_add_round_key

	pop	af
	dec	a
	jp	nz, .Ldecrypt_loop

	pop	ix
	ret
