; GHASH with 8-bit tables: about twice as fast as the nibble version in aes.s, for messages that are worth the 4.5 KB of
; tables.
;
; As in aes.s, X * H is a 31-byte carry-less product, one byte column at a time. Column k is the XOR over i of byte k - i
; of X[i] * H mod P. Each such byte has its own 256-byte page, with X[i] as the index:
;
;   page 0..15   byte 0..15 of v * H mod P
;   page 16, 17  what a product byte v at position 16 + m adds to bytes m and m + 1, as x^128 = 1 + x + x^2 + x^7
;
; For a given block every term reads at the same offset in all columns, so X[i] gets patched into the two chains once and
; only the page moves. The work and the pages are the same for every input. Only the offsets inside the tables depend on
; data, and those are in RAM, which has no cache.

	.assume adl=1

	.equ TERM, 4		; bytes per chain term
	.equ LOW_COLUMN, 17	; bytes per low column
	.equ FOLD0, 8		; offsets of the patched operands in it
	.equ FOLD1, 12

; void ghash_wide_prepare(const uint8_t h[16], uint8_t *tables)
; tables: 18 * 256 bytes on a 256-byte boundary that do not cross a 64 KB boundary. They are key material.
; ghash_wide_wipe must follow the last use. Replaces whatever else is in fast RAM.
	.section .text,"ax",@progbits
	.global _ghash_wide_prepare
	.type _ghash_wide_prepare,@function
_ghash_wide_prepare:
	ld	hl, _ghash_wide_reloc_load_start
	ld	de, _ghash_wide_reloc_run_start
	ld	bc, _ghash_wide_reloc_len
	ldir
	push	ix
	ld	ix, 0
	add	ix, sp
	ld	iy, (ix + 9)
	ld	(_ghash_wide_tables), iy
	ld	hl, (ix + 6)
	ld	de, _ghash_wide_value
	ld	c, 16
	ldir

	; v * H for v = 0x80, 0x40, .. 1, one byte per page
	ld	c, 0x80
.Lbasis:
	ld	hl, (ix + 9)
	ld	l, c
	ld	de, _ghash_wide_value
	ld	b, 16
.Lscatter:
	ld	a, (de)
	ld	(hl), a
	inc	de
	inc	h
	djnz	.Lscatter
	; the value times x
	ld	hl, _ghash_wide_value
	ld	b, 16
	or	a, a
.Ltimes_x:
	rr	(hl)
	inc	hl
	djnz	.Ltimes_x
	sbc	a, a
	and	a, 0xE1
	ld	hl, _ghash_wide_value
	xor	a, (hl)
	ld	(hl), a
	srl	c
	jr	nz, .Lbasis

	ld	de, .Lfolds
	ld	hl, (ix + 9)
	ld	a, h
	add	a, 16
	ld	h, a
	call	.Lcopy_folds
	inc	h
	call	.Lcopy_folds

	; table[p + v] = table[p] ^ table[v] for v < p
	ld	hl, (ix + 9)
	ld	a, 18
.Lpage:
	push	af
	ld	l, 0
	ld	(hl), l
	push	hl
	pop	de
	ld	b, 1
.Lpower:
	ld	e, b
	ld	a, (de)
	ld	c, a
	push	bc
	ld	l, 0
.Lentry:
	ld	a, (hl)
	xor	a, c
	ld	(de), a
	inc	l
	inc	e
	djnz	.Lentry
	pop	bc
	sla	b
	jr	nz, .Lpower
	inc	h
	pop	af
	dec	a
	jr	nz, .Lpage
	pop	ix
	ret

; Entries 0x80, 0x40, .. 1 of page HL from DE
.Lcopy_folds:
	ld	l, 0x80
.Lcopy_fold:
	ld	a, (de)
	ld	(hl), a
	inc	de
	srl	l
	jr	nz, .Lcopy_fold
	ret

.Lfolds:
	.db	0xE1, 0x70, 0x38, 0x1C, 0x0E, 0x07, 0x03, 0x01
	.db	0x00, 0x80, 0x40, 0x20, 0x10, 0x08, 0x84, 0xC2

; void ghash_wide_wipe(void)
; Clears the code with its patched offsets. The caller wipes the tables.
	.section .text,"ax",@progbits
	.global _ghash_wide_wipe
	.type _ghash_wide_wipe,@function
_ghash_wide_wipe:
	ld	hl, 0xFF0000
	ld	de, _ghash_wide_reloc_run_start
	ld	bc, _ghash_wide_reloc_len
	ldir
	ret

	.section .ghash.wide.reloc, "ax", @progbits
; X[15], X[14], .. X[0] with rising pages. Column k starts at X[k] with page 0.
.Lrising:
	.rept	16
	ld	l, 0
	xor	a, (hl)
	inc	h
	.endr
	ret
; X[0], X[1], .. X[15] with falling pages. Column k starts at X[k - 15] with page 15.
.Lfalling:
	.rept	16
	ld	l, 0
	xor	a, (hl)
	dec	h
	.endr
	ret

; void ghash_wide_blocks(uint8_t acc[16], const uint8_t *data, size_t blocks)
; blocks != 0. Needs ghash_wide_prepare.
	.global _ghash_wide_blocks
	.type _ghash_wide_blocks,@function
_ghash_wide_blocks:
	push	ix
	ld	iy, 0
	add	iy, sp
	ld	ix, (iy + 6)
	ld	hl, (_ghash_wide_tables)
	ld	b, h		; page 0
	ld	a, h
	add	a, 15
	ld	c, a		; page 15
	inc	a
	ld	d, a		; page 16
.Lblock:
	ld	hl, (iy + 9)
	.irp	i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
	ld	a, (hl)
	xor	a, (ix + \i)
	ld	(.Lrising + TERM * (15 - \i) + 1), a
	ld	(.Lfalling + TERM * \i + 1), a
	inc	hl
	.endr
	ld	(iy + 9), hl
	ld	hl, (_ghash_wide_tables)	; the upper byte for all pages

	; columns 16 + m, into the low columns that they fold into
	.irp	m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14
	ld	h, c
	xor	a, a
	call	.Lfalling + TERM * (\m + 1)
	ld	(.Llow + LOW_COLUMN * \m + FOLD0), a
	ld	(.Llow + LOW_COLUMN * (\m + 1) + FOLD1), a
	.endr
.Llow:
	.irp	k, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
	ld	h, b
	xor	a, a
	call	.Lrising + TERM * (15 - \k)
	ld	h, d
	ld	l, 0
	xor	a, (hl)
	inc	h
	ld	l, 0
	xor	a, (hl)
	ld	(ix + \k), a
	.endr
.Llow_end:

	ld	hl, (iy + 12)
	dec	hl
	ld	(iy + 12), hl
	add	hl, de		; HL = 0 ?
	or	a, a
	sbc	hl, de
	jp	nz, .Lblock
	pop	ix
	ret

_ghash_wide_tables:
	.space	3
_ghash_wide_value:
	.space	16

	.if .Llow_end - .Llow != 16 * LOW_COLUMN
	.error "LOW_COLUMN is wrong"
	.endif
