; u16_t lwip_ce_chksum(const void *dataptr, int len)
;
; One's-complement sum of len (0..65535) bytes read as little-endian 16-bit
; words, not inverted (LWIP_CHKSUM in lwipopts.h). An odd last byte is the low
; half of a word. The result is 0 only if every byte is 0.
;
; HL sums the even bytes and IY the odd ones; at most 32768 * 255 each, so
; neither overflows 24 bits.

	.assume adl=1

	.section .text,"ax",@progbits
	.global _lwip_ce_chksum
	.type _lwip_ce_chksum,@function
_lwip_ce_chksum:
	ld	iy, 0
	lea	de, iy + 0	; DE = 0: only E is loaded below
	add	iy, sp
	ld	hl, (iy + 6)	; HL = len
	ld	bc, (iy + 3)
	push	ix
	push	bc
	pop	ix		; IX = data
	ld	c, l		; C = len & 255, for the tail
	; HL = len / 16
	ld	a, l
	.rept	4
	srl	h
	rra
	.endr
	ld	l, a
	ld	iy, 0
	ld	b, l
	ld	a, h		; A:B = blocks
	ld	hl, 0
	; djnz counts B, A counts the 256s; B = 0 means a full 256
	inc	b
	dec	b
	jr	z, .Lno_partial
	inc	a
.Lno_partial:
	or	a, a
	jr	z, .Ltail
.Lblock:
	.set	o, 0
	.rept	8
	ld	e, (ix + o)
	add	hl, de
	ld	e, (ix + o + 1)
	add	iy, de
	.set	o, o + 2
	.endr
	lea	ix, ix + 16
	djnz	.Lblock
	dec	a
	jr	nz, .Lblock
.Ltail:
	ld	a, c
	and	a, 15
	srl	a		; carry = odd byte
	ld	b, a
	ld	a, c		; bit 0 is needed after the loop
	jr	z, .Lodd
.Lpair:
	ld	e, (ix + 0)
	add	hl, de
	ld	e, (ix + 1)
	add	iy, de
	lea	ix, ix + 2
	djnz	.Lpair
.Lodd:
	rra
	jr	nc, .Lfold
	ld	e, (ix + 0)
	add	hl, de
.Lfold:
	pop	ix
	; sum = HL + 256 * IY. Modulo 65535, 256 * IY = IYL * 256 + (IY >> 8).
	push	hl
	push	iy
	ld	iy, 0
	add	iy, sp
	ld	d, (iy + 0)
	ld	e, 0
	add	hl, de		; + IYL * 256
	ld	de, 0
	ld	e, (iy + 1)
	ld	d, (iy + 2)
	add	hl, de		; + IY >> 8
	ld	(iy + 3), hl
	ld	a, (iy + 5)	; bits 23..16
	pop	de
	pop	de
	; fold twice; the second one can only add the carry of the first
	ld	de, 0
	ld	e, a
	ld	d, 0
	ld	a, l
	add	a, e
	ld	l, a
	ld	a, h
	adc	a, d
	ld	h, a
	jr	nc, .Ldone
	inc	hl
.Ldone:
	ret

; u16_t lwip_ce_csum_add(u16_t a, u16_t b)
; a + b with the carry added back in.
	.section .text,"ax",@progbits
	.global _lwip_ce_csum_add
	.type _lwip_ce_csum_add,@function
_lwip_ce_csum_add:
	pop	iy
	pop	hl
	pop	de
	push	de
	push	hl
	add.sis	hl, de		; 16-bit add: carry out of bit 15
	jr	nc, .Ladded
	inc	hl
.Ladded:
	jp	(iy)

	.section .note.GNU-stack,"",@progbits
