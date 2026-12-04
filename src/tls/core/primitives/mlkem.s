;--------------------------------------------
; ML-KEM-512 support for eZ80 (see ../mlkem.c)
;
; Workspace storage. Declared here rather than in C so that it is a true
; @nobits member of the BSS crypto-scratch overlay (a C section attribute
; yields @progbits, which gives the member a load image). mlkem.c checks
; that MLKEM_WS_SIZE matches sizeof(struct mlkem_ws).
;--------------------------------------------
	.assume adl=1

	.section .crypto_scratch.mlkem,"aw",@nobits
	.global _tls_mlkem_ws
_tls_mlkem_ws:
	.space 2766		; MLKEM_WS_SIZE

; ---------------------------------------------------------------------------
; NTT kernels (FIPS 203 Algorithms 9-12), run from the 0xE30800 overlay.
;
;   void tls_mlkem_ntt(uint16_t f[256]);
;   void tls_mlkem_invntt(uint16_t f[256]);
;   void tls_mlkem_basemul_acc(uint16_t acc[256], const uint16_t a[256],
;                              const uint8_t b[384]);   /* b 12-bit packed */
;
; Same contract as the C reference in mlkem.c: coefficients canonical in
; [0, q) in and out. Field multiply (m_fqmul):
;   p = a*b < 2^24 from four 8x8 MLTs (a, b < 2^12);
;   t = ((p >> 11) * 2519) >> 12, again four MLTs: the Barrett estimate the
;       host test proves undershoots floor(p/q) by at most 2;
;   t*q = t + ((13 t) << 8) since q = 13*256 + 1, so no multiply;
;   r = p - t*q in [0, 3q), then two branch-free conditional subtractions.
; m_csub derives its mask from the borrow (sbc a,a): no data-dependent
; branches or addresses anywhere, so secret operands (s, y, e) are safe.
; Not reentrant; must not overlap another overlay user.
; ---------------------------------------------------------------------------
	.equ	MLKEM_Q, 3329

	.section .text,"ax",@progbits
	.global _tls_mlkem_ntt
	.type _tls_mlkem_ntt,@function
	.global _tls_mlkem_invntt
	.type _tls_mlkem_invntt,@function
	.global _tls_mlkem_basemul_acc
	.type _tls_mlkem_basemul_acc,@function
	extern _mlkem_reloc_load_start
	extern _mlkem_reloc_run_start

mlkem_load:
	ld	hl, _mlkem_reloc_load_start
	ld	de, _mlkem_reloc_run_start
	ld	bc, m_code_end - m_base
	ldir
	ret

_tls_mlkem_ntt:
	push	ix
	push	iy
	call	mlkem_load
	ld	iy, 0
	add	iy, sp
	ld	hl, (iy + 9)
	ld	(m_f), hl
	ld	hl, _mlkem_zetas_asm + 2	; k starts at 1
	ld	(m_z), hl
	call	m_ntt
	jr	mlkem_exit

_tls_mlkem_invntt:
	push	ix
	push	iy
	call	mlkem_load
	ld	iy, 0
	add	iy, sp
	ld	hl, (iy + 9)
	ld	(m_f), hl
	ld	hl, _mlkem_zetas_asm + 2 * 127	; k starts at 127
	ld	(m_z), hl
	call	m_invntt
	jr	mlkem_exit

_tls_mlkem_basemul_acc:
	push	ix
	push	iy
	call	mlkem_load
	ld	iy, 0
	add	iy, sp
	ld	hl, (iy + 9)
	ld	(m_f), hl			; acc
	ld	hl, _mlkem_gammas_asm
	ld	(m_z), hl
	ld	ix, (iy + 12)			; a
	ld	iy, (iy + 15)			; b
	call	m_basemul
mlkem_exit:
	; wipe operand scratch (holds secret-derived values)
	ld	hl, m_wipe_start
	ld	de, m_wipe_start + 1
	ld	bc, m_wipe_end - m_wipe_start - 1
	ld	(hl), 0
	ldir
	pop	iy
	pop	ix
	ret

	.section .rodata._mlkem_tables,"a",@progbits
_mlkem_zetas_asm:		; 17^BitRev7(i) mod q
	.dw 1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746
	.dw 296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821
	.dw 289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915
	.dw 2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910
	.dw 17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050
	.dw 1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641
	.dw 1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594
	.dw 2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154
_mlkem_gammas_asm:		; 17^(2 BitRev7(i) + 1) mod q
	.dw 17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229
	.dw 1409, 1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279
	.dw 1703, 1626, 1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642
	.dw 939, 2390, 2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688
	.dw 1584, 1745, 2298, 1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684
	.dw 1063, 2266, 319, 3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735
	.dw 2804, 525, 1092, 2237, 403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443
	.dw 1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175

	.section .mlkem.reloc,"ax",@progbits
m_base:

; HL (HLU=0) in [0, 2q) -> HL mod q. Clobbers A, BC; preserves DE.
m_csub:
	ld	bc, MLKEM_Q
	or	a, a
	sbc	hl, bc
	sbc	a, a			; 0xFF iff it borrowed
	ld	bc, 0
	ld	c, a
	and	a, 0x0D
	ld	b, a
	ld	a, c
	and	a, 0x01
	ld	c, a			; BC = q & mask
	add	hl, bc
	ret

; HL = a (HLU=0, < 2^12), DE = b (DEU=0, < q)  ->  HL = a*b mod q (HLU=0).
; Clobbers A, BC, DE.
m_fqmul:
	ld	(m_ma), hl
	ld	bc, 0
	ld	b, l
	ld	c, e
	mlt	bc			; al*bl
	push	bc
	ld	bc, 0
	ld	b, h
	ld	c, e
	mlt	bc			; ah*bl
	ld	hl, 0
	ld	a, (m_ma)
	ld	h, a
	ld	l, d
	mlt	hl			; al*bh
	add	hl, bc			; mid < 2^14
	ld	(m_tmp + 1), hl
	xor	a, a
	ld	(m_tmp), a
	ld	hl, (m_tmp)		; mid << 8
	pop	bc
	add	hl, bc
	ld	(m_p), hl
	ld	a, (m_ma + 1)
	ld	b, a
	ld	c, d
	mlt	bc			; ah*bh < 256
	ld	a, (m_p + 2)
	add	a, c
	ld	(m_p + 2), a		; p = a*b
	ld	hl, (m_p + 1)		; H:L = p >> 8
	srl	h
	rr	l
	srl	h
	rr	l
	srl	h
	rr	l			; x = p >> 11 < 5412
	ld	a, h
	ld	(m_xh), a
	ld	bc, 0
	ld	b, l
	ld	c, 0xD7
	mlt	bc			; xl * 0xD7
	push	bc
	ld	de, 0
	ld	d, h
	ld	e, 0xD7
	mlt	de			; xh * 0xD7
	ld	bc, 0
	ld	b, l
	ld	c, 0x09
	mlt	bc			; xl * 0x09
	ex	de, hl
	add	hl, bc
	ld	(m_tmp + 1), hl
	xor	a, a
	ld	(m_tmp), a
	ld	hl, (m_tmp)
	pop	bc
	add	hl, bc
	ld	(m_tmp), hl
	ld	a, (m_xh)
	ld	b, a
	ld	c, 0x09
	mlt	bc			; xh * 0x09 < 256
	ld	a, (m_tmp + 2)
	add	a, c
	ld	(m_tmp + 2), a		; y = x * 2519
	ld	hl, (m_tmp + 1)
	srl	h
	rr	l
	srl	h
	rr	l
	srl	h
	rr	l
	srl	h
	rr	l			; t = y >> 12 < 4096
	ld	de, 0
	ld	e, l
	ld	d, h			; DE = t
	ld	hl, 0
	ld	l, e
	ld	h, d
	add	hl, hl
	add	hl, hl
	push	hl			; 4t
	add	hl, hl			; 8t
	pop	bc
	add	hl, bc			; 12t
	add	hl, de			; 13t < 2^16
	ld	(m_tmp + 1), hl
	xor	a, a
	ld	(m_tmp), a
	ld	hl, (m_tmp)		; 13t << 8
	add	hl, de			; t*q
	ex	de, hl
	ld	hl, (m_p)
	or	a, a
	sbc	hl, de			; r = p - t*q in [0, 3q)
	call	m_csub
	jp	m_csub

; Forward NTT (Algorithm 9) on m_f, zetas from m_z.
m_ntt:
	ld	a, 1
	ld	(m_grp), a
	ld	a, 128
	ld	(m_len), a
.Lnlen:
	ld	hl, (m_f)
	ld	(m_start), hl
	ld	a, (m_grp)
	ld	(m_gcnt), a
.Lngrp:
	ld	hl, (m_z)
	ld	de, 0
	ld	e, (hl)
	inc	hl
	ld	d, (hl)
	inc	hl
	ld	(m_z), hl
	ld	(m_zeta), de
	ld	ix, (m_start)
	ld	de, 0
	ld	a, (m_len)
	ld	e, a
	ex	de, hl
	add	hl, hl			; 2*len bytes
	ex	de, hl
	push	ix
	pop	iy
	add	iy, de
	ld	a, (m_len)
	ld	(m_jcnt), a
.Lnbf:
	ld	hl, 0
	ld	l, (iy + 0)
	ld	h, (iy + 1)
	ld	de, (m_zeta)
	call	m_fqmul			; t = zeta * f[j+len]
	ld	(m_t), hl
	ld	de, 0
	ld	e, (ix + 0)
	ld	d, (ix + 1)		; f[j]
	add	hl, de
	call	m_csub
	ld	(ix + 0), l
	ld	(ix + 1), h		; f[j] + t
	ld	hl, MLKEM_Q
	add	hl, de
	ld	bc, (m_t)
	or	a, a
	sbc	hl, bc
	call	m_csub
	ld	(iy + 0), l
	ld	(iy + 1), h		; f[j] - t
	inc	ix
	inc	ix
	inc	iy
	inc	iy
	ld	hl, m_jcnt
	dec	(hl)
	jp	nz, .Lnbf
	ld	de, 0
	ld	a, (m_len)
	ld	e, a
	ld	hl, 0
	add	hl, de
	add	hl, hl
	add	hl, hl			; 4*len bytes
	ld	de, (m_start)
	add	hl, de
	ld	(m_start), hl
	ld	hl, m_gcnt
	dec	(hl)
	jp	nz, .Lngrp
	ld	hl, m_grp
	sla	(hl)
	ld	hl, m_len
	srl	(hl)
	ld	a, (hl)
	cp	a, 1
	jp	nz, .Lnlen
	ret

; Inverse NTT (Algorithm 10) on m_f, zetas from m_z downward, then * 3303.
m_invntt:
	ld	a, 64
	ld	(m_grp), a
	ld	a, 2
	ld	(m_len), a
.Lilen:
	ld	hl, (m_f)
	ld	(m_start), hl
	ld	a, (m_grp)
	ld	(m_gcnt), a
.Ligrp:
	ld	hl, (m_z)
	ld	de, 0
	ld	e, (hl)
	inc	hl
	ld	d, (hl)
	dec	hl
	dec	hl
	dec	hl
	ld	(m_z), hl
	ld	(m_zeta), de
	ld	ix, (m_start)
	ld	de, 0
	ld	a, (m_len)
	ld	e, a
	ex	de, hl
	add	hl, hl
	ex	de, hl
	push	ix
	pop	iy
	add	iy, de
	ld	a, (m_len)
	ld	(m_jcnt), a
.Libf:
	ld	de, 0
	ld	e, (ix + 0)
	ld	d, (ix + 1)		; t = f[j]
	ld	hl, 0
	ld	l, (iy + 0)
	ld	h, (iy + 1)		; f[j+len]
	push	hl
	add	hl, de
	call	m_csub
	ld	(ix + 0), l
	ld	(ix + 1), h		; f[j] = t + f[j+len]
	pop	hl
	ld	bc, MLKEM_Q
	add	hl, bc
	or	a, a
	sbc	hl, de
	call	m_csub			; f[j+len] - t
	ld	de, (m_zeta)
	call	m_fqmul
	ld	(iy + 0), l
	ld	(iy + 1), h
	inc	ix
	inc	ix
	inc	iy
	inc	iy
	ld	hl, m_jcnt
	dec	(hl)
	jp	nz, .Libf
	ld	de, 0
	ld	a, (m_len)
	ld	e, a
	ld	hl, 0
	add	hl, de
	add	hl, hl
	add	hl, hl
	ld	de, (m_start)
	add	hl, de
	ld	(m_start), hl
	ld	hl, m_gcnt
	dec	(hl)
	jp	nz, .Ligrp
	ld	hl, m_grp
	srl	(hl)
	ld	hl, m_len
	sla	(hl)
	jp	nc, .Lilen		; len 128 -> 256 sets carry: done
	ld	ix, (m_f)
	ld	a, 0
	ld	(m_jcnt), a		; 256 iterations
.Liscale:
	ld	hl, 0
	ld	l, (ix + 0)
	ld	h, (ix + 1)
	ld	de, 3303		; 128^-1 mod q
	call	m_fqmul
	ld	(ix + 0), l
	ld	(ix + 1), h
	inc	ix
	inc	ix
	ld	hl, m_jcnt
	dec	(hl)
	jr	nz, .Liscale
	ret

; acc (m_f) += a (IX) o b (IY), gammas from m_z (Algorithms 11-12).
m_basemul:
	ld	a, 128
	ld	(m_jcnt), a
.Lbm:
	; b is ByteEncode_12-packed: one 3-byte group per (b0, b1) pair,
	; each reduced mod q (ByteDecode_12 semantics; dk is not range-checked)
	ld	hl, 0
	ld	l, (iy + 0)
	ld	a, (iy + 1)
	and	a, 0x0F
	ld	h, a
	call	m_csub
	ld	(m_b0), hl
	ld	hl, 0
	ld	a, (iy + 1)
	ld	l, (iy + 2)
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	rrca
	rrca
	rrca
	rrca
	and	a, 0x0F
	or	a, l
	ld	l, a
	call	m_csub
	ld	(m_b1), hl
	ld	hl, 0
	ld	l, (ix + 2)
	ld	h, (ix + 3)
	ld	de, (m_b1)
	call	m_fqmul			; a1*b1
	push	hl
	ld	hl, (m_z)
	ld	de, 0
	ld	e, (hl)
	inc	hl
	ld	d, (hl)
	inc	hl
	ld	(m_z), hl
	pop	hl
	call	m_fqmul			; a1*b1*gamma
	ld	(m_t), hl
	ld	hl, 0
	ld	l, (ix + 0)
	ld	h, (ix + 1)
	ld	de, (m_b0)
	call	m_fqmul			; a0*b0
	ld	de, (m_t)
	add	hl, de
	call	m_csub			; c0
	call	m_accum
	ld	hl, 0
	ld	l, (ix + 0)
	ld	h, (ix + 1)
	ld	de, (m_b1)
	call	m_fqmul			; a0*b1
	ld	(m_t), hl
	ld	hl, 0
	ld	l, (ix + 2)
	ld	h, (ix + 3)
	ld	de, (m_b0)
	call	m_fqmul			; a1*b0
	ld	de, (m_t)
	add	hl, de
	call	m_csub			; c1
	call	m_accum
	ld	de, 4
	add	ix, de
	ld	de, 3
	add	iy, de
	ld	hl, m_jcnt
	dec	(hl)
	jp	nz, .Lbm
	ret

; *(uint16_t *)m_f += HL (mod q); m_f += 2.
m_accum:
	ex	de, hl
	ld	hl, (m_f)
	ld	c, (hl)
	inc	hl
	ld	b, (hl)
	push	hl
	ld	hl, 0
	ld	l, c
	ld	h, b
	add	hl, de
	call	m_csub
	ex	de, hl
	pop	hl
	ld	(hl), d
	dec	hl
	ld	(hl), e
	inc	hl
	inc	hl
	ld	(m_f), hl
	ret

m_code_end:
; Scratch (not copied; lives in the overlay tail after the code).
m_f:	.space 3
m_z:	.space 3
m_start: .space 3
m_len:	.space 1
m_grp:	.space 1
m_gcnt:	.space 1
m_jcnt:	.space 1
m_wipe_start:
m_zeta:	.space 3
m_t:	.space 3
m_ma:	.space 3
m_p:	.space 4
m_tmp:	.space 4
m_xh:	.space 1
m_b0:	.space 3
m_b1:	.space 3
m_wipe_end:
