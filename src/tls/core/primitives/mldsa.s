	.assume adl=1

; ---------------------------------------------------------------------------
; ML-DSA (FIPS 204) NTT kernels, run from the 0xE30800 overlay.
;
;   void tls_mldsa_ntt(uint24_t f[256]);                  f = NTT(f)
;   void tls_mldsa_invntt(uint24_t f[256]);               f = NTT^-1(f) * 2^23
;   void tls_mldsa_invntt_plain(uint24_t f[256]);         f = NTT^-1(f)
;   void tls_mldsa_sparse_acc(uint24_t out[256], const uint24_t in[256],
;                             const uint8_t cpos[39], const int8_t csgn[39]);
;                                     out += c * in (24-bit integer arithmetic)
;   void tls_mldsa_pointwise_acc(uint24_t acc[256], const uint24_t a[256],
;                                const uint24_t b[256]);  acc += a o b * 2^-23
;
; Same contract as the C reference in mldsa.c (coefficients canonical in
; [0, q) in and out, q = 8380417 = 2^23 - 2^13 + 1). The 2^-23 left by the
; pointwise Montgomery product is cancelled by invntt's final 2^23.
;
; Field multiply d_mont (HL = a, DE = b -> HL = a*b*2^-23 mod q), Montgomery
; with R = 2^23, where q^-1 mod R = 1 + 2^13:
;   P = a*b < 2^46 from nine 8x8 MLTs, column by column; x = P mod 2^23;
;   M = x + ((x mod 2^10) << 13) < 2^24, k = M >> 23, m = M mod 2^23
;       (= x q^-1 mod R; M >> 8 is one 16-bit add);
;   t = (P - m q) / 2^23 = (P >> 23) + (m >> 10) + k - m, because
;       P + m (2^13 - 1) = P + (m >> 10) 2^23 + (m mod 2^10) 2^13 - m and
;       x + (m mod 2^10) 2^13 - m = M - m = k 2^23;
;   t in (-q, q); + q if negative.
; mont_mul() in mldsa.c is this computation step for step and is checked on
; the host against a*b*2^-23 mod q.
;
; Add/sub/correction derive their masks from the borrow (sbc a,a): no
; data-dependent branches or addresses, so secret operands (s1, y) are safe.
; Not reentrant; must not overlap another overlay user.
; ---------------------------------------------------------------------------
	.equ	MLDSA_Q, 8380417
	.equ	MLDSA_F_MONT2, 229344		; 256^-1 * 2^46 mod q: d_mont gives * f * 2^23
	.equ	MLDSA_F_MONT1, 32768		; 256^-1 * 2^23 mod q: d_mont gives * f
	.equ	MLDSA_TAU, 39

	.section .text,"ax",@progbits
	.global _tls_mldsa_ntt
	.type _tls_mldsa_ntt,@function
	.global _tls_mldsa_invntt
	.type _tls_mldsa_invntt,@function
	.global _tls_mldsa_pointwise_acc
	.type _tls_mldsa_pointwise_acc,@function
	.global _tls_mldsa_invntt_plain
	.type _tls_mldsa_invntt_plain,@function
	.global _tls_mldsa_sparse_acc
	.type _tls_mldsa_sparse_acc,@function
	extern _mldsa_reloc_load_start
	extern _mldsa_reloc_run_start

mldsa_load:
	ld	hl, _mldsa_reloc_load_start
	ld	de, _mldsa_reloc_run_start
	ld	bc, d_code_end - d_base
	ldir
	xor	a, a
	ld	(d_t + 3), a			; d_t+3 is the permanent zero byte
	ret

_tls_mldsa_ntt:
	push	ix
	push	iy
	call	mldsa_load
	ld	iy, 0
	add	iy, sp
	ld	hl, (iy + 9)
	ld	(d_f), hl
	ld	hl, _mldsa_zetas_mont + 3	; k starts at 1
	ld	(d_z), hl
	call	d_ntt
	jp	mldsa_exit

_tls_mldsa_invntt_plain:
	push	ix
	push	iy
	call	mldsa_load
	ld	hl, MLDSA_F_MONT1
	jr	mldsa_invntt_common

_tls_mldsa_invntt:
	push	ix
	push	iy
	call	mldsa_load
	ld	hl, MLDSA_F_MONT2
mldsa_invntt_common:
	ld	(d_scale), hl
	ld	iy, 0
	add	iy, sp
	ld	hl, (iy + 9)
	ld	(d_f), hl
	ld	hl, _mldsa_zetas_mont + 3 * 256	; k starts at 255 (pre-decrement)
	ld	(d_z), hl
	call	d_invntt
	jr	mldsa_exit

_tls_mldsa_pointwise_acc:
	push	ix
	push	iy
	call	mldsa_load
	ld	iy, 0
	add	iy, sp
	ld	hl, (iy + 9)
	ld	(d_f), hl			; acc
	ld	ix, (iy + 12)			; a
	ld	iy, (iy + 15)			; b
	call	d_pointwise
	jr	mldsa_exit

_tls_mldsa_sparse_acc:
	push	ix
	push	iy
	call	mldsa_load
	ld	iy, 0
	add	iy, sp
	ld	hl, (iy + 9)
	ld	(d_f), hl			; out
	ld	hl, (iy + 12)
	ld	(d_start), hl			; in
	ld	hl, (iy + 15)
	ld	(d_z), hl			; cpos
	ld	hl, (iy + 18)
	ld	(d_len3), hl			; csgn
	call	d_sparse
mldsa_exit:
	; wipe operand scratch (holds secret-derived values)
	ld	hl, d_wipe_start
	ld	de, d_wipe_start + 1
	ld	bc, d_wipe_end - d_wipe_start - 1
	ld	(hl), 0
	ldir
	pop	iy
	pop	ix
	ret

; ---------------------------------------------------------------------------
; Coefficient-wise kernels (normal .text; contract in mldsa.c, which holds
; the C reference). Each sets up IX as a frame: arguments at (ix+9),
; (ix+12), ...; 9 bytes of locals at (ix-9)..(ix-1), zeroed on exit:
;   (ix-3)..(ix-1)  mask scratch (g_addqmask) / constants
;   (ix-4)          256-iteration counter (starts at 0)
;   (ix-6)..(ix-5)  per-routine bytes
;   (ix-9)..(ix-7)  per-routine pointer
; Secret-dependent selects use sbc a,a masks; only public values (loop
; counters, flags passed by the caller, rejection-sampling outcomes and
; verify-side data) are branched on.
; ---------------------------------------------------------------------------
	.section .text,"ax",@progbits
	.global _tls_mldsa_unpack
	.type _tls_mldsa_unpack,@function
	.global _tls_mldsa_pack
	.type _tls_mldsa_pack,@function
	.global _tls_mldsa_decompose_poly
	.type _tls_mldsa_decompose_poly,@function
	.global _tls_mldsa_power2round
	.type _tls_mldsa_power2round,@function
	.global _tls_mldsa_rej_parse
	.type _tls_mldsa_rej_parse,@function
	.global _tls_mldsa_rej_eta
	.type _tls_mldsa_rej_eta,@function
	.global _tls_mldsa_chknorm
	.type _tls_mldsa_chknorm,@function
	.global _tls_mldsa_center
	.type _tls_mldsa_center,@function
	.global _tls_mldsa_poly_addq
	.type _tls_mldsa_poly_addq,@function
	.global _tls_mldsa_fold_t1
	.type _tls_mldsa_fold_t1,@function

; Frame entry: IX = frame, 9 zeroed local bytes. Called, so it pops its own
; return address and jumps back.
g_enter:
	pop	de				; return address
	push	ix
	push	iy
	ld	ix, 0
	add	ix, sp
	ld	hl, 0
	push	hl
	push	hl
	push	hl
	ex	de, hl
	jp	(hl)

; Frame exit: wipes the locals, returns from the kernel (HL preserved).
g_exit:
	ld	de, 0
	ld	(ix - 3), de
	ld	(ix - 6), de
	ld	(ix - 9), de
	ld	sp, ix
	pop	iy
	pop	ix
	ret

; HL += q iff HL < 0 (signed, HL > -q). Clobbers AF, DE.
g_fixneg:
	push	hl
	add	hl, hl
	sbc	a, a				; 0xFF iff negative
	pop	hl
; HL += q & A (A = 0 or 0xFF; q = 0x7FE001). Clobbers AF, DE.
g_addqmask:
	ld	e, a
	and	a, 0x7F
	ld	(ix - 1), a
	ld	a, e
	and	a, 0xE0
	ld	(ix - 2), a
	ld	a, e
	and	a, 0x01
	ld	(ix - 3), a
	ld	de, (ix - 3)
	add	hl, de
	ret

; void tls_mldsa_unpack(uint24_t out[256], const uint8_t *in, unsigned bits,
;                       int b, int canon)
; Bit-serial from the last field down: C holds the current input byte
; shifted left with a sentinel 1 below its unread bits (C = 0 after a shift
; means the sentinel left and a new byte is due); each bit goes into HL
; with adc hl,hl, so a field arrives MSB first. DE walks the input down.
_tls_mldsa_unpack:
	call	g_enter
	ld	hl, (ix + 15)			; bits
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl				; 32 * bits = input bytes
	ld	de, (ix + 12)
	add	hl, de
	dec	hl
	ex	de, hl				; DE = last input byte
	ld	iy, (ix + 9)
	ld	bc, 3 * 255
	add	iy, bc				; IY = &out[255]
	ld	c, 0				; no bits buffered
.Lu_field:
	or	a, a
	sbc	hl, hl
	ld	b, (ix + 15)
.Lu_bit:
	sla	c
	jr	z, .Lu_refill
.Lu_got:
	adc	hl, hl
	djnz	.Lu_bit
	push	de
	ex	de, hl
	ld	hl, (ix + 18)
	or	a, a
	sbc	hl, de				; b - field
	bit	0, (ix + 21)
	call	nz, g_fixneg			; canonical
	ld	(iy + 0), hl
	lea	iy, iy - 3
	pop	de
	dec	(ix - 4)
	jr	nz, .Lu_field
	jp	g_exit
.Lu_refill:
	ld	a, (de)
	dec	de
	ld	c, a
	scf
	rl	c				; carry = MSB, sentinel in bit 0
	jr	.Lu_got

; void tls_mldsa_pack(uint8_t *out, const uint24_t in[256], unsigned bits, int b)
; From the last field down: each field is shifted left by 24 - bits so its
; MSB is bit 23, then its bits leave through carry into C (rl c), which
; holds a sentinel 1 that falls out when 8 bits are in. DE walks the
; output down from its last byte.
_tls_mldsa_pack:
	call	g_enter
	ld	a, 24
	sub	a, (ix + 15)
	ld	(ix - 5), a			; 24 - bits
	ld	a, (ix + 18)
	or	a, (ix + 19)
	or	a, (ix + 20)
	ld	(ix - 6), a			; nonzero iff b != 0
	ld	hl, (ix + 15)
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	ld	de, (ix + 9)
	add	hl, de
	dec	hl
	ex	de, hl				; DE = last output byte
	ld	iy, (ix + 12)
	ld	bc, 3 * 255
	add	iy, bc				; IY = &in[255]
	ld	c, 1				; sentinel
.Lp_field:
	ld	hl, (iy + 0)
	ld	a, (ix - 6)
	or	a, a
	jr	z, .Lp_have
	push	de
	ex	de, hl
	ld	hl, (ix + 18)
	or	a, a
	sbc	hl, de				; b - in[k]
	pop	de
.Lp_have:
	lea	iy, iy - 3
	ld	b, (ix - 5)
.Lp_align:
	add	hl, hl
	djnz	.Lp_align
	ld	b, (ix + 15)
.Lp_bit:
	add	hl, hl
	rl	c
	jr	c, .Lp_store
.Lp_next:
	djnz	.Lp_bit
	dec	(ix - 4)
	jr	nz, .Lp_field
	jp	g_exit
.Lp_store:
	ld	a, c
	ld	(de), a
	dec	de
	ld	c, 1
	jr	.Lp_next

; void tls_mldsa_decompose_poly(uint24_t hi[256], uint24_t r[256], int keep)
;   x  = (r + gamma2 - 1) >> 11
;   r1 = (11x + ((3x) >> 8)) >> 10            (= (x * 2819) >> 18)
;   r0 = r - r1 * 190464                      (190464 = 744 << 8)
;   r1 = 44 -> r1 = 0, r0 -= 1
; >> 8 of a 24-bit value: push hl / inc sp / pop hl / dec sp (low 16 bits).
; The pop reads one byte above the pushed value and leaves it below SP for
; an instant, where an interrupt may overwrite it: that byte must be dead,
; so a junk slot is kept on top of the stack and r is re-read from memory.
_tls_mldsa_decompose_poly:
	call	g_enter
	ld	hl, (ix + 9)
	ld	(ix - 9), hl			; hi
	push	hl				; junk slot (see above)
	ld	iy, (ix + 12)			; r
.Ld_loop:
	ld	hl, (iy + 0)
	ld	de, 95231			; gamma2 - 1
	add	hl, de
	push	hl
	inc	sp
	pop	hl
	dec	sp				; HL = (r + gamma2 - 1) >> 8 (low 16)
	srl	h
	rr	l
	srl	h
	rr	l
	srl	h
	rr	l				; x <= 4138
	ld	d, h
	ld	e, l
	add	hl, hl
	add	hl, de				; 3x
	ld	a, h				; (3x) >> 8
	ex	de, hl				; DE = 3x, HL = x
	add	hl, hl
	add	hl, hl
	add	hl, hl				; 8x
	add	hl, de				; 11x
	ld	e, a
	ld	d, 0
	add	hl, de				; < 2^16
	ld	a, h
	rrca
	rrca
	and	a, 0x3F				; r1 <= 44
	ld	e, a
	ld	b, a
	ld	c, 0xE8
	mlt	bc				; r1 * 0xE8, BCU = 0
	add	a, a
	add	a, b
	ld	b, a				; BC = r1 * 744 < 2^15
	push	bc
	dec	sp
	pop	hl				; H = C, HLU = B, L = junk
	inc	sp
	ld	l, 0				; HL = r1 * 190464
	ex	de, hl				; DE = r1 * 190464, L = r1
	ld	c, l
	ld	hl, (iy + 0)			; r
	or	a, a
	sbc	hl, de				; r0 in (-gamma2, gamma2]
	ld	a, 43
	sub	a, c				; borrow iff r1 = 44
	ex	de, hl
	sbc	hl, hl				; m = -borrow
	ld	a, l
	cpl
	and	a, c				; r1 & ~m
	add	hl, de				; r0 + m
	bit	0, (ix + 15)
	jr	nz, .Ld_keep
	ld	(iy + 0), hl
.Ld_keep:
	ld	hl, (ix - 9)
	ld	(hl), a
	inc	hl
	ld	(hl), 0
	inc	hl
	ld	(hl), 0
	inc	hl
	ld	(ix - 9), hl
	lea	iy, iy + 3
	dec	(ix - 4)
	jp	nz, .Ld_loop
	jp	g_exit

; void tls_mldsa_power2round(uint24_t t1[256], uint24_t r[256])
;   t1 = (r + 4095) >> 13,  r0 = r - (t1 << 13)
; Same junk-slot rule for the >> 8 as in tls_mldsa_decompose_poly.
_tls_mldsa_power2round:
	call	g_enter
	ld	hl, (ix + 9)
	ld	(ix - 9), hl			; t1
	push	hl				; junk slot
	ld	iy, (ix + 12)			; r
.Lq_loop:
	ld	hl, (iy + 0)
	ld	de, 4095
	add	hl, de
	push	hl
	inc	sp
	pop	hl
	dec	sp				; HL = (r + 4095) >> 8 (low 16)
	srl	h
	rr	l
	srl	h
	rr	l
	srl	h
	rr	l
	srl	h
	rr	l
	srl	h
	rr	l				; t1 <= 1023
	ex	de, hl
	ld	hl, (ix - 9)
	ld	(hl), e
	inc	hl
	ld	(hl), d
	inc	hl
	ld	(hl), 0
	inc	hl
	ld	(ix - 9), hl
	ex	de, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl				; t1 << 5 < 2^15
	push	hl
	dec	sp
	pop	de				; D = L, DEU = H, E = junk
	inc	sp
	ld	e, 0				; DE = t1 << 13
	ld	hl, (iy + 0)			; r
	or	a, a
	sbc	hl, de				; r0 in (-2^12, 2^12]
	ld	(iy + 0), hl
	lea	iy, iy + 3
	dec	(ix - 4)
	jr	nz, .Lq_loop
	jp	g_exit

; unsigned tls_mldsa_rej_parse(uint24_t a[256], unsigned n, const uint8_t buf[168])
; Public data. Each candidate is written to a[n] first and kept (n + 1) only
; if < q; a[256] is never written.
_tls_mldsa_rej_parse:
	call	g_enter
	ld	hl, (ix + 12)
	push	hl
	pop	de
	add	hl, hl
	add	hl, de
	ld	de, (ix + 9)
	add	hl, de
	push	hl
	pop	iy				; &a[n]
	ld	de, (ix + 12)			; n
	ld	hl, (ix + 15)			; buf
	ld	b, 56
.Lr_loop:
	ld	a, d
	dec	a
	jr	z, .Lr_done			; n = 256
	ld	a, (hl)
	ld	(iy + 0), a
	inc	hl
	ld	a, (hl)
	ld	(iy + 1), a
	ld	c, a
	inc	hl
	ld	a, (hl)
	inc	hl
	and	a, 0x7F
	ld	(iy + 2), a
	cp	a, 0x7F				; q = 0x7FE001
	jr	c, .Lr_ok
	ld	a, c
	cp	a, 0xE0
	jr	c, .Lr_ok
	jr	nz, .Lr_next
	ld	a, (iy + 0)
	or	a, a
	jr	nz, .Lr_next
.Lr_ok:
	lea	iy, iy + 3
	inc	de
.Lr_next:
	djnz	.Lr_loop
.Lr_done:
	ex	de, hl
	jp	g_exit

; unsigned tls_mldsa_rej_eta(uint24_t s[256], unsigned n, const uint8_t buf[136])
; s[n] = 2 - (b mod 5) for half-bytes b < 15, low half-byte first.
; b mod 5 = b - 5 [b >= 5] - 5 [b >= 10], from borrow masks.
_tls_mldsa_rej_eta:
	call	g_enter
	ld	hl, (ix + 12)
	push	hl
	pop	de
	add	hl, hl
	add	hl, de
	ld	de, (ix + 9)
	add	hl, de
	push	hl
	pop	iy				; &s[n]
	ld	de, (ix + 12)			; n
	ld	hl, (ix + 15)			; buf
	ld	b, 136
.Le_loop:
	ld	a, (hl)
	and	a, 0x0F
	call	.Le_one
	ld	a, (hl)
	rrca
	rrca
	rrca
	rrca
	and	a, 0x0F
	call	.Le_one
	inc	hl
	djnz	.Le_loop
	ex	de, hl
	jp	g_exit
.Le_one:
	ld	c, a
	ld	a, d
	dec	a
	ret	z				; n = 256
	ld	a, c
	cp	a, 15
	ret	z				; CoeffFromHalfByte: bottom
	sub	a, 5
	sbc	a, a
	cpl
	and	a, 5				; 5 [b >= 5]
	ld	(ix - 1), a
	ld	a, c
	sub	a, 10
	sbc	a, a
	cpl
	and	a, 5				; 5 [b >= 10]
	add	a, (ix - 1)
	sub	a, c
	add	a, 2				; 2 - (b mod 5)
	ld	(iy + 0), a
	rla
	sbc	a, a				; sign extension
	ld	(iy + 1), a
	ld	(iy + 2), a
	lea	iy, iy + 3
	inc	de
	ret

; int tls_mldsa_chknorm(const uint24_t p[256], int bound)
; |v| < bound  <=>  v + bound - 1 < 2 bound - 1 (unsigned). Collects the
; failures in C with borrow masks; returns C (0 = all within bound).
_tls_mldsa_chknorm:
	call	g_enter
	ld	hl, (ix + 12)
	dec	hl
	ld	(ix - 3), hl			; bound - 1
	add	hl, hl
	inc	hl
	ld	(ix - 6), hl			; 2 bound - 1
	ld	iy, (ix + 9)
	ld	bc, 0				; B = 0: 256 iterations
.Lc_loop:
	ld	hl, (iy + 0)
	ld	de, (ix - 3)
	add	hl, de
	ld	de, (ix - 6)
	or	a, a
	sbc	hl, de				; borrow iff within bound
	ccf
	sbc	a, a				; 0xFF iff out of bound
	or	a, c
	ld	c, a
	lea	iy, iy + 3
	djnz	.Lc_loop
	or	a, a
	sbc	hl, hl
	ld	l, c
	jp	g_exit

; void tls_mldsa_center(uint24_t p[256])
; v > (q-1)/2  ->  v - q = v + 0x801FFF (mod 2^24).
_tls_mldsa_center:
	call	g_enter
	ld	iy, (ix + 9)
	ld	b, 0
.Lce_loop:
	ld	de, (iy + 0)
	ld	hl, (MLDSA_Q - 1) / 2
	or	a, a
	sbc	hl, de				; borrow iff v > (q-1)/2
	sbc	a, a
	ld	(ix - 3), a
	ld	c, a
	and	a, 0x1F
	ld	(ix - 2), a
	ld	a, c
	and	a, 0x80
	ld	(ix - 1), a
	ld	hl, (ix - 3)			; -q & mask
	add	hl, de
	ld	(iy + 0), hl
	lea	iy, iy + 3
	djnz	.Lce_loop
	jp	g_exit

; void tls_mldsa_poly_addq(uint24_t out[256], const uint24_t in[256], int sub)
; in is first made canonical (g_fixneg), then out +- in with the borrow of
; the final subtraction selecting + q.
_tls_mldsa_poly_addq:
	call	g_enter
	ld	hl, (ix + 12)
	ld	(ix - 9), hl			; in
	ld	iy, (ix + 9)			; out
	ld	b, 0
.La_loop:
	ld	hl, (ix - 9)
	ld	hl, (hl)
	call	g_fixneg			; in[n] mod q
	ex	de, hl
	ld	hl, (ix - 9)
	inc	hl
	inc	hl
	inc	hl
	ld	(ix - 9), hl
	ld	hl, (iy + 0)
	bit	0, (ix + 15)
	jr	nz, .La_sub
	add	hl, de				; < 2q < 2^24
	ld	de, MLDSA_Q
	or	a, a
	sbc	hl, de				; borrow iff sum < q
	jr	.La_fix
.La_sub:
	or	a, a
	sbc	hl, de				; borrow iff out < in
.La_fix:
	sbc	a, a
	call	g_addqmask
	ld	(iy + 0), hl
	lea	iy, iy + 3
	djnz	.La_loop
	jp	g_exit

; void tls_mldsa_fold_t1(uint24_t acc[256], const uint24_t ct1[256])
; Public data (verify). x = ct1[n], |x| < 2^16: x = hi 2^10 + lo,
; x 2^13 = lo 2^13 + hi 2^23 = lo 2^13 + hi (2^13 - 1) (mod q).
_tls_mldsa_fold_t1:
	call	g_enter
	ld	hl, (ix + 9)
	ld	(ix - 9), hl			; acc
	ld	iy, (ix + 12)			; ct1
.Lf_loop:
	ld	a, (iy + 2)			; 0x00 or 0xFF
	and	a, 0xC0
	ld	c, a
	ld	a, (iy + 1)
	rrca
	rrca
	and	a, 0x3F
	or	a, c				; hi = x >> 10 in [-64, 63]
	ld	(ix - 5), a
	or	a, a
	sbc	hl, hl
	ld	a, (iy + 0)
	ld	l, a
	ld	a, (iy + 1)
	and	a, 3
	ld	h, a				; lo
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl				; lo << 13 <= q - 1
	ex	de, hl
	ld	a, (ix - 5)
	bit	7, a
	jr	z, .Lf_abs
	neg
.Lf_abs:
	or	a, a
	sbc	hl, hl
	ld	l, a				; |hi| <= 64
	push	hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	pop	bc
	or	a, a
	sbc	hl, bc				; |hi| * 8191
	ex	de, hl				; HL = lo << 13, DE = |hi| * 8191
	bit	7, (ix - 5)
	jr	nz, .Lf_neg
	add	hl, de				; < q + 2^19
	ld	de, MLDSA_Q
	or	a, a
	sbc	hl, de
	jr	nc, .Lf_term
	add	hl, de
	jr	.Lf_term
.Lf_neg:
	or	a, a
	sbc	hl, de				; > -q
	jr	nc, .Lf_term
	ld	de, MLDSA_Q
	add	hl, de
.Lf_term:					; HL = x 2^13 mod q
	ex	de, hl
	ld	hl, (ix - 9)
	ld	hl, (hl)
	add	hl, de				; < 2q
	ld	de, MLDSA_Q
	or	a, a
	sbc	hl, de
	jr	nc, .Lf_store
	add	hl, de
.Lf_store:
	ex	de, hl
	ld	hl, (ix - 9)
	ld	(hl), de
	inc	hl
	inc	hl
	inc	hl
	ld	(ix - 9), hl
	lea	iy, iy + 3
	dec	(ix - 4)
	jp	nz, .Lf_loop
	jp	g_exit

	.section .rodata._mldsa_tables,"a",@progbits
_mldsa_zetas_mont:		; zeta^BitRev8(k) * 2^23 mod q, zeta = 1753
	.d24 8191, 4337571, 4152377, 4140091, 7267856, 3795857, 3533777, 7792080
	.d24 7680160, 3490981, 5548051, 6297595, 6471454, 4037262, 7191630, 3557091
	.d24 6945356, 6549201, 1503747, 1971164, 1832143, 5759350, 2493053, 2172826
	.d24 683319, 4591870, 4334787, 5886079, 7516345, 7823867, 8371882, 966259
	.d24 6699798, 7856828, 5030987, 5162816, 4137859, 7653209, 715236, 5523664
	.d24 2005723, 6344840, 5932198, 7310896, 6914, 7119494, 5831596, 2666931
	.d24 7378650, 4874454, 7896224, 2725992, 7356083, 7999772, 6871435, 1905914
	.d24 1441970, 1670574, 2260648, 7029453, 3346691, 7589759, 2819343, 3448184
	.d24 4624468, 6265959, 794849, 7965277, 6855356, 301413, 937227, 1126296
	.d24 2272696, 2328044, 6506489, 4351935, 6279082, 5526218, 4706889, 884120
	.d24 4426025, 6201552, 7468004, 5783208, 1516428, 7145603, 6595502, 8228267
	.d24 6251266, 3876817, 7414660, 144757, 572134, 722827, 2573395, 6773559
	.d24 369934, 4452614, 8004947, 1970211, 4190295, 5268348, 3078951, 2724820
	.d24 876598, 6318032, 3014941, 1041205, 2427131, 539732, 5746653, 8246901
	.d24 6613043, 8242533, 5211196, 160064, 5969615, 4713638, 4110938, 1803100
	.d24 7777312, 4710889, 3075597, 8344869, 5722904, 1629220, 6949313, 645852
	.d24 5978406, 2723744, 4914925, 138401, 2317728, 86223, 1582918, 7816947
	.d24 4370778, 1985283, 4449683, 2674846, 5754661, 4248338, 2780222, 550275
	.d24 6843584, 7958480, 4617553, 2718688, 2046968, 6118482, 4124652, 4254660
	.d24 7838993, 4347790, 6223809, 2003160, 2137261, 4876639, 1798979, 1007793
	.d24 3781677, 3994353, 3121527, 7946505, 4606122, 7408177, 5126575, 3601357
	.d24 4637696, 1691161, 7426014, 2343095, 3739825, 2032069, 7059465, 7237774
	.d24 3790019, 5272939, 6012205, 1826286, 6132153, 3162675, 2966326, 5661276
	.d24 5267893, 3750689, 7359120, 3418119, 457423, 5125748, 6242666, 2385895
	.d24 2829165, 5879857, 2221075, 1355859, 8301507, 410718, 397199, 4998893
	.d24 3338013, 8178470, 127680, 2762585, 3743225, 8078519, 4846089, 7865632
	.d24 6936100, 1919807, 1199658, 6039471, 1706095, 5899061, 5319963, 1454394
	.d24 5264279, 7922431, 8252630, 2346511, 5681279, 1672764, 2497089, 7378455
	.d24 3202193, 3264115, 3854033, 1048079, 4341843, 194510, 412555, 8152187
	.d24 3059983, 4979239, 5528863, 6681876, 5889224, 7543492, 621475, 598128
	.d24 2547668, 1321441, 572058, 4038431, 5974679, 8296669, 7696111, 1417091
	.d24 7069894, 3477672, 2913410, 4727692, 891563, 6680880, 5399788, 822261

	.section .mldsa.reloc,"ax",@progbits
d_base:

; HL in [0, 2q) -> HL mod q. Clobbers AF, BC; preserves DE.
d_csub:
	ld	bc, MLDSA_Q
	or	a, a
	sbc	hl, bc
	; fall through
; HL += q iff carry (the borrow of the preceding subtraction), branch-free.
; Clobbers AF, BC; preserves DE.
d_fix:
	sbc	a, a				; m = 0xFF iff borrow
	ld	b, a
	and	a, 0x7F
	ld	(d_t + 2), a
	ld	a, b
	ld	bc, (d_t)			; BCU = 0x7F & m
	ld	c, a
	and	a, 0xE0
	ld	b, a				; B = 0xE0 & m
	ld	a, c
	and	a, 0x01
	ld	c, a				; BC = q & m (q = 0x7FE001)
	add	hl, bc
	ret

; HL = a, DE = b (both < q)  ->  HL = a*b*2^-23 mod q.
; Clobbers AF, BC, DE; preserves IX, IY.
d_mont:
	ld	(d_a), hl
	ld	(d_b), de			; D = b1, E = b0 kept through c2
	; c0 = a0 b0
	ld	b, l
	ld	c, e
	mlt	bc
	ld	a, c
	ld	(d_p), a			; P byte 0
	or	a, a
	sbc	hl, hl
	ld	l, b				; R = c0 >> 8
	; c1 = a0 b1 + a1 b0
	ld	a, (d_a)
	ld	b, a
	ld	c, d
	mlt	bc
	add	hl, bc
	ld	a, (d_a + 1)
	ld	b, a
	ld	c, e
	mlt	bc
	add	hl, bc
	ld	(d_t), hl
	ld	a, l
	ld	(d_p + 1), a			; P byte 1
	ld	hl, (d_t + 1)			; R >>= 8
	; c2 = a0 b2 + a1 b1 + a2 b0
	ld	a, (d_a)
	ld	b, a
	ld	a, (d_b + 2)
	ld	c, a
	mlt	bc
	add	hl, bc
	ld	a, (d_a + 1)
	ld	b, a
	ld	c, d
	mlt	bc
	add	hl, bc
	ld	a, (d_a + 2)
	ld	b, a
	ld	c, e
	mlt	bc
	add	hl, bc
	ld	(d_t), hl
	ld	a, l
	ld	(d_p + 2), a			; P byte 2: P_lo complete
	ld	hl, (d_t + 1)			; R >>= 8
	; c3 = a1 b2 + a2 b1
	ld	a, (d_a + 1)
	ld	b, a
	ld	a, (d_b + 2)
	ld	c, a
	mlt	bc
	add	hl, bc
	ld	a, (d_a + 2)
	ld	b, a
	ld	c, d
	mlt	bc
	add	hl, bc
	; P_hi = R + (a2 b2 << 8)
	ld	a, (d_a + 2)
	ld	b, a
	ld	a, (d_b + 2)
	ld	c, a
	mlt	bc				; < 2^14
	ld	(d_t + 1), bc			; writes d_t+3 = BCU = 0
	xor	a, a
	ld	(d_t), a
	ld	bc, (d_t)			; c4 << 8
	add	hl, bc
	; HL = P >> 24 < 2^22. Reduction (R = 2^23); d_p becomes m in place.
	ld	a, (d_p + 2)
	rla					; carry = P bit 23
	adc	hl, hl
	ld	(d_ph), hl			; P >> 23
	ld	hl, (d_p)			; L = p0, H = p1
	ld	a, h
	and	a, 3
	ld	h, a
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl
	add	hl, hl				; (x mod 2^10) << 5 (16 bits)
	ld	a, (d_p + 2)
	and	a, 0x7F
	ld	c, a				; x byte 2
	ld	a, (d_p + 1)
	add	a, l
	ld	l, a
	ld	(d_p + 1), a			; m byte 1
	ld	a, c
	adc	a, h				; M byte 2: bit 7 = k
	ld	c, a
	and	a, 0x7F
	ld	h, a
	ld	(d_p + 2), a			; m byte 2: d_p = m
	srl	h
	rr	l
	srl	h
	rr	l				; m >> 10
	ld	de, 0
	ld	e, l
	ld	d, h
	ld	hl, (d_ph)
	ld	a, c
	rla					; carry = k
	adc	hl, de				; (P >> 23) + (m >> 10) + k < 2^24
	ld	de, (d_p)			; m
	or	a, a
	sbc	hl, de				; t, borrow iff t < 0
	jp	d_fix

; Forward NTT (Algorithm 41) on d_f, zetas from d_z upward.
d_ntt:
	ld	a, 1
	ld	(d_grp), a
	ld	a, 128
	ld	(d_len), a
.Lnlen:
	call	d_setlen
.Lngrp:
	ld	hl, (d_z)
	ld	de, (hl)
	inc	hl
	inc	hl
	inc	hl
	ld	(d_z), hl
	ld	(d_zeta), de
	call	d_setgrp
.Lnbf:
	ld	hl, (iy + 0)			; f[j + len]
	ld	de, (d_zeta)
	call	d_mont				; t = zeta * f[j + len]
	ex	de, hl
	ld	hl, (ix + 0)			; f[j]
	push	hl
	add	hl, de
	call	d_csub
	ld	(ix + 0), hl			; f[j] + t
	pop	hl
	or	a, a
	sbc	hl, de
	call	d_fix
	ld	(iy + 0), hl			; f[j] - t
	lea	ix, ix + 3
	lea	iy, iy + 3
	ld	hl, d_jcnt
	dec	(hl)
	jr	nz, .Lnbf
	ld	(d_start), iy			; next group starts after the upper half
	ld	hl, d_gcnt
	dec	(hl)
	jr	nz, .Lngrp
	ld	hl, d_grp
	sla	(hl)
	ld	hl, d_len
	srl	(hl)
	jr	nz, .Lnlen
	ret

; Inverse NTT (Algorithm 42) on d_f, zetas from d_z downward (negated),
; then * f * 2^23.
d_invntt:
	ld	a, 128
	ld	(d_grp), a
	ld	a, 1
	ld	(d_len), a
.Lilen:
	call	d_setlen
.Ligrp:
	ld	hl, (d_z)
	dec	hl
	dec	hl
	dec	hl
	ld	(d_z), hl
	ld	de, (hl)
	ld	hl, MLDSA_Q
	or	a, a
	sbc	hl, de				; -zeta mod q (zetas[k] != 0 for k >= 1)
	ld	(d_zeta), hl
	call	d_setgrp
.Libf:
	ld	hl, (ix + 0)			; f[j]
	ld	de, (iy + 0)			; f[j + len]
	push	hl
	add	hl, de
	call	d_csub
	ld	(ix + 0), hl			; f[j] + f[j + len]
	pop	hl
	or	a, a
	sbc	hl, de
	call	d_fix				; f[j] - f[j + len]
	ld	de, (d_zeta)
	call	d_mont
	ld	(iy + 0), hl
	lea	ix, ix + 3
	lea	iy, iy + 3
	ld	hl, d_jcnt
	dec	(hl)
	jr	nz, .Libf
	ld	(d_start), iy
	ld	hl, d_gcnt
	dec	(hl)
	jr	nz, .Ligrp
	ld	hl, d_grp
	srl	(hl)
	ld	hl, d_len
	sla	(hl)
	jr	nz, .Lilen
	ld	ix, (d_f)
	xor	a, a
	ld	(d_jcnt), a			; 256 iterations
.Liscale:
	ld	hl, (ix + 0)
	ld	de, (d_scale)
	call	d_mont
	ld	(ix + 0), hl
	lea	ix, ix + 3
	ld	hl, d_jcnt
	dec	(hl)
	jr	nz, .Liscale
	ret

; Layer setup: d_len3 = 3 * len, d_start = f, d_gcnt = groups.
d_setlen:
	ld	hl, 0
	ld	a, (d_len)
	ld	l, a
	ld	de, 0
	ld	e, l
	add	hl, hl
	add	hl, de
	ld	(d_len3), hl
	ld	hl, (d_f)
	ld	(d_start), hl
	ld	a, (d_grp)
	ld	(d_gcnt), a
	ret

; Group setup: IX = &f[start], IY = &f[start + len], d_jcnt = len.
d_setgrp:
	ld	ix, (d_start)
	ld	de, (d_len3)
	lea	iy, ix + 0
	add	iy, de
	ld	a, (d_len)
	ld	(d_jcnt), a
	ret

; acc (d_f) += a (IX) o b (IY) * 2^-23, 256 coefficients.
d_pointwise:
	xor	a, a
	ld	(d_jcnt), a			; 256 iterations
.Lpw:
	ld	hl, (ix + 0)
	ld	de, (iy + 0)
	call	d_mont
	ex	de, hl
	ld	hl, (d_f)
	push	hl
	ld	hl, (hl)
	add	hl, de
	call	d_csub
	ex	de, hl
	pop	hl
	ld	(hl), de
	inc	hl
	inc	hl
	inc	hl
	ld	(d_f), hl
	lea	ix, ix + 3
	lea	iy, iy + 3
	ld	hl, d_jcnt
	dec	(hl)
	jr	nz, .Lpw
	ret

; out (d_f) += c * in (d_start); c = tau terms +-X^m, m from d_z (cpos),
; sign from d_len3 (csgn). X^m * in puts in[k] at k + m, negated past X^255.
; Each term is two loops totalling exactly 256 add/subs; the split and the
; add/sub order depend only on c. B counts (0 means 256).
d_sparse:
	ld	a, MLDSA_TAU
	ld	(d_gcnt), a
.Lsp:
	ld	hl, (d_z)
	ld	a, (hl)				; m
	inc	hl
	ld	(d_z), hl
	ld	(d_jcnt), a
	ld	hl, 0
	ld	l, a
	ld	de, 0
	ld	e, a
	add	hl, hl
	add	hl, de				; 3m
	ld	de, (d_f)
	add	hl, de
	push	hl
	pop	ix				; &out[m]
	ld	iy, (d_start)			; &in[0]
	ld	hl, (d_len3)
	ld	c, (hl)				; sign
	inc	hl
	ld	(d_len3), hl
	ld	a, (d_jcnt)
	neg
	ld	b, a				; 256 - m (0 -> 256)
	bit	7, c
	jr	nz, .Lsneg
.Lpa:						; out[k + m] += in[k]
	ld	hl, (ix + 0)
	ld	de, (iy + 0)
	add	hl, de
	ld	(ix + 0), hl
	lea	ix, ix + 3
	lea	iy, iy + 3
	djnz	.Lpa
	ld	ix, (d_f)
	ld	a, (d_jcnt)
	or	a, a
	jr	z, .Lsnext
	ld	b, a
.Lps:						; out[k] -= in[256 - m + k]
	ld	hl, (ix + 0)
	ld	de, (iy + 0)
	or	a, a
	sbc	hl, de
	ld	(ix + 0), hl
	lea	ix, ix + 3
	lea	iy, iy + 3
	djnz	.Lps
	jr	.Lsnext
.Lsneg:
.Lna:						; out[k + m] -= in[k]
	ld	hl, (ix + 0)
	ld	de, (iy + 0)
	or	a, a
	sbc	hl, de
	ld	(ix + 0), hl
	lea	ix, ix + 3
	lea	iy, iy + 3
	djnz	.Lna
	ld	ix, (d_f)
	ld	a, (d_jcnt)
	or	a, a
	jr	z, .Lsnext
	ld	b, a
.Lns:						; out[k] += in[256 - m + k]
	ld	hl, (ix + 0)
	ld	de, (iy + 0)
	add	hl, de
	ld	(ix + 0), hl
	lea	ix, ix + 3
	lea	iy, iy + 3
	djnz	.Lns
.Lsnext:
	ld	hl, d_gcnt
	dec	(hl)
	jp	nz, .Lsp
	ret

d_code_end:
; Scratch (not copied; lives in the overlay tail after the code).
d_f:	.space 3
d_z:	.space 3
d_start: .space 3
d_len3:	.space 3
d_len:	.space 1
d_grp:	.space 1
d_gcnt:	.space 1
d_jcnt:	.space 1
d_scale: .space 3
d_wipe_start:
d_zeta:	.space 3
d_t:	.space 4		; d_t+3 must stay 0 (set on load, wiped to 0)
d_a:	.space 3
d_b:	.space 3
d_p:	.space 3
d_ph:	.space 3
d_wipe_end:
