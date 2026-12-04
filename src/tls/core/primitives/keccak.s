;--------------------------------------------
; Keccak-f[1600] permutation for eZ80 (FIPS 202, Section 3)
;
; void tls_keccak_f1600(uint8_t state[200]);
;
; Representation:
;   * The state is the FIPS 202 byte string S: lane A[x,y] (x,y in 0..4) is
;     the eight bytes at offset 8*(x + 5*y), least significant byte first.
;     Absorbing/squeezing is therefore a plain byte XOR/copy at offset 0.
;   * All 24 rounds run from the 0xE30800 (ti.cursorImage) fast-RAM overlay.
;     The code image is copied there on every call (~450 bytes of LDIR,
;     well under 1% of a permutation) because any other overlay user may
;     have replaced it in between.  Like the other overlay users this
;     function is NOT reentrant and must not overlap another overlay user.
;
; Round structure (theta, rho, pi, chi, iota):
;   theta  C[x] = xor of the column, built byte-wise with IX at S+80 so all
;          five rows are in (ix+d) range.  C is stored as a 7-lane ring
;          Cx = C4 | C0..C4 | C0, so D[x] = Cx[x] ^ ROL1(Cx[x+2]) needs no
;          index wrap.  ROL1 of byte j is (c_j << 1) | (c_{j-1} >> 7): two
;          RLAs per byte with the previous byte held in E, so no carry has to
;          survive across the XORs.  D is applied to all five rows on the fly.
;   rho+pi The standard 24-lane pi cycle starting at lane 1.  ROL by r =
;          8q+s is split into a bit rotate by s and a byte rotate by q.  The
;          bit rotate uses MLT: b * 2^s yields both (b << s) and (b >> 8-s) in
;          one 6-cycle multiply, so each lane costs the same for every s
;          (constant time, no shift loops).  The result is written twice into
;          a 16-byte buffer and the byte rotate is a single LDIR from offset
;          8-q.
;   chi    Row-wise with the five lane bytes in B,C,D,E,H.
;   iota   Only RC bytes 0, 1, 3 and 7 are ever non-zero, so the round
;          constant table stores 4 bytes per round.
;
; There are no data-dependent branches or memory addresses.
;
; Scratch: C ring, rotate buffer and the carried lane live in the fast-RAM
; tail after the code and are wiped before return (they hold state-derived
; values; for keyed use such as KMAC/ML-KEM seeds they are secret).
;--------------------------------------------

	.assume adl=1

	.section .text,"ax",@progbits
	.global _tls_keccak_f1600
	.type _tls_keccak_f1600,@function

	extern _keccak_reloc_load_start
	extern _keccak_reloc_run_start

_tls_keccak_f1600:
	push	ix
	push	iy
	ld	hl, _keccak_reloc_load_start
	ld	de, _keccak_reloc_run_start
	ld	bc, k_code_end - k_base
	ldir
	ld	hl, 9
	add	hl, sp
	ld	hl, (hl)		; state
	ld	(k_S), hl
	ld	hl, _keccak_rc
	ld	(k_rc), hl
	ld	hl, _keccak_rhopi
	ld	(k_rp), hl
	call	k_permute
	; wipe state-derived scratch (C ring, T, cur)
	ld	hl, k_wipe_start
	ld	de, k_wipe_start + 1
	ld	bc, k_wipe_end - k_wipe_start - 1
	ld	(hl), 0
	ldir
	pop	iy
	pop	ix
	ret

; ---------------------------------------------------------------------------
; Constant tables (flash).  Pointers are handed to the overlay code through
; fast-RAM variables so the relocated block stays self-contained.
; ---------------------------------------------------------------------------
	.section .rodata._keccak_tables,"a",@progbits
; rho/pi: { byte offset of destination lane, 8 - (r / 8), 1 << (r % 8) }
; in pi-cycle order (FIPS 202 Algorithm 2/3, the usual piln/rotc tables).
_keccak_rhopi:
	.db 80, 8, 2
	.db 56, 8, 8
	.db 88, 8, 64
	.db 136, 7, 4
	.db 144, 7, 128
	.db 24, 6, 32
	.db 40, 5, 16
	.db 128, 4, 16
	.db 64, 3, 32
	.db 168, 2, 128
	.db 192, 8, 4
	.db 32, 7, 64
	.db 120, 5, 8
	.db 184, 3, 2
	.db 152, 1, 1
	.db 104, 7, 1
	.db 96, 5, 2
	.db 16, 3, 8
	.db 160, 1, 64
	.db 112, 6, 4
	.db 176, 4, 128
	.db 72, 1, 32
	.db 48, 6, 16
	.db 8, 3, 16
; iota: RC[i] bytes 0, 1, 3, 7 (FIPS 202 Algorithm 5/6)
_keccak_rc:
	.db 0x01, 0x00, 0x00, 0x00
	.db 0x82, 0x80, 0x00, 0x00
	.db 0x8a, 0x80, 0x00, 0x80
	.db 0x00, 0x80, 0x80, 0x80
	.db 0x8b, 0x80, 0x00, 0x00
	.db 0x01, 0x00, 0x80, 0x00
	.db 0x81, 0x80, 0x80, 0x80
	.db 0x09, 0x80, 0x00, 0x80
	.db 0x8a, 0x00, 0x00, 0x00
	.db 0x88, 0x00, 0x00, 0x00
	.db 0x09, 0x80, 0x80, 0x00
	.db 0x0a, 0x00, 0x80, 0x00
	.db 0x8b, 0x80, 0x80, 0x00
	.db 0x8b, 0x00, 0x00, 0x80
	.db 0x89, 0x80, 0x00, 0x80
	.db 0x03, 0x80, 0x00, 0x80
	.db 0x02, 0x80, 0x00, 0x80
	.db 0x80, 0x00, 0x00, 0x80
	.db 0x0a, 0x80, 0x00, 0x00
	.db 0x0a, 0x00, 0x80, 0x80
	.db 0x81, 0x80, 0x80, 0x80
	.db 0x80, 0x80, 0x00, 0x80
	.db 0x01, 0x00, 0x80, 0x00
	.db 0x08, 0x80, 0x80, 0x80

; ---------------------------------------------------------------------------
; Relocated block: runs at 0xE30800 (overlay member .keccak.reloc).
; ---------------------------------------------------------------------------
	.section .keccak.reloc,"ax",@progbits
k_base:

k_permute:
	ld	a, 24
	ld	(k_round), a
.Lround:
	; ---- theta 1: C[x] byte-wise into Cx+8 .. Cx+47 ----
	ld	ix, (k_S)
	ld	de, 80
	add	ix, de
	ld	hl, k_Cx + 8
	ld	b, 40
.Lth1:
	ld	a, (ix - 80)
	xor	a, (ix - 40)
	xor	a, (ix + 0)
	xor	a, (ix + 40)
	xor	a, (ix + 80)
	ld	(hl), a
	inc	hl
	inc	ix
	djnz	.Lth1
	; ring ends: Cx[0] = C4, Cx[6] = C0
	ld	hl, k_Cx + 40
	ld	de, k_Cx
	ld	bc, 8
	ldir
	ld	hl, k_Cx + 8
	ld	de, k_Cx + 48
	ld	c, 8
	ldir
	; ---- theta 2: D[x] = Cx[x] ^ ROL1(Cx[x+2]), applied to column x ----
	ld	ix, (k_S)
	ld	de, 80
	add	ix, de
	ld	iy, k_Cx
	ld	c, 5
.Lth2x:
	ld	e, (iy + 23)		; byte 7 of Cx[x+2]
	ld	b, 8
.Lth2j:
	ld	a, e
	rla				; CF = msb of previous byte
	ld	a, (iy + 16)
	ld	e, a
	rla
	xor	a, (iy + 0)
	ld	d, a
	ld	a, (ix - 80)
	xor	a, d
	ld	(ix - 80), a
	ld	a, (ix - 40)
	xor	a, d
	ld	(ix - 40), a
	ld	a, (ix + 0)
	xor	a, d
	ld	(ix + 0), a
	ld	a, (ix + 40)
	xor	a, d
	ld	(ix + 40), a
	ld	a, (ix + 80)
	xor	a, d
	ld	(ix + 80), a
	inc	ix
	inc	iy
	djnz	.Lth2j
	dec	c
	jr	nz, .Lth2x

	; ---- rho + pi ----
	ld	hl, (k_S)
	ld	de, 8
	add	hl, de
	ld	de, k_cur
	ld	bc, 8
	ldir				; cur = lane 1
	ld	hl, (k_rp)
	ld	b, 24
.Lrp:
	push	bc
	ld	a, (hl)
	inc	hl
	ld	(k_dst), a
	ld	a, (hl)
	inc	hl
	ld	(k_tq), a
	ld	a, (hl)			; 1 << s
	inc	hl
	push	hl
	ld	ix, k_cur
	ld	iy, k_T
	ld	e, a
	ld	c, a
	ld	b, (ix + 7)
	mlt	bc
	ld	d, b			; carry-in: byte7 >> (8-s)
.irp k, 0, 1, 2, 3, 4, 5, 6, 7
	ld	b, (ix + \k)
	ld	c, e
	mlt	bc
	ld	a, c
	or	a, d
	ld	(iy + \k), a
	ld	(iy + \k + 8), a
	ld	d, b
.endr
	ld	hl, (k_S)
	ld	de, 0
	ld	a, (k_dst)
	ld	e, a
	add	hl, de			; &A[dst]
	push	hl
	ld	de, k_cur
	ld	bc, 8
	ldir				; cur = old A[dst]
	pop	de
	ld	hl, k_T
	ld	a, (k_tq)
	ld	c, a			; bc = 8 - q (b and bcu are 0 after ldir)
	add	hl, bc
	ld	c, 8
	ldir				; A[dst] = ROL(T, 8q)
	pop	hl
	pop	bc
	dec	b
	jp	nz, .Lrp

	; ---- chi ----
	ld	ix, (k_S)
	ld	iyh, 5
.Lchiy:
	ld	iyl, 8
.Lchij:
	ld	b, (ix + 0)
	ld	c, (ix + 8)
	ld	d, (ix + 16)
	ld	e, (ix + 24)
	ld	h, (ix + 32)
	ld	a, c
	cpl
	and	a, d
	xor	a, b
	ld	(ix + 0), a
	ld	a, d
	cpl
	and	a, e
	xor	a, c
	ld	(ix + 8), a
	ld	a, e
	cpl
	and	a, h
	xor	a, d
	ld	(ix + 16), a
	ld	a, h
	cpl
	and	a, b
	xor	a, e
	ld	(ix + 24), a
	ld	a, b
	cpl
	and	a, c
	xor	a, h
	ld	(ix + 32), a
	inc	ix
	dec	iyl
	jr	nz, .Lchij
	ld	de, 32
	add	ix, de
	dec	iyh
	jr	nz, .Lchiy

	; ---- iota ----
	ld	hl, (k_rc)
	ld	ix, (k_S)
.irp k, 0, 1, 3, 7
	ld	a, (hl)
	xor	a, (ix + \k)
	ld	(ix + \k), a
	inc	hl
.endr
	ld	(k_rc), hl

	ld	hl, k_round
	dec	(hl)
	jp	nz, .Lround
	ret

k_code_end:
; Scratch (not copied; lives in the overlay tail after the code).
k_S:	.space 3
k_rc:	.space 3
k_rp:	.space 3
k_round: .space 1
k_dst:	.space 1
k_tq:	.space 1
k_wipe_start:
k_Cx:	.space 56
k_T:	.space 16
k_cur:	.space 8
k_wipe_end:
