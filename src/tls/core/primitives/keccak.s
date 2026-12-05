;--------------------------------------------
; Keccak-f[1600] permutation for eZ80 (FIPS 202, Section 3)
;
; void tls_keccak_f1600(uint8_t state[200]);
;
; Fast path (bit-sliced, fused round):
;   Lane bit i = 8p + b lives in slice byte b, bit p.  In this form ROL(lane,
;   8q + s) is: slice b <- ROTL8(slice (b - s) mod 8, q + [b < s]), so rho is
;   addressing plus a constant one-byte rotate per lane (no carries between
;   bytes), and theta's ROL1 is free.  The caller's byte state is transposed
;   in (8x8 bit transpose per lane) before round 1 and back out after round
;   24; absorbing/squeezing stays a plain byte XOR/copy on the caller side.
;
;   Two ping-pong buffers of 16 rows x 30 bytes, taken from the heap for the
;   length of one call: lane x + 5y at column x + 5y, D[x] at column 25 + x.
;   Row 8 + b holds slice b; row b holds ROTL8(slice b, 1).  A lane read with
;   shift s at output slice b uses row 8 - s + b: rows below 8 are exactly
;   the wrapped slices that need the extra 1-bit rotate, so every lane is
;   read through one pointer that advances one row per output slice, with
;   fixed displacements and a fixed rotate count.
;
;   Round (runs from the 0xE30800 fast-RAM overlay):
;   theta1  C[x] per slice from the plain rows (ring copy for x - 1 / x + 1).
;   D       D[x] = C[x-1] ^ ROL1(C[x+1]) into the D columns, plain and rotl1.
;   fused   For each output plane Y and slice b: the five pi sources are read,
;           XORed with their D column, rotated by q, held in B,C,D,E,H; chi
;           writes the five outputs to the other buffer (plain row, plus the
;           rotl1 row when the next round reads that lane wrapped).
;   iota    Sliced RC touches only slices 0, 1, 3 and 7 of lane (0,0), whose
;           rho offset is 0, so only its plain rows are ever read.
;
; Fallback: if the heap cannot supply the 960 bytes, the compact in-place
; implementation (.keccak.slow.reloc) runs instead.  The choice depends only
; on heap state, never on the data, and the result is identical.
;
; There are no data-dependent branches or memory addresses.  The overlay
; images are copied to 0xE30800 on every call, so like the other overlay
; users this function is NOT reentrant and must not overlap another overlay
; user.  All state-derived scratch (heap buffers, C table, fallback scratch;
; secret for keyed use such as KMAC or ML-KEM/ML-DSA seeds) is wiped before
; return, and the heap buffers are freed.
;--------------------------------------------

	.assume adl=1

	.section .text,"ax",@progbits
	.global _tls_keccak_f1600
	.type _tls_keccak_f1600,@function

	extern _keccak_reloc_load_start
	extern _keccak_reloc_run_start
	extern _keccak_tx_load_start
	extern _keccak_tx_run_start
	extern _keccak_slow_load_start
	extern _keccak_slow_run_start
	extern _mem_buffer_custom_malloc
	extern _mem_buffer_custom_free

K_BUFLEN = 480

_tls_keccak_f1600:
	push	ix
	push	iy
	ld	hl, 9
	add	hl, sp
	ld	hl, (hl)		; state
	push	hl
	ld	hl, 2 * K_BUFLEN
	push	hl
	call	_mem_buffer_custom_malloc
	pop	de
	add	hl, de
	or	a, a
	sbc	hl, de			; NULL?
	jp	z, k_slow_path
	push	hl			; stack: buffers, state
	ld	(k_tbuf), hl
	; transpose the byte state into buffer 0
	call	k_load_tx
	ld	hl, 3
	add	hl, sp
	ld	hl, (hl)		; state
	call	k_tx_setup
	call	k_tin
	; 24 rounds
	ld	hl, _keccak_reloc_load_start
	ld	de, _keccak_reloc_run_start
	ld	bc, k_code_end - k_base
	ldir
	ld	hl, (k_tbuf)
	ld	(k_src), hl
	ld	de, K_BUFLEN
	add	hl, de
	ld	(k_dst), hl
	ld	hl, _keccak_rc
	ld	(k_rc), hl
	call	k_rounds
	; transpose back (24 is even: the result is in buffer 0)
	call	k_load_tx
	ld	hl, 3
	add	hl, sp
	ld	hl, (hl)		; state
	call	k_tx_setup
	call	k_tout
	; wipe the C table, then wipe and free both buffers
	ld	hl, k_Cb
	ld	de, k_Cb + 1
	ld	bc, 63 - 1
	ld	(hl), 0
	ldir
	ld	hl, (k_tbuf)
	push	hl
	pop	de
	inc	de
	ld	bc, 2 * K_BUFLEN - 1
	ld	(hl), 0
	ldir
	call	_mem_buffer_custom_free	; argument: the buffers, already pushed
	pop	hl
	pop	hl			; state
	pop	iy
	pop	ix
	ret

k_load_tx:
	ld	hl, _keccak_tx_load_start
	ld	de, _keccak_tx_run_start
	ld	bc, k_tx_end - k_tx_base
	ldir
	ret

; hl = state: transpose cursor setup for 25 lanes of buffer 0
k_tx_setup:
	ld	(k_tp), hl
	ld	hl, (k_tbuf)
	ld	de, 345
	add	hl, de
	ld	(k_tb), hl
	ld	a, 25
	ld	(k_cnt), a
	ret

; --- fallback: compact in-place permutation (no heap) -----------------------
k_slow_path:
	ld	hl, _keccak_slow_load_start
	ld	de, _keccak_slow_run_start
	ld	bc, ks_code_end - ks_base
	ldir
	pop	hl			; state
	ld	(ks_S), hl
	ld	hl, _keccak_rc_bytes
	ld	(ks_rc), hl
	ld	hl, _keccak_rhopi
	ld	(ks_rp), hl
	call	ks_permute
	ld	hl, ks_wipe_start
	ld	de, ks_wipe_start + 1
	ld	bc, ks_wipe_end - ks_wipe_start - 1
	ld	(hl), 0
	ldir
	pop	iy
	pop	ix
	ret

	.section .bss._keccak_tbuf,"aw",@nobits
k_tbuf:	.space 3

; ---------------------------------------------------------------------------
; Constant tables (flash)
; ---------------------------------------------------------------------------
	.section .rodata._keccak_tables,"a",@progbits
; iota, fast path: sliced RC[i] bytes for slices 0, 1, 3, 7
_keccak_rc:
	.db 0x01, 0x00, 0x00, 0x00
	.db 0x00, 0x01, 0x00, 0x03
	.db 0x00, 0x01, 0x01, 0x83
	.db 0x00, 0x00, 0x00, 0x8a
	.db 0x01, 0x01, 0x01, 0x03
	.db 0x01, 0x00, 0x00, 0x08
	.db 0x01, 0x00, 0x00, 0x8b
	.db 0x01, 0x00, 0x01, 0x82
	.db 0x00, 0x01, 0x01, 0x01
	.db 0x00, 0x00, 0x01, 0x01
	.db 0x01, 0x00, 0x01, 0x0a
	.db 0x00, 0x01, 0x01, 0x08
	.db 0x01, 0x01, 0x01, 0x0b
	.db 0x01, 0x01, 0x01, 0x81
	.db 0x01, 0x00, 0x01, 0x83
	.db 0x01, 0x01, 0x00, 0x82
	.db 0x00, 0x01, 0x00, 0x82
	.db 0x00, 0x00, 0x00, 0x81
	.db 0x00, 0x01, 0x01, 0x02
	.db 0x00, 0x01, 0x01, 0x88
	.db 0x01, 0x00, 0x00, 0x8b
	.db 0x00, 0x00, 0x00, 0x83
	.db 0x01, 0x00, 0x00, 0x08
	.db 0x00, 0x00, 0x01, 0x8a
; fallback tables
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
_keccak_rc_bytes:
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
; Fast-path round code: runs at 0xE30800 (overlay member .keccak.reloc).
; ---------------------------------------------------------------------------
	.section .keccak.reloc,"ax",@progbits
k_base:
k_rounds:
	ld	a, 24
	ld	(k_round), a
.Lround:
	ld	ix, (k_src)
	ld	de, 240
	add	ix, de
	ld	iy, k_Cb + 7
	ld	b, 8
.Lt1:
	ld	a, (ix + 0)
	xor	a, (ix + 5)
	xor	a, (ix + 10)
	xor	a, (ix + 15)
	xor	a, (ix + 20)
	ld	(iy + 1), a
	ld	(iy + 6), a
	ld	a, (ix + 1)
	xor	a, (ix + 6)
	xor	a, (ix + 11)
	xor	a, (ix + 16)
	xor	a, (ix + 21)
	ld	(iy + 2), a
	ld	a, (ix + 2)
	xor	a, (ix + 7)
	xor	a, (ix + 12)
	xor	a, (ix + 17)
	xor	a, (ix + 22)
	ld	(iy + 3), a
	ld	a, (ix + 3)
	xor	a, (ix + 8)
	xor	a, (ix + 13)
	xor	a, (ix + 18)
	xor	a, (ix + 23)
	ld	(iy + 4), a
	ld	a, (ix + 4)
	xor	a, (ix + 9)
	xor	a, (ix + 14)
	xor	a, (ix + 19)
	xor	a, (ix + 24)
	ld	(iy + 5), a
	ld	(iy + 0), a
	lea	ix, ix + 30
	lea	iy, iy + 7
	djnz	.Lt1
	ld	a, (iy - 5)
	rlca
	ld	(iy - 61), a
	ld	a, (iy - 4)
	rlca
	ld	(iy - 60), a
	ld	a, (iy - 3)
	rlca
	ld	(iy - 59), a
	ld	a, (iy - 2)
	rlca
	ld	(iy - 58), a
	ld	a, (iy - 1)
	rlca
	ld	(iy - 57), a
	ld	ix, (k_src)
	ld	de, 145
	add	ix, de
	ld	iy, k_Cb + 7
	ld	b, 8
.LD:
	ld	a, (iy + 0)
	xor	a, (iy - 5)
	ld	(ix + 120), a
	rlca
	ld	(ix - 120), a
	ld	a, (iy + 1)
	xor	a, (iy - 4)
	ld	(ix + 121), a
	rlca
	ld	(ix - 119), a
	ld	a, (iy + 2)
	xor	a, (iy - 3)
	ld	(ix + 122), a
	rlca
	ld	(ix - 118), a
	ld	a, (iy + 3)
	xor	a, (iy - 2)
	ld	(ix + 123), a
	rlca
	ld	(ix - 117), a
	ld	a, (iy + 4)
	xor	a, (iy - 1)
	ld	(ix + 124), a
	rlca
	ld	(ix - 116), a
	lea	ix, ix + 30
	lea	iy, iy + 7
	djnz	.LD
	ld	ix, (k_src)
	ld	de, 175
	add	ix, de
	ld	iy, (k_dst)
	ld	de, 120
	add	iy, de
	ld	l, 8
.Lp0:
	ld	a, (ix + 65)
	xor	a, (ix + 90)
	ld	b, a
	ld	a, (ix - 49)
	xor	a, (ix - 29)
	rrca
	rrca
	rrca
	ld	c, a
	ld	a, (ix - 13)
	xor	a, (ix + 2)
	rrca
	rrca
	rrca
	ld	d, a
	ld	a, (ix - 67)
	xor	a, (ix - 57)
	rlca
	rlca
	ld	e, a
	ld	a, (ix - 91)
	xor	a, (ix - 86)
	rlca
	ld	h, a
	ld	a, c
	cpl
	and	a, d
	xor	a, b
	ld	(iy + 120), a
	ld	a, d
	cpl
	and	a, e
	xor	a, c
	ld	(iy + 121), a
	rlca
	ld	(iy - 119), a
	ld	a, e
	cpl
	and	a, h
	xor	a, d
	ld	(iy + 122), a
	rlca
	ld	(iy - 118), a
	ld	a, h
	cpl
	and	a, b
	xor	a, e
	ld	(iy + 123), a
	rlca
	ld	(iy - 117), a
	ld	a, b
	cpl
	and	a, c
	xor	a, h
	ld	(iy + 124), a
	rlca
	ld	(iy - 116), a
	lea	ix, ix + 30
	lea	iy, iy + 30
	dec	l
	jr	nz, .Lp0
	lea	ix, ix - 128
	lea	ix, ix - 128
	lea	ix, ix - 18
	lea	iy, iy - 128
	lea	iy, iy - 107
	ld	l, 8
.Lp1:
	ld	a, (ix - 18)
	xor	a, (ix + 7)
	rlca
	rlca
	rlca
	ld	b, a
	ld	a, (ix - 12)
	xor	a, (ix + 8)
	rlca
	rlca
	ld	c, a
	ld	a, (ix + 19)
	xor	a, (ix + 34)
	ld	d, a
	ld	a, (ix - 35)
	xor	a, (ix - 25)
	rrca
	rrca
	rrca
	ld	e, a
	ld	a, (ix - 29)
	xor	a, (ix - 24)
	rrca
	ld	h, a
	ld	a, c
	cpl
	and	a, d
	xor	a, b
	ld	(iy + 120), a
	rlca
	ld	(iy - 120), a
	ld	a, d
	cpl
	and	a, e
	xor	a, c
	ld	(iy + 121), a
	rlca
	ld	(iy - 119), a
	ld	a, e
	cpl
	and	a, h
	xor	a, d
	ld	(iy + 122), a
	rlca
	ld	(iy - 118), a
	ld	a, h
	cpl
	and	a, b
	xor	a, e
	ld	(iy + 123), a
	rlca
	ld	(iy - 117), a
	ld	a, b
	cpl
	and	a, c
	xor	a, h
	ld	(iy + 124), a
	rlca
	ld	(iy - 116), a
	lea	ix, ix + 30
	lea	iy, iy + 30
	dec	l
	jr	nz, .Lp1
	lea	ix, ix - 128
	lea	ix, ix - 85
	lea	iy, iy - 128
	lea	iy, iy - 107
	ld	l, 8
.Lp2:
	ld	a, (ix + 43)
	xor	a, (ix + 68)
	ld	b, a
	ld	a, (ix - 101)
	xor	a, (ix - 81)
	ld	c, a
	ld	a, (ix + 55)
	xor	a, (ix + 70)
	rlca
	rlca
	rlca
	ld	d, a
	ld	a, (ix + 91)
	xor	a, (ix + 101)
	rlca
	ld	e, a
	ld	a, (ix + 32)
	xor	a, (ix + 37)
	rlca
	rlca
	ld	h, a
	ld	a, c
	cpl
	and	a, d
	xor	a, b
	ld	(iy + 120), a
	rlca
	ld	(iy - 120), a
	ld	a, d
	cpl
	and	a, e
	xor	a, c
	ld	(iy + 121), a
	rlca
	ld	(iy - 119), a
	ld	a, e
	cpl
	and	a, h
	xor	a, d
	ld	(iy + 122), a
	rlca
	ld	(iy - 118), a
	ld	a, h
	cpl
	and	a, b
	xor	a, e
	ld	(iy + 123), a
	rlca
	ld	(iy - 117), a
	ld	a, b
	cpl
	and	a, c
	xor	a, h
	ld	(iy + 124), a
	rlca
	ld	(iy - 116), a
	lea	ix, ix + 30
	lea	iy, iy + 30
	dec	l
	jr	nz, .Lp2
	lea	ix, ix - 128
	lea	ix, ix - 122
	lea	iy, iy - 128
	lea	iy, iy - 107
	ld	l, 8
.Lp3:
	ld	a, (ix - 4)
	xor	a, (ix + 21)
	rlca
	rlca
	rlca
	ld	b, a
	ld	a, (ix - 33)
	xor	a, (ix - 13)
	rlca
	rlca
	rlca
	rlca
	ld	c, a
	ld	a, (ix + 33)
	xor	a, (ix + 48)
	rlca
	ld	d, a
	ld	a, (ix - 111)
	xor	a, (ix - 101)
	rlca
	ld	e, a
	ld	a, (ix + 105)
	xor	a, (ix + 110)
	rrca
	ld	h, a
	ld	a, c
	cpl
	and	a, d
	xor	a, b
	ld	(iy + 120), a
	rlca
	ld	(iy - 120), a
	ld	a, d
	cpl
	and	a, e
	xor	a, c
	ld	(iy + 121), a
	rlca
	ld	(iy - 119), a
	ld	a, e
	cpl
	and	a, h
	xor	a, d
	ld	(iy + 122), a
	rlca
	ld	(iy - 118), a
	ld	a, h
	cpl
	and	a, b
	xor	a, e
	ld	(iy + 123), a
	rlca
	ld	(iy - 117), a
	ld	a, b
	cpl
	and	a, c
	xor	a, h
	ld	(iy + 124), a
	lea	ix, ix + 30
	lea	iy, iy + 30
	dec	l
	jr	nz, .Lp3
	lea	ix, ix - 128
	lea	ix, ix - 128
	lea	ix, ix - 5
	lea	iy, iy - 128
	lea	iy, iy - 107
	ld	l, 8
.Lp4:
	ld	a, (ix - 75)
	xor	a, (ix - 50)
	rrca
	ld	b, a
	ld	a, (ix - 99)
	xor	a, (ix - 79)
	rrca
	rrca
	ld	c, a
	ld	a, (ix - 93)
	xor	a, (ix - 78)
	rlca
	rlca
	rlca
	rlca
	ld	d, a
	ld	a, (ix + 88)
	xor	a, (ix + 98)
	rrca
	rrca
	rrca
	ld	e, a
	ld	a, (ix + 64)
	xor	a, (ix + 69)
	ld	h, a
	ld	a, c
	cpl
	and	a, d
	xor	a, b
	ld	(iy + 120), a
	rlca
	ld	(iy - 120), a
	ld	a, d
	cpl
	and	a, e
	xor	a, c
	ld	(iy + 121), a
	rlca
	ld	(iy - 119), a
	ld	a, e
	cpl
	and	a, h
	xor	a, d
	ld	(iy + 122), a
	rlca
	ld	(iy - 118), a
	ld	a, h
	cpl
	and	a, b
	xor	a, e
	ld	(iy + 123), a
	ld	a, b
	cpl
	and	a, c
	xor	a, h
	ld	(iy + 124), a
	rlca
	ld	(iy - 116), a
	lea	ix, ix + 30
	lea	iy, iy + 30
	dec	l
	jr	nz, .Lp4
	lea	iy, iy - 35
	ld	hl, (k_rc)
	ld	a, (hl)
	inc	hl
	xor	a, (iy - 105)
	ld	(iy - 105), a
	ld	a, (hl)
	inc	hl
	xor	a, (iy - 75)
	ld	(iy - 75), a
	ld	a, (hl)
	inc	hl
	xor	a, (iy - 15)
	ld	(iy - 15), a
	ld	a, (hl)
	inc	hl
	xor	a, (iy + 105)
	ld	(iy + 105), a
	ld	(k_rc), hl
	ld	hl, (k_src)
	ld	de, (k_dst)
	ld	(k_src), de
	ld	(k_dst), hl
	ld	hl, k_round
	dec	(hl)
	jp	nz, .Lround
	ret

k_code_end:
; Scratch (not copied; lives in the overlay tail after the code).
k_src:	.space 3
k_dst:	.space 3
k_rc:	.space 3
k_round: .space 1
k_Cb:	.space 63		; C rows -1..7 x ring columns C4,C0..C4,C0

; ---------------------------------------------------------------------------
; Fast-path transpose code: runs at 0xE30800 (overlay member
; .keccak.tx.reloc), before round 1 and again after round 24.
; ---------------------------------------------------------------------------
	.section .keccak.tx.reloc,"ax",@progbits
k_tx_base:
k_tr8:
	ld	a, b
	rrca
	xor	a, c
	and	a, 0x55
	ld	iyl, a
	xor	a, c
	ld	c, a
	ld	a, iyl
	rlca
	xor	a, b
	ld	b, a
	ld	a, d
	rrca
	xor	a, e
	and	a, 0x55
	ld	iyl, a
	xor	a, e
	ld	e, a
	ld	a, iyl
	rlca
	xor	a, d
	ld	d, a
	ld	a, h
	rrca
	xor	a, l
	and	a, 0x55
	ld	iyl, a
	xor	a, l
	ld	l, a
	ld	a, iyl
	rlca
	xor	a, h
	ld	h, a
	ld	a, ixh
	rrca
	xor	a, ixl
	and	a, 0x55
	ld	iyl, a
	xor	a, ixl
	ld	ixl, a
	ld	a, iyl
	rlca
	xor	a, ixh
	ld	ixh, a
	ld	a, b
	rrca
	rrca
	xor	a, d
	and	a, 0x33
	ld	iyl, a
	xor	a, d
	ld	d, a
	ld	a, iyl
	rlca
	rlca
	xor	a, b
	ld	b, a
	ld	a, c
	rrca
	rrca
	xor	a, e
	and	a, 0x33
	ld	iyl, a
	xor	a, e
	ld	e, a
	ld	a, iyl
	rlca
	rlca
	xor	a, c
	ld	c, a
	ld	a, h
	rrca
	rrca
	xor	a, ixh
	and	a, 0x33
	ld	iyl, a
	xor	a, ixh
	ld	ixh, a
	ld	a, iyl
	rlca
	rlca
	xor	a, h
	ld	h, a
	ld	a, l
	rrca
	rrca
	xor	a, ixl
	and	a, 0x33
	ld	iyl, a
	xor	a, ixl
	ld	ixl, a
	ld	a, iyl
	rlca
	rlca
	xor	a, l
	ld	l, a
	ld	a, b
	rrca
	rrca
	rrca
	rrca
	xor	a, h
	and	a, 0x0F
	ld	iyl, a
	xor	a, h
	ld	h, a
	ld	a, iyl
	rlca
	rlca
	rlca
	rlca
	xor	a, b
	ld	b, a
	ld	a, c
	rrca
	rrca
	rrca
	rrca
	xor	a, l
	and	a, 0x0F
	ld	iyl, a
	xor	a, l
	ld	l, a
	ld	a, iyl
	rlca
	rlca
	rlca
	rlca
	xor	a, c
	ld	c, a
	ld	a, d
	rrca
	rrca
	rrca
	rrca
	xor	a, ixh
	and	a, 0x0F
	ld	iyl, a
	xor	a, ixh
	ld	ixh, a
	ld	a, iyl
	rlca
	rlca
	rlca
	rlca
	xor	a, d
	ld	d, a
	ld	a, e
	rrca
	rrca
	rrca
	rrca
	xor	a, ixl
	and	a, 0x0F
	ld	iyl, a
	xor	a, ixl
	ld	ixl, a
	ld	a, iyl
	rlca
	rlca
	rlca
	rlca
	xor	a, e
	ld	e, a
	ret
k_tin:
.Ltin:
	ld	iy, (k_tp)
	ld	b, (iy + 0)
	ld	c, (iy + 1)
	ld	d, (iy + 2)
	ld	e, (iy + 3)
	ld	h, (iy + 4)
	ld	l, (iy + 5)
	ld	a, (iy + 6)
	ld	ixh, a
	ld	a, (iy + 7)
	ld	ixl, a
	lea	iy, iy + 8
	ld	(k_tp), iy
	call	k_tr8
	ld	iy, (k_tb)
	ld	(iy - 105), b
	ld	(iy - 75), c
	ld	(iy - 45), d
	ld	(iy - 15), e
	ld	(iy + 15), h
	ld	(iy + 45), l
	ld	a, ixh
	ld	(iy + 75), a
	ld	a, ixl
	ld	(iy + 105), a
	lea	iy, iy - 128
	lea	iy, iy - 112
	ld	a, c
	rlca
	ld	(iy - 75), a
	ld	a, d
	rlca
	ld	(iy - 45), a
	ld	a, e
	rlca
	ld	(iy - 15), a
	ld	a, h
	rlca
	ld	(iy + 15), a
	ld	a, l
	rlca
	ld	(iy + 45), a
	ld	a, ixh
	rlca
	ld	(iy + 75), a
	ld	a, ixl
	rlca
	ld	(iy + 105), a
	lea	iy, iy + 127
	lea	iy, iy + 114
	ld	(k_tb), iy
	ld	hl, k_cnt
	dec	(hl)
	jp	nz, .Ltin
	ret
k_tout:
.Ltout:
	ld	iy, (k_tb)
	ld	b, (iy - 105)
	ld	c, (iy - 75)
	ld	d, (iy - 45)
	ld	e, (iy - 15)
	ld	h, (iy + 15)
	ld	l, (iy + 45)
	ld	a, (iy + 75)
	ld	ixh, a
	ld	a, (iy + 105)
	ld	ixl, a
	inc	iy
	ld	(k_tb), iy
	call	k_tr8
	ld	iy, (k_tp)
	ld	(iy + 0), b
	ld	(iy + 1), c
	ld	(iy + 2), d
	ld	(iy + 3), e
	ld	(iy + 4), h
	ld	(iy + 5), l
	ld	a, ixh
	ld	(iy + 6), a
	ld	a, ixl
	ld	(iy + 7), a
	lea	iy, iy + 8
	ld	(k_tp), iy
	ld	hl, k_cnt
	dec	(hl)
	jr	nz, .Ltout
	ret
k_tx_end:
k_tp:	.space 3		; scratch tail (not copied)
k_tb:	.space 3
k_cnt:	.space 1

; ---------------------------------------------------------------------------
; Fallback: runs at 0xE30800 (overlay member .keccak.slow.reloc).
; ---------------------------------------------------------------------------
	.section .keccak.slow.reloc,"ax",@progbits
ks_base:

ks_permute:
	ld	a, 24
	ld	(ks_round), a
.Lsround:
	; ---- theta 1: C[x] byte-wise into Cx+8 .. Cx+47 ----
	ld	ix, (ks_S)
	ld	de, 80
	add	ix, de
	ld	hl, ks_Cx + 8
	ld	b, 40
.Lsth1:
	ld	a, (ix - 80)
	xor	a, (ix - 40)
	xor	a, (ix + 0)
	xor	a, (ix + 40)
	xor	a, (ix + 80)
	ld	(hl), a
	inc	hl
	inc	ix
	djnz	.Lsth1
	; ring ends: Cx[0] = C4, Cx[6] = C0
	ld	hl, ks_Cx + 40
	ld	de, ks_Cx
	ld	bc, 8
	ldir
	ld	hl, ks_Cx + 8
	ld	de, ks_Cx + 48
	ld	c, 8
	ldir
	; ---- theta 2: D[x] = Cx[x] ^ ROL1(Cx[x+2]), applied to column x ----
	ld	ix, (ks_S)
	ld	de, 80
	add	ix, de
	ld	iy, ks_Cx
	ld	c, 5
.Lsth2x:
	ld	e, (iy + 23)		; byte 7 of Cx[x+2]
	ld	b, 8
.Lsth2j:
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
	djnz	.Lsth2j
	dec	c
	jr	nz, .Lsth2x

	; ---- rho + pi ----
	ld	hl, (ks_S)
	ld	de, 8
	add	hl, de
	ld	de, ks_cur
	ld	bc, 8
	ldir				; cur = lane 1
	ld	hl, (ks_rp)
	ld	b, 24
.Lsrp:
	push	bc
	ld	a, (hl)
	inc	hl
	ld	(ks_dst), a
	ld	a, (hl)
	inc	hl
	ld	(ks_tq), a
	ld	a, (hl)			; 1 << s
	inc	hl
	push	hl
	ld	ix, ks_cur
	ld	iy, ks_T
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
	ld	hl, (ks_S)
	ld	de, 0
	ld	a, (ks_dst)
	ld	e, a
	add	hl, de			; &A[dst]
	push	hl
	ld	de, ks_cur
	ld	bc, 8
	ldir				; cur = old A[dst]
	pop	de
	ld	hl, ks_T
	ld	a, (ks_tq)
	ld	c, a			; bc = 8 - q (b and bcu are 0 after ldir)
	add	hl, bc
	ld	c, 8
	ldir				; A[dst] = ROL(T, 8q)
	pop	hl
	pop	bc
	dec	b
	jp	nz, .Lsrp

	; ---- chi ----
	ld	ix, (ks_S)
	ld	iyh, 5
.Lschiy:
	ld	iyl, 8
.Lschij:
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
	jr	nz, .Lschij
	ld	de, 32
	add	ix, de
	dec	iyh
	jr	nz, .Lschiy

	; ---- iota ----
	ld	hl, (ks_rc)
	ld	ix, (ks_S)
.irp k, 0, 1, 3, 7
	ld	a, (hl)
	xor	a, (ix + \k)
	ld	(ix + \k), a
	inc	hl
.endr
	ld	(ks_rc), hl

	ld	hl, ks_round
	dec	(hl)
	jp	nz, .Lsround
	ret

ks_code_end:
; Scratch (not copied; lives in the overlay tail after the code).
ks_S:	.space 3
ks_rc:	.space 3
ks_rp:	.space 3
ks_round: .space 1
ks_dst:	.space 1
ks_tq:	.space 1
ks_wipe_start:
ks_Cx:	.space 56
ks_T:	.space 16
ks_cur:	.space 8
ks_wipe_end:
