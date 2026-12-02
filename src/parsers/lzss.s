;--------------------------------------------
; LZSS compression cores for eZ80 (lwIP-CE)
;
;   int8_t lzss_enc_core(lzss_enc_core_t *s);
;   int8_t lzss_dec_core(lzss_dec_core_t *s);
;
; The C side (lzss.c) owns buffers, streaming and the final flag byte; these
; routines run the per-token loops.  tools/lzss/lzss.py is the bit-exact
; reference model of the encoder and documents the stream format: groups of a
; flag byte + 8 tokens, flag bits MSB first, 0 = literal byte, 1 = match
; (b0 = (dist-1) & 0xFF, b1 = (len-3) << 4 | (dist-1) >> 8).
;
; Speed notes.  On the CE these loops are bound by instruction fetch, so the
; design minimises opcode bytes executed per token:
;   * The hot loops are copied to fast RAM (0xE30800, ti.cursorImage) on
;     every call.  Copied code is position independent: jr inside a block,
;     jp to flash labels, and `LZ_RUN + (label - block)` to jump back in.
;   * Flags shift with `add a,a` / `sla c` (MSB first).
;   * The decoder unrolls a whole group per pass and counts groups that are
;     known to fit (IXH) instead of bounds checking every token.  Once 4 KiB
;     of output exists it switches to a variant with no match floor check
;     and the match code inlined into each of the 8 slots.
;   * The encoder keeps cur in DE so the hash-table update and the compares
;     are 1-byte instructions, and checks the end of input once per group:
;     a group starting at least 144 bytes before the end cannot reach the
;     short-lookahead tail, so its 8 tokens run without any end check.
;     The rare tail runs from a flash copy of the loop that checks each
;     token.
;
; Fast RAM layout (the shared 0xE30800 scratch overlay):
;   0xE30800..          hot code of the running core (encoder < 512 bytes,
;                       decoder < 1024 bytes)
;   0xE30A00..0xE30AFF  encoder hash heads, low byte plane
;   0xE30B00..0xE30BFF  encoder hash heads, high byte plane
; The window is shared with the TLS crypto overlay users (SHA, AES, X25519,
; RSA, P-256/384, RNG scratch).  It is clobbered on entry, so neither core may
; run while one of those is live, and the encoder's hash heads only survive
; between lzss_enc_core calls if nothing else uses the window in between
; (lzss.c saves and restores them around user callbacks).
;
; Encoder hash heads hold the low 16 bits of (address + 2) where each hash was
; last seen.  A probe accepts distance d = (cur - head) mod 65536 only when
; 1 <= d <= 4096, so the candidate is always cur - d.  lzss.c seeds every
; head 4097 bytes before the buffer and keeps >= 4096 bytes of history once
; the buffer slides, which guarantees cur - d never precedes the buffer: no
; per-probe floor check is needed.  False candidates fail the byte compare.
;
; Interrupts: the encoder keeps the output pointer, flag pointer and flag
; accumulator in the alternate register set, which the TI-OS interrupt
; handler uses, so it runs with interrupts disabled and restores the entry
; IFF state on exit (same idiom as rsa.s).  The decoder does not use the
; alternate set and leaves interrupts alone.
;--------------------------------------------

.assume adl=1

.equ LZ_RUN,      0xE30800
.equ LZ_TAB_LO,   0xE30A00
.equ LZ_TAB_HI,   0xE30B00
.equ LZ_ENC_MAX,  LZ_TAB_LO - LZ_RUN
.equ LZ_DEC_MAX,  0x400

; lzss_enc_core_t (keep in sync with lzss.c)
.equ ENC_CUR,      0
.equ ENC_END,      3
.equ ENC_OUT,      6
.equ ENC_FLAGP,    9
.equ ENC_OUT_LIM,  12      ; last flag-byte address with 17 bytes of room
.equ ENC_FAST_END, 15      ; scratch: end - 18 (last position with full lookahead)
.equ ENC_SAFE,     18      ; scratch: end - 144 (a group starting here stays fast)
.equ ENC_FLAGACC,  21      ; sentinel accumulator, 0x01 = empty group
.equ ENC_FINAL,    22      ; nonzero: run to end with short lookahead
.equ ENC_CNT,      23      ; scratch: tail compare counter
.equ ENC_REM,      24      ; scratch: tail compare limit

; lzss_dec_core_t (keep in sync with lzss.c)
.equ DEC_SRC,      0
.equ DEC_SRC_END,  3
.equ DEC_DST,      6
.equ DEC_DST_END,  9
.equ DEC_FLOOR,    12      ; oldest byte a match may reference
.equ DEC_FLAGS,    15      ; pre-shift flag state, 0x80 = at a group boundary

; jp to a label of the block being assembled: through its fast-RAM address
; when the block is copied (vma = 1), directly when it runs in place.
.macro JPI target, base, vma
.if \vma
	jp	LZ_RUN + (\target - \base)
.else
	jp	\target
.endif
.endm
.macro JPIC cond, target, base, vma
.if \vma
	jp	\cond, LZ_RUN + (\target - \base)
.else
	jp	\cond, \target
.endif
.endm

.section .text,"ax",@progbits

;============================================================================
; Encoder
;============================================================================
; Return (A): 0 = input done (final) or fewer than 18 bytes of lookahead left
;             (not final); 1 = output full: the group just reserved at flagp
;             lies past out_lim.  All state is written back to *s.
;
; Registers inside the loop:
;   DE  = cur (cur + 2 during the probe)        IY = s
;   BC  = distance - 1 for the current probe.  BCU stays 0: only B and C are
;         written after the entry `ld bc,0`.
;   HL', DE', C' = out, flagp, flag accumulator (alternate set)

	.global	_lzss_enc_core
	.type	_lzss_enc_core,@function
_lzss_enc_core:
	ld	hl, 3
	add	hl, sp
	ld	hl, (hl)
	push	ix
	push	iy
	push	hl
	pop	iy

	ld	hl, .Lenc_blk
	ld	de, LZ_RUN
	ld	bc, .Lenc_blk_end - .Lenc_blk
	ldir

	ld	a, i			; PV = IFF2
	push	af
	di

	ld	hl, (iy + ENC_END)
	ld	de, -18
	add	hl, de
	ld	(iy + ENC_FAST_END), hl
	ld	de, 18 - 144
	add	hl, de
	ld	(iy + ENC_SAFE), hl
	ld	de, (iy + ENC_CUR)
	or	a, a
	sbc	hl, de			; carry if cur > safe
	exx
	ld	hl, (iy + ENC_OUT)
	ld	de, (iy + ENC_FLAGP)
	ld	c, (iy + ENC_FLAGACC)
	exx
	ld	bc, 0
	jr	c, .Lenc_start_careful
	call	LZ_RUN + (.Lf_body - .Lenc_blk)
	jr	.Lenc_done
.Lenc_start_careful:
	call	.Lc_check
.Lenc_done:
	ld	(iy + ENC_CUR), de
	exx
	ld	(iy + ENC_OUT), hl
	ld	(iy + ENC_FLAGP), de
	ld	(iy + ENC_FLAGACC), c
	exx
	ld	c, a
	pop	af
	jp	po, .Lenc_noei
	ei
.Lenc_noei:
	ld	a, c
	pop	iy
	pop	ix
	ret

;----------------------------------------------------------------------------
; One copy of the encoder loop.  p = label prefix, base = block start,
; vma = 1 for the fast-RAM copy.  `next` is where a finished token goes:
; the body itself (fast) or the per-token end check (careful).
.macro ENC_LOOP p, base, vma, next

; Group complete.  Alternate set: C = flag byte, DE = its address, HL = out.
\p\()_flush:
	ld	a, c
	ld	(de), a
	push	hl
	pop	de			; reserve the next flag byte
	inc	hl
	ld	c, 0x01
	push	hl
	ld	hl, (iy + ENC_OUT_LIM)
	or	a, a
	sbc	hl, de			; carry if new flagp > out_lim
	pop	hl
	exx
	jr	c, \p\()_full
.if \vma
	; Fast copy: leave for the careful loop once a group could reach the
	; short-lookahead tail.
	ld	hl, (iy + ENC_SAFE)
	or	a, a
	sbc	hl, de
	jp	c, .Lc_check
.endif
	JPI	\next, \base, \vma
\p\()_full:
	ld	a, 1
	ret

; Literal.  Entered with DE = cur + 2, cur + 1 or cur.
\p\()_lit2:
	dec	de
\p\()_lit1:
	dec	de
\p\()_lit:
	ld	a, (de)
	inc	de
	exx
	ld	(hl), a
	inc	hl
	sla	c			; flag bit 0
	jr	c, \p\()_flush
	exx
.if \vma == 0
	jp	\next
.endif
	; (fast copy falls through into the body)

\p\()_body:
	; h = rotl(rotl(p0) ^ p1) ^ p2
	ex	de, hl
	ld	a, (hl)
	inc	hl
	rlca
	xor	a, (hl)
	inc	hl
	rlca
	xor	a, (hl)
	ex	de, hl			; DE = cur + 2

	; Probe and update head[h].  BC = (cur+2 - head - 1) mod 65536.
	ld	hl, LZ_TAB_LO
	ld	l, a
	ld	a, e
	scf
	sbc	a, (hl)
	ld	c, a
	ld	(hl), e
	inc	h			; carry preserved
	ld	a, d
	sbc	a, (hl)
	ld	(hl), d
	ld	b, a
	and	a, 0xF0			; distance - 1 < 4096 ?  (clears carry)
	jr	nz, \p\()_lit2
	sbc	hl, hl
	add	hl, de
	scf
	sbc	hl, bc			; HL = candidate + 2

	; Bytes 2, 1, 0 first (a mismatch there means no match), then 3..17.
	ld	a, (de)
	cp	a, (hl)
	jr	nz, \p\()_lit2
	dec	hl
	dec	de
	ld	a, (de)
	cp	a, (hl)
	jr	nz, \p\()_lit1
	dec	hl
	dec	de
	ld	a, (de)
	cp	a, (hl)
	jr	nz, \p\()_lit
	inc	hl
	inc	hl
	inc	hl
	inc	de
	inc	de
	inc	de
.irp k, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17
	ld	a, (de)
	cp	a, (hl)
	jr	nz, \p\()_m\k
	inc	hl
	inc	de
.endr
	ld	a, 18
	jr	\p\()_emit
.irp k, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
\p\()_m\k:
	ld	a, \k
	jr	\p\()_emit
.endr
\p\()_m17:
	ld	a, 17

; Match.  A = length, BC = distance - 1, DE = cur already advanced past it.
\p\()_emit:
	sub	a, 3
	rlca
	rlca
	rlca
	rlca
	or	a, b
	ld	b, a			; b1
	ld	a, c			; b0
	exx
	ld	(hl), a
	inc	hl
	exx
	ld	a, b
	exx
	ld	(hl), a
	inc	hl
	scf
	rl	c			; flag bit 1
	JPIC	c, \p\()_flush, \base, \vma
	exx
	JPI	\next, \base, \vma
.endm

;----------------------------------------------------------------------------
; Fast copy, run at LZ_RUN.  Entry: .Lf_body.
.Lenc_blk:
	ENC_LOOP .Lf, .Lenc_blk, 1, .Lf_body
.Lenc_blk_end:

.if (.Lenc_blk_end - .Lenc_blk) > LZ_ENC_MAX
.error "lzss encoder block overlaps the hash table"
.endif

;----------------------------------------------------------------------------
; Careful copy (flash): per-token end check, then the same body.
.Lc_check:
	ld	hl, (iy + ENC_FAST_END)
	or	a, a
	sbc	hl, de			; carry if cur > end - 18
	jp	nc, .Lc_body

	; Fewer than 18 bytes left.  HL = (end - 18) - cur, so rem = 18 + L.
	ld	a, (iy + ENC_FINAL)
	or	a, a
	ret	z			; streaming: wait for more input (A = 0)
	ld	a, l
	add	a, 18
	ret	z			; all input consumed (A = 0)
	cp	a, 3
	jp	c, .Lc_lit
	ld	(iy + ENC_REM), a
	ld	(iy + ENC_CNT), a

	ex	de, hl
	ld	a, (hl)
	inc	hl
	rlca
	xor	a, (hl)
	inc	hl
	rlca
	xor	a, (hl)
	ex	de, hl
	ld	hl, LZ_TAB_LO
	ld	l, a
	ld	a, e
	scf
	sbc	a, (hl)
	ld	c, a
	ld	(hl), e
	inc	h
	ld	a, d
	sbc	a, (hl)
	ld	(hl), d
	ld	b, a
	and	a, 0xF0
	jp	nz, .Lc_lit2
	sbc	hl, hl
	add	hl, de
	scf
	sbc	hl, bc
	dec	hl
	dec	hl			; HL = candidate
	dec	de
	dec	de			; DE = cur
	push	de
.Lc_ncmp:
	ld	a, (de)
	cp	a, (hl)
	jr	nz, .Lc_ndone
	inc	hl
	inc	de
	dec	(iy + ENC_CNT)
	jr	nz, .Lc_ncmp
.Lc_ndone:
	pop	de
	ld	a, (iy + ENC_REM)
	sub	a, (iy + ENC_CNT)	; matched length
	cp	a, 3
	jp	c, .Lc_lit
	sbc	hl, hl			; carry clear: HL = 0
	ld	l, a
	add	hl, de
	ex	de, hl			; cur += length
	jp	.Lc_emit

	ENC_LOOP .Lc, .Lc_check, 0, .Lc_check

;============================================================================
; Decoder
;============================================================================
; Return (A): 0 = input exhausted at a token boundary; src points at the first
;                 unconsumed byte (an incomplete token, or its flag byte);
;             1 = output full: the next token does not fit before dst_end;
;            -1 = corrupt: a match reaches before floor.
; src, dst and flags are written back to *s (flags not on -1).
;
; Registers: HL = src, DE = dst, A = flag shifter, IY = s,
;            IXL = flag shifter while A is busy, IXH = fast-group budget.

	.global	_lzss_dec_core
	.type	_lzss_dec_core,@function
_lzss_dec_core:
	ld	hl, 3
	add	hl, sp
	ld	hl, (hl)
	push	ix
	push	iy
	push	hl
	pop	iy

	ld	hl, .Ldec_blk
	ld	de, LZ_RUN
	ld	bc, .Ldec_blk_end - .Ldec_blk
	ldir

	ld	hl, (iy + DEC_SRC)
	ld	de, (iy + DEC_DST)
	ld	a, (iy + DEC_FLAGS)
	call	LZ_RUN

	ld	(iy + DEC_SRC), hl
	ld	(iy + DEC_DST), de
	pop	iy
	pop	ix
	ret

; Decode one match at HL into DE.  Uses A, BC; the flag shifter in A is kept
; in IXL.  With check = 1, a distance reaching before floor jumps to `bad`
; with src on the stack.
.macro DEC_MATCH check, bad
	ld	ixl, a
	ld	a, (hl)
	cpl
	ld	c, a			; ~b0
	inc	hl
	ld	a, (hl)			; b1
	inc	hl
	push	hl
	scf
	sbc	hl, hl
	ld	l, c
	ld	c, a
	and	a, 0x0F
	cpl
	ld	h, a			; HL = -distance
	add	hl, de			; HL = dst - distance
	ld	a, c
	rrca
	rrca
	rrca
	rrca
	and	a, 0x0F
	add	a, 3			; length (clears carry)
.if \check
	ld	bc, (iy + DEC_FLOOR)
	sbc	hl, bc
	jr	c, \bad
	add	hl, bc
.endif
	ld	bc, 0
	ld	c, a
	ldir
	pop	hl
	ld	a, ixl
.endm

;----------------------------------------------------------------------------
; Copied to LZ_RUN.  Entry is the first byte (A = saved flag state).
.Ldec_blk:
.Ldec_top:
	add	a, a
	jp	z, .Ldec_recount	; group boundary
.Ldec_ctok:				; carry = token bit, checked path
	ld	ixl, a
	jr	c, .Ldec_cmatch
	ld	bc, (iy + DEC_SRC_END)
	or	a, a
	sbc	hl, bc
	add	hl, bc
	ld	b, 0
	jr	nc, .Ldec_unavail_l
	ex	de, hl
	ld	bc, (iy + DEC_DST_END)
	or	a, a
	sbc	hl, bc
	add	hl, bc
	ex	de, hl
	ld	b, 1
	jr	nc, .Ldec_unavail_l
	ldi
	ld	a, ixl
	jr	.Ldec_top

.Ldec_cmatch:
	ld	bc, (iy + DEC_SRC_END)
	dec	bc
	or	a, a
	sbc	hl, bc
	add	hl, bc
	ld	b, 0
	jr	nc, .Ldec_unavail_m	; fewer than 2 bytes left
	inc	hl
	ld	a, (hl)
	dec	hl
	rrca
	rrca
	rrca
	rrca
	and	a, 0x0F
	add	a, 3
	push	hl
	ld	hl, (iy + DEC_DST_END)
	or	a, a
	sbc	hl, de			; room
	ld	bc, 0
	ld	c, a
	sbc	hl, bc			; carry clear from the first sbc
	pop	hl
	ld	b, 1
	jr	c, .Ldec_unavail_m
	ld	a, ixl
	DEC_MATCH 1, .Ldec_bad
	jp	LZ_RUN + (.Ldec_top - .Ldec_blk)

.Ldec_bad:				; src on the stack
	pop	hl
	ld	a, -1
	ret

.Ldec_unavail_m:			; B = return code
	ld	a, ixl
	scf				; token bit 1
	jr	.Ldec_rollback
.Ldec_unavail_l:
	ld	a, ixl
	or	a, a			; token bit 0
.Ldec_rollback:
	; Undo the shift that exposed this token so the next call re-reads it.
	; The first token of a group has the sentinel in bit 0: un-read the
	; flag byte instead.
	bit	0, a			; carry preserved
	jr	nz, .Ldec_rb_first
	rra
	jr	.Ldec_rb_store
.Ldec_rb_first:
	dec	hl
	ld	a, 0x80
.Ldec_rb_store:
	ld	(iy + DEC_FLAGS), a
	ld	a, b
	ret

; Checked refill (entered from .Ldec_recount when no fast group fits).
.Ldec_crefill:
	ld	bc, (iy + DEC_SRC_END)
	or	a, a
	sbc	hl, bc
	add	hl, bc
	jr	c, .Ldec_crf_ok
	ld	(iy + DEC_FLAGS), 0x80
	xor	a, a
	ret
.Ldec_crf_ok:
	ld	a, (hl)
	inc	hl
	scf
	adc	a, a			; sentinel into bit 0, first bit to carry
	jp	LZ_RUN + (.Ldec_ctok - .Ldec_blk)

; Fast group, floor checked.  Matches call .Ldec_mchk.  A flag byte of 0
; (eight literals, the common case for incompressible data) copies straight
; through and falls into the next group.
.Ldec_fc_lit8:
.rept 8
	ldi
.endr
.Ldec_fc:
	dec	ixh
	jp	z, .Ldec_recount
.Ldec_fc_body:
	ld	a, (hl)
	inc	hl
	or	a, a
	jr	z, .Ldec_fc_lit8
.irp k, 0, 1, 2, 3, 4, 5, 6, 7
	add	a, a
	jr	nc, .Ldec_fcl\k
	call	LZ_RUN + (.Ldec_mchk - .Ldec_blk)
	jr	.Ldec_fcn\k
.Ldec_fcl\k:
	ldi
.Ldec_fcn\k:
.endr
	jp	LZ_RUN + (.Ldec_fc - .Ldec_blk)

.Ldec_mchk:
	DEC_MATCH 1, .Ldec_mbad
	ret
.Ldec_mbad:				; stack: src, return address
	pop	hl
	pop	hl
	ld	a, -1
	ret

; Fast group, no floor check (dst - floor >= 4096), matches inlined.
.Ldec_fn_lit8:
.rept 8
	ldi
.endr
.Ldec_fn:
	dec	ixh
	jp	z, .Ldec_recount
.Ldec_fn_body:
	ld	a, (hl)
	inc	hl
	or	a, a
	jr	z, .Ldec_fn_lit8
.irp k, 0, 1, 2, 3, 4, 5, 6, 7
	add	a, a
	jr	nc, .Ldec_fnl\k
	DEC_MATCH 0, 0
	jr	.Ldec_fnn\k
.Ldec_fnl\k:
	ldi
.Ldec_fnn\k:
.endr
	jp	LZ_RUN + (.Ldec_fn - .Ldec_blk)
.Ldec_blk_end:

.if (.Ldec_blk_end - .Ldec_blk) > LZ_DEC_MAX
.error "lzss decoder block exceeds the fast-RAM window"
.endif

;----------------------------------------------------------------------------
; Group boundary (flash).  Budget n = min((src_end - src) / 32,
; (dst_end - dst) / 256, 254) whole groups that cannot overrun either buffer
; (a group reads <= 17 and writes <= 144 bytes).  n = 0 -> checked path.
.Ldec_recount:
	push	hl
	push	de
	ex	de, hl
	ld	hl, (iy + DEC_SRC_END)
	or	a, a
	sbc	hl, de			; src room
	ld	de, 254 * 32
	or	a, a
	sbc	hl, de
	add	hl, de
	ld	a, 254
	jr	nc, .Ldec_rc1
	add	hl, hl
	add	hl, hl
	add	hl, hl
	ld	a, h			; room / 32
.Ldec_rc1:
	ld	c, a
	pop	de
	push	de
	ld	hl, (iy + DEC_DST_END)
	or	a, a
	sbc	hl, de			; dst room
	ld	de, 254 * 256
	or	a, a
	sbc	hl, de
	add	hl, de
	ld	a, 254
	jr	nc, .Ldec_rc2
	ld	a, h			; room / 256
.Ldec_rc2:
	cp	a, c
	jr	c, .Ldec_rc3
	ld	a, c
.Ldec_rc3:
	pop	de
	pop	hl
	or	a, a
	jp	z, LZ_RUN + (.Ldec_crefill - .Ldec_blk)
	ld	ixh, a			; this group + (n - 1) more
	; dst - floor >= 4096: no match can reach before floor.
	push	hl
	ld	hl, (iy + DEC_FLOOR)
	ld	bc, 4096
	add	hl, bc
	ex	de, hl
	or	a, a
	sbc	hl, de			; dst - (floor + 4096)
	add	hl, de
	ex	de, hl
	pop	hl
	jp	nc, LZ_RUN + (.Ldec_fn_body - .Ldec_blk)
	jp	LZ_RUN + (.Ldec_fc_body - .Ldec_blk)

.section .note.GNU-stack,"",@progbits
