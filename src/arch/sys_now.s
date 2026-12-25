; u32_t sys_now(void)
;
; Milliseconds from the 32768 Hz clock(). See sys_arch.c for the scheme; this
; is its common case in 24-bit arithmetic:
;   t = remainder + elapsed * 1000        (elapsed < 16384, so t < 2^24)
;   ms += t >> 15, remainder = t & 0x7FFF

	.assume adl=1

	.equ LAST, 0
	.equ MS, 4
	.equ REM, 8

	.section .text,"ax",@progbits
	.global _sys_now
	.type _sys_now,@function
	.extern _clock
	.extern _sys_now_state
	.extern _sys_now_slow
_sys_now:
	call	_clock		; E:UHL = ticks
	ld	iy, _sys_now_state
	; elapsed = ticks - last_ticks, last_ticks = ticks
	ld	bc, (iy + LAST)
	ld	d, (iy + LAST + 3)
	ld	(iy + LAST), hl
	ld	(iy + LAST + 3), e
	or	a, a
	sbc	hl, bc
	ld	a, e
	sbc	a, d
	ld	e, a		; E:UHL = elapsed
	jr	nz, .Lslow
	ld	bc, 16384
	or	a, a		; the subtraction above borrows when clock() wraps
	sbc	hl, bc
	add	hl, bc		; carry if elapsed < 16384
	jr	nc, .Lslow

	; HL = elapsed * 1000 = ((elapsed * 128 - elapsed * 3) * 8)
	push	hl
	pop	de
	add	hl, hl
	add	hl, de		; * 3
	push	hl
	ex	de, hl
	.rept	7
	add	hl, hl
	.endr
	pop	de
	or	a, a
	sbc	hl, de		; * 125
	add	hl, hl
	add	hl, hl
	add	hl, hl		; * 1000
	ld	de, (iy + REM)
	add	hl, de		; t

	; bits 23..15 go to ms, the rest stays
	push	hl
	add	hl, hl		; carry:HLU = t >> 15
	ld	(iy + REM), hl
	ld	c, (iy + REM + 2)
	ld	a, 0
	adc	a, a
	ld	b, a		; BC = t >> 15 (BCU is 0 from above)
	pop	hl
	res	7, h
	ld	(iy + REM), l
	ld	(iy + REM + 1), h
	ld	(iy + REM + 2), 0

	ld	hl, (iy + MS)
	ld	e, (iy + MS + 3)
	add	hl, bc
	jr	nc, .Lno_carry
	inc	e
	ld	(iy + MS + 3), e
.Lno_carry:
	ld	(iy + MS), hl
	ret

.Lslow:
	push	de		; elapsed, high byte in E
	push	hl
	call	_sys_now_slow
	pop	bc
	pop	bc
	ret

	.section .note.GNU-stack,"",@progbits
