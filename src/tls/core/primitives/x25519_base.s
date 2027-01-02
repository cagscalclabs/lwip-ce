; X25519 public keys: scalar * base point, about three times as fast as the ladder in contrib/x25519.
;
; The base point is fixed, so its multiples can come from a table. That needs a point addition, which the ladder does
; not have, so the work happens on edwards25519 and only the result goes back: u = (Z + Y) / (Z - Y).
;
; The scalar k is a clamped one: even, with bit 254 set. The base point has the odd order L, so k + L is an odd number
; for the same point, and an odd number n < 2^258 is a sum of 258 terms +2^i or -2^i: bit i of (n >> 1) + 2^257 says
; which. Column c (0..42) takes bits c, c + 43, .. c + 215. The table has the sum for each choice of signs, with the top
; one always +, for column 0, and again for column 22. So
;
;   for c = 21 down to 0: double; add column c + 22 (not for c = 21); add column c
;
; computes the result with 21 doublings and 43 additions.
;
; Secrets never decide on a branch, on which table bytes get read or on the order of the work. The select loop copies
; every entry of the table, and writes the wanted one to _entry and the others to _f. Both are in RAM without a cache.
; The formulas are complete, so no scalar is an exception.

    .assume adl=1

INT_SIZE := 32
ENTRY_SIZE := 3 * INT_SIZE
TABLE_ENTRIES := 32
TEETH := 6
COLUMNS := 43
FIRST_BLOCK := 22
SCALAR_SIZE := 33
FRAME := 4                              ; what _x25519_divide expects: its loop counter at IX, out at IX + 10
ARG_OUT := FRAME + 6
ARG_SCALAR := FRAME + 9

.macro FE_MUL     out, a, b
    ld      de, \out
    ld      iy, \a
    ld      hl, \b
    call    _BigIntMul
.endm

.macro FE_SQUARE  out, a
    ld      de, \out
    ld      hl, \a
    call    _BigIntSqr
.endm

; out must be one of the variables that are marked below. It may be a or b.
.macro FE_ADD     out, a, b
    or      a, a
    ld      de, \out
    ld      bc, \a
    ld      hl, \b
    call    _BigIntAddTo
.endm

.macro FE_SUB     out, a, b
    or      a, a
    ld      de, \out
    ld      bc, \a
    ld      hl, \b
    call    _BigIntSubTo
.endm

    .section .text

    .global _tls_x25519_publickey_core
    .type   _tls_x25519_publickey_core, @function
; bool tls_x25519_publickey_core(uint8_t public_key[32], const uint8_t private_key[32]);
_tls_x25519_publickey_core:
    push    ix
    ld      ix, -FRAME
    add     ix, sp
    ld      sp, ix
    call    _x25519_load

; _scalar = ((clamped scalar + L) >> 1) + 2^257
    ld      hl, (ix + ARG_SCALAR)
    ld      de, _scalar
    ld      c, INT_SIZE
    ldir                                ; BC = 0
    ld      hl, _scalar
    ld      a, (hl)
    and     a, 0xF8
    ld      (hl), a
    ld      hl, _scalar + 31
    ld      a, (hl)
    and     a, 0x7F
    or      a, 0x40
    ld      (hl), a
    ld      hl, _order
    ld      de, _scalar
    ld      b, INT_SIZE
    or      a, a
.Ladd_order:
    ld      a, (de)
    adc     a, (hl)
    ld      (de), a
    inc     hl
    inc     de
    djnz    .Ladd_order                 ; no carry out: the sum is below 2^256
    ld      a, 4                        ; bit 258, which the shift moves to 257
    ld      (de), a
    ex      de, hl
    ld      b, SCALAR_SIZE
    or      a, a
.Lhalve:
    rr      (hl)
    dec     hl
    djnz    .Lhalve

; _digits[c] = bits c, c + 43, .. of the scalar, in bits 2 to 7
    ld      hl, _digits
    ld      b, COLUMNS
    xor     a, a
.Lclear_digits:
    ld      (hl), a
    inc     hl
    djnz    .Lclear_digits
    ld      hl, _scalar
    ld      d, (hl)
    ld      e, 8                        ; D = the next E bits
    ld      c, TEETH
.Ltooth:
    ld      iy, _digits
    ld      b, COLUMNS
.Lbit:
    srl     d
    rr      (iy + 0)
    inc     iy
    dec     e
    jr      nz, .Lbit_ready
    inc     hl
    ld      d, (hl)
    ld      e, 8
.Lbit_ready:
    djnz    .Lbit
    dec     c
    jr      nz, .Ltooth

; (X : Y : Z : T) = the neutral element (0 : 1 : 1 : 0)
    ld      hl, 0xFF0000
    ld      de, _x
    ld      bc, INT_SIZE * 4
    ldir
    ld      a, 1
    ld      (_y), a
    ld      (_z), a

    ld      b, FIRST_BLOCK - 1          ; the column
    jr      .Lfirst_column
.Lcolumn:
    push    bc
    call    double
    pop     bc
    push    bc
    ld      c, b
    ld      b, 0
    ld      iy, _digits + FIRST_BLOCK
    add     iy, bc
    ld      hl, _x25519_base_table + TABLE_ENTRIES * ENTRY_SIZE
    call    add_entry
    FE_MUL     _t, _e, _h
    pop     bc
.Lfirst_column:
    push    bc
    ld      c, b
    ld      b, 0
    ld      iy, _digits
    add     iy, bc
    ld      hl, _x25519_base_table
    call    add_entry                   ; a doubling or the end follows, neither needs T
    pop     bc
    dec     b
    jp      p, .Lcolumn

; u = (Z + Y) / (Z - Y)
    FE_ADD     _e, _z, _y
    FE_SUB     _f, _z, _y
    ld      hl, _e                      ; _a and _c can be in the same memory as _z, _y and _t, which are done
    ld      de, _a
    ld      bc, INT_SIZE
    ldir
    ld      hl, _f
    ld      de, _c
    ld      c, INT_SIZE
    ldir
    call    _x25519_divide

    ld      hl, 0xFF0000
    ld      de, _scratch
    ld      bc, _scratch_end - _scratch
    ldir
    call    _x25519_wipe
    ld      a, 1
    lea     hl, ix + FRAME
    ld      sp, hl
    pop     ix
    ret

; Doubles the point, without reading T. 4 squarings and 4 multiplications.
double:
    FE_ADD     _e, _x, _y
    FE_SQUARE  _e, _e
    FE_SQUARE  _f, _x
    FE_SQUARE  _t, _y
    FE_ADD     _h, _f, _t                  ; H = X^2 + Y^2
    FE_SUB     _e, _h, _e                  ; E = H - (X + Y)^2
    FE_SUB     _g, _f, _t                  ; G = X^2 - Y^2
    FE_SQUARE  _f, _z
    FE_ADD     _f, _f, _f
    FE_ADD     _f, _f, _g                  ; F = 2 Z^2 + G
    call    finish
    FE_MUL     _t, _e, _h
    ret

; X = E F, Y = G H, Z = F G. T would be E H.
finish:
    FE_MUL     _x, _e, _f
    FE_MUL     _y, _g, _h
    FE_MUL     _z, _f, _g
    ret

; Adds the table entry for digit (IY) from the table at HL. 7 multiplications with T.
add_entry:
; The digit's top bit is clear for a negative sum. That is the positive sum of the opposite signs.
    ld      a, (iy + 0)
    ld      c, a
    rlca
    sbc     a, a
    cpl                                 ; A = negative ? 0xFF : 0
    ld      (_negative), a
    xor     a, c
    rrca
    rrca
    and     a, TABLE_ENTRIES - 1
    ld      iyh, a                      ; IYH = the wanted entry
    ld      iyl, 0
.Lselect:
    ld      a, iyh
    sub     a, iyl
    sub     a, 1
    sbc     a, a                        ; A = wanted ? 0xFF : 0
    cpl
    and     a, ENTRY_SIZE
    ld      de, _entry
    ld      e, a                        ; DE = wanted ? _entry : _f
    ld      bc, ENTRY_SIZE
    ldir
    inc     iyl
    ld      a, iyl
    cp      a, TABLE_ENTRIES
    jr      nz, .Lselect
    ld      a, (_negative)
    ld      c, a
    ld      de, _entry
    ld      hl, _entry + INT_SIZE
    ld      iyh, INT_SIZE / 2
    call    _BigIntSwap                 ; -(x, y) = (-x, y) exchanges y + x and y - x, and negates 2dxy

    FE_SUB     _e, _y, _x
    FE_ADD     _f, _y, _x
    FE_MUL     _e, _e, _entry+INT_SIZE
    FE_MUL     _h, _f, _entry
    FE_ADD     _f, _h, _e
    FE_SUB     _e, _h, _e                  ; E = (Y + X)(y + x) - (Y - X)(y - x)
    ld      hl, _f
    ld      de, _h
    ld      bc, INT_SIZE
    ldir                                ; H = (Y + X)(y + x) + (Y - X)(y - x)
    FE_MUL     _t, _t, _entry+2*INT_SIZE
    FE_ADD     _z, _z, _z
    FE_SUB     _f, _z, _t                  ; F = 2 Z - T 2dxy
    FE_ADD     _g, _z, _t                  ; G = 2 Z + T 2dxy
    ld      a, (_negative)              ; exchanging F and G negates T 2dxy
    ld      c, a
    ld      de, _f
    ld      hl, _g
    ld      iyh, INT_SIZE / 2
    call    _BigIntSwap
    jp      finish

    .section .rodata
; L = 2^252 + 27742317777372353535851937790883648493, the order of the base point
_order:
    .db     0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14
    .db     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10

; On a 256-byte boundary. Additions and subtractions write only to variables that do not end on one: F, G, H, E and Z.
; The select loop changes the low byte of _entry to get _f.
    .section .crypto_scratch.x25519_base, "aw", @nobits
_scratch:
_entry:
    .space  ENTRY_SIZE                  ; y + x, y - x, 2dxy
_f:
    .space  INT_SIZE
_g:
    .space  INT_SIZE
_h:
    .space  INT_SIZE
_e:
    .space  INT_SIZE
_x:
    .space  INT_SIZE
_z:
    .space  INT_SIZE
_y:
    .space  INT_SIZE
_t:
    .space  INT_SIZE
_scalar:
    .space  SCALAR_SIZE
_digits:
    .space  COLUMNS
_negative:
    .space  1
_scratch_end:
