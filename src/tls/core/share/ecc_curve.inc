; ---------------------------------------------------------------------------
; ecc_curve.inc -- curve-independent middle layer shared by p256.s / p384.s.
;
; Everything here is a macro; nothing is emitted by the .include itself.
; Each curve file invokes the macros at the place the routine is to live in
; its own .text section, so each curve keeps its own code layout (the
; routines were factored out of p256.s / p384.s without changing a single
; emitted byte).
;
; ---- Parameters the including file must provide ---------------------------
; Numeric (.equ, defined before any macro below is expanded):
;   FIELD_BYTES   field / scalar width in bytes            (32 | 48)
;   SCALAR_BITS   scalar width in bits                     (256 | 384)
;   COMB_T        fixed-base comb table count              (8 | 8)
;   COMB_W        fixed-base comb teeth per table          (4 | 6)
;   COMB_D        fixed-base comb column count             (8 | 8)
;   WS_DIGITS     signed fixed-window ECDH digit count     (64 | 96)
; Symbol prefix: the first argument `pfx` of every macro is CURVE_PFX, the
; curve's symbol prefix (p256 | p384).  GNU as cannot paste symbol names from
; an .equ, so it is passed textually; `nb` (where present) is FIELD_BYTES
; spelled as a literal, needed only to form the historical routine names
; pXXX_rev<nb>, pXXX_eq<nb> and pXXX_add<nb>.
;
; Curve-specific macros (expanded here, defined by the curve file):
;   FMUL o,a,b   o = a*b mod p (Montgomery)    FSQ o,a     o = a^2 mod p
;   FADD o,a,b   o = a+b mod p                 FSUB o,a,b  o = a-b mod p
; Curve-specific routines called from here:
;   pfx_fe_add/sub, pfx_mul_p/sq_p (via the macros), pfx_point_select
;   (out = C ? DE : HL over 3*FIELD_BYTES bytes), the reloc loader named in
;   ECC_DI_EXIT, the ECC_SCAN_K kernel named in ECC_WS_MUL.
; Curve-specific scratch / constants referenced by name:
;   PF0..PF12, PS0[XYZ], PS1[XYZ], PRT[XYZ], PQ[XYZ], PZERO,
;   __pfx_{saved0,pq,r0,r1,add_result,double_result,k,N,P,P_R,P_R2,P_B_R,
;   INF,COMB,scratch_start,scratch_end}, pfx_di_save,
;   pd_out, pd_ns, pa_out, pa_pinf, pa_qinf, pa_h, pa_r, pa_lad,
;   sm_out, sm_k, sm_bit, sm_cnt, sm_e0, sm_e1, sm_em1, sm_kp, pi_src, inv_out,
;   vs_inf, vs_i, vs_t, vs_gptr, VS_DIG, VS_GW, VS_GL_END, VS_T3, VS_T5,
;   VS_T7, __pfx_batch_z, WC_P_R.
;
; Calling conventions are the curve files' internal convention: arguments
; in registers as documented per routine, IX preserved, AF/BC/DE/HL/IY
; clobbered unless stated otherwise.
;
; Constant-time contract: every routine in this file except the
; ECC_VT_ADD / ECC_VS_TABLE_WNAF / ECC_WNAF_REC group (the documented
; variable-time ECDSA-verify engine, public inputs only) and ECC_INV_VT
; branches only on public values (loop counters, digit indices, the public per-call ladder and no-select
; doubling flags) and reaches
; secret data only through adc/sbc/and/or/xor/mlt/rr and masked selects.
; ECC_CT_BINGCD (k^-1 mod n for signing, Z^-1 mod p for export) is held
; to the same rule.  The
; straight-line madd body pfx_madd_hs / pfx_madd_rest (ECC_COMB) is
; constant time; the verify engine's pfx_point_add_affine calls it after its
; own public-data branches.  The variable-time inverse pfx_inv_vt
; (ECC_INV_VT) is allowed in exactly three places, all on public data:
; ECDSA verify's s^-1 (pfx_ord_inv_r_vt), the verify table's Z product
; (P-256: pfx_vs_normalize_qtab, 3Q/5Q/7Q of the public key) and the co-Z
; table's final Z coordinate (pfx_ws_normalize via pfx_ws_table, Z of 15Q
; in the chain built from the public peer / verify key Q alone; the table
; never depends on the scalar).  It must stay unreachable from keygen,
; signing and anything derived from a private scalar, nonce or shared
; secret: affine_export of kG / kQ uses the constant-time pfx_ct_inv_p and
; the signing nonce pfx_ct_bingcd (both ECC_CT_BINGCD).
; ---------------------------------------------------------------------------

; ===========================================================================
; ECC_UTILS pfx, nb -- byte-string helpers.
;   pfx_raw_ge:     A = (a >= m) ? 1 : 0.  In: HL=a, DE=m.  Clobbers AF, B,
;                   DE, HL.
;   pfx_ct_is_zero: A = 0xFF if the FIELD_BYTES bytes at HL are all zero,
;                   else 0x00.  Clobbers AF, B, HL.  Branch-free on the data.
;   pfx_eq<nb>:     A = 1 if the bytes at HL equal those at DE, else 0.
;                   Clobbers AF, BC, DE, HL.  Branch-free on the data.
;   pfx_rev<nb>:    dst[i] = src[FIELD_BYTES-1-i].  In: HL=src, DE=dst (must
;                   not overlap).  Clobbers AF, BC, DE, HL.
; ===========================================================================
.macro ECC_UTILS pfx, nb
\pfx\()_raw_ge:
    ld      b, FIELD_BYTES
    or      a, a
.Lge_loop:
    ld      a, (hl)
    ex      de, hl
    sbc     a, (hl)
    ex      de, hl
    inc     hl
    inc     de
    djnz    .Lge_loop
    sbc     a, a                ; 0xFF iff a < m
    inc     a
    ret

\pfx\()_ct_is_zero:
    ld      b, FIELD_BYTES
    xor     a, a
.Lz_loop:
    or      a, (hl)
    inc     hl
    djnz    .Lz_loop
    neg                         ; CF = (A != 0)
    sbc     a, a                ; 0xFF iff nonzero
    cpl                         ; 0xFF iff zero
    ret

\pfx\()_eq\nb:
    ld      bc, FIELD_BYTES << 8
.Leq_loop:
    ld      a, (de)
    xor     a, (hl)
    or      a, c
    ld      c, a
    inc     hl
    inc     de
    djnz    .Leq_loop
    ld      a, c
    sub     a, 1                ; CF iff C == 0
    sbc     a, a
    and     a, 0x01
    ret

\pfx\()_rev\nb:
    ld      bc, FIELD_BYTES - 1
    add     hl, bc
    ld      b, FIELD_BYTES
.Lrv_loop:
    ld      a, (hl)
    ld      (de), a
    dec     hl
    inc     de
    djnz    .Lrv_loop
    ret
.endm

; ===========================================================================
; ECC_SELECT_B pfx -- pfx_select_b: out = mask ? b : a  (B bytes, 1..255).
;   In: HL=a, DE=b, IY=out, B=count, C=mask (0x00/0xFF).  out may alias a or
;   b.  Clobbers AF, B, DE, HL, IY.  Branch-free on the data.
; (pfx_point_select -- the 3*FIELD_BYTES-byte form -- is per curve: P-256
; expands both into its fast-RAM image and falls through, P-384 jumps here.)
; Registers only, no absolute addresses: may be expanded in a reloc image.
; ===========================================================================
.macro ECC_SELECT_B pfx
\pfx\()_select_b:
.Lps_loop:
    ld      a, (de)
    xor     a, (hl)
    and     a, c
    xor     a, (hl)
    ld      (iy + 0), a
    inc     hl
    inc     de
    inc     iy
    djnz    .Lps_loop
    ret
.endm

; ===========================================================================
; ECC_SCAN_K name, u -- the masked-OR table-scan kernel (3 + 6u bytes):
;   (HL) |= (DE) & C for u*B bytes (B = 1..255); HL, DE advance by u*B.
;   Clobbers AF, B.  Branch-free on the data (B is a public size).
;   Registers only, no absolute addresses: each curve expands it into its
;   fast-RAM image (P-256: u = 1; P-384: u = 2).
; ===========================================================================
.macro ECC_SCAN_K name, u=1
\name:
.rept \u
    ld      a, (de)
    and     a, c
    or      a, (hl)
    ld      (hl), a
    inc     hl
    inc     de
.endr
    djnz    \name
    ret
.endm

; ===========================================================================
; ECC_ADDN pfx, nb -- pfx_add<nb>: (IY) = (HL) + (DE), FIELD_BYTES bytes;
;   A = carry ? 0xFF : 0.  Clobbers AF, B, DE, HL, IY.
; ===========================================================================
.macro ECC_ADDN pfx, nb
\pfx\()_add\nb:
    ld      b, FIELD_BYTES
    or      a, a
.Ladd_loop:
    ld      a, (de)
    adc     a, (hl)
    ld      (iy + 0), a
    inc     hl
    inc     de
    inc     iy
    djnz    .Ladd_loop
    sbc     a, a
    ret
.endm

; ===========================================================================
; ECC_POINT_DOUBLE_ADD pfx, double_label, add_section -- Jacobian point
; formulas (Montgomery domain,
; points are X||Y||Z, 3*FIELD_BYTES bytes, a = -3).
; The point-double body is emitted in the caller's current section under
; double_label; the point-add bodies resume in add_section.  This lets a curve
; relocate only its hot doubling path without duplicating the formulas.
;
; pfx_point_double: out = 2 * saved0 (3M + 5S + 8 add + 6 sub).  In: HL=out.
;   Uses f[0..6], rt.  out must not be saved0's rt or f[] (out = saved0 is
;   safe: saved0 is dead before the final select writes out).
;   Clobbers AF, BC, DE, HL, IY.
; pfx_point_double_ns: same, but copies rt to out without the Z == 0 -> O
;   select (O keeps Z = 0 but not the canonical encoding).  Only for callers
;   whose input is never O (ws_mul / comb loops, verify's dbl_acc, table 2Q).
;   The choice is a public, per-call-site constant (pd_ns).
;
; pfx_point_add: out = saved0 + saved1 (complete wrapper, as the reference).
;   In: HL=out.  Uses f[0..12], rt, add_result, double_result.
;   out must not be saved1/rt/add_result/double_result/f[].
;   Clobbers AF, BC, DE, HL, IY.
;
; pfx_point_add_ladder: same, but omits the always-computed doubling and its
;   select.  Only valid where the doubling case (both finite, h = r = 0) is
;   unreachable or handled by the caller (pfx_point_add_vt).  The infinity
;   and P = -Q selects are kept.  The choice is a public, per-call constant.
;   On return pa_h / pa_r hold the H == 0 / r == 0 masks.
; ===========================================================================
.macro ECC_POINT_DOUBLE_ADD pfx, double_label, add_section
\pfx\()_point_double_ns:
    ld      a, 1
    jr      .Lpd_entry
\double_label:
    xor     a, a
.Lpd_entry:
    ld      (pd_ns), a
    ld      (pd_out), hl
    FSQ     PF0, PS0Z                   ; delta = Z^2
    FSQ     PF1, PS0Y                   ; gamma = Y^2
    FADD    PF3, PS0Y, PS0Z
    FSQ     PF3, PF3
    FSUB    PF3, PF3, PF1
    FSUB    PRTZ, PF3, PF0              ; Z3 = (Y+Z)^2 - gamma - delta
    FADD    PF6, PF1, PF1               ; 2 gamma
    FMUL    PF2, PS0X, PF6              ; 2 beta = X * 2 gamma
    FSQ     PF6, PF6                    ; 4 gamma^2
    FSUB    PF3, PS0X, PF0
    FADD    PF4, PS0X, PF0
    FMUL    PF3, PF3, PF4
    FADD    PF4, PF3, PF3
    FADD    PF3, PF4, PF3               ; alpha = 3(X-delta)(X+delta)
    FSQ     PRTX, PF3
    FADD    PF4, PF2, PF2               ; 4 beta
    FADD    PF5, PF4, PF4               ; 8 beta
    FSUB    PRTX, PRTX, PF5             ; X3 = alpha^2 - 8 beta
    FSUB    PF4, PF4, PRTX
    FMUL    PF4, PF3, PF4
    FADD    PF6, PF6, PF6               ; 8 gamma^2
    FSUB    PRTY, PF4, PF6              ; Y3 = alpha(4beta - X3) - 8gamma^2
    ld      a, (pd_ns)
    or      a, a
    jr      nz, .Lpd_copy               ; public: per-call-site constant
    ld      hl, PS0Z
    call    \pfx\()_wsh
    call    \pfx\()_ct_is_zero
    ld      c, a
    ld      hl, PRT
    call    \pfx\()_wsh
    ld      de, __\pfx\()_INF
    ld      iy, (pd_out)
    jp      \pfx\()_point_select        ; out = (Z==0) ? inf : rt
.Lpd_copy:
    ld      hl, PRT
    call    \pfx\()_wsh
    ld      de, (pd_out)
    ld      bc, 3*FIELD_BYTES
    ldir                                ; out = rt (O never input here)
    ret

    .section \add_section,"ax",@progbits
\pfx\()_point_add_ladder:
    ld      a, 1
    jr      .Lpa_entry
\pfx\()_point_add:
    xor     a, a
.Lpa_entry:
    ld      (pa_lad), a
    ld      (pa_out), hl
    FSQ     PF0, PS0Z
    FSQ     PF1, PS1Z
    FMUL    PF2, PS0X, PF1              ; U1
    FMUL    PF3, PS1X, PF0              ; U2
    FMUL    PF4, PS1Z, PF1
    FMUL    PF4, PS0Y, PF4              ; S1
    FMUL    PF5, PS0Z, PF0
    FMUL    PF5, PS1Y, PF5              ; S2
    FSUB    PF6, PF3, PF2               ; H
    FADD    PF7, PF6, PF6
    FSQ     PF7, PF7                    ; I
    FMUL    PF8, PF6, PF7               ; J
    FSUB    PF9, PF5, PF4
    FADD    PF9, PF9, PF9               ; r
    FMUL    PF10, PF2, PF7              ; V
    FSQ     PRTX, PF9
    FSUB    PRTX, PRTX, PF8
    FADD    PF11, PF10, PF10
    FSUB    PRTX, PRTX, PF11
    FSUB    PF11, PF10, PRTX
    FMUL    PF11, PF9, PF11
    FMUL    PF12, PF4, PF8
    FADD    PF12, PF12, PF12
    FSUB    PRTY, PF11, PF12
    FADD    PF11, PS0Z, PS1Z
    FSQ     PF11, PF11
    FSUB    PF11, PF11, PF0
    FSUB    PF11, PF11, PF1
    FMUL    PRTZ, PF11, PF6
    ld      hl, PS0Z
    call    \pfx\()_wsh
    call    \pfx\()_ct_is_zero
    ld      (pa_pinf), a
    ld      hl, PS1Z
    call    \pfx\()_wsh
    call    \pfx\()_ct_is_zero
    ld      (pa_qinf), a
    ld      hl, PF6
    call    \pfx\()_wsh
    call    \pfx\()_ct_is_zero
    ld      (pa_h), a
    ld      hl, PF9
    call    \pfx\()_wsh
    call    \pfx\()_ct_is_zero
    ld      (pa_r), a
    ld      a, (pa_lad)
    or      a, a
    jr      nz, .Lpa_nodbl              ; public: ladder variant
    ld      hl, PRT
    call    \pfx\()_wsh
    ld      de, __\pfx\()_add_result
    call    \pfx\()_wsd
    ld      bc, 3*FIELD_BYTES
    ldir
    ld      hl, __\pfx\()_double_result
    call    \pfx\()_wsh
    call    \pfx\()_point_double        ; always computed (constant work)
    ld      a, (pa_h)
    ld      b, a
    ld      a, (pa_r)
    and     a, b
    ld      c, a                        ; h_zero & r_zero
    ld      hl, __\pfx\()_add_result
    call    \pfx\()_wsh
    ld      de, __\pfx\()_double_result
    call    \pfx\()_wsd
    ld      iy, PRT
    call    \pfx\()_wsy
    call    \pfx\()_point_select
.Lpa_nodbl:
    ld      a, (pa_r)
    cpl
    ld      b, a
    ld      a, (pa_h)
    and     a, b
    ld      c, a                        ; h_zero & ~r_zero
    ld      hl, PRT
    call    \pfx\()_wsh
    ld      de, __\pfx\()_INF
    ld      iy, PRT
    call    \pfx\()_wsy
    call    \pfx\()_point_select
    ld      a, (pa_pinf)
    ld      c, a
    ld      hl, PRT
    call    \pfx\()_wsh
    ld      de, PS1
    call    \pfx\()_wsd
    ld      iy, PRT
    call    \pfx\()_wsy
    call    \pfx\()_point_select        ; P = inf -> Q
    ld      a, (pa_qinf)
    ld      c, a
    ld      hl, PRT
    call    \pfx\()_wsh
    ld      de, PS0
    call    \pfx\()_wsd
    ld      iy, (pa_out)
    jp      \pfx\()_point_select        ; Q = inf -> P
.endm

; ===========================================================================
; ECC_WS_MUL pfx, nb, t5 -- constant-time variable-base k * Q for ECDH:
; width-4 fixed window with Joye-Tunstall signed regular recoding.
;
; pfx_ws_mul: pq = k * Q.
;   In: DE = k (FIELD_BYTES big-endian, 1 <= k < n; the caller validates the
;   range), pq = Q (validated affine point, Z = R).  Out: pq = k Q
;   (Jacobian).  Clobbers AF, BC, DE, HL, IY and every scratch buffer except
;   the mm_* field state.  Preserves IX.
;
; 1. k' = k odd ? k : n - k (constant-time select on bit 0), ws_kneg = mask.
;    k' Q = +-k Q; the sign is applied to Y at the end (also a select).
; 2. Recoding (right to left), for i = 0 .. WS_DIGITS-2:
;      v = k' mod 32 (odd), d_i = v - 16 in {+-1, +-3, .., +-15},
;      k' = (k' - d_i) / 16 = (k' >> 4) | 1   (stays odd; no carries),
;    and d_(WS_DIGITS-1) = k' (< 16, odd, positive).  Digit byte =
;    (d < 0 ? 0x80 : 0) | (|d| - 1) / 2, computed with masks only.
; 3. Table T[j] = (2j + 1) Q, j = 0..7, T[0] = Q (pq, affine).  A co-Z
;    chain (Meloni): pfx_ws_dblu gives 2Q with Z = 2Y and Q at the same Z,
;    then (T[j], 2Q) = ZADDU(T[j-1], 2Q), j = 1..7, keeps 2Q co-Z with each
;    new entry: Z_j = Z_(j-1) lambda_j.  ZADDU is never exceptional:
;    X(T[j-1]) = X(2Q) would need (2j - 1 -+ 2) Q = O, an odd multiplier of
;    magnitude <= 15, impossible for prime n.  pfx_ws_normalize inverts
;    Z_7 only and walks back with Z_(j-1)^-1 = Z_j^-1 lambda_j.  Entries
;    live in buffers that are dead in ECDH: pq, r0, r1, add_result,
;    double_result, `t5`, then rt / saved1 (moved to batch_z once affine).
;    The lookup reads all eight entries every step (masks only).
; 4. acc = T(d_top); for i = top-1 .. 0: acc = 16 acc; acc += d_i Q.  For
;    i >= 1 the plain mixed addition pfx_ws_madd is exact (acc != +-d_i Q, acc != O);
;    for i = 0 the wrap 16 m = n + d_0 is reachable, so the last step uses the
;    complete pfx_point_add.  The result is never O.
;   (Full derivation: p256.s / p384.s header comments of the original
;   routines; validated by ws_model.py, agent scratchpad, not committed.)
;
; pfx_ws_lookup: saved1 = s T[j] for the digit byte A (j = A & 7, s = A bit 7
;   ? -1 : 1).  All eight entries are read with masks, Y is always negated
;   and the result selected.  Uses f0.
;
; pfx_ws_dblu: saved0 = 2Q = (M^2 - 2S, M (S - X') - 8Y^4, 2Y) and saved1 =
;   (S, 8Y^4) = Q at the same Z, from pq = Q (affine, Z = R), M = 3 (X^2 - 1),
;   S = 4XY^2.  2M + 4S.  Uses f0, f1.
;
; pfx_ws_zaddu: co-Z addition, saved1 = (X3, Y3, lambda) = saved1 + saved0,
;   saved0 = old saved0 at the new Z (saved0.Z holds the running Z, updated).
;   lambda = X2 - X1, A = lambda^2, B = X1 A, C = X2 A, R = Y2 - Y1,
;   X3 = R^2 - B - C, Y3 = R (B - X3) - Y1 (C - B); saved0 = (B, Y1 (C - B)).
;   5M + 2S, no exceptional-case handling (see step 3).  Uses f0..f3.
;
; Constant time: loops, table addresses and every branch depend only on the
; public digit index; the secret digits reach only masks.
; ===========================================================================
.macro ECC_WS_ENT j, t, pfx
    ld      a, (ws_idx)
    xor     a, \j
    neg                                 ; CF = (idx != j)
    sbc     a, a
    cpl
    ld      c, a                        ; C = 0xFF iff idx == j
    ld      de, \t
    call    \pfx\()_wsd
    call    .Lwl_or
.endm

.macro ECC_WS_MUL pfx, nb, t5, scan, scanu=1
.equ ws_ptr,  sm_k                      ; 3 B digit pointer (public)
.equ ws_kneg, sm_e0                     ; 0xFF iff k was even (negate Y)
.equ ws_idx,  sm_e1                     ; current |d| index (secret) / counter
.equ ws_neg,  sm_em1                    ; current digit sign mask (secret)
.equ WS_K,    sm_kp                     ; FIELD_BYTES: k' (LE), recoded in place
.equ WS_DIG,  __\pfx\()_k               ; WS_DIGITS B: digit i at WS_DIG + i (k || x)
\pfx\()_ws_mul:
    call    \pfx\()_ws_kodd             ; WS_K = k' (odd), ws_kneg
; ---- signed regular recoding, digits 0 .. WS_DIGITS-2 ----
    ld      hl, WS_DIG
    call    \pfx\()_wsh
    ld      (ws_ptr), hl
    ld      a, WS_DIGITS - 1
    ld      (ws_idx), a                 ; public counter
.Lws_rec:
    ld      a, (WS_K)
    and     a, 0x1F                     ; v (odd)
    sub     a, 16                       ; d = v - 16, CF = (d < 0)
    ld      b, a
    sbc     a, a
    ld      c, a                        ; C = sign mask
    ld      a, b
    xor     a, c
    sub     a, c                        ; |d|
    srl     a                           ; (|d| - 1) / 2
    ld      b, a
    ld      a, c
    and     a, 0x80
    or      a, b                        ; digit byte
    ld      hl, (ws_ptr)
    ld      (hl), a
    inc     hl
    ld      (ws_ptr), hl
    ld      hl, WS_K + FIELD_BYTES - 1
    ld      b, FIELD_BYTES
    xor     a, a
.Lws_shr:
    rrd                                 ; k' >>= 4, one byte per step
    dec     hl
    djnz    .Lws_shr
    ld      hl, WS_K
    set     0, (hl)                     ; k' = (k' >> 4) | 1 = (k' - d) / 16
    ld      hl, ws_idx
    dec     (hl)
    jr      nz, .Lws_rec
    ld      a, (WS_K)                   ; top digit = k' (1..15, odd, positive)
    srl     a
    ld      hl, (ws_ptr)
    ld      (hl), a
    call    \pfx\()_ws_table            ; T[j] = (2j + 1) Q, affine
; ---- main loop ----
    push    hl
    ld      hl, WS_DIG + WS_DIGITS - 1
    call    \pfx\()_wsh
    ld      a, (hl)
    pop     hl
    call    \pfx\()_ws_lookup
    ld      hl, PS1
    call    \pfx\()_wsh
    ld      de, PS0
    call    \pfx\()_wsd
    ld      bc, 3*FIELD_BYTES
    ldir                                ; acc = d_top Q
    ld      hl, WS_DIG + WS_DIGITS - 2
    call    \pfx\()_wsh
    ld      (ws_ptr), hl
.Lws_loop:
.rept 4
    ld      hl, PS0
    call    \pfx\()_wsh
    call    \pfx\()_point_double_ns     ; acc = 2 acc, acc != O (out = saved0 is safe)
.endr
    ld      hl, (ws_ptr)
    ld      a, (hl)
    call    \pfx\()_ws_lookup           ; saved1 = d_i Q
    ld      hl, (ws_ptr)
    ld      de, WS_DIG
    call    \pfx\()_wsd
    or      a, a
    sbc     hl, de
    jr      z, .Lws_last                ; public: i == 0
    call    \pfx\()_ws_madd             ; mixed acc += d_i Q
    ld      hl, (ws_ptr)
    dec     hl
    ld      (ws_ptr), hl
    jr      .Lws_loop
.Lws_last:
    ld      hl, __\pfx\()_pq            ; table dead: pq is free
    call    \pfx\()_wsh
    call    \pfx\()_point_add           ; complete (acc = d_0 Q is reachable)
    FSUB    PF0, PZERO, PQY
    ld      a, (ws_kneg)
    ld      c, a
    ld      hl, PQY
    call    \pfx\()_wsh
    ld      de, PF0
    call    \pfx\()_wsd
    ld      iy, PQY
    call    \pfx\()_wsy
    ld      b, FIELD_BYTES
    jp      \pfx\()_select_b            ; k even: k Q = -(k' Q)

; pfx_ws_kodd: WS_K = k' = k odd ? k : n - k (LE), ws_kneg = 0xFF iff k is
;   even (k G = -(k' G)).  In: DE = k (BE, 1 <= k < n).  Uses f7.
;   Constant time: masked select.  Shared with pfx_comb_mul.
\pfx\()_ws_kodd:
    ex      de, hl
    ld      de, WS_K
    call    \pfx\()_rev\nb              ; WS_K = k (LE)
    ld      hl, __\pfx\()_N
    ld      de, WS_K
    ld      iy, PF7
    call    \pfx\()_wsy
    ld      b, FIELD_BYTES
    or      a, a
.Lws_nk:
    ld      a, (hl)
    ex      de, hl
    sbc     a, (hl)
    ex      de, hl
    ld      (iy + 0), a
    inc     hl
    inc     de
    inc     iy
    djnz    .Lws_nk                     ; f7 = n - k  (1 <= k < n: no borrow)
    ld      a, (WS_K)
    and     a, 1
    dec     a                           ; A = k even ? 0xFF : 0
    ld      (ws_kneg), a
    ld      c, a
    ld      hl, WS_K
    ld      de, PF7
    call    \pfx\()_wsd
    ld      iy, WS_K
    ld      b, FIELD_BYTES
    jp      \pfx\()_select_b            ; WS_K = k' (odd)

; pfx_ws_table: T[j] = (2j + 1) Q, j = 0..7 (step 3), from pq = Q (affine,
;   Z = R).  Out: T[0..5] in pq, r0, r1, add_result, double_result, `t5`;
;   T[6], T[7] in batch_z[0], batch_z[2] (2*FIELD_BYTES each); saved0.Z =
;   Z_7 (zero iff a chain step was exceptional).  Uses f0..f6, saved0/1, rt.
;   Also verify's (P-384) u2 table.
\pfx\()_ws_table:
    call    \pfx\()_ws_dblu             ; saved0 = 2Q, saved1 = Q (co-Z)
.irp t, __\pfx\()_r0, __\pfx\()_r1, __\pfx\()_add_result, __\pfx\()_double_result, \t5, __\pfx\()_rt
    call    \pfx\()_ws_zaddu            ; saved1 = T[j] (X, Y, lambda_j)
    ld      hl, PS1
    call    \pfx\()_wsh
    ld      de, \t
    call    \pfx\()_wsd
    ld      bc, 3*FIELD_BYTES
    ldir
.endr
    call    \pfx\()_ws_zaddu            ; final entry 15Q stays in saved1
    jp      \pfx\()_ws_normalize        ; entries become affine

\pfx\()_ws_lookup:
    ld      c, a
    and     a, 0x07
    ld      (ws_idx), a
    ld      a, c
    rlca
    sbc     a, a
    ld      (ws_neg), a
    ld      hl, PS1
    call    \pfx\()_wsh
    ld      (hl), 0
    ld      de, PS1 + 1
    call    \pfx\()_wsd
    ld      bc, 2*FIELD_BYTES - 1
    ldir
    ECC_WS_ENT 0, __\pfx\()_pq, \pfx
    ECC_WS_ENT 1, __\pfx\()_r0, \pfx
    ECC_WS_ENT 2, __\pfx\()_r1, \pfx
    ECC_WS_ENT 3, __\pfx\()_add_result, \pfx
    ECC_WS_ENT 4, __\pfx\()_double_result, \pfx
    ECC_WS_ENT 5, \t5, \pfx
    ECC_WS_ENT 6, __\pfx\()_batch_z, \pfx
    ECC_WS_ENT 7, __\pfx\()_batch_z + 2*FIELD_BYTES, \pfx
.Lwl_tail:                              ; (also the tail of the comb lookup)
    ld      hl, __\pfx\()_P_R
    ld      de, PS1Z
    call    \pfx\()_wsd
    ld      bc, FIELD_BYTES
    ldir                                ; selected table point is affine
    FSUB    PF0, PZERO, PS1Y
    ld      a, (ws_neg)
    ld      c, a
    ld      hl, PS1Y
    call    \pfx\()_wsh
    ld      de, PF0
    call    \pfx\()_wsd
    ld      iy, PS1Y
    call    \pfx\()_wsy
    ld      b, FIELD_BYTES
    jp      \pfx\()_select_b
; saved1 |= (DE) & C, affine coordinates only; DE += 2*FIELD_BYTES.  The
; byte loop is the curve's RAM-resident ECC_SCAN_K kernel `scan`, unrolled
; `scanu` times (loaded with the reloc image; every caller runs after pfx_di).
.Lwl_or:
    ld      hl, PS1
    call    \pfx\()_wsh
.if (2*FIELD_BYTES) % \scanu
    .error "ECC_WS_MUL: scanu must divide 2*FIELD_BYTES"
.endif
    ld      b, 2*FIELD_BYTES / \scanu
    jp      \scan

\pfx\()_ws_dblu:
    FSQ     PF0, PQX
    FSUB    PF0, PF0, WC_P_R
    FADD    PF1, PF0, PF0
    FADD    PF0, PF1, PF0               ; M = 3 (X^2 - 1)
    FADD    PS0Z, PQY, PQY              ; Z = 2Y
    FSQ     PF1, PQY                    ; Y^2
    FMUL    PS1X, PQX, PF1
    FADD    PS1X, PS1X, PS1X
    FADD    PS1X, PS1X, PS1X            ; S = 4 X Y^2 = X(Q) at Z
    FSQ     PS1Y, PF1
    FADD    PS1Y, PS1Y, PS1Y
    FADD    PS1Y, PS1Y, PS1Y
    FADD    PS1Y, PS1Y, PS1Y            ; 8 Y^4 = Y(Q) at Z
    FSQ     PS0X, PF0
    FSUB    PS0X, PS0X, PS1X
    FSUB    PS0X, PS0X, PS1X            ; X(2Q) = M^2 - 2S
    FSUB    PF1, PS1X, PS0X
    FMUL    PF1, PF0, PF1
    FSUB    PS0Y, PF1, PS1Y             ; Y(2Q) = M (S - X(2Q)) - 8 Y^4
    ret

\pfx\()_ws_zaddu:
    FSUB    PS1Z, PS1X, PS0X            ; lambda = X2 - X1 (never 0, step 3)
    FMUL    PS0Z, PS0Z, PS1Z            ; Z *= lambda
    FSQ     PF0, PS1Z                   ; A = lambda^2
    FMUL    PF1, PS1X, PF0              ; C = X2 A
    FMUL    PS0X, PS0X, PF0             ; B = X1 A (new X of 2Q)
    FSUB    PF2, PS1Y, PS0Y             ; R = Y2 - Y1
    FSQ     PF3, PF2
    FSUB    PF3, PF3, PS0X
    FSUB    PS1X, PF3, PF1              ; X3 = R^2 - B - C
    FSUB    PF1, PF1, PS0X
    FMUL    PS0Y, PS0Y, PF1             ; E = Y1 (C - B) (new Y of 2Q)
    FSUB    PF3, PS0X, PS1X
    FMUL    PF3, PF2, PF3
    FSUB    PS1Y, PF3, PS0Y             ; Y3 = R (B - X3) - E
    ret
.endm

; ===========================================================================
; ECC_COMB pfx -- constant-time fixed-base k * G: signed-digit multi-table
; comb, COMB_T tables of 2^(w-1) affine entries, w = COMB_W (4 or 6) teeth
; per table, d = COMB_D columns, COMB_T * COMB_W * COMB_D = SCALAR_BITS = L.
;
; pfx_comb_mul: saved0 = k * G.
;   In: DE = k (FIELD_BYTES big-endian, 1 <= k < n: both callers validate
;   or generate it in range); HL is ignored (the result is always saved0).
;   k must not lie in WS_K.  Out: saved0 = k G, Jacobian, Montgomery domain.
;   Uses f0..f12, saved0, saved1, rt, add_result, double_result, sm_*.
;   Clobbers AF, BC, DE, HL, IY.  Preserves IX.
;
; Recoding: k' = k odd ? k : n - k (pfx_ws_kodd, masked select), negated
;   back at the end by a masked select on Y.  b = (k' + 2^L - 1) / 2
;   = (k' >> 1) | 2^(L-1) (into WS_K, LE), so k' = sum_(e<L) (2 b_e - 1) 2^e:
;   every digit is +-1, none is zero.
; Tables: column i of table t covers e_j = (wt + j) d + i, j = 0..w-1.  With
;   s = b_(e_0), M = 2^(w-1) - 1 and idx = (b_(e_(w-1)) .. b_(e_1))_2 XOR
;   (s ? 0 : M), the column's contribution is 2^i (s ? T_t[idx] : -T_t[idx]),
;   T_t[idx] = (2^(wtd) + sum_(j=1..w-1) (idx bit j-1 ? 1 : -1) 2^((wt+j)d)) G.
; Loop: acc = D(i = d-1, t = 0); D(d-1, t) added for t >= 1; then for
;   i = d-2 .. 0: acc = 2 acc, acc += D(i, t) for t = 0 .. T-1.
;
; Exactness: before the add at (i, t), acc = a G and the table point is c G,
;   where a, c (scaled by 2^-i) are +-1-digit signed-binary sums over
;   disjoint exponent sets.  So a, c, a +- c != 0 (the top term dominates)
;   and |a|, |c|, |a +- c| < 2^(L-i).  For i >= 1, 2^(L-1) < n, so acc != O
;   and acc != +-cG: the plain mixed addition is exact.  For i = 0 and
;   t < T-1, the missing top position (wT-1)d (248 for P-256, 376 for P-384)
;   satisfies 2^pos > 2^L - n (P-256: 2^256 - n < 2^224; P-384:
;   2^384 - n < 2^190), so again |a|, |a +- c| < n.  Only the final add
;   (i = 0, t = T-1) can hit acc = cG (the doubling case; acc = -cG would
;   need k' = 0); it uses the complete pfx_point_add.  The result k'G != O.
;
; pfx_comb_madd: saved0 += saved1 in place (madd-2007-bl, 7M + 4S),
;   saved0 Jacobian, saved1 X, Y affine.  No exceptional-case handling (see
;   above).  Uses f0..f8.  Its tail pfx_madd_rest / head pfx_madd_hs are
;   shared with the verify engine's pfx_point_add_affine (which branches on
;   public data only before entering the tail).
;
; Constant time: the loop, the bit positions e_j, the table addresses and
;   every branch depend only on the public (i, t).  The secret bits reach
;   only masks: the full 2^(w-1)-entry scan (.Lwl_or), the Y negate select, the
;   k / n-k select and the final Y negate.  No digit is zero, so every
;   addition is computed.
;
; State (aliases of sm_* shared with pfx_ws_mul; never concurrent):
;   cb_pos = wtd + i (3 B), cb_tab = ROM table cursor (3 B), cb_cnt = i,
;   cb_tl = additions left in the column; ws_kneg, ws_neg as in pfx_ws_mul.
; ===========================================================================
.macro ECC_COMB pfx
.if (COMB_W != 4 && COMB_W != 6) || COMB_T * COMB_W * COMB_D != SCALAR_BITS || COMB_T < 2
    .error "ECC_COMB: need COMB_W = 4 or 6, COMB_T >= 2, COMB_T*COMB_W*COMB_D = SCALAR_BITS"
.endif
.equ cb_m, (1 << (COMB_W - 1)) - 1      ; idx mask; entries per table = cb_m + 1
.equ cb_pos, sm_k
.equ cb_tab, sm_pt
.equ cb_cnt, sm_cnt
.equ cb_tl,  sm_bit
\pfx\()_comb_mul:
    call    \pfx\()_ws_kodd             ; WS_K = k' (LE, odd), ws_kneg
    ld      hl, WS_K + FIELD_BYTES - 1
    ld      b, FIELD_BYTES
    scf
.Lcb_b:
    rr      (hl)
    dec     hl
    djnz    .Lcb_b                      ; b = (k' >> 1) | 2^(L-1)
    ld      a, COMB_D - 1
    ld      (cb_cnt), a                 ; i = d-1 (public)
    call    .Lcb_colst
    call    .Lcb_look                   ; D(d-1, 0)
    ld      hl, PS1
    call    \pfx\()_wsh
    ld      de, PS0
    call    \pfx\()_wsd
    ld      bc, 3*FIELD_BYTES
    ldir                                ; acc = D(d-1, 0) (Z = R)
    ld      a, COMB_T - 1
    jr      .Lcb_row
.Lcb_col:
    ld      hl, PS0
    call    \pfx\()_wsh
    call    \pfx\()_point_double_ns     ; acc = 2 acc, acc != O (out = saved0 is safe)
    call    .Lcb_colst
    ld      a, COMB_T
.Lcb_row:
    ld      (cb_tl), a
.Lcb_tab:
    call    .Lcb_look                   ; saved1 = D(i, t)
    ld      hl, cb_tl
    dec     (hl)
    jr      nz, .Lcb_add
    ld      a, (cb_cnt)
    or      a, a
    jr      z, .Lcb_fin                 ; public: i = 0, t = T-1
    call    \pfx\()_comb_madd
    ld      hl, cb_cnt
    dec     (hl)
    jr      .Lcb_col
.Lcb_add:
    call    \pfx\()_comb_madd
    jr      .Lcb_tab
.Lcb_fin:
    ld      hl, PS0
    call    \pfx\()_wsh
    call    \pfx\()_point_add           ; complete (doubling case reachable)
    FSUB    PF0, PZERO, PS0Y
    ld      a, (ws_kneg)
    ld      c, a
    ld      hl, PS0Y
    call    \pfx\()_wsh
    ld      de, PF0
    call    \pfx\()_wsd
    ld      iy, PS0Y
    call    \pfx\()_wsy
    ld      b, FIELD_BYTES
    jp      \pfx\()_select_b            ; k even: k G = -(k' G)

; Column start: cb_pos = i, cb_tab = table 0.
.Lcb_colst:
    ld      a, (cb_cnt)
    or      a, a
    sbc     hl, hl
    ld      l, a
    ld      (cb_pos), hl
    ld      hl, __\pfx\()_COMB
    ld      (cb_tab), hl
    ret

; saved1 = D(i, t) for cb_pos = wtd + i, cb_tab = T_t; advances both.
.Lcb_look:
    ld      hl, (cb_pos)
    ld      de, (COMB_W - 1)*COMB_D
    add     hl, de                      ; e_(w-1) (public, < 2^16)
    ld      iyl, COMB_W
.Lcb_gb:
    push    hl
    ld      a, l
    and     a, 7
    ld      b, a
    inc     b                           ; rotate count (public)
    srl     h
    rr      l
    srl     h
    rr      l
    srl     h
    rr      l
    ld      de, WS_K
    add     hl, de                      ; byte e >> 3 of b (public address)
    ld      a, (hl)
.Lcb_rot:
    rrca
    djnz    .Lcb_rot                    ; CF = b_e
    rl      c
    pop     hl
    ld      de, -COMB_D
    add     hl, de                      ; e_(j-1)
    dec     iyl
    jr      nz, .Lcb_gb                 ; C = b_e(w-1) .. b_e1 b_e0
    ld      a, c
    and     a, 1
    dec     a                           ; 0xFF iff s = 0: negate
    ld      (ws_neg), a
    and     a, cb_m
    ld      b, a
    ld      a, c
    rra
    and     a, cb_m
    xor     a, b
    ld      iyh, a                      ; idx (secret)
    ld      hl, PS1
    call    \pfx\()_wsh
    ld      (hl), 0
    ld      de, PS1 + 1
    call    \pfx\()_wsd
    ld      bc, 2*FIELD_BYTES - 1
    ldir
    ld      de, (cb_tab)
    ld      iyl, 0                      ; entry 0 .. cb_m (public)
.Lcb_ent:
    ld      a, iyl
    xor     a, iyh
    neg                                 ; CF = (entry != idx)
    sbc     a, a
    cpl
    ld      c, a                        ; C = 0xFF iff entry == idx
    call    .Lwl_or                     ; saved1 |= entry & C; DE += entry
    inc     iyl
    ld      a, iyl
    cp      a, cb_m + 1
    jr      c, .Lcb_ent
    ld      (cb_tab), de
    ld      hl, (cb_pos)
    ld      de, COMB_W*COMB_D
    add     hl, de
    ld      (cb_pos), hl
    jp      .Lwl_tail                   ; Z = R; Y = ws_neg ? -Y : Y

\pfx\()_comb_madd:
    call    \pfx\()_madd_hs
\pfx\()_madd_rest:
    FADD    PF2, PF2, PF2               ; r = 2 (S2 - Y1)
    FSQ     PF3, PF1                    ; HH = H^2
    FADD    PF4, PF3, PF3
    FADD    PF4, PF4, PF4               ; I = 4 HH
    FMUL    PF5, PF1, PF4               ; J = H I
    FMUL    PF6, PS0X, PF4              ; V = X1 I
    FMUL    PF7, PS0Y, PF5              ; Y1 J
    FSQ     PS0X, PF2                   ; r^2           (X1 dead from here)
    FSUB    PS0X, PS0X, PF5
    FSUB    PS0X, PS0X, PF6
    FSUB    PS0X, PS0X, PF6             ; X3 = r^2 - J - 2V
    FSUB    PF6, PF6, PS0X
    FMUL    PF6, PF2, PF6
    FADD    PF7, PF7, PF7
    FSUB    PS0Y, PF6, PF7              ; Y3 = r (V - X3) - 2 Y1 J
    FADD    PF8, PS0Z, PF1
    FSQ     PF8, PF8
    FSUB    PF8, PF8, PF0
    FSUB    PS0Z, PF8, PF3              ; Z3 = (Z1 + H)^2 - Z1Z1 - HH
    ret
; PF0 = Z1Z1, PF1 = H = U2 - X1, PF2 = S2 - Y1.
\pfx\()_madd_hs:
    FSQ     PF0, PS0Z                   ; Z1Z1 = Z1^2
    FMUL    PF1, PS1X, PF0              ; U2 = x2 Z1Z1
    FMUL    PF2, PS0Z, PF0
    FMUL    PF2, PS1Y, PF2              ; S2 = y2 Z1 Z1Z1
    FSUB    PF1, PF1, PS0X              ; H = U2 - X1
    FSUB    PF2, PF2, PS0Y              ; S2 - Y1
    ret
.endm

; ===========================================================================
; ECC_VT_ADD pfx -- VARIABLE-TIME additions for the ECDSA-verify engine.
; PUBLIC DATA ONLY: these branch on the exceptional cases of the formulas.
;
; pfx_point_add_affine: acc += A (mixed Jacobian + affine).
;   acc = saved0 (Jacobian, Montgomery; O iff vs_inf != 0).
;   A   = saved1 X||Y (affine, Montgomery), a finite curve point.
;   madd-2007-bl, 7M + 4S (body shared with pfx_comb_madd).  Exceptional
;   cases (public): acc = O -> acc = A;
;   H = 0 and S2 = Y1 (acc = A) -> doubling; H = 0 otherwise (acc = -A) -> O.
;   Uses f0..f8 (and f0..f6, rt via point_double).  Clobbers AF, BC, DE, HL,
;   IY.
;
; pfx_dbl_acc: saved0 = 2 saved0, only with vs_inf = 0 (acc finite, prime
;   order, so 2 acc != O): uses point_double_ns.  It reads saved0 only before
;   copying rt to out, so out = saved0 is safe.
;
; pfx_point_add_vt: acc += saved1 (Jacobian, finite).  Same acc conventions.
;   Uses the ladder variant of the Jacobian addition (11M + 5S, no
;   always-computed doubling) and handles its omitted case explicitly:
;   H = 0 and r = 0 (acc == saved1) -> doubling.  out = saved0 is safe for
;   point_add_ladder: saved0 is only read by the final select, at the same
;   byte index it writes.
; ===========================================================================
.macro ECC_VT_ADD pfx
\pfx\()_point_add_affine:
    ld      a, (vs_inf)
    or      a, a
    jr      z, .Lmd_go
    ld      hl, PS1
    call    \pfx\()_wsh
    ld      de, PS0
    call    \pfx\()_wsd
    ld      bc, 2*FIELD_BYTES
    ldir                                ; acc = (x, y, ...)
    ld      hl, __\pfx\()_P_R
    ld      c, FIELD_BYTES              ; BC = 0 after ldir
    ldir                                ; ... , 1)
    xor     a, a
    ld      (vs_inf), a
    ret
.Lmd_go:
    call    \pfx\()_madd_hs             ; H, S2 - Y1 (pfx_comb_madd's head)
    ld      hl, PF1
    call    \pfx\()_wsh
    call    \pfx\()_ct_is_zero
    inc     a
    jp      z, .Lmd_hzero               ; public: exceptional case
    jp      \pfx\()_madd_rest           ; generic case: shared 7M + 4S tail
.Lmd_hzero:
    ld      hl, PF2
    call    \pfx\()_wsh
    call    \pfx\()_ct_is_zero
    inc     a
    jr      z, \pfx\()_dbl_acc          ; acc == A: 2 acc
.Lvt_inf:
    ld      a, 1                        ; acc == -A: O
    ld      (vs_inf), a
    ret

\pfx\()_dbl_acc:
    ld      hl, __\pfx\()_saved0
    call    \pfx\()_wsh
    jp      \pfx\()_point_double_ns     ; vs_inf = 0: acc finite

\pfx\()_point_add_vt:
    ld      a, (vs_inf)
    or      a, a
    jr      z, .Lav_go
    ld      hl, PS1
    call    \pfx\()_wsh
    ld      de, PS0
    call    \pfx\()_wsd
    ld      bc, 3*FIELD_BYTES
    ldir                                ; O + T = T
    xor     a, a
    ld      (vs_inf), a
    ret
.Lav_go:
    ld      hl, __\pfx\()_saved0
    call    \pfx\()_wsh
    call    \pfx\()_point_add_ladder
    ld      a, (pa_h)
    or      a, a
    ret     z                           ; generic case
    ld      a, (pa_r)
    or      a, a
    jr      z, .Lvt_inf                 ; acc == -T (saved0 already O)
    ld      hl, PS1
    call    \pfx\()_wsh
    ld      de, PS0
    call    \pfx\()_wsd
    ld      bc, 3*FIELD_BYTES
    ldir                                ; acc == T: acc = 2 T
    jr      \pfx\()_dbl_acc
.endm

; ===========================================================================
; ECC_VS_TABLE_WNAF pfx -- VARIABLE-TIME verify-engine helpers (public data).
;
; pfx_vs_table: VS_T3 = 3Q, VS_T5 = 5Q, VS_T7 = 7Q (affine, Montgomery),
;   from pq = Q (affine, Z = R).  Builds the three Jacobian multiples via
;   point_add_ladder, then batch-normalizes them with one variable-time
;   field inversion (pfx_inv_vt; a zero Z product, impossible for a
;   validated Q, zeroes u1 and u2 so verify rejects R = O) so that the
;   verify loop can use the cheaper point_add_affine (7M+4S) instead
;   of point_add_vt (11M+5S) for every wNAF digit +-3, +-5, +-7.
;   Saves ~(11M+5S - 7M+4S) * ~38 uses ≈ 152M+38S per ECDSA verify.
;   Reuses __pfx_batch_z[0..2] (3*FIELD_BYTES) for the three saved Z values;
;   that buffer is only live during ECDH which is never co-resident.
;   The ladder-variant addition is valid: its omitted case would need
;   Q + 2Q, 3Q + 2Q or 5Q + 2Q with equal operands, i.e. Q, 3Q or 5Q = O,
;   impossible for a validated Q (n is a large prime).
;
; pfx_vs_wnaf: width-4 NAF of u2 (__pfx_x) into VS_DIG nibble codes, and
; pfx_vs_gnaf: width-VS_GW NAF of u1 (__pfx_k) into the descending list
;   at VS_GL_END (in __pfx_batch_z, dead once the table is normalized).
;   Both are ECC_WNAF_REC expansions.
; ===========================================================================
; ECC_WNAF_REC pfx, name, src, w, list -- pfx_name: width-w NAF of the
;   public scalar at src (FIELD_BYTES LE, < 2^SCALAR_BITS, read only).
;   Right to left with a carry: v = (w bits of src at i) + carry; v even:
;   digit 0, i += 1 (carry unchanged); v odd: d = v, or v - 2^w and carry = 1
;   if v >= 2^(w-1); i += w.  Digits are odd, |d| < 2^(w-1), nonzero digits
;   are >= w positions apart, positions 0..SCALAR_BITS (sum d_i 2^i = src).
;   list = 0: code |d| | (d < 0 ? 8 : 0) at nibble i of VS_DIG (w = 4).
;   list = 1: 3-byte entries (i, 16-bit LE; (|d| - 1) / 2 | (d < 0 ? 0x80
;     : 0)) stored downward below a position-0xFFFF sentinel at `end`
;     (default VS_GL_END); `ptr` (default vs_gptr) = the last stored entry,
;     so reading upward from it walks the digits in descending position
;     order.  At most ceil((SCALAR_BITS + 1) / w) entries, all >= `lo`
;     (default __pfx_batch_z; checked at assembly time).
;   VARIABLE TIME, public data only.  Clobbers AF, BC, DE, HL, IY, vs_t.
; ===========================================================================
.macro ECC_WNAF_REC pfx, name, src, w, list, end=VS_GL_END, ptr=vs_gptr, lo
\pfx\()_\name:
    ld      iy, \src
    call    \pfx\()_wsy                 ; IY = scalar
.if \list
.ifb \lo
.if (SCALAR_BITS + \w) / \w * 3 > \end - __\pfx\()_batch_z
    .error "NAF list does not fit below its sentinel"
.endif
.else
.if (SCALAR_BITS + \w) / \w * 3 > \end - (\lo)
    .error "NAF list does not fit below its sentinel"
.endif
.endif
    ld      hl, \end
    call    \pfx\()_wsh
    ld      (\ptr), hl
    ld      (hl), 0xFF
    inc     hl
    ld      (hl), 0xFF                  ; sentinel position 0xFFFF
.else
    ld      hl, VS_DIG
    call    \pfx\()_wsh
    ld      (hl), 0
    push    hl
    pop     de
    inc     de
    ld      bc, SCALAR_BITS / 2
    ldir                                ; SCALAR_BITS / 2 + 1 code bytes = 0
.endif
    xor     a, a
    ld      (vs_t), a                   ; carry = 0
    ld      bc, 0                       ; i
.L\name\()_loop:
    ld      a, b
    rrca                                ; CF = i bit 8
    ld      a, c
    rra
    rrca
    rrca
    and     a, 0x3F                     ; A = i >> 3
    ld      de, 0
    cp      a, FIELD_BYTES - 1
    jr      nc, .L\name\()_top
    ld      e, a
    lea     hl, iy + 0
    add     hl, de
    ld      de, (hl)                    ; E, D = src[i >> 3], src[(i >> 3) + 1]
    jr      .L\name\()_shift
.L\name\()_top:                         ; bytes past the scalar read as 0
    jr      nz, .L\name\()_shift
    ld      e, (iy + FIELD_BYTES - 1)
.L\name\()_shift:
    ld      a, c
    and     a, 7
    jr      z, .L\name\()_win
.L\name\()_sh:
    srl     d
    rr      e
    dec     a
    jr      nz, .L\name\()_sh
.L\name\()_win:
.if \w > 8
    ld      a, d
    and     a, ((1 << \w) - 1) >> 8
    ld      d, a
    ld      a, e
    ld      hl, vs_t
    add     a, (hl)                     ; v = D:A = window + carry
    jr      nc, .L\name\()_v
    inc     d
.L\name\()_v:
.else
    ld      a, e
    and     a, (1 << \w) - 1
    ld      hl, vs_t
    add     a, (hl)                     ; v = window + carry (w = 8: 256 wraps
.endif                                  ; to 0, even, carry kept: still exact)
    bit     0, a
    jr      nz, .L\name\()_odd
    inc     bc                          ; v even: digit 0
    jr      .L\name\()_next
.L\name\()_odd:
    ld      (hl), 0
.if \w > 8
    ld      e, a
    ld      a, d
    cp      a, 1 << (\w - 9)
    ld      a, e
    jr      c, .L\name\()_pos         ; v < 2^(w-1)
    ld      (hl), 1                     ; d = v - 2^w < 0: carry = 1
    neg
.if \w > 9
    .error "ECC_WNAF_REC: w > 9 unsupported"
.endif
.else
    cp      a, 1 << (\w - 1)
    jr      c, .L\name\()_pos
    ld      (hl), 1                     ; d = v - 2^w < 0: carry = 1
    neg
.if \w < 8
    add     a, 1 << \w                  ; A = |d|
.endif                                  ; (w = 8: 256 - v = |d| already)
.endif
.if \list
    srl     a
    or      a, 0x80
    jr      .L\name\()_st
.L\name\()_pos:
    srl     a                           ; (|d| - 1) / 2
.L\name\()_st:
    ld      hl, (\ptr)
    dec     hl
    ld      (hl), a
    dec     hl
    ld      (hl), b
    dec     hl
    ld      (hl), c
    ld      (\ptr), hl
.else
    or      a, 8
.L\name\()_pos:
    push    bc
    pop     hl
    srl     h
    rr      l
    ld      de, VS_DIG
    call    \pfx\()_wsd
    add     hl, de                      ; byte i >> 1
    bit     0, c
    jr      z, .L\name\()_lo
    rlca
    rlca
    rlca
    rlca                                ; odd i: high nibble
.L\name\()_lo:
    or      a, (hl)
    ld      (hl), a
.endif
    ld      hl, \w
    add     hl, bc
    push    hl
    pop     bc                          ; i += w
.L\name\()_next:
    ld      hl, SCALAR_BITS
    or      a, a
    sbc     hl, bc
    jr      nc, .L\name\()_loop         ; while i <= SCALAR_BITS
    ret
.endm

.macro ECC_VS_TABLE_WNAF pfx
\pfx\()_vs_table:
    ld      hl, __\pfx\()_pq
    call    \pfx\()_wsh
    ld      de, PS0
    call    \pfx\()_wsd
    ld      bc, 3*FIELD_BYTES
    ldir
    ld      hl, PS1
    call    \pfx\()_wsh
    call    \pfx\()_point_double_ns     ; saved1 = 2Q (Q finite, odd order)
    ld      hl, VS_T3
    call    \pfx\()_wsh
    call    \pfx\()_point_add_ladder    ; 3Q (Jacobian)
    ld      hl, VS_T3
    call    \pfx\()_wsh
    ld      de, PS0
    call    \pfx\()_wsd
    ld      bc, 3*FIELD_BYTES
    ldir
    ld      hl, VS_T5
    call    \pfx\()_wsh
    call    \pfx\()_point_add_ladder    ; 5Q (Jacobian)
    ld      hl, VS_T5
    call    \pfx\()_wsh
    ld      de, PS0
    call    \pfx\()_wsd
    ld      bc, 3*FIELD_BYTES
    ldir
    ld      hl, VS_T7
    call    \pfx\()_wsh
    call    \pfx\()_point_add_ladder    ; 7Q (Jacobian)
    ; Fall through into batch normalization.
    ; Saves Z(T3), Z(T5), Z(T7); computes prefix products in Z slots;
    ; inverts the final product; unwinds to give each point affine X, Y.
    ; Uses PF0..PF6 (FMUL/FSQ, pfx_inv_vt) and __pfx_batch_z[0..2*FIELD_BYTES].
\pfx\()_vs_normalize_qtab:
    ; --- save original Z values ---
    ld      hl, VS_T3 + 2*FIELD_BYTES
    call    \pfx\()_wsh
    ld      de, __\pfx\()_batch_z
    call    \pfx\()_wsd
    ld      bc, FIELD_BYTES
    ldir                                ; batch_z[0] = Z(T3)
    ld      hl, VS_T5 + 2*FIELD_BYTES
    call    \pfx\()_wsh
    ld      de, __\pfx\()_batch_z + FIELD_BYTES
    call    \pfx\()_wsd
    ld      bc, FIELD_BYTES
    ldir                                ; batch_z[1] = Z(T5)
    ld      hl, VS_T7 + 2*FIELD_BYTES
    call    \pfx\()_wsh
    ld      de, __\pfx\()_batch_z + 2*FIELD_BYTES
    call    \pfx\()_wsd
    ld      bc, FIELD_BYTES
    ldir                                ; batch_z[2] = Z(T7)
    ; --- build prefix products (overwrite Z slots) ---
    ; Z(T5) := Z(T3) * Z(T5)
    FMUL    VS_T5 + 2*FIELD_BYTES, VS_T3 + 2*FIELD_BYTES, __\pfx\()_batch_z + FIELD_BYTES
    ; Z(T7) := Z(T3)*Z(T5) * Z(T7)
    FMUL    VS_T7 + 2*FIELD_BYTES, VS_T5 + 2*FIELD_BYTES, __\pfx\()_batch_z + 2*FIELD_BYTES
    ; --- invert the total product (public: Q only, variable time) ---
    ld      hl, VS_T7 + 2*FIELD_BYTES
    call    \pfx\()_wsh
    push    hl
    call    \pfx\()_ct_is_zero
    pop     hl
    or      a, a
    jp      nz, .Lnq_zero               ; a table point is O: fail closed
    ld      bc, PF3
    call    \pfx\()_wsb
    ld      de, WC_P_R2
    call    \pfx\()_wsd
    ld      iy, __\pfx\()_P
    call    \pfx\()_inv_vt              ; PF3 = (zR)^-1 R^2 = 1 / (Z3*Z5*Z7)
    ; --- unwind: T7 first ---
    ; z7_inv = PF3 * prefix[T5..T3] = PF3 * (Z3*Z5)
    FMUL    PF0, PF3, VS_T5 + 2*FIELD_BYTES
    ; advance PF3: PF3 := PF3 * batch_z[2] = 1/(Z3*Z5)
    FMUL    PF3, PF3, __\pfx\()_batch_z + 2*FIELD_BYTES
    FSQ     PF1, PF0                    ; z7_inv^2
    FMUL    VS_T7, VS_T7, PF1           ; X7 /= Z7^2
    FMUL    PF1, PF1, PF0
    FMUL    VS_T7 + FIELD_BYTES, VS_T7 + FIELD_BYTES, PF1   ; Y7 /= Z7^3
    ; --- T5 ---
    ; z5_inv = PF3 * batch_z[0] = (1/(Z3*Z5)) * Z3 = 1/Z5
    FMUL    PF0, PF3, __\pfx\()_batch_z
    ; advance PF3: PF3 := PF3 * batch_z[1] = 1/Z3
    FMUL    PF3, PF3, __\pfx\()_batch_z + FIELD_BYTES
    FSQ     PF1, PF0
    FMUL    VS_T5, VS_T5, PF1           ; X5 /= Z5^2
    FMUL    PF1, PF1, PF0
    FMUL    VS_T5 + FIELD_BYTES, VS_T5 + FIELD_BYTES, PF1   ; Y5 /= Z5^3
    ; --- T3 ---
    ; z3_inv = PF3 (= 1/Z3)
    FSQ     PF1, PF3
    FMUL    VS_T3, VS_T3, PF1           ; X3 /= Z3^2
    FMUL    PF1, PF1, PF3
    FMUL    VS_T3 + FIELD_BYTES, VS_T3 + FIELD_BYTES, PF1   ; Y3 /= Z3^3
    ret
.Lnq_zero:                              ; unreachable for a validated prime-
    ld      hl, __\pfx\()_k              ; order Q: u1 = u2 = 0 makes R = O,
    call    \pfx\()_wsh                 ; which verify rejects
    ld      (hl), 0
    push    hl
    pop     de
    inc     de
    ld      bc, 2*FIELD_BYTES - 1
    ldir
    ret

    ECC_WNAF_REC \pfx, vs_wnaf, __\pfx\()_x, 4, 0
    ECC_WNAF_REC \pfx, vs_gnaf, __\pfx\()_k, VS_GW, 1
.endm

; ===========================================================================
; ECC_POINT_IMPORT pfx, nb -- pfx_point_import: validate and import an
; uncompressed SEC1 point (0x04 || x || y, 2*FIELD_BYTES+1 bytes, non-NULL)
; into pq (Montgomery-Jacobian, Z = R).
;   In: HL=pub.  Out: A = 1 ok / 0 reject.
;   Rejects: prefix != 0x04, x >= p, y >= p, point not on y^2 = x^3 - 3x + b.
;   Uses f[0..4], pi_src.  Clobbers AF, BC, DE, HL, IY.
; ===========================================================================
.macro ECC_POINT_IMPORT pfx, nb
\pfx\()_point_import:
    ld      a, (hl)
    cp      a, 0x04
    jp      nz, .Lpi_fail
    inc     hl
    ld      (pi_src), hl
    ex      de, hl
    ld      hl, PF0
    call    \pfx\()_wsh
    ld      iy, __\pfx\()_P
    ld      c, 0
    call    \pfx\()_import_be
    or      a, a
    jp      z, .Lpi_fail
    ld      hl, (pi_src)
    ld      de, FIELD_BYTES
    add     hl, de
    ex      de, hl
    ld      hl, PF1
    call    \pfx\()_wsh
    ld      iy, __\pfx\()_P
    ld      c, 0
    call    \pfx\()_import_be
    or      a, a
    jp      z, .Lpi_fail
    FMUL    PQX, PF0, WC_P_R2
    FMUL    PQY, PF1, WC_P_R2
    ld      hl, __\pfx\()_P_R
    ld      de, PQZ
    call    \pfx\()_wsd
    ld      bc, FIELD_BYTES
    ldir
    FSQ     PF2, PQY                    ; y^2
    FSQ     PF3, PQX
    FMUL    PF3, PF3, PQX               ; x^3
    FADD    PF4, PQX, PQX
    FADD    PF4, PF4, PQX               ; 3x
    FSUB    PF3, PF3, PF4
    FADD    PF3, PF3, WC_P_B_R   ; x^3 - 3x + b
    ld      hl, PF2
    call    \pfx\()_wsh
    ld      de, PF3
    call    \pfx\()_wsd
    jp      \pfx\()_eq\nb
.Lpi_fail:
    xor     a, a
    ret
.endm

; ===========================================================================
; ECC_DI_EXIT pfx, reload, fast_start, fast_len -- public-entry
; prologue/epilogue helpers.
;
; pfx_di: zero the scratch block, save IFF1 into pfx_di_save (bit 0),
;   disable interrupts, then tail-call `reload` (the curve's fast-RAM MAC
;   block loader).  Must be called once per public entry, before any field
;   work.  The wipe establishes the mm_acc[3] = 0 invariant the accumulator
;   shift relies on and clears stale data.  ld a,i sets PV = IFF2 = IFF1
;   (outside an NMI); jp pe tests PV immediately.
;   Clobbers AF, BC, DE, HL (plus whatever `reload` clobbers).
; pfx_wipe: zero the whole BSS scratch block and, when fast_len is nonzero,
;   the curve-private fast-memory scratch block.  Clobbers BC, DE, HL.
; pfx_exit: common public-API epilogue.  In: A = result.  Expects the stack
;   to hold only the caller's saved IX above the return address.  Wipes the
;   scratch, then re-enables interrupts iff they were enabled on entry.
; pfx_null: Z set iff HL == 0 (all 24 bits).  Clobbers F.  Preserves HL, DE.
; ===========================================================================
.macro ECC_DI_EXIT pfx, reload, fast_start, fast_len
\pfx\()_di:
    call    \pfx\()_wipe                ; zero scratch (establishes mm_acc[3] = 0)
    call    \pfx\()_ws_consts           ; ROM field constants -> workspace copies
    ld      a, i                        ; PV = IFF1
    jp      pe, .Lpd_on                 ; PV set = interrupts enabled
    xor     a, a
    ld      (\pfx\()_di_save), a        ; save 0: ei not needed on exit
    di
    jp      \reload                     ; MAC blocks -> fast RAM (interrupts off)
.Lpd_on:
    ld      a, 1
    ld      (\pfx\()_di_save), a        ; save 1: ei needed on exit
    di
    jp      \reload                     ; MAC blocks -> fast RAM (interrupts off)

\pfx\()_wipe:
    ld      hl, __\pfx\()_scratch_start
    ld      (hl), 0
    ld      de, __\pfx\()_scratch_start + 1
    ld      bc, __\pfx\()_scratch_end - __\pfx\()_scratch_start - 1
    ldir
.if \fast_len
    ld      hl, \fast_start
    ld      (hl), 0
    ld      de, \fast_start + 1
    ld      bc, \fast_len - 1
    ldir
.endif
    ret

\pfx\()_exit:
    push    af
    ld      a, (\pfx\()_di_save)        ; save before wipe zeroes it
    push    af                          ; stash di_save below result
    call    \pfx\()_wipe
    pop     af                          ; A = di_save
    bit     0, a
    jr      z, .Lpx_noei
    ei
.Lpx_noei:
    pop     af                          ; A = result
    pop     ix
    ret

\pfx\()_null:
    add     hl, de
    or      a, a
    sbc     hl, de
    ret

; pfx_ws_consts: copy the ROM constants that field-op macros take as operands
;   into their workspace slots (WC_*), so every macro operand is a workspace
;   offset.  WC_ZERO needs no copy: the C wrapper zeroes the block.
\pfx\()_ws_consts:
    ld      hl, __\pfx\()_ONE
    ld      de, WC_ONE
    call    \pfx\()_ws_copy
    ld      hl, __\pfx\()_P_R
    ld      de, WC_P_R
    call    \pfx\()_ws_copy
    ld      hl, __\pfx\()_P_R2
    ld      de, WC_P_R2
    call    \pfx\()_ws_copy
    ld      hl, __\pfx\()_N_R2
    ld      de, WC_N_R2
    call    \pfx\()_ws_copy
    ld      hl, __\pfx\()_P_B_R
    ld      de, WC_P_B_R
\pfx\()_ws_copy:                     ; (base + DE)[0..FIELD_BYTES) = (HL)
    call    \pfx\()_wsd
    ld      bc, FIELD_BYTES
    ldir
    ret

; Heap workspace addressing.  The large point/scalar arrays live in a block
; the C wrapper (ecc_ws.c) allocates per public call; their labels are
; offsets into it, and _tls_ecc_ws holds its base.
;   pfx_wsh / wsd / wsb / wsy: HL / DE / BC / IY += base.  Preserve AF and
;     every other register (sites that load an address keep their flags).
;   pfx_ws3: BC, HL and DE += base (a field-op macro's o, a, b).  Preserves A,
;     clobbers F (ECC_WS3 below; P-384 runs it from RAM, ECC_WS3_IN_RAM).
\pfx\()_wsh:
    push    af
    push    de
    ld      de, (_tls_ecc_ws)
    add     hl, de
    pop     de
    pop     af
    ret
\pfx\()_wsd:
    ex      de, hl
    call    \pfx\()_wsh
    ex      de, hl
    ret
\pfx\()_wsb:
    push    hl
    push    bc
    pop     hl
    call    \pfx\()_wsh
    push    hl
    pop     bc
    pop     hl
    ret
\pfx\()_wsy:
    push    hl
    push    iy
    pop     hl
    call    \pfx\()_wsh
    push    hl
    pop     iy
    pop     hl
    ret
.ifndef ECC_WS3_IN_RAM
    ECC_WS3 \pfx\()_ws3
.endif
.endm

; ECC_WS3 lbl: emit pfx_ws3 (BC, HL, DE += base) at lbl.  15 bytes, preserves
; A, clobbers F (every field-op callee sets its flags before reading them).
; Position-independent apart from the absolute BSS operand _tls_ecc_ws, so it
; may also be emitted inside a RAM load image (ECC_WS3_IN_RAM: P-384).
.macro ECC_WS3 lbl
\lbl:
    push    de                          ; b
    ld      de, (_tls_ecc_ws)
    add     hl, de                      ; HL = base + a
    ex      (sp), hl                    ; HL = b, (SP) = base + a
    add     hl, de
    ex      de, hl                      ; DE = base + b, HL = base
    add     hl, bc
    push    hl
    pop     bc                          ; BC = base + o
    pop     hl                          ; HL = base + a
    ret
.endm

; ===========================================================================
; ECC_CT_BINGCD pfx -- pfx_ct_bingcd: PF11 = k^-1 R mod n (the Montgomery
;   form of k^-1), constant time.  pfx_ct_inv_p runs the same kernel mod p
;   with B = p, U = R^2 mod p: for the Montgomery PF8 = zR (0 < z < p) it
;   returns z^-1 R, the Montgomery inverse.  Classic binary GCD run for a fixed
;   2*SCALAR_BITS - 1 iterations (Pornin, eprint 2020/972, Algorithm 1; the
;   scheme of BearSSL's moddiv), each iteration branch-free:
;     odd = -(A & 1);  s = odd & -(A < B)
;     cswap(A, B, s);  cswap(U, V, s)
;     A -= B & odd                      (A >= B here: never borrows)
;     U -= V & odd;  U += n & -borrow   (U stays < n)
;     A >>= 1;  U = (U + (n & -(U & 1))) >> 1, carry into bit L-1
;   Start: A = k, B = n, U = 2^L - n = R mod n, V = 0.  Invariants
;   U == A k^-1 R and V == B k^-1 R (mod n); 2L - 1 iterations always reach
;   A = 0, B = gcd(k, n) = 1, so V = k^-1 R.
;   In: PF8 = k, plain LE, 1 <= k < n.  Uses PF8..PF12 as A, B, U, V and a
;   copy of n; they must be consecutive slots.  Out: PF11.
;   Clobbers AF, AF', BC, DE, HL, IY; preserves IX.  Interrupts must be off
;   (the borrow/carry chains of the masked passes are parked in F').
;   inwin = 1: the iteration kernel (pfx_bingcd_kernel, everything from
;   .Lbg_iter on) is its own fast-RAM overlay member .pfx.bingcd.reloc,
;   copied into the window here; `reload` is then tail-called to put the
;   field-multiply image back (the kernel leaves no data in the window: all
;   state is in the heap slots).  The kernel references only its own window
;   labels.  inwin = 0: the kernel stays in the current section, no copy.
;   k, k^-1 and every mask reach only and/xor/adc/sbc/rr; the only branches
;   are the public iteration and byte-group counters.
;   pfx_ct_inv_p: same, with m = p in place of n.
; ===========================================================================
.macro ECC_CT_BINGCD pfx, reload, inwin
.equ BG_G, 8                            ; bytes per unrolled group
\pfx\()_ct_inv_p:
    call    .Lbg_setup
    ld      hl, __\pfx\()_P
    ld      bc, FIELD_BYTES
    ldir                                ; B = p
    ld      hl, __\pfx\()_P_R2
    ld      bc, FIELD_BYTES
    ldir                                ; U = R^2 mod p
    ld      hl, __\pfx\()_P
    jr      .Lbg_v0
\pfx\()_ct_bingcd:
    call    .Lbg_setup
    ld      hl, __\pfx\()_N
    ld      bc, FIELD_BYTES
    ldir                                ; B = n
    ld      hl, __\pfx\()_N
    ld      b, FIELD_BYTES
    or      a, a
.Lbg_neg:
    ld      a, 0
    sbc     a, (hl)
    ld      (de), a
    inc     hl
    inc     de
    djnz    .Lbg_neg                    ; U = 0 - n mod 2^L = R mod n
    ld      hl, __\pfx\()_N
.Lbg_v0:                                ; HL = modulus
    ld      b, FIELD_BYTES
    xor     a, a
.Lbg_zv:
    ld      (de), a
    inc     de
    djnz    .Lbg_zv                     ; V = 0
    ld      bc, FIELD_BYTES
    ldir                                ; copy of m (reached as U + 2*NB)
    ld      bc, 2*SCALAR_BITS - 1
    call    \pfx\()_bingcd_kernel
    ex      af, af'
    xor     a, a                        ; scrub AF': the last pass parks a
    ex      af, af'                     ; secret-derived carry/mask there
    pop     ix
.if \inwin
    jp      \reload                     ; field-multiply image back
.else
    ret
.endif

; Shared entry: saves IX under the caller's return address (popped by the
; common tail), copies the kernel in (inwin), IY = A, DE = B.
.Lbg_setup:
    pop     hl
    push    ix
    push    hl
.if \inwin
    ld      hl, _\pfx\()_bingcd_reloc_load_start
    ld      de, _\pfx\()_bingcd_reloc_run_start
    ld      bc, _\pfx\()_bingcd_reloc_len
    ldir                                ; kernel -> fast-RAM window
.endif
    ld      iy, PF8
    call    \pfx\()_wsy                 ; IY = A
    lea     de, iy + FIELD_BYTES
    ret

.if \inwin
    .pushsection .\pfx\().bingcd.reloc,"ax",@progbits
_\pfx\()_bingcd_reloc_run_start:
.endif

; In: IY = A, BC = iteration count.  Clobbers IX.
\pfx\()_bingcd_kernel:
.Lbg_iter:
    push    bc
    lea     ix, iy + 0
    or      a, a
    .set    bg_i, 0
    .rept   FIELD_BYTES / 3
    ld      hl, (ix + bg_i)
    ld      de, (ix + FIELD_BYTES + bg_i)
    sbc     hl, de
    .set    bg_i, bg_i + 3
    .endr
    .rept   FIELD_BYTES % 3
    ld      a, (ix + bg_i)
    sbc     a, (ix + FIELD_BYTES + bg_i)
    .set    bg_i, bg_i + 1
    .endr
    sbc     a, a
    ld      c, a                        ; -(A < B)
    ld      a, (iy + 0)
    rra
    sbc     a, a
    ld      d, a                        ; odd
    and     a, c
    ld      c, a                        ; s
    call    .Lbg_swapsub                ; A, B
    lea     ix, ix - BG_G
    or      a, a
    call    .Lbg_shr                    ; A >>= 1
    lea     ix, iy + 2*FIELD_BYTES
    call    .Lbg_swapsub                ; U, V
    ex      af, af'
    sbc     a, a
    ld      c, a                        ; -borrow of U - (V & odd)
    lea     ix, iy + 2*FIELD_BYTES
    call    .Lbg_addn                   ; U += n & -borrow
    ld      a, (iy + 2*FIELD_BYTES)
    rra
    sbc     a, a
    ld      c, a                        ; -(U & 1)
    lea     ix, iy + 2*FIELD_BYTES
    call    .Lbg_addn                   ; U += n & -(U & 1)
    ex      af, af'                     ; CF = carry-out (bit L)
    lea     ix, ix - BG_G
    call    .Lbg_shr                    ; U >>= 1
    pop     bc
    dec     bc
    ld      a, b
    or      a, c
    jp      nz, .Lbg_iter
    ret

; X = cswap(X, Y, C)[0] - (cswap(X, Y, C)[1] & D);  Y = cswap(X, Y, C)[1].
; In: IX = X, Y = X + NB, C = swap mask, D = subtract mask.
; Out: F' CF = borrow-out, IX = X + NB.  Clobbers A, B, E, H, L.
.Lbg_swapsub:
    xor     a, a
    ex      af, af'
    ld      b, FIELD_BYTES / BG_G
.Lbg_ss_loop:
    .set    bg_j, 0
    .rept   BG_G
    ld      l, (ix + bg_j)
    ld      a, (ix + FIELD_BYTES + bg_j)
    ld      h, a
    xor     a, l
    and     a, c
    ld      e, a                        ; (x ^ y) & s
    xor     a, l
    ld      l, a                        ; x'
    ld      a, e
    xor     a, h                        ; y'
    ld      (ix + FIELD_BYTES + bg_j), a
    and     a, d
    ld      e, a                        ; y' & odd
    ex      af, af'
    ld      a, l
    sbc     a, e
    ld      (ix + bg_j), a
    ex      af, af'
    .set    bg_j, bg_j + 1
    .endr
    lea     ix, ix + BG_G
    dec     b                           ; body exceeds the djnz range
    jp      nz, .Lbg_ss_loop
    ret

; X += n & C.  In: IX = X, copy of n at X + 2*NB, C = mask.
; Out: F' CF = carry-out, IX = X + NB.  Clobbers A, B, E.
.Lbg_addn:
    xor     a, a
    ex      af, af'
    ld      b, FIELD_BYTES / BG_G
.Lbg_an_loop:
    .set    bg_j, 0
    .rept   BG_G
    ld      a, (ix + 2*FIELD_BYTES + bg_j)
    and     a, c
    ld      e, a
    ex      af, af'
    ld      a, (ix + bg_j)
    adc     a, e
    ld      (ix + bg_j), a
    ex      af, af'
    .set    bg_j, bg_j + 1
    .endr
    lea     ix, ix + BG_G
    djnz    .Lbg_an_loop
    ret

; X >>= 1 with CF shifted into the top bit.  In: IX = X + NB - BG_G, CF.
; Out: IX = X - BG_G.  Clobbers F, B.
.Lbg_shr:
    ld      b, FIELD_BYTES / BG_G
.Lbg_sh_loop:
    .set    bg_j, BG_G - 1
    .rept   BG_G
    rr      (ix + bg_j)
    .set    bg_j, bg_j - 1
    .endr
    lea     ix, ix - BG_G
    djnz    .Lbg_sh_loop
    ret
.if \inwin
    .popsection
.endif
.endm

; ===========================================================================
; ECC_INV_VT pfx -- VARIABLE-TIME modular inverse (binary extended Euclid).
;   PUBLIC DATA ONLY: its branches, loop counts and running time depend on
;   the input.  Allowed call sites are listed in the constant-time contract
;   at the top of this file; it must never see a private scalar, a nonce or
;   any value derived from one.
;
;   pfx_inv_vt: out = c a^-1 mod m, plain integers.
;     In: HL = a (1 <= a < m; a = 0 gives out = 0), DE = c (< m), IY = m
;     (odd; gcd(a, m) = 1), BC = out.  All addresses absolute.  out may be
;     any FIELD_BYTES slot, including a work slot (it is written last).
;     Uses f3..f6: group A = u || x1 (f3, f4), group B = v || x2 (f5, f6).
;     Start u = a, x1 = c, v = m, x2 = 0.  Invariants x1 a = c u and
;     x2 a = c v (mod m), x1, x2 < m; u and v stay odd between steps:
;       u > v: u -= v, x1 -= x2;  u < v: v -= u, x2 -= x1  (mod m)
;     then the changed group drops its trailing zeros (num >>= 1,
;     x = x even ? x/2 : (x + m)/2, carry into the top bit), until
;     u = v = gcd(a, m) = 1 and x1 = c a^-1.
;     Clobbers AF, BC, DE, HL, IY and inv_out (holds the modulus pointer);
;     preserves IX.
;   pfx_ord_inv_r_vt: PF7 = a^-1 R mod n (R = 2^(8 FIELD_BYTES), the
;     Montgomery form OMUL expects).  In: HL = a (1 <= a < n).  Runs
;     pfx_inv_vt with c = R mod n = 2^(8 FIELD_BYTES) - n.
; ===========================================================================
; (IX + dx ..) op= (IY + dy ..) over FIELD_BYTES bytes, 24-bit words with the
; carry chained (op = adc | sbc; the caller sets CF).  Clobbers A, DE, HL.
.macro ECC_IVW op, dx, dy
    .set    ivw_k, 0
    .rept   FIELD_BYTES / 3
    ld      hl, (ix + \dx + ivw_k)
    ld      de, (iy + \dy + ivw_k)
    \op     hl, de
    ld      (ix + \dx + ivw_k), hl
    .set    ivw_k, ivw_k + 3
    .endr
    .rept   FIELD_BYTES % 3
    ld      a, (ix + \dx + ivw_k)
    \op     a, (iy + \dy + ivw_k)
    ld      (ix + \dx + ivw_k), a
    .set    ivw_k, ivw_k + 1
    .endr
.endm

.macro ECC_INV_VT pfx
.equ IV_A, PF3                          ; u (f3) || x1 (f4)
.equ IV_B, PF5                          ; v (f5) || x2 (f6) = IV_A + 2 NB
\pfx\()_ord_inv_r_vt:
    push    hl                          ; a
    ld      de, PF7
    call    \pfx\()_wsd
    push    de                          ; c = out = PF7
    ld      hl, __\pfx\()_N
    ld      b, FIELD_BYTES
    or      a, a
.Lir_neg:
    ld      a, 0
    sbc     a, (hl)
    ld      (de), a
    inc     hl
    inc     de
    djnz    .Lir_neg                    ; PF7 = 2^(8 NB) - n = R mod n
    pop     de
    push    de
    pop     bc
    pop     hl
    ld      iy, __\pfx\()_N
\pfx\()_inv_vt:
    push    ix
    push    bc                          ; out
    ld      (inv_out), iy               ; m
    push    de                          ; c
    ld      de, IV_A
    call    \pfx\()_wsd
    push    de
    ld      bc, FIELD_BYTES
    ldir                                ; u = a
    pop     ix                          ; IX = group A
    pop     hl
    ld      c, FIELD_BYTES
    ldir                                ; x1 = c
    ld      hl, (inv_out)
    ld      c, FIELD_BYTES
    ldir                                ; v = m
    push    de
    pop     hl
    ld      (hl), b
    inc     de
    ld      c, FIELD_BYTES - 1
    ldir                                ; x2 = 0
    lea     hl, ix + 0
    call    \pfx\()_ct_is_zero
    or      a, a
    lea     hl, ix + 0
    jp      nz, .Liv_zero               ; a = 0: out = u = 0 (no inverse)
    lea     bc, ix + 0                  ; BC = group A for the whole loop
    bit     0, (ix + 0)
    call    z, .Liv_strip               ; u odd
.Liv_cmp:                               ; u, v odd: compare from the top
    push    bc
    pop     ix                          ; IX = A
    lea     iy, ix + 2*FIELD_BYTES      ; IY = B
    or      a, a                        ; CF stays 0 while the words are equal
    .set    ivc_k, FIELD_BYTES - 3
    .rept   (FIELD_BYTES + 2) / 3
    ld      hl, (ix + ivc_k)
    ld      de, (iy + ivc_k)
    sbc     hl, de
    jp      nz, .Liv_ne
    .if     ivc_k > 3
    .set    ivc_k, ivc_k - 3
    .else
    .set    ivc_k, 0                    ; overlapping last word (NB % 3 != 0)
    .endif
    .endr
    lea     hl, ix + FIELD_BYTES        ; u = v = 1: out = x1
.Liv_zero:
    pop     de
    ld      bc, FIELD_BYTES
    ldir
    pop     ix
    ret
.Liv_ne:
    jr      c, .Liv_vsub
    call    .Liv_step                   ; u > v: A -= B
    jp      .Liv_cmp
.Liv_vsub:
    lea     ix, iy + 0
    push    bc
    pop     iy
    call    .Liv_step                   ; v > u: B -= A
    jp      .Liv_cmp
; IX = larger group (num odd), IY = smaller group: num -= num', x -= x'
; (mod m), then strip num's trailing zeros.  Preserves BC.
.Liv_step:
    or      a, a
    ECC_IVW sbc, 0, 0                   ; num -= num' (no borrow)
    or      a, a
    ECC_IVW sbc, FIELD_BYTES, FIELD_BYTES
    ld      iy, (inv_out)               ; IY = m
    jp      nc, .Liv_strip
    or      a, a
    ECC_IVW adc, FIELD_BYTES, 0         ; borrowed: x += m (mod 2^(8 NB))
; IX = group with num even and nonzero, IY = m: while num is even,
; num >>= 1 and x = x/2 mod m.  Preserves BC.
.Liv_strip:
    lea     hl, ix + FIELD_BYTES - 1
    or      a, a
    call    .Liv_rsh                    ; num >>= 1; CF = 0 (num was even)
    bit     0, (ix + FIELD_BYTES)
    jp      z, .Liv_xh                  ; x even: CF = 0 shifts in
    ECC_IVW adc, FIELD_BYTES, 0         ; x += m, CF = bit 8 NB
.Liv_xh:
    lea     hl, ix + 2*FIELD_BYTES - 1
    call    .Liv_rsh                    ; x >>= 1, CF into the top bit
    bit     0, (ix + 0)
    jp      z, .Liv_strip
    ret
; (HL - FIELD_BYTES + 1 .. HL) >>= 1, CF into the top bit.  Clobbers HL, F.
.Liv_rsh:
    .rept   FIELD_BYTES - 1
    rr      (hl)
    dec     hl
    .endr
    rr      (hl)
    ret
.endm
