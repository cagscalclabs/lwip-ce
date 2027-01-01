; ---------------------------------------------------------------------------
; p256.s -- NIST P-256 (secp256r1) for the TI-84 Plus CE (eZ80, ADL mode).
;
; Public API (C ABI, see ref/p256/p256.h):
;   bool tls_p256_publickey(uint8_t pub[65], const uint8_t priv[32]);
;   bool tls_p256_secret(uint8_t ss[32], const uint8_t priv[32],
;                        const uint8_t peer[65]);
;   bool tls_p256_sign(uint8_t sig[64], const uint8_t hash[32],
;                      const uint8_t priv[32]);
;   bool tls_p256_verify(const uint8_t sig[64], const uint8_t hash[32],
;                        const uint8_t pub[65]);
;
; The field/order arithmetic, point formulas and the fallback ladder are
; translations of the correctness reference in ref/p256/p256.c: radix-2^8
; Montgomery arithmetic (n0 = 1 for p, 0x4F for n), Jacobian coordinates
; in the Montgomery domain, a=-3 doubling and the "complete wrapper"
; Jacobian addition; those intermediates are bit-identical to the reference.
;
; Variable-base scalar multiplication for ECDH (p256_ws_mul) is NOT the
; reference's 256-step Jacobian ladder: it is a constant-time width-4 fixed
; window with Joye-Tunstall signed regular recoding (64 odd digits, 8-entry
; affine table of odd multiples of Q built by a co-Z chain, 4 doublings + 1 mixed
; addition per digit, complete addition for the last digit).  Its
; intermediates differ from
; ref/p256/p256.c; only the final point agrees.  Preconditions: 1 <= k < n
; and input point Z = Montgomery 1 (an imported affine point).  Python
; model of the buffer-level sequence (ws_model.py) lives in an agent
; session scratchpad and is NOT committed to the repository.
;
; The structural differences are in the Montgomery multiply: the reference
; is operand-scanning (CIOS, a 16-bit carry rippled through t[] on every
; MAC); here it is product-scanning (FIPS) with a 24-bit column accumulator
; in HL, so each 8x8 MAC is just `ld d,(ix+n) / ld e,(iy-n) / mlt de /
; add hl,de` with no per-MAC carry handling or t[] traffic.  For the field
; (mod p) the q*p pass is replaced by four byte adds per column using the
; shape of p (p256_mul_p / p256_sq_p: looped column engines in the fast-RAM
; window, squaring doubles a half-length MAC), and
; fe_add/fe_sub/final subtraction are p-specific.  The output is identical
; (same q digits, same final conditional subtraction); mod n still uses
; the generic p256_mont_core.  p256_point_add_ladder (the addition without
; the always-computed doubling case) is used only by the variable-time
; verify engine, which handles that case explicitly.
;
; ECDSA verification (tls_p256_verify) uses a separate VARIABLE-TIME engine
; because all of its inputs are public: s^-1 R by binary extended Euclid
; (p256_ord_inv_r_vt), u1 G + u2 Q by interleaved double-and-add (u2: width-4
; NAF over Q, 3Q, 5Q, 7Q; u1: width-6 NAF over a ROM table of affine odd
; multiples of G; mixed Jacobian-affine additions), and the
; final x(R) mod n == r test done projectively (X == r Z^2, also r + n when
; r + n < p) with no field inversion.  That engine must never be given
; secret data; keygen, ECDH and signing use only the constant-time paths.
; Signing inverts its nonce with a constant-time binary GCD (fixed 511
; iterations, p256_ct_bingcd from ecc_curve.inc) that returns k^-1 R, so r,
; d and e stay plain residues and s needs no Montgomery export.
;
; Non-reentrant: one static scratch block (.crypto_scratch.p256), like the
; X25519 engine, plus the field-multiply working set in the fast-RAM window
; (.p256.fast.scratch).  Both are zeroed before every public entry returns.
;
; Internal calling convention (not C ABI):
;   - arguments in registers as documented per routine;
;   - every internal routine preserves IX (the C frame pointer);
;   - AF, BC, DE, HL, IY are clobbered unless stated otherwise.
;
; Fixed-base k*G (keygen and signing) uses p256_comb_mul instead: a
; constant-time signed-digit multi-comb (T = 8 tables of 8 affine entries,
; w = 4, d = 8, __p256_COMB, 4 KB), 7 doublings + 62 mixed additions + 1
; complete addition.  ECDH (variable base) uses p256_ws_mul.
;
; Constant-time notes: the comb, the windowed ECDH multiply, field
; arithmetic, point formulas, table lookups and selects never branch on, or
; index memory by, secret data.  Branches that do exist depend only on
; public values (loop counters / digit indices, the binary GCDs' fixed
; iteration count, input-validation
; results, the RFC 6979 retry condition, exactly as in the reference, and
; the HMAC midstate-cache flag hm_ok, fixed by the RFC 6979 step sequence).
; The verify engine is the documented exception (public inputs only, see
; above), as is the variable-time inverse p256_inv_vt that it shares with
; the ECDH table normalization (co-Z Z of 15Q: public peer Q only).
; affine_export (kG, kQ) always uses the constant-time p256_ct_inv_p
; (binary GCD mod p, fixed 511 iterations).
; ---------------------------------------------------------------------------

    .assume adl=1

; _sprng_sha_mbuffer (SHA-256 message schedule, wiped after RFC 6979) and
; the _sprng_entropy_pool overlay-base extern it is defined against.
.include "virtuals.inc"

; ===========================================================================
; Scratch (.bss).  Layout constraints:
;   r0,r1 contiguous and saved0,saved1 contiguous (single 192-byte ldir).
;   The RFC 6979 hash state (DK_CTX/DK_PAD/DK_INNER/DK_RFC/DK_H1) overlays
;   r0.. -- it is dead before the ladder.  The RFC 6979 K/V chain state must
;   outlive the ladder and lives in the verify-only __p256_pq tail instead.
;
; This buffer is one member of the linker-enforced crypto scratch overlay.
; P-256, RSA/HKDF, and X25519 are mutually exclusive at runtime.
; ===========================================================================
; Base of the heap workspace for the call in progress (ecc_ws.c).
extern _tls_ecc_ws
globl __p256_scratch_start
globl __p256_scratch_end
; Heap workspace layout (offsets from (_tls_ecc_ws), see ecc_ws.c).
.equ __p256_f               , 0    ; f[0..13] field temporaries
.equ __p256_r0              , __p256_f + 448    ; ECDH: table 3Q; verify: wNAF codes
.equ __p256_r1              , __p256_r0 + 96    ; ECDH: table 5Q; verify: wNAF code tail
.equ __p256_saved0          , __p256_r1 + 96    ; point-op input P (fixed)
.equ __p256_saved1          , __p256_saved0 + 96    ; point-op input Q (fixed)
.equ __p256_rt              , __p256_saved1 + 96    ; point-op result temp
.equ __p256_add_result      , __p256_rt + 96    ; verify: 3Q   (add_result, double_result,
.equ __p256_double_result   , __p256_add_result + 96    ; verify: 5Q    pa must stay contiguous)
.equ __p256_pa              , __p256_double_result + 96    ; verify: 7Q
.equ __p256_batch_z         , __p256_pa + 96    ; ECDH: table 13Q, 15Q (affine); verify: u1 list
.equ __p256_pq              , __p256_batch_z + 7*32    ; imported peer / public point
.equ __p256_k               , __p256_pq + 96    ; sign: nonce k (BE); verify: u1 (LE)
.equ __p256_x               , __p256_k + 32    ; sign: x(R) (BE);   verify: u2 (LE)
.equ WC_ZERO                 , __p256_x + 32    ; copy of zero (never written)
.equ WC_ONE                  , WC_ZERO + 32    ; copy of __p256_ONE
.equ WC_P_R                  , WC_ONE + 32    ; copy of __p256_P_R
.equ WC_P_R2                 , WC_P_R + 32    ; copy of __p256_P_R2
.equ WC_N_R2                 , WC_P_R2 + 32    ; copy of __p256_N_R2
.equ WC_P_B_R                , WC_N_R2 + 32    ; copy of __p256_P_B_R
.equ __p256_WS_LEN          , WC_P_B_R + 32

; Field-multiply working set: the unused tail of P-256's fast-RAM window,
; right after the relocated image (_p256_reloc_run_end; linker member
; .p256.fast.scratch).  One contiguous block in this order: the column
; engines address it with IX/IY displacements derived from the layout
; (MW_*), and mm_zlo / mm_zhi make q[k-28..] and q[..k-12] readable (as 0)
; for every column k.  The pads and mm_acc2[3] are never written; wiped by
; p256_wipe and zeroed by every p256_reloc_load (other overlay users, e.g.
; RFC 6979's SHA-256, dirty the window), which re-establishes both.
globl __p256_fast_scratch_start
globl __p256_fast_scratch_end
    .section .p256.fast.scratch,"aw",@nobits
__p256_fast_scratch_start:
mm_zlo:                 .space 28        ; always 0: q[-28..-1]
mm_q:                   .space 32        ; q[0..31] (also p256_mont_core's q)
mm_zhi:                 .space 20        ; always 0: q[32..51]
mm_acopy:               .space 32        ; copy of a
mm_bcopy:               .space 32        ; copy of b
mm_t:                   .space 32        ; t[0..31]; fe_add / fe_sub staging
mm_acc2:                .space 4        ; shift cell: bytes 0-2 written, byte 3 always 0
__p256_fast_scratch_end:
.equ P256_FAST_SCRATCH_LEN, __p256_fast_scratch_end - __p256_fast_scratch_start
; displacements from mm_acopy
.equ MW_Q, mm_q - mm_acopy
.equ MW_B, mm_bcopy - mm_acopy
.equ MW_T, mm_t - mm_acopy
.equ MW_C, mm_acc2 - mm_acopy

    .section .crypto_scratch.p256,"aw",@nobits
__p256_scratch_start:
mm_mod:                 .space 3        ; modulus pointer (field context)
mm_n0:                  .space 1        ; -m^-1 mod 256  (field context)
mm_out:                 .space 3
mm_outp:                .space 3        ; phase-2 output cursor
mm_a0:                  .space 3        ; a
mm_xa:                  .space 3        ; phase-1 IX for a-pass: a + k - 31
mm_xq:                  .space 3        ; phase-1 IX for q-pass: q + k - 31
mm_b31:                 .space 3        ; b + 31
mm_bk:                  .space 3        ; phase-2 IY for a-pass: b + k
mm_m31:                 .space 3        ; m + 31
mm_mk:                  .space 3        ; phase-2 IY for q-pass: m + k
mm_cnt:                 .space 1
mm_acc:                 .space 4        ; accumulator shift cell: [acc_lo, acc_mid, acc_hi, 0x00]
p256_di_save:           .space 1        ; IFF1 state saved at public entry (bit 0 = 1 iff ei needed)
pd_out:                 .space 3
pd_ns:                  .space 1        ; 1 = point_double_ns (no O select)
pa_out:                 .space 3
pa_pinf:                .space 1
pa_qinf:                .space 1
pa_h:                   .space 1
pa_r:                   .space 1
pa_lad:                 .space 1        ; 1 = ladder add (doubling case unreachable)
sm_out:                 .space 3
sm_k:                   .space 3
sm_bit:                 .space 1
sm_prev:                .space 1
sm_cnt:                 .space 1
sm_pt:                  .space 3        ; co-Z ladder: input point
sm_kp:                  .space 32        ; ECDH: k' = k or n - k (LE), recoded
sm_e0:                  .space 1        ; masks: k == 0, 1, n-1, n-2
sm_e1:                  .space 1
sm_em1:                 .space 1
sm_em2:                 .space 1
inv_out:                .space 3
ae_pt:                  .space 3
ae_x:                   .space 3
ae_y:                   .space 3
pi_src:                 .space 3
hm_out:                 .space 3
hm_key:                 .space 3
hm_msg:                 .space 3
hm_len:                 .space 1
hm_ok:                  .space 1        ; 1 = DK_IST/DK_OST hold the current K's
                                        ; ipad/opad midstates (public flag)
dk_hash:                .space 3
dk_priv:                .space 3        ; --- variable-time verify engine (public data only) ---
vs_i:                   .space 3        ; bit position 256..0 / wNAF index 0..256
vs_inf:                 .space 1        ; 1 = accumulator (saved0) is O
vs_gptr:                .space 3        ; next u1 NAF list entry
vs_t:                   .space 1
__p256_scratch_end:

; --- symbolic operand names ---
.equ __p256_q, mm_q                    ; mont_core q[] (mod n) reuses mm_q
.equ PF0,  __p256_f + 0*32
.equ PF1,  __p256_f + 1*32
.equ PF2,  __p256_f + 2*32
.equ PF3,  __p256_f + 3*32
.equ PF4,  __p256_f + 4*32
.equ PF5,  __p256_f + 5*32
.equ PF6,  __p256_f + 6*32
.equ PF7,  __p256_f + 7*32
.equ PF8,  __p256_f + 8*32
.equ PF9,  __p256_f + 9*32
.equ PF10, __p256_f + 10*32
.equ PF11, __p256_f + 11*32
.equ PF12, __p256_f + 12*32
.equ PS0,  __p256_saved0
.equ PS0X, __p256_saved0 + 0
.equ PS0Y, __p256_saved0 + 32
.equ PS0Z, __p256_saved0 + 64
.equ PS1,  __p256_saved1
.equ PS1X, __p256_saved1 + 0
.equ PS1Y, __p256_saved1 + 32
.equ PS1Z, __p256_saved1 + 64
.equ PRT,  __p256_rt
.equ PRTX, __p256_rt + 0
.equ PRTY, __p256_rt + 32
.equ PRTZ, __p256_rt + 64
.equ PQX,  __p256_pq + 0
.equ PQY,  __p256_pq + 32
.equ PQZ,  __p256_pq + 64
.equ PZERO, WC_ZERO                    ; 32 zero bytes (workspace, never written)
; RFC 6979 working state.
; DK_CTX/DK_PAD/DK_INNER/DK_RFC/DK_H1 are only live inside p256_det_k and
; p256_det_k_continue, both of which complete before the ladder runs, so they
; may overlay the ladder scratch (r0/r1/saved0/saved1/rt).
; DK_K and DK_V are different: they must survive the ladder and the modular
; inverse so that the r=0/s=0 retry (RFC 6979 §3.2 step h.3) continues from
; the correct K/V. __p256_pq is used only by the verify engine and by
; tls_p256_publickey, never by tls_p256_sign, so the 32 bytes at pq+0..63 are
; a safe home for them (the ladder clobbers r0, r1, saved0, saved1 and rt).
.equ DK_CTX,   __p256_r0 + 0        ; struct tls_sha256_context (105 B)
.equ DK_PAD,   __p256_r0 + 112      ; 64
.equ DK_INNER, __p256_r0 + 176      ; 32
.equ DK_RFC,   __p256_r0 + 208      ; 97
.equ DK_H1,    __p256_r0 + 372      ; 32
.equ DK_K,     __p256_pq + 0        ; 32   (must survive the ladder)
.equ DK_V,     __p256_pq + 32       ; 32   (must survive the ladder)
; HMAC midstates for the current K: struct tls_sha256_context (105 B) after
; absorbing K^ipad / K^opad.  Dead r0.. tail during det_k; stale after the
; ladder (see hm_ok).
.equ DK_CTX_LEN, 105
.equ DK_IST,   __p256_r0 + 404
.equ DK_OST,   DK_IST + DK_CTX_LEN
.if DK_OST + DK_CTX_LEN > __p256_pq
    .error "RFC 6979 HMAC midstate slots overlap live workspace"
.endif

; --- field-op macros: o = a (op) b.  Expand to BC=o, HL=a, DE=b, call. ---
.macro FMUL o, a, b
    ld      bc, \o
    ld      hl, \a
    ld      de, \b
    call    p256_ws3                 ; workspace offsets -> addresses
    call    p256_mul_p
.endm
.macro FSQ o, a
    ld      bc, \o
    ld      hl, \a
    call    p256_ws3                 ; workspace offsets -> addresses
    call    p256_sq_p
.endm
.macro FADD o, a, b
    ld      bc, \o
    ld      hl, \a
    ld      de, \b
    call    p256_ws3                 ; workspace offsets -> addresses
    call    p256_fe_add
.endm
.macro FSUB o, a, b
    ld      bc, \o
    ld      hl, \a
    ld      de, \b
    call    p256_ws3                 ; workspace offsets -> addresses
    call    p256_fe_sub
.endm
.macro OMUL o, a, b
    ld      bc, \o
    ld      hl, \a
    ld      de, \b
    call    p256_ws3                 ; workspace offsets -> addresses
    call    p256_ord_mul
.endm
.macro OADD o, a, b
    ld      bc, \o
    ld      hl, \a
    ld      de, \b
    call    p256_ws3                 ; workspace offsets -> addresses
    call    p256_ord_add
.endm

; --- parameters of the shared curve layer (share/ecc_curve.inc) ---
.equ FIELD_BYTES, 32                    ; field / scalar width in bytes
.equ SCALAR_BITS, 256
.equ COMB_T,      8                     ; fixed-base comb tables
.equ COMB_W,      4                     ; fixed-base comb teeth per table
.equ COMB_D,      8                     ; fixed-base comb columns
.equ WS_DIGITS,   64                    ; ECDH signed fixed-window digits
.include "ecc_curve.inc"

; ===========================================================================
; Read-only constants (all 32-byte little-endian unless *_BE).
; ===========================================================================
    .section .rodata.__p256_const,"a",@progbits
__p256_P:
    .db     0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    .db     0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00
    .db     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .db     0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF

__p256_P_R2:
    .db     0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .db     0xFF, 0xFF, 0xFF, 0xFF, 0xFB, 0xFF, 0xFF, 0xFF
    .db     0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    .db     0xFD, 0xFF, 0xFF, 0xFF, 0x04, 0x00, 0x00, 0x00

__p256_P_B_R:
    .db     0xDF, 0xBD, 0xC4, 0x29, 0x62, 0xDF, 0x9C, 0xD8
    .db     0x90, 0x30, 0x84, 0x78, 0xCD, 0x05, 0xF0, 0xAC
    .db     0xD6, 0x2E, 0x21, 0xF7, 0xAB, 0x20, 0xA2, 0xE5
    .db     0x34, 0x48, 0x87, 0x04, 0x1D, 0x06, 0x30, 0xDC

__p256_N:
    .db     0x51, 0x25, 0x63, 0xFC, 0xC2, 0xCA, 0xB9, 0xF3
    .db     0x84, 0x9E, 0x17, 0xA7, 0xAD, 0xFA, 0xE6, 0xBC
    .db     0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    .db     0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF

__p256_N_R2:
    .db     0xA2, 0xEE, 0x79, 0xBE, 0x95, 0x4C, 0x24, 0x83
    .db     0xA6, 0x6F, 0xBD, 0x49, 0x9C, 0x79, 0x99, 0x46
    .db     0x59, 0xEC, 0x6B, 0x2B, 0x39, 0xB2, 0x45, 0x28
    .db     0x20, 0x56, 0xD9, 0xF3, 0x94, 0x2D, 0xE1, 0x66

; Generator in Montgomery-Jacobian form: (Gx*R, Gy*R, R).  __p256_P_R (= R mod
; p, also "1" in the Montgomery domain) is the z coordinate, shared.
__p256_G:
    .db     0x3C, 0x14, 0xA9, 0x18, 0xD4, 0x30, 0xE7, 0x79
    .db     0x01, 0xB6, 0xED, 0x5F, 0xFC, 0x95, 0xBA, 0x75
    .db     0x10, 0x25, 0x62, 0x77, 0x2B, 0x73, 0xFB, 0x79
    .db     0xC6, 0x55, 0x37, 0xA5, 0x76, 0x5F, 0x90, 0x18

__p256_G_Y:
    .db     0x0A, 0x56, 0x95, 0xCE, 0x57, 0x53, 0xF2, 0xDD
    .db     0x5C, 0xE4, 0x19, 0xBA, 0xE4, 0xB8, 0x4A, 0x8B
    .db     0x25, 0xF3, 0x21, 0xDD, 0x88, 0x86, 0xE8, 0xD2
    .db     0x85, 0x5D, 0x88, 0x25, 0x18, 0xFF, 0x71, 0x85

__p256_P_R:
    .db     0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .db     0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF
    .db     0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    .db     0xFE, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00

; Point at infinity in the reference's encoding: (0, R, 0).
__p256_INF:
    .space  32, 0
    .db     0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .db     0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF
    .db     0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    .db     0xFE, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00
    .space  32, 0
; Plain integer 1 (Montgomery-domain exit multiplier).
__p256_ONE:
    .db     0x01
    .space  31, 0
; Odd multiples (2i+1)G, i = 0..15, affine, Montgomery form (x*R, y*R mod p),
; 32-byte LE each: entry i = x || y at __p256_GTAB + 64*i.  Generated by an
; affine Python reference; entry 0 equals __p256_G/__p256_G_Y.  Used only by
; the variable-time verify engine (u1*G width-6 NAF, |d| <= 31).
__p256_GTAB:
    ; 1G
    .db     0x3C, 0x14, 0xA9, 0x18, 0xD4, 0x30, 0xE7, 0x79
    .db     0x01, 0xB6, 0xED, 0x5F, 0xFC, 0x95, 0xBA, 0x75
    .db     0x10, 0x25, 0x62, 0x77, 0x2B, 0x73, 0xFB, 0x79
    .db     0xC6, 0x55, 0x37, 0xA5, 0x76, 0x5F, 0x90, 0x18
    .db     0x0A, 0x56, 0x95, 0xCE, 0x57, 0x53, 0xF2, 0xDD
    .db     0x5C, 0xE4, 0x19, 0xBA, 0xE4, 0xB8, 0x4A, 0x8B
    .db     0x25, 0xF3, 0x21, 0xDD, 0x88, 0x86, 0xE8, 0xD2
    .db     0x85, 0x5D, 0x88, 0x25, 0x18, 0xFF, 0x71, 0x85
    ; 3G
    .db     0x27, 0xC1, 0xEB, 0x4E, 0x90, 0x3F, 0xAC, 0xFF
    .db     0xFB, 0x81, 0x7D, 0x08, 0x4A, 0xF8, 0x27, 0xB0
    .db     0x98, 0xBC, 0xCB, 0x87, 0xDD, 0x77, 0xAD, 0x66
    .db     0x7E, 0x74, 0xFF, 0xB6, 0x3F, 0x6A, 0x93, 0x26
    .db     0xEB, 0xA7, 0x83, 0xC9, 0x1F, 0x5C, 0x4C, 0xB0
    .db     0x1A, 0xFE, 0x61, 0x08, 0xAD, 0x47, 0x3E, 0x58
    .db     0x8E, 0xE9, 0x2E, 0x1A, 0x31, 0x08, 0x82, 0x78
    .db     0x07, 0xCC, 0x87, 0xE5, 0x29, 0x6A, 0xF0, 0xD5
    ; 5G
    .db     0xF5, 0x61, 0x5C, 0xC4, 0xAE, 0x8A, 0x1B, 0xBE
    .db     0x7D, 0x53, 0xB9, 0x94, 0x9A, 0x64, 0xEC, 0x90
    .db     0x0C, 0xC2, 0x76, 0xD0, 0xAA, 0xB5, 0x1C, 0x94
    .db     0xC8, 0x23, 0x05, 0x89, 0x05, 0x96, 0x07, 0xC9
    .db     0x10, 0x4F, 0xBA, 0xE7, 0x4A, 0x9B, 0x30, 0xEB
    .db     0x2B, 0x88, 0xEB, 0xE5, 0xEF, 0x68, 0xC5, 0x73
    .db     0x68, 0x1F, 0x7A, 0x7E, 0x87, 0xA9, 0x40, 0x35
    .db     0x16, 0xE9, 0xD1, 0x2D, 0xBB, 0x76, 0xA0, 0x73
    ; 7G
    .db     0x4F, 0x3B, 0x17, 0xA0, 0x4E, 0x35, 0x46, 0x07
    .db     0xF7, 0x00, 0x3C, 0xD2, 0x13, 0x02, 0xD2, 0x2B
    .db     0x08, 0xBB, 0x23, 0x0C, 0xB5, 0xAA, 0x3E, 0xF4
    .db     0x03, 0x3E, 0x12, 0xC3, 0x19, 0x51, 0xBA, 0x13
    .db     0x4D, 0x9D, 0x5B, 0x3F, 0x30, 0xD0, 0x47, 0x28
    .db     0xDD, 0x7B, 0xA6, 0x5D, 0xF2, 0xF2, 0x42, 0x67
    .db     0x95, 0x41, 0xC9, 0x77, 0xDC, 0x3B, 0x93, 0xEF
    .db     0x67, 0x08, 0x24, 0x6E, 0x15, 0xD9, 0xED, 0xEA
    ; 9G
    .db     0xE8, 0x20, 0x4E, 0x26, 0x8F, 0x6E, 0xC9, 0x75
    .db     0x41, 0xA8, 0xA7, 0x59, 0xED, 0xBF, 0xE6, 0xAB
    .db     0x00, 0xEB, 0xC8, 0x44, 0x04, 0x9C, 0xC0, 0x2C
    .db     0x6B, 0xE1, 0xC4, 0xF0, 0x80, 0x30, 0x5B, 0xE0
    .db     0x14, 0x33, 0x5F, 0xA4, 0x7A, 0x77, 0xB7, 0x1E
    .db     0xE3, 0x45, 0x5D, 0xCE, 0xED, 0x7B, 0xAF, 0x56
    .db     0x1A, 0x2F, 0xB1, 0x88, 0x9A, 0x01, 0x6E, 0x2B
    .db     0x9B, 0x5F, 0x83, 0xFD, 0xCD, 0x59, 0x66, 0x08
    ; 11G
    .db     0x04, 0xE4, 0x45, 0x62, 0x0A, 0x26, 0x7D, 0xEA
    .db     0xE0, 0xDF, 0x7F, 0x6E, 0x95, 0x07, 0xE4, 0x9D
    .db     0xB5, 0x1A, 0xAC, 0x8D, 0x15, 0xA4, 0xF3, 0x1F
    .db     0x73, 0x90, 0x9C, 0x64, 0xF1, 0x90, 0x70, 0x3E
    .db     0x88, 0x4E, 0x94, 0x2B, 0x61, 0x85, 0x76, 0x1A
    .db     0xC8, 0x61, 0x7F, 0xE5, 0x9E, 0x93, 0x0F, 0x25
    .db     0x3D, 0x64, 0xAD, 0x1E, 0x89, 0xAA, 0x0D, 0x0C
    .db     0x8E, 0xB8, 0x25, 0xE1, 0x23, 0x00, 0x93, 0x68
    ; 13G
    .db     0x09, 0xD7, 0x2E, 0x4B, 0x63, 0x25, 0xC4, 0xCC
    .db     0x0D, 0xD3, 0x6F, 0x85, 0x69, 0x67, 0x35, 0x0E
    .db     0x11, 0x98, 0x9E, 0x55, 0x3F, 0xD4, 0xBC, 0xBC
    .db     0x59, 0xB7, 0x95, 0x53, 0xAC, 0x77, 0x84, 0x73
    .db     0x7F, 0xE1, 0x0E, 0xC0, 0x90, 0x2B, 0x75, 0x35
    .db     0xE3, 0xD2, 0x2E, 0x74, 0x90, 0x83, 0x74, 0x68
    .db     0xC1, 0x5B, 0x1F, 0xBD, 0x22, 0x64, 0xD0, 0x7C
    .db     0x97, 0xB7, 0xE7, 0xC9, 0x69, 0x87, 0xC0, 0xFB
    ; 15G
    .db     0x5B, 0x05, 0x60, 0xBC, 0xB7, 0xD8, 0xBC, 0x72
    .db     0x4B, 0x7E, 0xE2, 0x56, 0xEE, 0x23, 0xCC, 0x03
    .db     0x70, 0x93, 0x81, 0xE4, 0x24, 0x74, 0x33, 0xEE
    .db     0x09, 0xDA, 0xD3, 0x0A, 0x43, 0x0E, 0xAA, 0xE2
    .db     0x5D, 0xC4, 0x83, 0x63, 0x4F, 0x52, 0xB8, 0x40
    .db     0x25, 0x1B, 0xA4, 0x42, 0x54, 0x35, 0x66, 0xD7
    .db     0x97, 0x47, 0x8A, 0x77, 0xDE, 0xA6, 0xEF, 0x64
    .db     0xF4, 0xAD, 0x79, 0x70, 0x0A, 0x17, 0x42, 0x20
    ; 17G
    .db     0x9D, 0x5C, 0x3C, 0xD5, 0xCB, 0x1D, 0x09, 0x97
    .db     0x7B, 0x17, 0x0A, 0xAC, 0xB6, 0x24, 0x76, 0xF1
    .db     0xFF, 0x2D, 0xFE, 0x2C, 0x75, 0x39, 0xF1, 0xB0
    .db     0x4E, 0x57, 0x7A, 0x6C, 0x0A, 0x5C, 0xA3, 0xC1
    .db     0x87, 0x99, 0xE7, 0x93, 0x46, 0x31, 0x7D, 0x22
    .db     0x0E, 0xB8, 0x9C, 0xE8, 0x30, 0xBF, 0x75, 0x05
    .db     0xBB, 0x83, 0x18, 0x0D, 0x7F, 0x24, 0x4E, 0x2F
    .db     0xD0, 0xC3, 0x74, 0x32, 0x26, 0x12, 0xD5, 0xEB
    ; 19G
    .db     0xE8, 0x9A, 0x65, 0xA5, 0xBA, 0x12, 0xA9, 0xFE
    .db     0x6E, 0xA1, 0xE1, 0x25, 0xBA, 0x3A, 0x36, 0x68
    .db     0xAC, 0x41, 0x2C, 0x75, 0x77, 0x22, 0x84, 0xB8
    .db     0xFC, 0xC3, 0x97, 0x28, 0x28, 0x5C, 0x54, 0xFE
    .db     0x6B, 0x69, 0x4C, 0xDC, 0xE7, 0xE9, 0x36, 0x2D
    .db     0xC5, 0x77, 0xA9, 0xFB, 0x4A, 0x24, 0x06, 0x58
    .db     0xC1, 0x08, 0x95, 0xE3, 0x9B, 0x5E, 0x66, 0x85
    .db     0x7B, 0x59, 0x12, 0x6D, 0x25, 0xEE, 0x20, 0xF7
    ; 21G
    .db     0x08, 0xB2, 0x35, 0xC1, 0xEC, 0x4C, 0x2E, 0x56
    .db     0x7D, 0xF4, 0x83, 0x47, 0x65, 0xB2, 0xE1, 0x74
    .db     0x30, 0x3B, 0x3F, 0x5A, 0x6C, 0x50, 0x2A, 0x6D
    .db     0xFC, 0x62, 0x67, 0xC1, 0xF4, 0xD9, 0xEA, 0xEC
    .db     0xB9, 0xE5, 0x86, 0xE2, 0xB2, 0xD4, 0x9D, 0xF2
    .db     0x61, 0x3C, 0xBB, 0x83, 0xC0, 0xAD, 0x0F, 0x1B
    .db     0xA4, 0x29, 0xAC, 0x7F, 0x3E, 0x02, 0x75, 0x7A
    .db     0xA3, 0x7F, 0x47, 0xC9, 0xF1, 0xD5, 0x86, 0xC0
    ; 23G
    .db     0x68, 0x50, 0xE4, 0x2D, 0x53, 0x76, 0xF8, 0xF4
    .db     0x6E, 0x1F, 0x2E, 0x9E, 0xE8, 0xA7, 0xC7, 0x37
    .db     0x69, 0x40, 0x58, 0xA3, 0xA2, 0x5F, 0x82, 0xD0
    .db     0x42, 0xBF, 0x27, 0x17, 0x7C, 0xEA, 0x2C, 0xAF
    .db     0xA9, 0x85, 0x47, 0x9E, 0xFB, 0xA4, 0x60, 0x03
    .db     0x4A, 0x9F, 0x29, 0x27, 0x9C, 0xA4, 0xFD, 0xE5
    .db     0x71, 0x2F, 0xAC, 0x71, 0x13, 0x8E, 0x06, 0x48
    .db     0x6F, 0x66, 0x77, 0x90, 0x7B, 0x68, 0xD0, 0x83
    ; 25G
    .db     0x9F, 0x87, 0x37, 0xD8, 0xAC, 0x19, 0xA3, 0xA4
    .db     0xB0, 0x67, 0x6B, 0xED, 0x9E, 0xB4, 0xC1, 0x6F
    .db     0xAF, 0xF3, 0xF1, 0x32, 0x33, 0x99, 0x95, 0xE3
    .db     0x2E, 0x2A, 0x43, 0x65, 0xEB, 0x42, 0x67, 0x96
    .db     0x28, 0x62, 0x96, 0xB4, 0xFE, 0xC9, 0x8D, 0x4B
    .db     0x50, 0x39, 0xF4, 0x43, 0x12, 0x63, 0xCC, 0x96
    .db     0xEE, 0x31, 0xB7, 0xC9, 0x59, 0x88, 0x06, 0x12
    .db     0x68, 0x99, 0xF7, 0x56, 0xC3, 0x8D, 0x94, 0x7B
    ; 27G
    .db     0xB4, 0xFE, 0xE2, 0x97, 0xF4, 0x2A, 0x2C, 0x04
    .db     0x13, 0x73, 0xBF, 0xAE, 0xD7, 0x42, 0x6A, 0xD3
    .db     0xD7, 0xFD, 0x4F, 0x08, 0xEB, 0xC9, 0xD2, 0x49
    .db     0x6A, 0xC7, 0xF7, 0x2E, 0x4B, 0xA5, 0x8A, 0x9F
    .db     0x70, 0x5E, 0x89, 0x09, 0xBA, 0xB7, 0x00, 0x92
    .db     0x58, 0xFB, 0xB7, 0xDD, 0x6F, 0xC6, 0xD0, 0x3B
    .db     0xBB, 0x4C, 0xEB, 0x78, 0x08, 0xD1, 0x97, 0x2D
    .db     0x31, 0xDE, 0x4B, 0xD8, 0x68, 0x10, 0x43, 0x2D
    ; 29G
    .db     0x32, 0xE1, 0x66, 0xCB, 0x6A, 0xB4, 0x5D, 0x5E
    .db     0x80, 0x58, 0x92, 0x0D, 0x3A, 0x96, 0xBE, 0xF1
    .db     0xE2, 0xB9, 0x17, 0x03, 0x27, 0x70, 0x4A, 0x94
    .db     0x48, 0x3D, 0x60, 0x48, 0x59, 0xF9, 0x66, 0xE2
    .db     0x99, 0x88, 0x20, 0x5C, 0x73, 0x66, 0xDB, 0x98
    .db     0xA3, 0x18, 0xFB, 0xA2, 0x47, 0x24, 0x47, 0x90
    .db     0x9F, 0x61, 0x7C, 0x77, 0x39, 0x69, 0x96, 0x8A
    .db     0x1B, 0xE2, 0x3B, 0x2A, 0x2A, 0x14, 0x98, 0x37
    ; 31G
    .db     0x89, 0xFF, 0x55, 0x67, 0x69, 0x3C, 0xF7, 0xE2
    .db     0xE6, 0x17, 0x30, 0x47, 0xE7, 0xF7, 0x3C, 0xDD
    .db     0x0D, 0x60, 0xF7, 0x3C, 0x9D, 0x68, 0xF5, 0x8E
    .db     0xB4, 0x87, 0xFC, 0xB1, 0xF8, 0xC4, 0x8D, 0x94
    .db     0x99, 0x32, 0xA5, 0x4E, 0x81, 0xFE, 0xE9, 0xD9
    .db     0x28, 0x60, 0xEB, 0x98, 0xA2, 0x1C, 0x92, 0x2D
    .db     0xFC, 0x03, 0x98, 0x0C, 0xFD, 0xED, 0xEC, 0xFA
    .db     0x45, 0x47, 0x7B, 0x4D, 0x91, 0xE8, 0x8A, 0xF3
__p256_GTAB_end:

; P256 fixed-base signed multi-comb tables (ecc_curve.inc, ECC_COMB),
; T = 8 tables of 8 entries, w = 4, d = 8: entry idx of table t at
; __p256_COMB + 64*(8t + idx) =
;   (2^(4td) + sum_(j=1..3) (idx bit j-1 ? +1 : -1) 2^((4t+j)d)) G,
; affine, Montgomery form (x R, y R mod p), 32-byte LE x || y (4,096 B).
; Generated offline with Python big-integer affine arithmetic; every entry
; checked on the curve and against an independent implementation (OpenSSL).
__p256_COMB:
    ; t = 0, idx = 0: (1 - 2^8 - 2^16 - 2^24) G
    .db     0x68, 0xA4, 0x92, 0xB3, 0x9E, 0x98, 0x73, 0x2C
    .db     0x02, 0xA6, 0x5D, 0xEC, 0x4A, 0x31, 0xFC, 0x2A
    .db     0xDC, 0xA7, 0xF8, 0xE3, 0x68, 0x52, 0x2E, 0xAA
    .db     0x12, 0x93, 0x37, 0x18, 0xA8, 0x8A, 0x04, 0x47
    .db     0x2B, 0x10, 0xE3, 0x40, 0xF2, 0x2F, 0xCA, 0xC0
    .db     0xC3, 0x4A, 0x65, 0x26, 0xDD, 0xC7, 0xBB, 0xD2
    .db     0x60, 0x89, 0x84, 0xFD, 0xE0, 0x2F, 0xAB, 0xA6
    .db     0x56, 0xF3, 0xD8, 0x01, 0xCA, 0x1C, 0x90, 0xD1
    ; t = 0, idx = 1: (1 + 2^8 - 2^16 - 2^24) G
    .db     0x9E, 0xCF, 0x54, 0x9F, 0x34, 0x23, 0x87, 0x24
    .db     0x04, 0x32, 0x75, 0x77, 0x30, 0xD9, 0xF0, 0x03
    .db     0xAC, 0xD1, 0x2A, 0xD9, 0x8A, 0x29, 0x23, 0xA2
    .db     0x58, 0xE4, 0x95, 0xBF, 0x21, 0x5B, 0x53, 0x0B
    .db     0x74, 0xA0, 0x8C, 0x02, 0x86, 0x30, 0x58, 0x17
    .db     0x96, 0xC3, 0x6D, 0xDB, 0x02, 0xDA, 0x45, 0x16
    .db     0xA3, 0x44, 0x6D, 0xF2, 0x31, 0xEF, 0xBE, 0x04
    .db     0x8B, 0x37, 0x78, 0x51, 0xB0, 0x8F, 0x4A, 0x5E
    ; t = 0, idx = 2: (1 - 2^8 + 2^16 - 2^24) G
    .db     0xEC, 0x69, 0x9B, 0x1D, 0x6C, 0xCB, 0x47, 0x41
    .db     0x5F, 0x63, 0x6A, 0xDE, 0xA7, 0xA3, 0x04, 0x1D
    .db     0x08, 0x96, 0xD0, 0x54, 0x31, 0x71, 0xC9, 0x3A
    .db     0x17, 0xCC, 0xF5, 0xFC, 0xAE, 0xCF, 0x29, 0xD1
    .db     0x95, 0x66, 0x67, 0xD7, 0x04, 0xCD, 0x91, 0x04
    .db     0x2A, 0xD7, 0x95, 0x56, 0xCC, 0x06, 0x01, 0xCE
    .db     0xAD, 0x3E, 0xD9, 0xCD, 0x6C, 0x08, 0x46, 0x35
    .db     0x2D, 0x97, 0x99, 0xD2, 0x9F, 0x5F, 0x70, 0xFD
    ; t = 0, idx = 3: (1 + 2^8 + 2^16 - 2^24) G
    .db     0x1B, 0x82, 0x6C, 0x01, 0x1A, 0x1F, 0xAE, 0xF1
    .db     0xCA, 0x70, 0x69, 0x13, 0x8D, 0x6B, 0x7B, 0x74
    .db     0x40, 0x22, 0x1E, 0xDA, 0xC7, 0x80, 0xA4, 0x2E
    .db     0x08, 0x1C, 0xDE, 0x76, 0x3A, 0x40, 0x54, 0x80
    .db     0x27, 0xE2, 0x18, 0xE9, 0xB9, 0x22, 0xA5, 0xD6
    .db     0xFE, 0x71, 0xDC, 0xF7, 0xF5, 0x08, 0xC1, 0x23
    .db     0x04, 0x2F, 0x51, 0xA6, 0x53, 0xBF, 0xFD, 0x28
    .db     0x6C, 0xDE, 0xF1, 0xCA, 0x57, 0xAF, 0x1A, 0x21
    ; t = 0, idx = 4: (1 - 2^8 - 2^16 + 2^24) G
    .db     0xCF, 0xBA, 0xB7, 0x80, 0x71, 0xB7, 0x1C, 0x75
    .db     0xE3, 0xE6, 0x89, 0xCA, 0x0A, 0xCA, 0xAF, 0x38
    .db     0x8D, 0x8F, 0x2E, 0x3C, 0xF0, 0xB1, 0x31, 0x49
    .db     0xC5, 0x24, 0xE1, 0xB9, 0x11, 0xFB, 0xAF, 0x7F
    .db     0x47, 0x38, 0xD1, 0x33, 0xD1, 0xB2, 0x6C, 0x88
    .db     0x15, 0x43, 0xC7, 0x5D, 0x97, 0xEE, 0x1C, 0x72
    .db     0x97, 0x00, 0x00, 0x91, 0x4B, 0x3D, 0x22, 0x0D
    .db     0x36, 0x2B, 0x0B, 0x5C, 0x5E, 0x96, 0xCC, 0x87
    ; t = 0, idx = 5: (1 + 2^8 - 2^16 + 2^24) G
    .db     0x07, 0xE8, 0x8E, 0x95, 0x38, 0x15, 0xC6, 0xB2
    .db     0xBF, 0x49, 0x5E, 0x09, 0x6C, 0xB3, 0x25, 0x6C
    .db     0xB3, 0x53, 0x99, 0xC8, 0x0F, 0x29, 0x29, 0x49
    .db     0x13, 0xE9, 0xD5, 0x07, 0x72, 0xFD, 0xDF, 0x24
    .db     0xF9, 0x1A, 0x34, 0x6D, 0xD1, 0xB0, 0x5D, 0x64
    .db     0x5D, 0x20, 0x11, 0x5A, 0x79, 0x93, 0x7D, 0xD5
    .db     0x3F, 0x8B, 0x50, 0x89, 0x50, 0x58, 0xFF, 0xFE
    .db     0x91, 0x34, 0x43, 0x97, 0x27, 0xA7, 0x64, 0x22
    ; t = 0, idx = 6: (1 - 2^8 + 2^16 + 2^24) G
    .db     0xB1, 0xFF, 0x41, 0xE4, 0x3E, 0xA6, 0xDC, 0x46
    .db     0x85, 0x48, 0xD0, 0xAE, 0xE9, 0x37, 0xE5, 0xA4
    .db     0x15, 0x52, 0xA3, 0x4E, 0xB0, 0x39, 0x88, 0x23
    .db     0x2C, 0x82, 0x54, 0xDE, 0x40, 0x52, 0x60, 0x5D
    .db     0xE3, 0x2F, 0x5B, 0x9C, 0xEF, 0x71, 0xFE, 0x0B
    .db     0x46, 0x54, 0x0A, 0x0A, 0xBA, 0xD1, 0x50, 0x18
    .db     0xD1, 0xAC, 0x67, 0x2E, 0x2D, 0x69, 0x04, 0xB8
    .db     0xCA, 0xAA, 0xFF, 0xCC, 0x6A, 0x9E, 0x06, 0x7C
    ; t = 0, idx = 7: (1 + 2^8 + 2^16 + 2^24) G
    .db     0x97, 0xC3, 0xD9, 0x07, 0xEB, 0x04, 0x77, 0xFA
    .db     0x73, 0xB2, 0xE9, 0x00, 0xF3, 0x6E, 0x9F, 0xA8
    .db     0xAF, 0x50, 0xA4, 0x10, 0xAB, 0x5A, 0xED, 0x43
    .db     0x07, 0xCB, 0xB2, 0x24, 0x53, 0x73, 0x5A, 0x1C
    .db     0x8B, 0x4F, 0x97, 0x02, 0xC6, 0x8F, 0xC4, 0x96
    .db     0xEE, 0x2F, 0x05, 0x11, 0x2F, 0x91, 0xD4, 0x77
    .db     0xA2, 0xAE, 0xCA, 0x45, 0x4C, 0xA3, 0x6A, 0x4C
    .db     0x70, 0xCC, 0xB3, 0xE3, 0xAD, 0xDC, 0xF8, 0xE0
    ; t = 1, idx = 0: (2^32 - 2^40 - 2^48 - 2^56) G
    .db     0x57, 0xED, 0x48, 0xC5, 0x2A, 0x7B, 0x52, 0x07
    .db     0xD8, 0x81, 0xC9, 0xE7, 0x2D, 0x1D, 0x56, 0x8A
    .db     0x18, 0xDD, 0xEE, 0x64, 0x2B, 0x57, 0x78, 0xC9
    .db     0x53, 0x8D, 0x8E, 0x0A, 0x74, 0x30, 0xBF, 0x9B
    .db     0xE5, 0x1C, 0x86, 0x7C, 0xB4, 0x2F, 0xC7, 0x02
    .db     0x3A, 0xE9, 0x3B, 0x14, 0x16, 0x17, 0xBF, 0x9A
    .db     0x0B, 0x9E, 0x1E, 0x5D, 0xFF, 0xA3, 0x81, 0x8A
    .db     0x0A, 0xD0, 0x9F, 0x60, 0xB1, 0x14, 0x5A, 0xB5
    ; t = 1, idx = 1: (2^32 + 2^40 - 2^48 - 2^56) G
    .db     0x7B, 0x06, 0x48, 0x7A, 0x11, 0x3E, 0x40, 0x9D
    .db     0x5D, 0x9C, 0x49, 0xD0, 0x79, 0xA2, 0x3C, 0x97
    .db     0x61, 0xC6, 0x5E, 0x5D, 0x46, 0x0C, 0xC6, 0xA3
    .db     0xE3, 0x8A, 0x24, 0x1F, 0x23, 0x85, 0xC1, 0xA1
    .db     0x5B, 0x68, 0xC5, 0xF0, 0xAB, 0x7F, 0x1A, 0x77
    .db     0x9F, 0xD0, 0x73, 0xD6, 0x02, 0x12, 0x63, 0xD2
    .db     0x18, 0xC6, 0xD8, 0xD6, 0x69, 0x02, 0x00, 0x56
    .db     0x4E, 0xC3, 0xF7, 0x32, 0x00, 0x6E, 0xC4, 0xA7
    ; t = 1, idx = 2: (2^32 - 2^40 + 2^48 - 2^56) G
    .db     0xEB, 0x15, 0x38, 0x6E, 0x84, 0x5B, 0xDF, 0x14
    .db     0xC5, 0x15, 0x6A, 0x46, 0x7B, 0xBB, 0x91, 0xDD
    .db     0x42, 0x85, 0x62, 0xA8, 0xC2, 0xB2, 0xF9, 0x93
    .db     0x79, 0x28, 0x59, 0x69, 0x26, 0x42, 0x40, 0x81
    .db     0x80, 0x3C, 0xA8, 0xFF, 0x91, 0xFC, 0x58, 0x42
    .db     0x9F, 0xEB, 0xDF, 0x86, 0xA7, 0x64, 0x47, 0xBF
    .db     0x9D, 0xAD, 0x4C, 0xD5, 0x73, 0x69, 0x7C, 0x21
    .db     0x6B, 0xFB, 0x0A, 0xE5, 0x3D, 0x8D, 0xB5, 0xD7
    ; t = 1, idx = 3: (2^32 + 2^40 + 2^48 - 2^56) G
    .db     0xEA, 0x85, 0xE5, 0x29, 0xE1, 0x18, 0xD9, 0xFA
    .db     0x85, 0x47, 0xEC, 0x9B, 0x16, 0x77, 0xEF, 0x55
    .db     0x1B, 0x17, 0x27, 0x4A, 0x16, 0xB5, 0x72, 0x17
    .db     0x9A, 0x6B, 0x99, 0xDA, 0x59, 0x23, 0x16, 0xE4
    .db     0xBE, 0x06, 0xD7, 0x28, 0x9E, 0x58, 0x17, 0x4C
    .db     0xA0, 0xC9, 0x67, 0xC1, 0xD4, 0x8C, 0x95, 0xE1
    .db     0x71, 0x8F, 0x71, 0xF8, 0x62, 0x2B, 0x5B, 0x50
    .db     0x5F, 0x25, 0x30, 0x31, 0x7C, 0x82, 0xE6, 0x44
    ; t = 1, idx = 4: (2^32 - 2^40 - 2^48 + 2^56) G
    .db     0xF0, 0xE0, 0x5B, 0x61, 0x99, 0xB2, 0x50, 0xC3
    .db     0xB1, 0x32, 0xF1, 0xAA, 0x77, 0x14, 0x48, 0x83
    .db     0x50, 0xAF, 0x62, 0x5E, 0x26, 0x9A, 0x57, 0x2D
    .db     0x2F, 0xB2, 0x5F, 0x17, 0x14, 0x64, 0xA0, 0x58
    .db     0x8B, 0x27, 0x4E, 0x13, 0x69, 0xB4, 0xA2, 0x93
    .db     0x22, 0xDF, 0x2D, 0xB0, 0x72, 0xEE, 0x97, 0x25
    .db     0x91, 0xF8, 0x07, 0x54, 0xF6, 0x94, 0x08, 0x88
    .db     0x3C, 0x84, 0x83, 0xFF, 0xD6, 0x28, 0xD1, 0xE3
    ; t = 1, idx = 5: (2^32 + 2^40 - 2^48 + 2^56) G
    .db     0xD8, 0xC0, 0x76, 0x63, 0xAA, 0x31, 0x25, 0x56
    .db     0x72, 0x31, 0xB9, 0x44, 0xE3, 0xEF, 0x58, 0x1D
    .db     0x02, 0x98, 0x51, 0x87, 0x9D, 0xA3, 0xBD, 0xC6
    .db     0xD7, 0x52, 0xDC, 0xF0, 0x15, 0xB9, 0xD4, 0x54
    .db     0x4A, 0xFE, 0xAB, 0x50, 0x26, 0x7D, 0x42, 0xBE
    .db     0xA1, 0xCE, 0x34, 0xF0, 0x22, 0xC9, 0xDC, 0x6D
    .db     0x64, 0xBF, 0x0D, 0xDA, 0x9F, 0xD5, 0x30, 0x47
    .db     0x73, 0x62, 0x67, 0xA4, 0x48, 0xFF, 0x4F, 0xFD
    ; t = 1, idx = 6: (2^32 - 2^40 + 2^48 + 2^56) G
    .db     0x23, 0xBA, 0xD5, 0x4C, 0xFD, 0xBA, 0x63, 0x77
    .db     0x4E, 0x59, 0xC0, 0xAB, 0x82, 0x45, 0x42, 0x3A
    .db     0x73, 0x50, 0x86, 0x61, 0xBF, 0x1A, 0x88, 0xDD
    .db     0xAF, 0x9F, 0xA1, 0xC7, 0x4E, 0x5A, 0xE3, 0xE1
    .db     0x68, 0xBD, 0x7F, 0xB5, 0x23, 0x8B, 0x0D, 0xC4
    .db     0x8F, 0xD8, 0x5B, 0x55, 0xA7, 0x78, 0x2E, 0xD2
    .db     0x07, 0xAD, 0xB2, 0x2C, 0x37, 0x45, 0x50, 0x38
    .db     0xDF, 0xB7, 0x64, 0x1D, 0x20, 0xE1, 0x06, 0x38
    ; t = 1, idx = 7: (2^32 + 2^40 + 2^48 + 2^56) G
    .db     0x3D, 0x76, 0x85, 0x41, 0x1E, 0x33, 0x7A, 0x50
    .db     0x4B, 0xD5, 0xA4, 0x66, 0x38, 0x20, 0xAA, 0x40
    .db     0xF7, 0x16, 0x85, 0xBB, 0x1A, 0xC6, 0x51, 0xFB
    .db     0x98, 0x03, 0xA8, 0x02, 0xFC, 0x31, 0x52, 0x6E
    .db     0x23, 0x8A, 0xF8, 0xC1, 0xF3, 0x77, 0xEE, 0x53
    .db     0xAA, 0xBB, 0x94, 0x59, 0x42, 0x23, 0x04, 0x3B
    .db     0x23, 0x45, 0xB8, 0x7D, 0xD8, 0xD3, 0x99, 0x7E
    .db     0x0F, 0xB6, 0x89, 0x37, 0x67, 0xB4, 0xDB, 0x4B
    ; t = 2, idx = 0: (2^64 - 2^72 - 2^80 - 2^88) G
    .db     0xD2, 0xF7, 0x13, 0xB8, 0x2F, 0x02, 0x9E, 0x28
    .db     0x5A, 0xBB, 0xB4, 0xA2, 0xF2, 0x58, 0xDC, 0x76
    .db     0x69, 0x3D, 0xB6, 0x70, 0x68, 0xA5, 0x08, 0xD1
    .db     0xCC, 0xEF, 0xD4, 0xC2, 0x85, 0xAC, 0x60, 0x78
    .db     0xB0, 0x30, 0xA4, 0x3D, 0x7C, 0xC3, 0xFA, 0xD2
    .db     0xD0, 0x2A, 0x4F, 0xBE, 0x0E, 0xA9, 0x94, 0x29
    .db     0x89, 0xD0, 0x9E, 0xE1, 0x33, 0xB5, 0x5D, 0x0B
    .db     0x10, 0x26, 0x2D, 0xAC, 0xBE, 0x37, 0x43, 0xBE
    ; t = 2, idx = 1: (2^64 + 2^72 - 2^80 - 2^88) G
    .db     0x02, 0x5A, 0xD9, 0x22, 0x55, 0xBF, 0x94, 0x79
    .db     0x32, 0x76, 0x89, 0xCD, 0xCF, 0x9A, 0x73, 0xE6
    .db     0x5E, 0xE2, 0x2C, 0x50, 0x59, 0x0A, 0x57, 0x26
    .db     0x0D, 0x9C, 0x28, 0x77, 0xF6, 0x3E, 0x9E, 0xBE
    .db     0x25, 0x0A, 0x70, 0x89, 0xD2, 0x7D, 0x13, 0x17
    .db     0x02, 0x4A, 0x93, 0x8E, 0x01, 0xCF, 0xF6, 0x08
    .db     0x73, 0x04, 0xDF, 0x0B, 0x01, 0x83, 0xA7, 0x2B
    .db     0x06, 0x08, 0x8F, 0x6F, 0x3D, 0xA1, 0xDC, 0x1D
    ; t = 2, idx = 2: (2^64 - 2^72 + 2^80 - 2^88) G
    .db     0x61, 0xDB, 0x16, 0xE2, 0x0A, 0x5F, 0x89, 0xE5
    .db     0x5F, 0x99, 0xEE, 0xF9, 0x49, 0xC7, 0xF4, 0x4C
    .db     0x8E, 0x71, 0x8B, 0x5D, 0x2E, 0x90, 0x0D, 0x71
    .db     0x9F, 0x29, 0x82, 0x27, 0x24, 0x8B, 0x68, 0x7E
    .db     0x8F, 0x18, 0x1B, 0xD2, 0x7D, 0x24, 0x16, 0x82
    .db     0xC1, 0x52, 0xB7, 0xF3, 0x90, 0xFA, 0xC0, 0x07
    .db     0xC7, 0x56, 0x55, 0x5B, 0x59, 0xE3, 0x29, 0x6B
    .db     0x60, 0x06, 0x3B, 0xAC, 0x68, 0x81, 0x46, 0xF8
    ; t = 2, idx = 3: (2^64 + 2^72 + 2^80 - 2^88) G
    .db     0x24, 0xD9, 0xC1, 0x19, 0x0C, 0xE5, 0x53, 0x93
    .db     0x6F, 0xFE, 0x1D, 0xE9, 0xFE, 0x64, 0x79, 0x0B
    .db     0x50, 0x60, 0x1B, 0x34, 0x30, 0xC2, 0x22, 0x42
    .db     0x35, 0x25, 0x1E, 0xEF, 0x38, 0xA2, 0xE7, 0xE2
    .db     0x00, 0x75, 0x22, 0xDA, 0x31, 0x9C, 0xEF, 0x2C
    .db     0x76, 0x71, 0x06, 0xE7, 0x14, 0x60, 0x20, 0x92
    .db     0xDC, 0xDD, 0x38, 0x7B, 0x11, 0x2F, 0x4F, 0x6C
    .db     0x16, 0x80, 0xAD, 0xD1, 0xB6, 0x98, 0x2B, 0x28
    ; t = 2, idx = 4: (2^64 - 2^72 - 2^80 + 2^88) G
    .db     0x85, 0x16, 0x74, 0xC4, 0xE1, 0xCA, 0x17, 0x14
    .db     0xB8, 0xF9, 0x5C, 0xBE, 0xA9, 0x7E, 0x0D, 0x75
    .db     0x79, 0x7B, 0x3D, 0xCD, 0xCB, 0x04, 0xD6, 0x27
    .db     0xA5, 0x59, 0xE6, 0xD6, 0x31, 0x7C, 0xAF, 0x3A
    .db     0xC3, 0x7F, 0x5D, 0xB0, 0x17, 0x5F, 0x51, 0x7E
    .db     0xF0, 0x0D, 0xA7, 0x2B, 0x9F, 0x3D, 0xAA, 0x07
    .db     0xB8, 0xDE, 0x4A, 0xDC, 0xB7, 0xEF, 0xCC, 0xF7
    .db     0x2E, 0x67, 0x92, 0x53, 0x7A, 0xB8, 0x27, 0x03
    ; t = 2, idx = 5: (2^64 + 2^72 - 2^80 + 2^88) G
    .db     0x17, 0xB0, 0xF9, 0x13, 0x3D, 0x3B, 0x1F, 0x27
    .db     0x77, 0x31, 0xBB, 0x9E, 0xBC, 0xB9, 0x7A, 0xF9
    .db     0xDF, 0xD9, 0x46, 0x0A, 0x5A, 0xDA, 0x77, 0x53
    .db     0xE1, 0x77, 0x55, 0xD0, 0xFD, 0x0B, 0x4F, 0xDE
    .db     0x56, 0x35, 0x4D, 0x62, 0x7B, 0x6A, 0xF3, 0x6A
    .db     0x35, 0xAD, 0x47, 0x1D, 0x3C, 0xB4, 0x80, 0xC8
    .db     0x5C, 0x88, 0xAE, 0x52, 0xC2, 0x97, 0xFB, 0x98
    .db     0xFA, 0xA7, 0x5E, 0x68, 0x5F, 0x13, 0xC7, 0x0D
    ; t = 2, idx = 6: (2^64 - 2^72 + 2^80 + 2^88) G
    .db     0x16, 0x8D, 0x49, 0x56, 0x92, 0x48, 0x18, 0x25
    .db     0x53, 0x4A, 0x7F, 0x04, 0xF0, 0x60, 0x2F, 0x02
    .db     0xD6, 0x35, 0x21, 0x95, 0x90, 0xED, 0x25, 0x9C
    .db     0x9C, 0x7F, 0x65, 0xDD, 0x10, 0x53, 0x22, 0xDE
    .db     0x74, 0x34, 0xE6, 0x2B, 0x39, 0x9F, 0x36, 0x61
    .db     0x19, 0x18, 0xC2, 0x70, 0x87, 0xD6, 0x18, 0xE2
    .db     0x22, 0x89, 0x69, 0x76, 0x2A, 0xB3, 0x51, 0xED
    .db     0xD4, 0xE4, 0xBC, 0x31, 0xEF, 0x98, 0xA0, 0x85
    ; t = 2, idx = 7: (2^64 + 2^72 + 2^80 + 2^88) G
    .db     0x40, 0x7B, 0x2D, 0xB5, 0xD2, 0x65, 0x76, 0x5B
    .db     0x39, 0x7B, 0x54, 0x87, 0x1F, 0x27, 0x5D, 0x49
    .db     0x64, 0xC0, 0xE2, 0x44, 0xE7, 0x17, 0x29, 0xE7
    .db     0xAF, 0xB9, 0xF1, 0x41, 0x81, 0xDA, 0xB9, 0xEF
    .db     0xD4, 0xE6, 0x3A, 0x55, 0x37, 0x8E, 0xD7, 0xFB
    .db     0x76, 0xD1, 0xA6, 0x50, 0x33, 0x3D, 0x92, 0x69
    .db     0x50, 0xFF, 0x11, 0x4C, 0x07, 0x9C, 0x3C, 0x1D
    .db     0x01, 0x53, 0x0A, 0x69, 0xA6, 0xFA, 0xBA, 0xA9
    ; t = 3, idx = 0: (2^96 - 2^104 - 2^112 - 2^120) G
    .db     0x46, 0xE5, 0xCB, 0xF8, 0xF2, 0x57, 0xC3, 0xA8
    .db     0x08, 0xCF, 0x0E, 0x1A, 0x7E, 0x39, 0xF0, 0x5C
    .db     0x65, 0x5A, 0xD6, 0xBD, 0x3C, 0xF7, 0xFF, 0x5D
    .db     0xFB, 0x55, 0xCD, 0xC8, 0x83, 0x24, 0xC2, 0xE8
    .db     0x49, 0xE3, 0x09, 0x22, 0x50, 0xC5, 0x09, 0x0C
    .db     0x52, 0x15, 0x13, 0x5E, 0xE5, 0x7E, 0xD0, 0x2C
    .db     0x86, 0x02, 0x45, 0xFF, 0x67, 0x23, 0x53, 0xFC
    .db     0xB7, 0x6C, 0x3B, 0xAF, 0xE0, 0xCB, 0x3B, 0xFE
    ; t = 3, idx = 1: (2^96 + 2^104 - 2^112 - 2^120) G
    .db     0xA1, 0x81, 0x99, 0x01, 0xED, 0x0B, 0xBE, 0x55
    .db     0x1E, 0x2F, 0xE5, 0x9C, 0xAA, 0x73, 0x3F, 0x7B
    .db     0x2D, 0xC4, 0xF7, 0x2E, 0x6B, 0xA1, 0xF0, 0x9A
    .db     0x8C, 0x8A, 0x10, 0xE4, 0xBF, 0x68, 0x7A, 0x5B
    .db     0x7B, 0x23, 0xA1, 0x01, 0xF7, 0xC6, 0xB7, 0xAD
    .db     0x5D, 0x8B, 0x68, 0x4F, 0x22, 0x95, 0x09, 0x18
    .db     0xD9, 0xDD, 0xDF, 0xA8, 0x98, 0xEB, 0x23, 0x0B
    .db     0x4B, 0x7B, 0x68, 0x67, 0xD7, 0x49, 0x28, 0xE0
    ; t = 3, idx = 2: (2^96 - 2^104 + 2^112 - 2^120) G
    .db     0xD8, 0x80, 0x9C, 0x1B, 0x6A, 0x50, 0x4A, 0xA4
    .db     0xCE, 0x18, 0x33, 0xA0, 0xA1, 0x23, 0xA1, 0x44
    .db     0x66, 0x1A, 0x5B, 0xF0, 0x5F, 0xF8, 0x6F, 0xE4
    .db     0x07, 0x80, 0xA0, 0x60, 0x67, 0x6A, 0xBB, 0xDD
    .db     0x72, 0xBD, 0x21, 0x15, 0xA9, 0x9B, 0xBB, 0xFE
    .db     0xD2, 0xB5, 0x95, 0x5B, 0xB8, 0x7F, 0x78, 0x9B
    .db     0xC4, 0x77, 0xFE, 0x89, 0x48, 0xA3, 0x3B, 0xFE
    .db     0x6D, 0xC8, 0xB8, 0xD5, 0x33, 0x91, 0xF7, 0x49
    ; t = 3, idx = 3: (2^96 + 2^104 + 2^112 - 2^120) G
    .db     0x8F, 0x5E, 0x54, 0x91, 0xCE, 0x5B, 0xA8, 0xA9
    .db     0xF5, 0x34, 0x50, 0x78, 0x3B, 0x8B, 0x2F, 0xA0
    .db     0xDD, 0x7B, 0x48, 0x48, 0x4F, 0x52, 0xFE, 0x27
    .db     0x6A, 0xB7, 0x42, 0xD1, 0xF1, 0x82, 0x6E, 0x34
    .db     0xA9, 0xFF, 0xC6, 0x36, 0x19, 0x16, 0x25, 0x12
    .db     0xF6, 0xF5, 0x8A, 0x77, 0xD5, 0x04, 0x06, 0xD3
    .db     0xED, 0x55, 0x2B, 0xB5, 0x46, 0x80, 0x39, 0xD7
    .db     0xCE, 0xAE, 0x84, 0x8C, 0x16, 0x7D, 0x04, 0xDC
    ; t = 3, idx = 4: (2^96 - 2^104 - 2^112 + 2^120) G
    .db     0x88, 0x67, 0xE1, 0xBC, 0x9A, 0x9F, 0x66, 0xEC
    .db     0x5B, 0x04, 0x1E, 0xA3, 0x03, 0x02, 0x8A, 0x4F
    .db     0x7F, 0xD4, 0xB9, 0x0D, 0x52, 0xA8, 0x43, 0x86
    .db     0x8B, 0x2A, 0x81, 0x17, 0x1D, 0x99, 0x31, 0xF8
    .db     0xE6, 0x24, 0x96, 0x6A, 0xBC, 0x9C, 0x44, 0x7B
    .db     0x20, 0x24, 0x72, 0xBF, 0x1E, 0x3E, 0xA1, 0x36
    .db     0xC9, 0xA1, 0xF3, 0xC8, 0x30, 0x79, 0xC2, 0x98
    .db     0x2B, 0x21, 0xCA, 0x4B, 0xC3, 0x4B, 0x56, 0x02
    ; t = 3, idx = 5: (2^96 + 2^104 - 2^112 + 2^120) G
    .db     0x9F, 0x86, 0x4B, 0x02, 0xE9, 0x52, 0x5A, 0x53
    .db     0xAF, 0x50, 0x06, 0x90, 0x8E, 0x7A, 0x36, 0x15
    .db     0x4B, 0x5D, 0xA3, 0x45, 0x42, 0xC1, 0xEB, 0x0B
    .db     0x5E, 0x59, 0xDC, 0x9E, 0xB8, 0x7D, 0xCF, 0xA9
    .db     0xDE, 0xE8, 0xD0, 0xD0, 0xDB, 0x1D, 0x1D, 0xD7
    .db     0x1B, 0xEF, 0xF1, 0x1E, 0x57, 0x9A, 0xD1, 0xD6
    .db     0x60, 0x11, 0x63, 0x96, 0x57, 0xE0, 0x2D, 0x13
    .db     0xA1, 0x44, 0x00, 0x3C, 0x95, 0x4C, 0x1E, 0x7D
    ; t = 3, idx = 6: (2^96 - 2^104 + 2^112 + 2^120) G
    .db     0xB2, 0x8D, 0x23, 0xA4, 0x52, 0x0B, 0x30, 0x3C
    .db     0x5D, 0xA9, 0xC6, 0x5E, 0xE9, 0x46, 0xE9, 0xF9
    .db     0xEB, 0xB0, 0xDB, 0x1F, 0x43, 0x40, 0x50, 0xD9
    .db     0xA0, 0xCA, 0xB7, 0x16, 0x51, 0x30, 0xDC, 0x03
    .db     0x63, 0x60, 0xB6, 0xD7, 0x12, 0x86, 0x45, 0xEA
    .db     0x72, 0x4A, 0x72, 0xF2, 0x88, 0xED, 0xD4, 0xEB
    .db     0x11, 0xF4, 0xA9, 0x9F, 0x86, 0xFD, 0x9D, 0x91
    .db     0xD7, 0x4C, 0xCB, 0x8C, 0xC9, 0x05, 0x3E, 0x04
    ; t = 3, idx = 7: (2^96 + 2^104 + 2^112 + 2^120) G
    .db     0x40, 0x7F, 0xF6, 0x0E, 0xAB, 0x17, 0x3D, 0xFD
    .db     0xB6, 0xB2, 0x0A, 0x1E, 0x77, 0x87, 0x8E, 0xF0
    .db     0x42, 0xA8, 0xB5, 0x69, 0x4A, 0xD4, 0x28, 0x9F
    .db     0x14, 0x3E, 0x33, 0xB6, 0x8F, 0x04, 0xF4, 0xC6
    .db     0x7B, 0x3F, 0xE4, 0xA7, 0xFA, 0xA7, 0x1A, 0xDE
    .db     0xE6, 0xEB, 0xA2, 0x0A, 0x50, 0x37, 0x1C, 0x20
    .db     0x92, 0x90, 0x6F, 0xC3, 0x38, 0xD8, 0x50, 0x85
    .db     0x4E, 0x1F, 0x4D, 0x17, 0xE7, 0x89, 0xDE, 0x61
    ; t = 4, idx = 0: (2^128 - 2^136 - 2^144 - 2^152) G
    .db     0x19, 0x8E, 0xEA, 0xE6, 0xE6, 0x76, 0xD2, 0x4B
    .db     0x41, 0x3A, 0x38, 0x9C, 0xBB, 0x6E, 0xA0, 0xE6
    .db     0x06, 0x7D, 0x30, 0x87, 0x2E, 0xB7, 0x41, 0xC7
    .db     0xB5, 0x15, 0x50, 0xAE, 0x38, 0x6F, 0x79, 0xBC
    .db     0xCB, 0xF2, 0x7C, 0x73, 0x41, 0x98, 0x4B, 0xAE
    .db     0xB7, 0xE1, 0x0A, 0x3F, 0x8D, 0x7D, 0xE6, 0x5C
    .db     0x84, 0x08, 0x6A, 0xB9, 0x93, 0x27, 0xAD, 0x9C
    .db     0xC4, 0x00, 0xFB, 0x4C, 0xCA, 0xAD, 0xD1, 0xA4
    ; t = 4, idx = 1: (2^128 + 2^136 - 2^144 - 2^152) G
    .db     0x20, 0x8F, 0xBA, 0xDF, 0xCE, 0xD0, 0x3D, 0x55
    .db     0x6A, 0xA0, 0x21, 0x93, 0xF9, 0x4D, 0x85, 0x91
    .db     0xAA, 0xF4, 0xA3, 0xB4, 0x5E, 0x1B, 0x68, 0x10
    .db     0x9C, 0x8A, 0x1E, 0x4A, 0x4C, 0xC3, 0x2A, 0x82
    .db     0x76, 0x8A, 0x2F, 0xB5, 0xDC, 0x25, 0xFB, 0x4F
    .db     0xFD, 0xBE, 0xF9, 0x41, 0xC8, 0x41, 0xA0, 0x7D
    .db     0x4D, 0xFC, 0x80, 0x0B, 0x0C, 0x65, 0x32, 0x80
    .db     0x67, 0x2D, 0xA7, 0x73, 0x2A, 0xB5, 0x82, 0x4F
    ; t = 4, idx = 2: (2^128 - 2^136 + 2^144 - 2^152) G
    .db     0x46, 0x53, 0xD2, 0xCA, 0x66, 0xF4, 0x38, 0xD0
    .db     0xFD, 0xC9, 0x78, 0x31, 0x6C, 0xF4, 0x01, 0xBF
    .db     0x1D, 0x4B, 0x04, 0x6F, 0xD6, 0x8B, 0x2B, 0x6D
    .db     0xE0, 0x3F, 0xE1, 0xBD, 0xBD, 0x31, 0xF6, 0x5E
    .db     0x46, 0x2B, 0xE8, 0xC3, 0xD6, 0x44, 0x77, 0x6C
    .db     0x38, 0xDC, 0x46, 0x6E, 0x40, 0x66, 0x86, 0x26
    .db     0x83, 0xF9, 0x79, 0x03, 0x57, 0x6B, 0xF3, 0xCA
    .db     0x5B, 0xAA, 0x20, 0x40, 0xCC, 0x00, 0xDD, 0xD5
    ; t = 4, idx = 3: (2^128 + 2^136 + 2^144 - 2^152) G
    .db     0x90, 0x83, 0x01, 0xFD, 0xF2, 0x65, 0x3F, 0xA9
    .db     0xFD, 0xAC, 0x14, 0xF3, 0x05, 0x77, 0x87, 0x98
    .db     0x83, 0xB3, 0xBF, 0x62, 0x3B, 0x16, 0x20, 0xF1
    .db     0x3C, 0x1E, 0x36, 0x20, 0xC1, 0x51, 0x63, 0x2F
    .db     0xD0, 0x25, 0xBC, 0xAF, 0xDB, 0xE5, 0x01, 0xB2
    .db     0x21, 0x08, 0xBD, 0x6E, 0x0E, 0xDE, 0x93, 0x5E
    .db     0xFE, 0xEA, 0x4F, 0xA2, 0x79, 0x12, 0xBF, 0x0F
    .db     0xDD, 0x1C, 0xE0, 0x30, 0x39, 0xF5, 0xF8, 0x18
    ; t = 4, idx = 4: (2^128 - 2^136 - 2^144 + 2^152) G
    .db     0xD4, 0x07, 0xAB, 0xD2, 0xAB, 0x59, 0x53, 0x28
    .db     0x37, 0x62, 0x75, 0xF4, 0x45, 0xDE, 0xDE, 0xFD
    .db     0xCD, 0x0B, 0xFF, 0xD6, 0x08, 0x9C, 0x9D, 0xCE
    .db     0x1A, 0x55, 0xF6, 0x45, 0x49, 0x1F, 0x90, 0x14
    .db     0x78, 0x3E, 0xF8, 0xC7, 0xF4, 0xAE, 0x48, 0x09
    .db     0x3C, 0x69, 0x2E, 0x64, 0xA7, 0x72, 0xA1, 0x34
    .db     0xDC, 0x76, 0x81, 0xF2, 0x46, 0xFA, 0x74, 0x50
    .db     0xEA, 0xF5, 0xC5, 0xCF, 0x83, 0x45, 0x0F, 0xD8
    ; t = 4, idx = 5: (2^128 + 2^136 - 2^144 + 2^152) G
    .db     0x21, 0x9A, 0x15, 0xD9, 0xB4, 0x16, 0x7B, 0x26
    .db     0x91, 0x1F, 0x7C, 0x9B, 0x12, 0x66, 0xDD, 0x55
    .db     0x42, 0x8C, 0xDA, 0x33, 0x70, 0xB6, 0x2F, 0x1B
    .db     0xEF, 0x94, 0x90, 0x1D, 0x8F, 0xFA, 0x27, 0x8B
    .db     0xC3, 0xD9, 0x41, 0x9A, 0xCB, 0x62, 0xE8, 0xC9
    .db     0x72, 0x34, 0x88, 0x64, 0xFC, 0xDB, 0x60, 0x2F
    .db     0x2A, 0x25, 0xFB, 0xE3, 0x09, 0x54, 0xED, 0x72
    .db     0xCB, 0x00, 0x71, 0x90, 0x5B, 0xE8, 0x3D, 0x79
    ; t = 4, idx = 6: (2^128 - 2^136 + 2^144 + 2^152) G
    .db     0xD5, 0x56, 0x15, 0x90, 0x3A, 0x15, 0x98, 0xBA
    .db     0xE5, 0x09, 0x95, 0xEC, 0x19, 0x05, 0x34, 0x7E
    .db     0x79, 0x0D, 0xF1, 0x58, 0x65, 0x48, 0xA6, 0xF4
    .db     0xAB, 0x96, 0x76, 0x6F, 0xBE, 0x69, 0xE1, 0xC9
    .db     0xE2, 0x10, 0xD1, 0xAC, 0xD9, 0x54, 0xEF, 0xFB
    .db     0x0E, 0xA7, 0xD0, 0x52, 0x8A, 0xA1, 0x97, 0x4D
    .db     0x58, 0xC8, 0x44, 0x3F, 0xD8, 0x2E, 0x1A, 0x69
    .db     0xAA, 0xFF, 0xFA, 0x96, 0x34, 0x1C, 0xB0, 0xB8
    ; t = 4, idx = 7: (2^128 + 2^136 + 2^144 + 2^152) G
    .db     0xD7, 0xDE, 0x31, 0x17, 0x22, 0xE2, 0xB6, 0x96
    .db     0x0F, 0xA8, 0xAA, 0x1D, 0x71, 0x10, 0xF5, 0x73
    .db     0x99, 0x0C, 0x27, 0x0C, 0x78, 0x1B, 0x3B, 0x54
    .db     0x8F, 0x44, 0xAE, 0xA1, 0xB1, 0x3F, 0xA7, 0xFE
    .db     0x66, 0x9A, 0xF4, 0xAF, 0x4E, 0x8F, 0x5E, 0x26
    .db     0x8C, 0x73, 0xFE, 0xDD, 0x62, 0x13, 0x58, 0xB0
    .db     0xF8, 0x01, 0x01, 0x1C, 0x2F, 0x96, 0xF4, 0x2E
    .db     0x6E, 0xE1, 0x7A, 0x76, 0xD3, 0x5D, 0x4C, 0xB4
    ; t = 5, idx = 0: (2^160 - 2^168 - 2^176 - 2^184) G
    .db     0x4A, 0x69, 0x5C, 0x40, 0x54, 0xEA, 0x2D, 0x4E
    .db     0x4B, 0x7E, 0x86, 0xC1, 0xB6, 0xFC, 0x59, 0x74
    .db     0x50, 0x0E, 0x92, 0xAA, 0xFA, 0x6A, 0x12, 0xF0
    .db     0xF8, 0xC2, 0xED, 0x0E, 0x3E, 0xA5, 0x0D, 0x73
    .db     0x1F, 0xB6, 0xBA, 0x2E, 0xB6, 0x7F, 0xC9, 0x18
    .db     0x8E, 0x42, 0x41, 0x86, 0xD0, 0x59, 0xDE, 0x2C
    .db     0x98, 0x91, 0x40, 0x31, 0xF1, 0x69, 0x0F, 0x4D
    .db     0x92, 0x11, 0x7A, 0xB2, 0x2C, 0xB7, 0xF4, 0x95
    ; t = 5, idx = 1: (2^160 + 2^168 - 2^176 - 2^184) G
    .db     0x9F, 0x30, 0xB9, 0x10, 0xE4, 0x53, 0x79, 0x74
    .db     0x1E, 0x28, 0x27, 0x3C, 0x0C, 0xDF, 0xF2, 0xD1
    .db     0xD5, 0x19, 0x30, 0x8D, 0x69, 0x0B, 0x31, 0x46
    .db     0x03, 0x2D, 0xB2, 0x59, 0x61, 0xBE, 0x3A, 0x52
    .db     0x87, 0xB1, 0x52, 0x0A, 0x2C, 0x77, 0xBD, 0xC4
    .db     0xD4, 0x89, 0x43, 0x0A, 0xA0, 0x5E, 0xEE, 0x33
    .db     0xB3, 0x75, 0x56, 0xBD, 0x01, 0x4B, 0x28, 0x20
    .db     0x2D, 0x03, 0x8A, 0xC2, 0xA9, 0x29, 0x67, 0xB7
    ; t = 5, idx = 2: (2^160 - 2^168 + 2^176 - 2^184) G
    .db     0x35, 0x54, 0x68, 0x8D, 0x4B, 0x9B, 0xF2, 0xB8
    .db     0xFF, 0xAD, 0xC1, 0xA1, 0x95, 0xD9, 0xB1, 0x09
    .db     0x2E, 0x99, 0xCB, 0x06, 0xCA, 0x6F, 0x69, 0xE5
    .db     0xB1, 0x1D, 0x77, 0x9D, 0x1C, 0x17, 0x86, 0xFD
    .db     0x58, 0x69, 0x65, 0x0E, 0xB7, 0x49, 0x1E, 0x1B
    .db     0xE9, 0xE6, 0x4F, 0xC0, 0x97, 0x8D, 0x12, 0x03
    .db     0x5F, 0x42, 0xA8, 0xDE, 0x97, 0xCF, 0xB8, 0x60
    .db     0x79, 0x87, 0x7D, 0xE7, 0xA8, 0x1A, 0x36, 0xA8
    ; t = 5, idx = 3: (2^160 + 2^168 + 2^176 - 2^184) G
    .db     0xF4, 0x3D, 0x4D, 0xB7, 0x91, 0x11, 0x0F, 0x86
    .db     0xEC, 0x9C, 0xF2, 0x7E, 0xEE, 0x11, 0x5A, 0xCE
    .db     0xB4, 0xEC, 0x41, 0xA8, 0x53, 0xEA, 0x81, 0x7F
    .db     0x88, 0xC0, 0xAA, 0x6B, 0x57, 0x0B, 0xFF, 0xBB
    .db     0x23, 0x5C, 0xD6, 0x97, 0x8F, 0x59, 0x6B, 0xA2
    .db     0xEF, 0x79, 0xDE, 0xDD, 0xA1, 0xD6, 0xA2, 0x85
    .db     0x1D, 0x95, 0x9C, 0x7D, 0x42, 0x5D, 0x93, 0x7F
    .db     0x4D, 0xFD, 0x14, 0xEC, 0x63, 0x74, 0xE5, 0xE2
    ; t = 5, idx = 4: (2^160 - 2^168 - 2^176 + 2^184) G
    .db     0x39, 0x70, 0x86, 0xC9, 0x5F, 0x32, 0x29, 0xDC
    .db     0x71, 0x81, 0x4C, 0xAD, 0x4B, 0x8F, 0x8C, 0xC3
    .db     0xA6, 0x54, 0xB8, 0xC9, 0xAD, 0xC6, 0x4F, 0xC0
    .db     0x7E, 0xA1, 0x84, 0x90, 0x83, 0xF0, 0xD6, 0x6A
    .db     0x4E, 0x8A, 0xA0, 0x69, 0x03, 0x54, 0x0E, 0xFE
    .db     0x18, 0x93, 0xBF, 0xC0, 0xBC, 0x30, 0xD4, 0x32
    .db     0x2E, 0xF8, 0x95, 0x65, 0xEA, 0x55, 0xCC, 0x81
    .db     0x78, 0xDB, 0x79, 0x4F, 0x29, 0xC3, 0x50, 0x5B
    ; t = 5, idx = 5: (2^160 + 2^168 - 2^176 + 2^184) G
    .db     0xAB, 0xC6, 0x0A, 0x38, 0xE5, 0x04, 0x10, 0x3F
    .db     0xCF, 0x0C, 0x2D, 0xA0, 0x1B, 0x18, 0xE5, 0xE3
    .db     0x2E, 0xDF, 0x2A, 0x08, 0x62, 0x45, 0x3A, 0xC4
    .db     0x43, 0x83, 0xBE, 0xC1, 0xEC, 0x45, 0x11, 0x9D
    .db     0x23, 0x7F, 0x93, 0x42, 0xC5, 0xDF, 0xC0, 0x03
    .db     0xDD, 0x51, 0x6D, 0x55, 0xEE, 0x34, 0x36, 0x99
    .db     0x3B, 0x46, 0x3A, 0xF4, 0xBD, 0x99, 0x6C, 0xB1
    .db     0x15, 0x3C, 0x0B, 0x83, 0x46, 0xBD, 0x56, 0x8F
    ; t = 5, idx = 6: (2^160 - 2^168 + 2^176 + 2^184) G
    .db     0x45, 0x3A, 0x34, 0x63, 0xE0, 0x99, 0x1E, 0x5C
    .db     0xDF, 0x59, 0x8F, 0x2C, 0x97, 0x6C, 0x5D, 0x3D
    .db     0x73, 0x62, 0x1A, 0x5C, 0x34, 0x61, 0x83, 0xCC
    .db     0x95, 0xCC, 0xAF, 0x7D, 0x11, 0x0F, 0xEB, 0x7B
    .db     0xCB, 0x5A, 0x5E, 0x86, 0x0D, 0x63, 0x97, 0xEB
    .db     0x15, 0x8E, 0xBC, 0xD1, 0x61, 0x1A, 0x7B, 0x8B
    .db     0x5E, 0x04, 0x37, 0x6C, 0x52, 0x8C, 0x50, 0xF6
    .db     0x66, 0xA9, 0x76, 0x22, 0x3A, 0xEC, 0x1E, 0xFB
    ; t = 5, idx = 7: (2^160 + 2^168 + 2^176 + 2^184) G
    .db     0x09, 0x52, 0xDE, 0x7B, 0xB9, 0x34, 0x64, 0x56
    .db     0xC1, 0x47, 0xAE, 0xDC, 0x5D, 0x4C, 0x5A, 0xA2
    .db     0xC6, 0x9F, 0x93, 0xD2, 0x6A, 0x1C, 0x3D, 0x95
    .db     0xF8, 0x26, 0x1E, 0xE3, 0xA7, 0x57, 0xDC, 0x1D
    .db     0x4A, 0x53, 0xB3, 0xCC, 0xE0, 0x13, 0x05, 0xBD
    .db     0xD4, 0xBF, 0x3F, 0xD4, 0x20, 0x6F, 0xFA, 0x0F
    .db     0x65, 0x69, 0x37, 0x4C, 0xEB, 0x93, 0xFD, 0x01
    .db     0xB2, 0xBB, 0x49, 0xF3, 0x14, 0x50, 0x7D, 0xAB
    ; t = 6, idx = 0: (2^192 - 2^200 - 2^208 - 2^216) G
    .db     0xB9, 0x28, 0xBA, 0xF3, 0x56, 0x86, 0x66, 0x6F
    .db     0x90, 0x10, 0xD6, 0xFF, 0xCA, 0x8A, 0x65, 0xCF
    .db     0x6F, 0x94, 0x31, 0x81, 0x35, 0x1F, 0x30, 0x2C
    .db     0xDB, 0x63, 0x89, 0xB0, 0x39, 0x22, 0xAC, 0x78
    .db     0xCE, 0x15, 0x78, 0x1D, 0x2C, 0x3D, 0xB8, 0xD3
    .db     0x16, 0x7A, 0x0A, 0x3E, 0x4B, 0x36, 0x1A, 0x6C
    .db     0x84, 0xCA, 0x15, 0x45, 0xD3, 0xF2, 0x40, 0x9B
    .db     0x8E, 0x17, 0x73, 0xF5, 0x99, 0xCA, 0x15, 0xA6
    ; t = 6, idx = 1: (2^192 + 2^200 - 2^208 - 2^216) G
    .db     0x6C, 0x81, 0x8F, 0x2A, 0x49, 0xFE, 0x36, 0x34
    .db     0xAD, 0x39, 0x7D, 0xD2, 0x0B, 0x50, 0x30, 0x5D
    .db     0xD1, 0x46, 0x90, 0xCA, 0xEF, 0x34, 0xAD, 0x54
    .db     0x5C, 0xCD, 0x8D, 0x5F, 0x9F, 0x3F, 0x73, 0xF8
    .db     0x37, 0xAA, 0x78, 0x4D, 0x77, 0xB8, 0x0B, 0x87
    .db     0x24, 0x97, 0x3B, 0xED, 0x6B, 0x20, 0xEA, 0x50
    .db     0x72, 0x71, 0xA9, 0xD2, 0xC6, 0x10, 0xDF, 0x44
    .db     0x13, 0xE8, 0x6F, 0x1D, 0x1E, 0xCF, 0x7A, 0x20
    ; t = 6, idx = 2: (2^192 - 2^200 + 2^208 - 2^216) G
    .db     0x14, 0xC1, 0xBE, 0x82, 0x7F, 0x23, 0xEA, 0x6D
    .db     0x01, 0x6A, 0x86, 0x38, 0xD4, 0x71, 0x10, 0x13
    .db     0xA4, 0xC4, 0xFD, 0x1A, 0xFF, 0xEB, 0x34, 0xF2
    .db     0x43, 0x26, 0xAE, 0x03, 0x11, 0xBD, 0x6F, 0x1F
    .db     0x87, 0x32, 0xF6, 0x5B, 0x3D, 0x40, 0xEA, 0xF2
    .db     0x97, 0x39, 0xAE, 0x7B, 0x3C, 0x82, 0x84, 0x01
    .db     0xB0, 0x41, 0xCC, 0x8D, 0xAA, 0x20, 0x23, 0x42
    .db     0x2D, 0x36, 0xCC, 0x18, 0x70, 0xC9, 0x66, 0xE6
    ; t = 6, idx = 3: (2^192 + 2^200 + 2^208 - 2^216) G
    .db     0x30, 0x9F, 0x6F, 0x04, 0xC5, 0x9F, 0x88, 0x4E
    .db     0xF7, 0x50, 0x20, 0xC0, 0x8B, 0x6F, 0xDC, 0x4A
    .db     0x8E, 0x7E, 0x51, 0x3A, 0x97, 0xC5, 0x46, 0x81
    .db     0xF4, 0x64, 0xE8, 0x6A, 0xAD, 0x59, 0x67, 0xA9
    .db     0x4E, 0x2F, 0xF4, 0x9C, 0xEF, 0x00, 0x7B, 0x63
    .db     0x6D, 0xD0, 0x40, 0xE0, 0xA2, 0xE4, 0x52, 0x67
    .db     0x16, 0xEC, 0xE7, 0xDE, 0x4E, 0xA5, 0xB9, 0x92
    .db     0x90, 0x39, 0x81, 0x92, 0x7E, 0x1F, 0x6C, 0x9D
    ; t = 6, idx = 4: (2^192 - 2^200 - 2^208 + 2^216) G
    .db     0xCD, 0x04, 0xBF, 0x46, 0x01, 0x6A, 0xFE, 0x08
    .db     0x46, 0xC6, 0xED, 0x46, 0x48, 0x61, 0x0C, 0xC5
    .db     0x4A, 0xB9, 0x62, 0xF8, 0x22, 0x62, 0x8A, 0x35
    .db     0x33, 0xFF, 0xC8, 0x00, 0x8A, 0x81, 0x83, 0xA6
    .db     0x7A, 0x60, 0xF7, 0x80, 0x5A, 0x1B, 0x45, 0xC6
    .db     0xCD, 0x22, 0x3A, 0xA5, 0x69, 0x09, 0x9F, 0xDE
    .db     0x9E, 0xF6, 0x86, 0x05, 0xF1, 0x8C, 0xCB, 0x40
    .db     0xE9, 0xE2, 0xAE, 0x5F, 0x25, 0x71, 0xB5, 0xAC
    ; t = 6, idx = 5: (2^192 + 2^200 - 2^208 + 2^216) G
    .db     0x73, 0xF3, 0xBA, 0xA8, 0x2F, 0xD4, 0x80, 0xD2
    .db     0x76, 0x72, 0x4B, 0x5D, 0xB7, 0xA1, 0x74, 0xFF
    .db     0x28, 0x40, 0xAB, 0xB6, 0x82, 0x2D, 0x14, 0x45
    .db     0xF6, 0xCB, 0x02, 0x90, 0xBB, 0x55, 0xFA, 0x6E
    .db     0x0B, 0x4B, 0x26, 0x26, 0xE6, 0x1A, 0x6C, 0x3E
    .db     0x81, 0x17, 0x85, 0x42, 0xD1, 0xB1, 0x6B, 0x5B
    .db     0x0E, 0xC6, 0xB2, 0xAA, 0x4C, 0x2E, 0xE4, 0x6E
    .db     0xB9, 0x29, 0x84, 0x86, 0x27, 0xC4, 0x69, 0x50
    ; t = 6, idx = 6: (2^192 - 2^200 + 2^208 + 2^216) G
    .db     0xB7, 0x1E, 0x51, 0x57, 0x4A, 0xD6, 0x21, 0xD8
    .db     0x1F, 0x51, 0x01, 0x1E, 0x14, 0xE1, 0x9F, 0xF8
    .db     0xB3, 0x52, 0x49, 0x8A, 0x47, 0xCC, 0x8A, 0x1F
    .db     0x58, 0x0F, 0xEF, 0x00, 0x7A, 0x4B, 0xB5, 0x9C
    .db     0xE2, 0xFA, 0x37, 0x27, 0xFA, 0xF6, 0x25, 0x5F
    .db     0x22, 0xE7, 0x40, 0xC4, 0x59, 0x8B, 0xF9, 0xCF
    .db     0x7F, 0x76, 0x41, 0x74, 0xAC, 0x36, 0x92, 0x44
    .db     0xF6, 0x0C, 0x70, 0x40, 0x9A, 0xDF, 0x4E, 0x7E
    ; t = 6, idx = 7: (2^192 + 2^200 + 2^208 + 2^216) G
    .db     0x0B, 0x48, 0x64, 0xA2, 0x54, 0xD1, 0x70, 0x4C
    .db     0xDA, 0xDE, 0xC9, 0x98, 0x5E, 0xA8, 0xA4, 0x61
    .db     0xCE, 0xCF, 0x16, 0xBE, 0xA4, 0x94, 0xB2, 0x95
    .db     0x66, 0xF6, 0x47, 0xFF, 0xBD, 0x6E, 0x80, 0x39
    .db     0x59, 0x14, 0xAF, 0xAF, 0x59, 0x78, 0x5F, 0x22
    .db     0x72, 0x9C, 0x1E, 0x68, 0x9D, 0xB6, 0x5A, 0xF8
    .db     0x51, 0x52, 0x99, 0x67, 0x48, 0x95, 0x39, 0x49
    .db     0x8C, 0x9E, 0xAB, 0xF3, 0x56, 0xCF, 0xA2, 0xF3
    ; t = 7, idx = 0: (2^224 - 2^232 - 2^240 - 2^248) G
    .db     0x80, 0x83, 0x7D, 0x01, 0x1A, 0x6E, 0xEA, 0x27
    .db     0xC0, 0x94, 0x13, 0x17, 0x46, 0x75, 0x81, 0x3D
    .db     0x92, 0xBA, 0x37, 0x63, 0xF7, 0x4D, 0x33, 0x8F
    .db     0x5B, 0xA4, 0x4F, 0xC6, 0xFF, 0x7B, 0x3A, 0xA7
    .db     0xAB, 0x46, 0x04, 0x3C, 0xCE, 0xCE, 0x1A, 0xC2
    .db     0xAF, 0x75, 0x1F, 0x2B, 0x42, 0x05, 0x73, 0x0A
    .db     0x91, 0xD7, 0x0A, 0xC4, 0xC3, 0x1D, 0xD9, 0x6D
    .db     0x0E, 0xC7, 0x96, 0xB4, 0x38, 0x81, 0x23, 0x01
    ; t = 7, idx = 1: (2^224 + 2^232 - 2^240 - 2^248) G
    .db     0xB3, 0x29, 0xA1, 0x9E, 0x3A, 0x71, 0x7B, 0xEF
    .db     0x18, 0xE2, 0xF1, 0x30, 0x5B, 0x43, 0xBA, 0x38
    .db     0x6B, 0x39, 0xCB, 0x3D, 0xBD, 0x6A, 0x63, 0xC3
    .db     0x55, 0x17, 0xEC, 0x44, 0xF8, 0xF2, 0x6C, 0x77
    .db     0xEE, 0xA2, 0x85, 0x5C, 0x90, 0x89, 0x9D, 0x79
    .db     0xDA, 0x50, 0xC8, 0x65, 0xA4, 0x9D, 0x24, 0x8F
    .db     0x6D, 0xC3, 0x4E, 0x9C, 0xAF, 0x1D, 0x2D, 0xA5
    .db     0x09, 0x1F, 0x14, 0x20, 0xD5, 0x5F, 0x0E, 0xDB
    ; t = 7, idx = 2: (2^224 - 2^232 + 2^240 - 2^248) G
    .db     0x8E, 0x55, 0xAA, 0xD1, 0xC5, 0xAB, 0x85, 0x91
    .db     0xE8, 0x23, 0x7E, 0x12, 0xB8, 0x3F, 0xA9, 0x03
    .db     0x86, 0x91, 0xE6, 0x04, 0x66, 0x18, 0xA9, 0x5A
    .db     0xA4, 0xD3, 0xCC, 0x41, 0x16, 0x84, 0x52, 0x42
    .db     0x31, 0xA0, 0xF1, 0xB4, 0x6B, 0x3E, 0xA1, 0xED
    .db     0xE6, 0x70, 0xFE, 0xA6, 0x61, 0xA6, 0x5D, 0x2F
    .db     0x0C, 0x58, 0x5A, 0x31, 0xB6, 0x71, 0x8F, 0xE3
    .db     0xFC, 0x03, 0x2D, 0x27, 0xB9, 0x02, 0xCC, 0x08
    ; t = 7, idx = 3: (2^224 + 2^232 + 2^240 - 2^248) G
    .db     0x0A, 0x7B, 0xAA, 0x57, 0xE7, 0x46, 0x8D, 0x31
    .db     0x7A, 0x21, 0x16, 0xBE, 0x85, 0xAA, 0x97, 0xC7
    .db     0x3C, 0xA5, 0x9A, 0xFE, 0xF0, 0x85, 0x95, 0xAD
    .db     0x24, 0x52, 0x93, 0xF9, 0x65, 0x72, 0x42, 0x12
    .db     0x25, 0x17, 0x47, 0x9B, 0xB3, 0xC3, 0xFD, 0x2C
    .db     0x93, 0x06, 0x06, 0x17, 0x7F, 0xB2, 0x2E, 0x71
    .db     0x6A, 0x78, 0x43, 0x9A, 0x3F, 0xE5, 0xFC, 0xC7
    .db     0x69, 0x7F, 0xE1, 0x99, 0x1B, 0xD6, 0x90, 0xE5
    ; t = 7, idx = 4: (2^224 - 2^232 - 2^240 + 2^248) G
    .db     0xF7, 0x1F, 0xE8, 0xD6, 0x2F, 0x92, 0xA6, 0x53
    .db     0xE0, 0x93, 0xB1, 0x99, 0x88, 0xF9, 0x5A, 0xDE
    .db     0x5C, 0x42, 0xAC, 0x47, 0xF9, 0x3D, 0x3B, 0x16
    .db     0x5B, 0x00, 0xA2, 0x10, 0x63, 0x1F, 0x85, 0xDE
    .db     0x0A, 0x0C, 0x14, 0x94, 0x5E, 0xD1, 0x3B, 0x49
    .db     0xB0, 0x7C, 0x88, 0x73, 0x2D, 0xF2, 0xF7, 0x74
    .db     0xAC, 0x9D, 0xFF, 0x08, 0xF2, 0x89, 0x1D, 0x99
    .db     0x8B, 0x9F, 0x6B, 0x23, 0x73, 0x2A, 0xDC, 0x84
    ; t = 7, idx = 5: (2^224 + 2^232 - 2^240 + 2^248) G
    .db     0x93, 0x3E, 0xBA, 0x0A, 0x0F, 0x03, 0xA1, 0xE8
    .db     0xF3, 0xD6, 0x25, 0x6A, 0x88, 0x88, 0xAC, 0x99
    .db     0x51, 0x90, 0x49, 0xC6, 0x0C, 0x0F, 0x33, 0x32
    .db     0x7A, 0xEB, 0xF6, 0x97, 0x06, 0xD5, 0x07, 0x44
    .db     0x4A, 0x50, 0xD7, 0xBA, 0x54, 0x4A, 0xF9, 0x2F
    .db     0x2B, 0xC6, 0x51, 0x4E, 0x20, 0x65, 0xB9, 0x7A
    .db     0x98, 0x49, 0x6A, 0x03, 0x8C, 0x53, 0xD0, 0x0C
    .db     0x77, 0xE7, 0x88, 0xE5, 0x42, 0x60, 0x30, 0xA5
    ; t = 7, idx = 6: (2^224 - 2^232 + 2^240 + 2^248) G
    .db     0x17, 0xA2, 0x65, 0x29, 0x18, 0x1A, 0x10, 0x5D
    .db     0x78, 0xFA, 0x1E, 0x3B, 0x56, 0x5D, 0xDD, 0xC5
    .db     0xC8, 0x40, 0x25, 0x78, 0x04, 0xAF, 0x72, 0x77
    .db     0x90, 0x6C, 0x9E, 0xD2, 0x96, 0x23, 0x52, 0xFC
    .db     0xE9, 0x6E, 0xE2, 0x6F, 0x6C, 0x04, 0xAE, 0xC2
    .db     0xE2, 0x1E, 0xAE, 0x1B, 0xE0, 0xCC, 0x62, 0x51
    .db     0xF0, 0xE0, 0x04, 0x89, 0x2F, 0x34, 0x00, 0x4F
    .db     0xBB, 0xFA, 0xFE, 0xCA, 0xC3, 0x30, 0x09, 0xE5
    ; t = 7, idx = 7: (2^224 + 2^232 + 2^240 + 2^248) G
    .db     0x83, 0x0D, 0xB5, 0x43, 0x2D, 0x6A, 0x42, 0xF4
    .db     0x0F, 0x9F, 0x54, 0x39, 0x52, 0xEB, 0x08, 0x89
    .db     0x45, 0x19, 0x10, 0xDA, 0xC6, 0x4A, 0x9D, 0xFF
    .db     0xCE, 0xDB, 0x85, 0xCA, 0x52, 0x6C, 0xE9, 0x6E
    .db     0xE1, 0x3F, 0x13, 0x49, 0xF2, 0x4E, 0xF5, 0xED
    .db     0x53, 0xCB, 0xE5, 0x2F, 0x06, 0x83, 0x1A, 0xEC
    .db     0x2F, 0xD4, 0xC4, 0x93, 0xF6, 0x42, 0x45, 0xDC
    .db     0x8C, 0x0D, 0xA3, 0x0B, 0x73, 0x13, 0xEC, 0x9A

; ===========================================================================
; Field context and thin wrappers
; ===========================================================================
    .section .text.__p256,"ax",@progbits

; p256_ctx_p / p256_ctx_n: select modulus p (n0=1) or n (n0=0x4F).
; In: -  Out: mm_mod, mm_n0.  Clobbers: A, IY.  Preserves BC, DE, HL.
p256_ctx_p:
    ld      iy, __p256_P
    ld      (mm_mod), iy
    ld      a, 0x01
    ld      (mm_n0), a
    ret
p256_ctx_n:
    ld      iy, __p256_N
    ld      (mm_mod), iy
    ld      a, 0x4F
    ld      (mm_n0), a
    ret

; fe_* (mod p) / ord_* (mod n).  In: HL=a, DE=b, BC=out.  Out may alias a/b.
; Field multiply/square mod p are p256_mul_p / p256_sq_p (no context needed).
.equ p256_fe_mul, p256_mul_p
p256_ord_mul:
    call    p256_ctx_n
    jp      p256_mont_core
p256_ord_add:
    call    p256_ctx_n
    jp      p256_modadd_core

; ===========================================================================
; Small helpers
; ===========================================================================

; p256_modsub_core: out = a - b mod m.   In: HL=a, DE=b, BC=out, mm_mod.
; Out may alias a or b.  Clobbers AF, BC, DE, HL, IY.
p256_modsub_core:
    push    bc
    pop     iy                  ; IY = out
    ex      de, hl              ; HL = b, DE = a
    ld      b, 32
    or      a, a
.Lms_loop:
    ld      a, (de)
    sbc     a, (hl)
    ld      (iy + 0), a
    inc     hl
    inc     de
    inc     iy
    djnz    .Lms_loop
    sbc     a, a                ; A = borrow ? 0xFF : 0
    ld      c, a
    lea     iy, iy - 32
    ld      hl, (mm_mod)
    jr      p256_addback

; p256_modadd_core: out = a + b mod m.   In: HL=a, DE=b, BC=out, mm_mod.
; Requires a, b < m.  Out may alias a or b.  Clobbers AF, BC, DE, HL, IY.
p256_modadd_core:
    push    bc
    pop     iy                  ; IY = out
    ld      b, 32
    or      a, a
.Lma_loop:
    ld      a, (de)
    adc     a, (hl)
    ld      (iy + 0), a
    inc     hl
    inc     de
    inc     iy
    djnz    .Lma_loop
    sbc     a, a                ; A = carry-out ? 0xFF : 0
    ld      c, a
    lea     hl, iy - 32
    ld      de, (mm_mod)
    ; fall through

; p256_reduce_top: x = (top:x >= m) ? top:x - m : x, given top:x < 2m.
; In: HL=x (in place), DE=m, C=top mask (0xFF iff bit 256 set, else 0).
; Clobbers AF, BC, DE, HL, IY.   Branch-free.
p256_reduce_top:
    push    hl
    pop     iy                  ; IY = x
    ex      de, hl              ; HL = m
    push    hl
    ld      b, 32
    or      a, a
.Lrt_sub:
    ld      a, (iy + 0)
    sbc     a, (hl)
    ld      (iy + 0), a
    inc     iy
    inc     hl
    djnz    .Lrt_sub
    sbc     a, a                ; A = borrow ? 0xFF : 0
    ld      b, a
    ld      a, c
    cpl
    and     a, b                ; add back m iff borrow && !top
    ld      c, a
    pop     hl                  ; HL = m
    lea     iy, iy - 32         ; IY = x
    ; fall through

; p256_addback: x += m & mask  (mod 2^256).
; In: IY=x, HL=m, C=mask (0x00/0xFF).  Clobbers AF, BC, DE, HL, IY.
; The mask is applied with MLT (which leaves flags intact) instead of AND
; (which would clear the carry chain).
p256_addback:
    ld      a, c
    and     a, 0x01
    ld      c, a                ; C = 0 or 1
    ld      b, 32
    or      a, a
.Lab_loop:
    ld      d, (hl)
    ld      e, c
    mlt     de                  ; E = m[i] * bit   (flags preserved)
    ld      a, (iy + 0)
    adc     a, e
    ld      (iy + 0), a
    inc     iy
    inc     hl
    djnz    .Lab_loop
    ret

; p256_raw_ge (A = a >= m), p256_ct_is_zero (A = 0xFF iff zero),
; p256_eq32 (A = 1 iff equal), p256_rev32 (byte reverse): ecc_curve.inc,
; ECC_UTILS.  All 32-byte, branch-free on the data.
    ECC_UTILS p256, 32

; p256_point_select / p256_select_b live in the fast-RAM image
; (.p256.mul.reloc, end of this file).

; p256_import_be: out = big-endian in[32] as LE; reject if >= m, or (C!=0
; and) zero.  In: HL=out, DE=in, IY=m, C=reject_zero.  Out: A = 1 ok / 0.
; Clobbers AF, BC, DE, HL.  Preserves IY.
p256_import_be:
    push    hl
    push    bc
    ex      de, hl
    call    p256_rev32
    pop     bc
    pop     hl
    push    hl
    push    bc
    lea     de, iy + 0
    call    p256_raw_ge
    pop     bc
    pop     hl
    or      a, a
    jr      nz, .Lib_fail
    ld      a, c
    or      a, a
    jr      z, .Lib_ok
    call    p256_ct_is_zero
    inc     a                   ; zero (0xFF) -> 0 = reject; else 1
    ret
.Lib_ok:
    ld      a, 1
    ret
.Lib_fail:
    xor     a, a
    ret

; ===========================================================================
; Montgomery multiplication  (THE hot path)
;
; p256_mont_core: out = a * b * 2^-256 mod m
;   In:  HL=a, DE=b, BC=out (32-byte LE), mm_mod = m, mm_n0 = -m^-1 mod 256.
;   Out: out fully reduced (< m) whenever a, b < m.  out may alias a and/or b.
;   Clobbers AF, BC, DE, HL, IY.  Preserves IX.  Stack: 12 bytes.
;
; Product scanning (FIPS), radix 2^8, s = 32 digits:
;   acc = 0
;   for k = 0..31:   acc += sum_{i=0..k} a[i]b[k-i] + sum_{i=0..k} q[i]m[k-i]
;                    (q[k] is still 0 here)
;                    q[k] = (acc mod 256) * n0 mod 256;  acc += q[k] m[0]
;                    acc >>= 8                       (low byte is now 0)
;   for k = 32..62:  acc += sum_{i=k-31..31} a[i]b[k-i] + q[i]m[k-i]
;                    out[k-32] = acc mod 256;  acc >>= 8
;   out[31] = acc mod 256;  top = acc >> 8 (0 or 1)
;   conditional subtract of m (p256_reduce_top).
; This yields exactly the reference CIOS result: q[k] is the same digit and
; the final value equals (ab + qm)/2^256 in both formulations.
;
; The accumulator is 24-bit HL.  Worst column (k = 31) is 64 products of
; <= 0xFE01 plus a carry-in < 2^16: < 4.3e6 < 2^24, so no overflow.
;
; Aliasing: phase 2 column k writes out[k-32] and only ever reads a[], b[]
; at indices >= k-31, so out == a and/or out == b is safe.
;
; Each column's sums run through p256_mac_mul, the 32-term unrolled MAC
; block in the fast-RAM image (.p256.mul.reloc), entered part-way for
; shorter columns (column lengths are public).  Term n of the block is
; acc += (ix+n) * (iy-n).  REQUIRES the image to be resident
; (p256_reloc_load), as for p256_mul_p.
;
; INTERRUPT SAFETY: every public entry point calls p256_di (saves IFF1,
; then di) before any field work; p256_exit restores it.  This is p256's
; own di/ei pair, not tls_crypto_guard_enable (the sign path additionally
; nests a crypto guard around RFC 6979, see _tls_p256_sign).
; The accumulator shift uses mm_acc, a 4-byte .bss cell whose byte 3 is
; always 0 (zeroed by p256_di's scratch wipe at every public entry and
; never written beyond byte 2), so ld hl,(mm_acc+1) always
; loads HLU = 0, with no stack manipulation and no interrupt window.
; ===========================================================================
p256_mont_core:
    push    ix
    ld      (mm_out), bc
    ld      (mm_outp), bc
    ld      (mm_a0), hl
    ld      bc, -31
    add     hl, bc
    ld      (mm_xa), hl         ; a - 31
    ex      de, hl              ; HL = b
    ld      bc, 31
    add     hl, bc
    ld      (mm_b31), hl        ; b + 31
    inc     hl
    ld      (mm_bk), hl         ; b + 32
    ld      hl, (mm_mod)
    add     hl, bc
    ld      (mm_m31), hl        ; m + 31
    inc     hl
    ld      (mm_mk), hl         ; m + 32
    ld      hl, __p256_q - 31
    ld      (mm_xq), hl
    ld      hl, __p256_q        ; q[] = 0
    ld      (hl), 0
    ld      de, __p256_q + 1
    ld      bc, 31
    ldir
    ld      hl, 0               ; acc = 0
    ld      bc, p256_mac_mul_end - 9    ; entry for a 1-term column
    ld      a, 32
    ld      (mm_cnt), a

; ---- phase 1: columns 0..31 ----
.Lmm_p1:
    ld      ix, (mm_xa)         ; a + k - 31
    ld      iy, (mm_b31)        ; b + 31
    call    .Lmm_jp_bc          ; acc += sum a[i] b[k-i]
    ld      ix, (mm_xq)         ; q + k - 31
    ld      iy, (mm_m31)        ; m + 31
    call    .Lmm_jp_bc          ; acc += sum q[i] m[k-i]   (q[k] = 0)
    ld      a, (mm_n0)
    ld      d, a
    ld      e, l
    mlt     de                  ; E = q_k = acc * n0 mod 256
    ld      (ix + 31), e        ; q[k] = q_k
    ld      d, (iy - 31)        ; m[0]
    mlt     de
    add     hl, de              ; acc += q_k * m[0]  -> low byte 0
    ; acc >>= 8 via static cell: ld (mm_acc),hl writes bytes 0-2;
    ; ld hl,(mm_acc+1) reloads bytes 1-3.  Byte 3 is always 0 in .bss
    ; (never written), so HLU = 0.  No stack manipulation; interrupt-safe.
    ld      (mm_acc), hl
    ld      hl, (mm_acc + 1)
    inc     ix
    ld      (mm_xq), ix
    ld      ix, (mm_xa)
    inc     ix
    ld      (mm_xa), ix
    ld      iy, -9
    add     iy, bc
    lea     bc, iy + 0          ; one more term next column
    ld      a, (mm_cnt)
    dec     a
    ld      (mm_cnt), a
    jr      nz, .Lmm_p1

; ---- phase 2: columns 32..62 ----
    ld      bc, p256_mac_mul_end - 9*31
    ld      a, 31
    ld      (mm_cnt), a
.Lmm_p2:
    ld      ix, (mm_a0)         ; a
    ld      iy, (mm_bk)         ; b + k
    call    .Lmm_jp_bc
    ld      ix, __p256_q        ; q
    ld      iy, (mm_mk)         ; m + k
    call    .Lmm_jp_bc
    ld      iy, (mm_outp)
    ld      (iy + 0), l         ; out[k-32] = acc mod 256
    inc     iy
    ld      (mm_outp), iy
    ld      (mm_acc), hl        ; acc >>= 8 (same interrupt-safe method)
    ld      hl, (mm_acc + 1)
    ld      iy, (mm_bk)
    inc     iy
    ld      (mm_bk), iy
    ld      iy, (mm_mk)
    inc     iy
    ld      (mm_mk), iy
    ld      iy, 9
    add     iy, bc
    lea     bc, iy + 0          ; one fewer term next column
    ld      a, (mm_cnt)
    dec     a
    ld      (mm_cnt), a
    jr      nz, .Lmm_p2

    ld      iy, (mm_outp)
    ld      (iy + 0), l         ; out[31]
    ld      a, h                ; top bit (0 or 1)
    pop     ix
    neg
    sbc     a, a                ; top mask
    ld      c, a
    ld      hl, (mm_out)
    ld      de, (mm_mod)
    jp      p256_reduce_top

.Lmm_jp_bc:
    push    bc
    ret

; ===========================================================================
; p-specific Montgomery multiply / square  (THE hot path for the ladder)
;
; p256_mul_p: out = a * b * 2^-256 mod p      In: HL=a, DE=b, BC=out.
; p256_sq_p:  out = a * a * 2^-256 mod p      In: HL=a, BC=out (DE ignored).
;   a, b < p.  Out fully reduced, bit-identical to p256_mont_core with
;   m = p (same q digits, same final reduction).  out may alias a and/or b
;   (inputs are copied first).  Clobbers AF, BC, DE, HL, IY and the
;   alternate set (BC', DE', HL', AF'), so interrupts must be off (every
;   public entry runs under p256_di; the test shims disable them too).
;   Preserves IX.  Stack: 9 bytes (IX, out, return) + 6.  Needs no field
;   context.  REQUIRES the .p256.mul.reloc image to be resident in fast RAM
;   (p256_reloc_load; done by p256_di and after RFC 6979 in signing).
;
; These flash stubs only copy the operands into the window (mm_acopy,
; mm_bcopy) and jump into the column engines p256_mulw / p256_sqw, which
; live in the relocated image and return to the stub's caller.
;
; Same product-scanning column loop as p256_mont_core, but the q*m pass is
; replaced by four byte adds per column, exploiting the shape of p:
;   p bytes (LE): 0xFF x12, 0x00 x12, 0x01, 0x00 x3, 0xFF x4;  n0 = 1.
; Column c of sum_j q_j p_{c-j} is 255*W_c + q_{c-24}, where
;   W_c = sum q_{c-11..c} + sum q_{c-31..c-28}  (q_j = 0 outside 0..31).
; Writing 255*W = 256*W - W and pushing the 256*W into the next column's
; carry, the carry that is actually kept, H, satisfies
;   H_c = (H_{c-1} + AB_c + 255 + q_{c-12} + q_{c-24} + q_{c-32}
;          - q_{c-28}) >> 8        (exact, never negative)
; with H_{-1} = 1, where the low byte of the bracket is q_c (c < 32) or
; t[c-32] (c = 32..63), and H_63 - 1 is the top bit.  The constant bias
; (1 + 255 * sum 256^c = 256^64) only moves a carry of +1 along the
; columns: H is the true carry minus W_c, plus 1, and true-carry - W_c >=
; -1 by induction, so the bracket is never negative.  The multiply skips
; q_{c-24} and q_{c-28} for c < 24, keeping the 255 bias. Other out-of-range
; q reads use the zero pads. Column 63 has no a*b terms (its
; MAC entry is the block's ret).
; Bounds: bracket <= 8.6e3 + 32*0xFE01 + 4*255 < 2.2e6 < 2^24.
; Validated against the integer definition by a Python model of this
; exact looped schedule (q digits, t, top and the accumulator range checked
; after every term), and on-target against p256_mont_core.
;
; Squaring: column k doubles a MAC over the m off-diagonal pairs (m =
; ceil(k/2) for k < 32, 31 - floor(k/2) after; the entry of the same 32-term
; block): HL = 2 * MAC + carry (the carry, < 2^14, is parked in BC), plus
; a[k/2]^2 for even k: <= 2*16*0xFE01 + 0xFE01 + carry + 1020 < 2.2e6.
; Columns go in pairs (2j, 2j+1); the diagonal pointer is BC'.
;
; Every branch, loop count, MAC entry and address depends only on the
; (public) column index; data reach only mlt/add/adc/cpl.
; ===========================================================================
p256_mul_p:
    push    ix
    push    bc                  ; out
    push    de                  ; b
    ld      de, mm_acopy
    ld      bc, 32
    ldir                        ; acopy = a
    pop     hl
    ld      c, 32               ; BC = 0 after ldir; DE = mm_bcopy
    ldir                        ; bcopy = b
    jp      p256_mulw

p256_sq_p:
    push    ix
    push    bc                  ; out
    ld      de, mm_acopy
    ld      bc, 32
    ldir                        ; acopy = a
    jp      p256_sqw

; ===========================================================================
; p-specific conditional subtraction / add-back (unrolled, branch-free).
;
; p256_redp: x = (top:t >= p) ? top:t - p : top:t, given top:t < 2p.
;   In: HL = t (32 bytes), DE = x (may equal HL), A = top mask (0x00/0xFF).
;   Clobbers AF, BC, DE, HL, IY.  Preserves IX.
;   With c = 2^256 - p:  top:t >= p  <=>  top | carry(t + c), and then
;   top:t - p = (t + c) mod 2^256.  Pass 1 computes only carry(t + c);
;   pass 2 adds (c & mask).  c bytes are only 00/01/FE/FF: c & mask comes
;   from B = 0, C = mask, IYL = mask & 0xFE (byte 0, 0x01, is folded into
;   the first add).  Pointer-increment passes: 4 / 7 accesses per byte.
; ===========================================================================
p256_redp:
    ld      iyh, a              ; top mask
    push    hl
    ld      bc, 0x0000FF        ; B = 0, C = 0xFF
    ld      a, (hl)
    add     a, 0x01
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, 0xFE
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, c
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    inc     hl
    ld      a, (hl)
    adc     a, b
    sbc     a, a                ; carry(t + c) mask
    or      a, iyh              ; | top
    ld      c, a                ; C = mask
    and     a, 0xFE
    ld      iyl, a              ; IYL = mask & 0xFE
    ld      a, c
    and     a, 0x01             ; mask & c[0]
    pop     hl
    add     a, (hl)
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, iyl
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, c
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    inc     hl
    inc     de
    ld      a, (hl)
    adc     a, b
    ld      (de), a
    ret

; p256_fe_add: out = a + b mod p.  In: HL=a, DE=b, BC=out; a, b < p.
; out may alias a and/or b.  Clobbers AF, BC, DE, HL, IY.  Preserves IX.
; a + b as 10 x 24-bit adc limbs + 2 bytes, staged in mm_t; p256_redp then
; writes out from mm_t (alias-safe).
p256_fe_add:
    push    ix
    push    hl
    pop     ix                  ; IX = a
    push    de
    pop     iy                  ; IY = b
    ld      hl, (ix + 0)
    ld      de, (iy + 0)
    add     hl, de
    ld      (mm_t + 0), hl
.irp i, 1,2,3,4,5,6,7,8,9
    ld      hl, (ix + 3*\i)
    ld      de, (iy + 3*\i)
    adc     hl, de
    ld      (mm_t + 3*\i), hl
.endr
    ld      a, (ix + 30)
    adc     a, (iy + 30)
    ld      (mm_t + 30), a
    ld      a, (ix + 31)
    adc     a, (iy + 31)
    ld      (mm_t + 31), a
    sbc     a, a                ; top mask
    push    bc
    pop     de                  ; DE = out
    ld      hl, mm_t
    pop     ix
    jp      p256_redp

; p256_fe_sub: out = a - b mod p.  In: HL=a, DE=b, BC=out; a, b < p.
; out may alias a and/or b.  Clobbers AF, BC, DE, HL, IY.  Preserves IX.
; Pass 1: d = a - b (10 x 24-bit sbc limbs + 2 bytes) into mm_t, M = borrow
; mask.  Pass 2: out = d + (p & M) with p limbs (LE) FFFFFF x4, 0 x4,
; 000001, FFFF00, then bytes FF FF: BC = M, DE = 0 / M & 1 / M & FFFF00
; (the last via the stack).  Branch-free; masks touch only constants.
p256_fe_sub:
    push    ix
    push    hl
    pop     ix                  ; IX = a
    push    de
    pop     iy                  ; IY = b
    ld      hl, (ix + 0)
    ld      de, (iy + 0)
    or      a, a
    sbc     hl, de
    ld      (mm_t + 0), hl
.irp i, 1,2,3,4,5,6,7,8,9
    ld      hl, (ix + 3*\i)
    ld      de, (iy + 3*\i)
    sbc     hl, de
    ld      (mm_t + 3*\i), hl
.endr
    ld      a, (ix + 30)
    sbc     a, (iy + 30)
    ld      (mm_t + 30), a
    ld      a, (ix + 31)
    sbc     a, (iy + 31)
    ld      (mm_t + 31), a
    sbc     hl, hl              ; HL = M
    push    bc
    pop     iy                  ; IY = out
    push    hl
    pop     bc                  ; BC = M & FFFFFF
    ld      l, 0
    push    hl                  ; M & FFFF00 (limb 9)
    ld      a, c
    and     a, 0x01             ; A = M & 1 (limb 8)
    ld      de, 0
    ld      ix, mm_t
    ld      hl, (ix + 0)
    add     hl, bc
    ld      (iy + 0), hl
.irp i, 1,2,3
    ld      hl, (ix + 3*\i)
    adc     hl, bc
    ld      (iy + 3*\i), hl
.endr
.irp i, 4,5,6,7
    ld      hl, (ix + 3*\i)
    adc     hl, de
    ld      (iy + 3*\i), hl
.endr
    ld      e, a                ; DE = M & 1
    ld      hl, (ix + 24)
    adc     hl, de
    ld      (iy + 24), hl
    pop     de                  ; DE = M & FFFF00
    ld      hl, (ix + 27)
    adc     hl, de
    ld      (iy + 27), hl
    ld      a, (ix + 30)
    adc     a, c
    ld      (iy + 30), a
    ld      a, (ix + 31)
    adc     a, c
    ld      (iy + 31), a
    pop     ix
    ret

; ===========================================================================
; Constant-time modular inversion (binary GCD, ecc_curve.inc ECC_CT_BINGCD).
; ===========================================================================
; p256_ct_bingcd: PF11 = k^-1 R mod n for the plain k in PF8 (constant-time
; binary GCD, ecc_curve.inc ECC_CT_BINGCD); p256_ct_inv_p: PF11 = z^-1 R mod
; p for the Montgomery zR in PF8.  Uses PF8..PF12.  The kernel runs
; from the fast-RAM window (.p256.bingcd.reloc); returns with the MAC blocks
; reloaded (p256_reloc_load).
.ifdef P256_TEST
    ECC_CT_BINGCD p256, p256_reloc_load, 0  ; static test: kernel stays in .text
.else
    ECC_CT_BINGCD p256, p256_reloc_load, 1
.endif

; ===========================================================================
; Point arithmetic (Montgomery-Jacobian, 96-byte points x||y||z)
; ===========================================================================

; p256_point_double (out = 2 saved0, a = -3; _ns: no O select, input never
; O), p256_point_add (complete
; wrapper, out = saved0 + saved1) and p256_point_add_ladder (same without the
; always-computed doubling; only where that case is unreachable or handled
; by the caller): ecc_curve.inc, ECC_POINT_DOUBLE_ADD.  In: HL = out.
; Uses f[0..12], rt, add_result, double_result.
    ECC_POINT_DOUBLE_ADD p256, p256_point_double, .text.__p256

; ===========================================================================
; p256_ws_mul: pq = k * Q, constant-time width-4 fixed window with the
; Joye-Tunstall signed regular recoding (64 odd digits), plus its table
; lookup p256_ws_lookup and the co-Z table build p256_ws_dblu/_zaddu.
; Shared code: ecc_curve.inc, ECC_WS_MUL (table slot 5 = __p256_pa).
;
; In: DE = k (32 B big-endian, 1 <= k < n), pq = Q (validated affine, Z = R).
; Out: pq = k Q (Jacobian).  Clobbers AF, BC, DE, HL, IY and every scratch
; buffer except the mm_* field state.  Preserves IX.
;
; P-256 specifics of the exactness argument: for i >= 1, 0 < 16 m + 15 <
; 2^252 + 16 < n, so the plain addition is exact; for i = 0 the wrap
; 16 m = n + d_0 (k' = n + 2 d_0, e.g. k' = n - 2) IS reachable and the last
; step uses the complete p256_point_add.  The seven computed table points
; (co-Z chain, 5M+2S each) are normalized with one inversion of the last Z
; (the variable-time p256_inv_vt: it is a function of the public Q alone,
; never of k); steady-state additions are mixed 7M+4S operations.
; ===========================================================================
    ECC_WS_MUL p256, 32, __p256_pa, p256_scan_k, 2

; Normalize T[1..7] (3Q..15Q; T[0] = Q is affine already).  Each entry holds
; X, Y at Z_j and lambda_j in its Z slot (Z_j = Z_(j-1) lambda_j); saved0.Z
; is Z_7.  One inversion of Z_7, then Z_(j-1)^-1 = Z_j^-1 lambda_j.  T6/T7
; occupy rt/PS1, then move to the dead batch_z buffer.
.macro P256_WS_NORMALIZE pt, last
    FSQ     PF1, PF3
    FMUL    \pt, \pt, PF1               ; X /= Z^2
    FMUL    PF1, PF1, PF3
    FMUL    \pt + 32, \pt + 32, PF1     ; Y /= Z^3
.if \last == 0
    FMUL    PF3, PF3, \pt + 64          ; Z_(j-1)^-1 = Z_j^-1 lambda_j
.endif
.endm
p256_ws_normalize:
    ld      hl, PS0Z
    call    p256_wsh
    ld      bc, PF3
    call    p256_wsb
    ld      de, WC_P_R2
    call    p256_wsd
    ld      iy, __p256_P
    call    p256_inv_vt                 ; PF3 = (zR)^-1 R^2 = 1/Z_7 (Montgomery)
    P256_WS_NORMALIZE PS1, 0
    P256_WS_NORMALIZE __p256_rt, 0
    P256_WS_NORMALIZE __p256_pa, 0
    P256_WS_NORMALIZE __p256_double_result, 0
    P256_WS_NORMALIZE __p256_add_result, 0
    P256_WS_NORMALIZE __p256_r1, 0
    P256_WS_NORMALIZE __p256_r0, 1
    ld      hl, __p256_rt
    call    p256_wsh
    ld      de, __p256_batch_z
    call    p256_wsd
    ld      bc, 64
    ldir
    ld      hl, PS1
    call    p256_wsh
    ld      de, __p256_batch_z + 64
    call    p256_wsd
    ld      bc, 64
    ldir
    ret

p256_ws_madd:
    FSQ     PF0, PS0Z
    FMUL    PF1, PS1X, PF0
    FMUL    PF2, PS0Z, PF0
    FMUL    PF2, PS1Y, PF2
    FSUB    PF1, PF1, PS0X
    FSUB    PF2, PF2, PS0Y
    FADD    PF2, PF2, PF2
    FSQ     PF3, PF1
    FADD    PF4, PF3, PF3
    FADD    PF4, PF4, PF4
    FMUL    PF5, PF1, PF4
    FMUL    PF6, PS0X, PF4
    FMUL    PF7, PS0Y, PF5
    FSQ     PS0X, PF2
    FSUB    PS0X, PS0X, PF5
    FSUB    PS0X, PS0X, PF6
    FSUB    PS0X, PS0X, PF6
    FSUB    PF6, PF6, PS0X
    FMUL    PF6, PF2, PF6
    FADD    PF7, PF7, PF7
    FSUB    PS0Y, PF6, PF7
    FADD    PF8, PS0Z, PF1
    FSQ     PF8, PF8
    FSUB    PF8, PF8, PF0
    FSUB    PS0Z, PF8, PF3
    ret

; p256_add32: (IY) = (HL) + (DE), 32 bytes; A = carry ? 0xFF : 0.
    ECC_ADDN p256, 32


; ===========================================================================
; p256_comb_mul: saved0 = k * G, constant-time signed-digit multi-comb,
; T = 8 tables x 8 entries, w = 4, d = 8 over __p256_COMB; p256_comb_madd is
; its exception-free mixed addition.  Shared code: ecc_curve.inc, ECC_COMB
; (recoding, table definition and exactness argument there).
; Cost: 7 doublings (3M+5S) + 62 mixed additions (7M+4S) + 1 complete
; addition (first lookup is a copy) + 64 eight-entry table scans.  P-256: 2^256 - n < 2^224 < 2^248 = 2^((4T-1)d).
; Integer-level model of this exact sequence (every (i, t), edge and random
; scalars, and a scalar that drives the final addition into its doubling
; case): gen_tables.py, agent scratchpad (not committed).
; ===========================================================================
    ECC_COMB p256

; ===========================================================================
; Variable-time ECDSA verification engine.
;
; EVERYTHING IN THIS SECTION OPERATES ON PUBLIC DATA ONLY (signature, hash,
; public key and values derived from them) and is deliberately NOT constant
; time: it branches on scalar bits, skips zero digits and branches on the
; exceptional cases of the addition formulas.  It must never see a secret
; scalar: keygen, ECDH and signing keep using the constant-time comb /
; window and p256_ct_bingcd.
;
; R = u1*G + u2*Q by interleaved (Straus/Shamir) double-and-add, one shared
; doubling chain over bit positions 256..0:
;   u2 (Q): width-4 NAF, digits 0, +-1, +-3, +-5, +-7, recoded right-to-left
;           into nibble codes (VS_DIG); table Q (affine, = pq), 3Q, 5Q, 7Q
;           (Jacobian, computed per call).  +-Q uses mixed addition.
;   u1 (G): width-6 NAF, digits 0, +-1, .., +-31, recoded into a sparse
;           descending list in batch_z; table (2i+1)G, i = 0..15, affine in
;           ROM (__p256_GTAB; -dG: y -> p - y), always mixed addition.
; Expected cost (random scalars): ~255 doublings, ~51 + ~37 mixed additions.
;
; Scratch use: accumulator = saved0 (vs_inf = 1 means O; its bytes are then
; don't-care), add operand = saved1, table 3Q/5Q/7Q = add_result /
; double_result / pa (must stay contiguous, in that order), u2 codes in
; r0/r1, u1 list in batch_z, u1 = __p256_k, u2 = __p256_x.  The point
; routines used here (point_double, point_add_ladder, point_add_affine)
; touch only f[], rt, saved0, saved1 and their state bytes.
; ===========================================================================
.equ VS_DIG, __p256_r0                  ; 129 B: wNAF(u2) code i at nibble i
.equ VS_GW,  6                          ; u1 NAF width (GTAB: 16 entries)
.if __p256_GTAB_end - __p256_GTAB != 64 << (VS_GW - 2)
    .error "__p256_GTAB must hold 2^(VS_GW-2) 64-byte entries: regenerate it for VS_GW"
.endif
.equ VS_GL_END, __p256_batch_z + 7*32 - 3   ; u1 list sentinel (<= 43 entries below)
.equ VS_T3,  __p256_add_result           ; 3Q   (VS_T3, VS_T5, VS_T7 must stay
.equ VS_T5,  __p256_double_result        ; 5Q    contiguous: p256_vs_qadd indexes
.equ VS_T7,  __p256_pa                   ; 7Q    them as add_result + 96 i)

; p256_point_add_affine / p256_dbl_acc / p256_point_add_vt: VARIABLE-TIME
; mixed and Jacobian accumulation for the verify engine (ecc_curve.inc,
; ECC_VT_ADD).  acc = saved0 (O iff vs_inf != 0).
    ECC_VT_ADD p256

; p256_vs_table (3Q, 5Q, 7Q into add_result / double_result / pa),
; p256_vs_wnaf (width-4 NAF of u2) and p256_vs_gnaf (width-6 NAF list of
; u1), positions 0..256: ecc_curve.inc, ECC_VS_TABLE_WNAF.  VARIABLE TIME,
; public data only.
    ECC_VS_TABLE_WNAF p256

; p256_vs_qadd: acc += d Q for the wNAF code in A (1..15).
; 3Q, 5Q, 7Q are affine after p256_vs_normalize_qtab, so all additions use
; the cheaper mixed-addition path (7M+4S vs 11M+5S Jacobian).
p256_vs_qadd:
    ld      (vs_t), a
    and     a, 7
    dec     a
    jr      nz, .Lqa_sel357
    ld      hl, __p256_pq               ; |d| = 1: Q itself is affine (Z = R)
    call    p256_wsh
    jr      .Lqa_cp
.Lqa_sel357:                            ; A = |d| - 1 = 2, 4, 6; index affine table
    ld      hl, __p256_add_result - 96
    call    p256_wsh
    ld      de, 96
.Lqa_idx:
    add     hl, de
    sub     a, 2
    jr      nz, .Lqa_idx                ; 3Q, 5Q, 7Q
.Lqa_cp:                                ; copy X || Y (64 bytes); all entries affine
    ld      de, PS1
    call    p256_wsd
    ld      bc, 64
    ldir
    call    .Lqa_neg
    jp      p256_point_add_affine
.Lqa_neg:                               ; d < 0: saved1 Y = -Y
    ld      a, (vs_t)
    and     a, 8
    ret     z
    FSUB    PS1Y, PZERO, PS1Y
    ret

; p256_verify_shamir: saved0 / vs_inf = u1 G + u2 Q.   VARIABLE TIME.
; In: __p256_k = u1, __p256_x = u2 (32-byte LE plain integers), pq = Q
; (validated, Z = 1).  Clobbers AF, BC, DE, HL, IY; preserves IX.
p256_verify_shamir:
    call    p256_vs_table
    call    p256_vs_wnaf
    call    p256_vs_gnaf
    ld      a, 1
    ld      (vs_inf), a                 ; acc = O
    ld      hl, 256
    ld      (vs_i), hl
.Lvs_loop:
    ld      a, (vs_inf)
    or      a, a
    call    z, p256_dbl_acc             ; acc = 2 acc (skipped while O)
    ; ---- u2: wNAF digit i ----
    ld      hl, (vs_i)
    srl     h
    rr      l
    ld      de, VS_DIG
    call    p256_wsd
    add     hl, de
    ld      a, (hl)
    ld      hl, vs_i
    bit     0, (hl)
    jr      z, .Lvs_lo
    rrca
    rrca
    rrca
    rrca
.Lvs_lo:
    and     a, 0x0F
    call    nz, p256_vs_qadd
    ; ---- u1: next entry of the descending NAF list ----
    ld      hl, (vs_gptr)
    ld      a, (vs_i)
    cp      a, (hl)
    jr      nz, .Lvs_next
    inc     hl
    ld      a, (vs_i + 1)
    cp      a, (hl)
    jr      nz, .Lvs_next
    inc     hl
    ld      a, (hl)                     ; (|d| - 1) / 2 | (d < 0 ? 0x80 : 0)
    inc     hl
    ld      (vs_gptr), hl
    ld      c, a
    and     a, 0x80
    rrca
    rrca
    rrca
    rrca
    ld      (vs_t), a                   ; sign in bit 3 for .Lqa_neg
    ld      a, c
    and     a, 0x7F
    or      a, a
    sbc     hl, hl
    ld      l, a
    add     hl, hl
    add     hl, hl
    add     hl, hl
    add     hl, hl
    add     hl, hl
    add     hl, hl                      ; idx * 64
    ld      de, __p256_GTAB
    add     hl, de
    call    .Lqa_cp                     ; acc += (+-)GTAB[idx]
.Lvs_next:
    ld      hl, (vs_i)
    ld      a, h
    or      a, l
    ret     z                           ; position 0 done
    dec     hl
    ld      (vs_i), hl
    jp      .Lvs_loop

; p256_inv_vt / p256_ord_inv_r_vt: VARIABLE-TIME binary extended Euclid
; (ecc_curve.inc, ECC_INV_VT).  Public data only: verify's s, and the Z
; product of odd multiples of a public point (verify's 3Q..7Q table), and
; the final co-Z Z of ECDH's 3Q..15Q table.  Uses f3..f6.
    ECC_INV_VT p256

; ===========================================================================
; Import / export
; ===========================================================================

; p256_affine_export: x_be (and y_be if non-NULL) of a Jacobian point.
; In: HL=point (not in f[]), DE=x_be, BC=y_be or 0.
; Out: A = 1, or 0 if the point is at infinity.  Uses f[0..3], f[8..12].
p256_affine_export:
    ld      (ae_pt), hl
    ld      (ae_x), de
    ld      (ae_y), bc
    ld      de, 64
    add     hl, de                      ; Z
    push    hl
    call    p256_ct_is_zero
    pop     hl
    inc     a
    ret     z                           ; infinity -> A = 0
    ld      de, PF8
    call    p256_wsd
    ld      bc, 32
    ldir                                ; f8 = Z
    call    p256_ct_inv_p               ; f11 = Z^-1
    ld      hl, PF11
    call    p256_wsh
    ld      de, PF0
    call    p256_wsd
    ld      bc, 32
    ldir                                ; f0 = Z^-1
    FSQ     PF1, PF0                    ; Z^-2
    ld      hl, (ae_pt)
    ld      de, PF1
    call    p256_wsd
    ld      bc, PF2
    call    p256_wsb
    call    p256_fe_mul                 ; f2 = X Z^-2
    ld      hl, (ae_y)
    add     hl, de
    or      a, a
    sbc     hl, de
    jr      z, .Lae_noy
    FMUL    PF1, PF1, PF0               ; Z^-3
    ld      hl, (ae_pt)
    ld      de, 32
    add     hl, de
    ld      de, PF1
    call    p256_wsd
    ld      bc, PF3
    call    p256_wsb
    call    p256_fe_mul                 ; f3 = Y Z^-3
    FMUL    PF3, PF3, WC_ONE        ; leave Montgomery domain
    ld      hl, PF3
    call    p256_wsh
    ld      de, (ae_y)
    call    p256_rev32
.Lae_noy:
    FMUL    PF2, PF2, WC_ONE
    ld      hl, PF2
    call    p256_wsh
    ld      de, (ae_x)
    call    p256_rev32
    ld      a, 1
    ret

; p256_point_import: validate and import an uncompressed SEC1 point (65
; bytes) into pq (ecc_curve.inc, ECC_POINT_IMPORT).
    ECC_POINT_IMPORT p256, 32

; p256_di / p256_wipe / p256_exit / p256_null: shared prologue/epilogue
; (ecc_curve.inc, ECC_DI_EXIT).  p256_di tail-calls p256_reloc_load to put
; the field-multiply MAC blocks into fast RAM with interrupts off.
    ECC_DI_EXIT p256, p256_reloc_load, __p256_fast_scratch_start, P256_FAST_SCRATCH_LEN

; ===========================================================================
; Public API: publickey / secret / verify
; ===========================================================================
    globl   _tls_p256_publickey_core
    .type   _tls_p256_publickey_core, @function
    globl   _tls_p256_secret_core
    .type   _tls_p256_secret_core, @function
    globl   _tls_p256_verify_core
    .type   _tls_p256_verify_core, @function

; bool tls_p256_publickey(uint8_t pub[65], const uint8_t priv[32])
; Stack: (ix+6)=pub, (ix+9)=priv.  Out: A = 1/0.
_tls_p256_publickey_core:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_di
    ld      hl, (ix + 6)
    call    p256_null
    jr      z, .Lpk_fail
    ld      hl, (ix + 9)
    call    p256_null
    jr      z, .Lpk_fail
    ld      hl, PF0
    call    p256_wsh
    ld      de, (ix + 9)
    ld      iy, __p256_N
    ld      c, 1
    call    p256_import_be              ; 1 <= priv < n
    or      a, a
    jr      z, .Lpk_fail
    ld      hl, __p256_saved0
    call    p256_wsh
    ld      de, (ix + 9)
    call    p256_comb_mul               ; saved0 = priv G (fixed-base comb)
    ld      hl, (ix + 6)
    ld      (hl), 0x04
    inc     hl
    ex      de, hl                      ; DE = pub + 1
    ld      hl, 32
    add     hl, de
    push    hl
    pop     bc                          ; BC = pub + 33
    ld      hl, __p256_saved0
    call    p256_wsh
    call    p256_affine_export
    jp      p256_exit
.Lpk_fail:
    xor     a, a
    jp      p256_exit

; bool tls_p256_secret(uint8_t ss[32], const uint8_t priv[32],
;                      const uint8_t peer[65])
; Stack: (ix+6)=ss, (ix+9)=priv, (ix+12)=peer.  Out: A = 1/0.
_tls_p256_secret_core:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_di
    ld      hl, (ix + 6)
    call    p256_null
    jr      z, .Lss_fail
    ld      hl, (ix + 9)
    call    p256_null
    jr      z, .Lss_fail
    ld      hl, PF0
    call    p256_wsh
    ld      de, (ix + 9)
    ld      iy, __p256_N
    ld      c, 1
    call    p256_import_be
    or      a, a
    jr      z, .Lss_fail
    ld      hl, (ix + 12)
    call    p256_null
    jr      z, .Lss_fail
    call    p256_point_import
    or      a, a
    jr      z, .Lss_fail
    ld      de, (ix + 9)
    call    p256_ws_mul                 ; pq = priv Q (constant-time window)
    ld      hl, __p256_pq
    call    p256_wsh
    ld      de, (ix + 6)
    ld      bc, 0
    call    p256_affine_export
    jp      p256_exit
.Lss_fail:
    xor     a, a
    jp      p256_exit

; bool tls_p256_verify(const uint8_t sig[64], const uint8_t hash[32],
;                      const uint8_t pub[65])
; Stack: (ix+6)=sig, (ix+9)=hash, (ix+12)=pub.  Out: A = 1/0.
_tls_p256_verify_core:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_di
    ld      hl, (ix + 6)
    call    p256_null
    jp      z, .Lvf_fail
    ld      hl, (ix + 9)
    call    p256_null
    jp      z, .Lvf_fail
    ld      hl, (ix + 12)
    call    p256_null
    jp      z, .Lvf_fail
    call    p256_point_import           ; Q -> pq
    or      a, a
    jp      z, .Lvf_fail
    ld      hl, PF0
    call    p256_wsh
    ld      de, (ix + 6)
    ld      iy, __p256_N
    ld      c, 1
    call    p256_import_be              ; 1 <= r < n
    or      a, a
    jp      z, .Lvf_fail
    ld      hl, (ix + 6)
    ld      de, 32
    add     hl, de
    ex      de, hl
    ld      hl, PF1
    call    p256_wsh
    ld      iy, __p256_N
    ld      c, 1
    call    p256_import_be              ; 1 <= s < n
    or      a, a
    jp      z, .Lvf_fail
    ; r, s, e as plain LE integers mod n: f0 = r, f1 = s (from the range
    ; checks above), f2 = e = hash mod n (hash < 2^256 < 2n).
    ld      hl, (ix + 9)
    ld      de, PF2
    call    p256_wsd
    call    p256_rev32
    ld      hl, PF2
    call    p256_wsh
    ld      de, __p256_N
    ld      c, 0
    call    p256_reduce_top
    ld      hl, PF1
    call    p256_wsh
    call    p256_ord_inv_r_vt           ; f7 = w R = s^-1 R (public s: variable time)
    OMUL    __p256_k, PF2, PF7          ; u1 = e w   (plain)
    OMUL    __p256_x, PF0, PF7          ; u2 = r w   (plain)
    call    p256_verify_shamir          ; saved0 = u1 G + u2 Q
    ld      a, (vs_inf)
    or      a, a
    jp      nz, .Lvf_fail               ; R = O
    ; Fail closed independently of vs_inf: if Z(saved0) == 0 the projective
    ; check X == r' Z^2 below degenerates to X == 0 and is not a sound test
    ; of x(R).  Field elements are kept canonical (< p), so Z == 0 mod p iff
    ; all 32 bytes are zero (same test point_double/point_add use).  Public.
    ld      hl, PS0Z
    call    p256_wsh
    call    p256_ct_is_zero             ; A = 0xFF iff Z == 0
    or      a, a
    jp      nz, .Lvf_fail
    ; x(R) mod n == r  <=>  x(R) = r  or  x(R) = r + n (only if r + n < p),
    ; checked projectively as X == r' Z^2 (mod p): no inversion.
    ld      hl, (ix + 6)
    ld      de, PF8
    call    p256_wsd
    call    p256_rev32                  ; f8 = r (LE, < n < p)
    call    .Lvf_xchk
    or      a, a
    jp      nz, p256_exit               ; A = 1
    ld      hl, PF8
    call    p256_wsh
    ld      de, __p256_N
    ld      iy, PF8
    call    p256_wsy
    call    p256_add32                  ; f8 = r + n
    or      a, a
    jr      nz, .Lvf_fail               ; >= 2^256
    ld      hl, PF8
    call    p256_wsh
    ld      de, __p256_P
    call    p256_raw_ge
    or      a, a
    jr      nz, .Lvf_fail               ; >= p
    call    .Lvf_xchk
    jp      p256_exit
; A = 1 iff X(saved0) == f8 * Z(saved0)^2 (mod p), f8 < p.  Uses f9, f10.
.Lvf_xchk:
    FMUL    PF9, PF8, WC_P_R2       ; f8 into the Montgomery domain
    FSQ     PF10, PS0Z
    FMUL    PF9, PF9, PF10
    ld      hl, PF9
    call    p256_wsh
    ld      de, PS0X
    call    p256_wsd
    jp      p256_eq32
.Lvf_fail:
    xor     a, a
    jp      p256_exit

; ===========================================================================
; ECDSA signing with RFC 6979 deterministic nonces (HMAC-SHA-256).
; Kept in its own section so links that never sign can drop it (and its
; dependency on tls_sha256_*) with --gc-sections.
; ===========================================================================
    .section .text.__p256_sign,"ax",@progbits

    extern  _tls_sha256_init
    extern  _tls_sha256_update_core
    extern  _tls_sha256_digest
    extern  _tls_crypto_guard_enable
    extern  _tls_crypto_guard_disable

    globl   _tls_p256_sign_core
    .type   _tls_p256_sign_core, @function

; p256_hmac: out = HMAC-SHA256(key[32], msg[len]).
; In: HL=out, DE=key, BC=msg, A=len (<= 255).  out may alias key or msg.
; If hm_ok != 0 the ipad/opad midstates come from DK_IST/DK_OST (same key as
; the previous call); otherwise they are computed and saved there.  Leaves
; hm_ok = 1: a caller whose out is the key (K) must clear it afterwards.
; Uses DK_CTX, DK_PAD, DK_INNER, DK_IST, DK_OST.  Clobbers AF, BC, DE, HL, IY.
p256_hmac:
    ld      (hm_out), hl
    ld      (hm_key), de
    ld      (hm_msg), bc
    ld      (hm_len), a
    ld      a, 0x36
    ld      hl, DK_IST
    call    .Lhm_pad                    ; H(K ^ ipad ...
    ld      a, (hm_len)
    or      a, a
    sbc     hl, hl
    ld      l, a
    push    hl
    ld      hl, (hm_msg)
    push    hl
    ld      hl, DK_CTX
    call    p256_wsh
    push    hl
    call    _tls_sha256_update_core          ;   ... || msg)
    pop     hl
    pop     hl
    pop     hl
    ld      hl, DK_INNER
    call    p256_wsh
    push    hl
    ld      hl, DK_CTX
    call    p256_wsh
    push    hl
    call    _tls_sha256_digest
    pop     hl
    pop     hl
    ld      a, 0x5C
    ld      hl, DK_OST
    call    .Lhm_pad                    ; H(K ^ opad ...
    ld      hl, 32
    push    hl
    ld      hl, DK_INNER
    call    p256_wsh
    push    hl
    ld      hl, DK_CTX
    call    p256_wsh
    push    hl
    call    _tls_sha256_update_core          ;   ... || inner)
    pop     hl
    pop     hl
    pop     hl
    ld      hl, (hm_out)
    push    hl
    ld      hl, DK_CTX
    call    p256_wsh
    push    hl
    call    _tls_sha256_digest
    pop     hl
    pop     hl
    ld      a, 1
    ld      (hm_ok), a
    ret
; In: A = pad byte, HL = midstate slot.  hm_ok: DK_CTX = slot; else keyed
; init (below), then slot = DK_CTX.
.Lhm_pad:
    push    hl
    ld      e, a
    ld      a, (hm_ok)
    or      a, a
    jr      nz, .Lhm_hit
    ld      a, e
    call    .Lhm_keyed_init
    pop     de
    call    p256_wsd
    ld      hl, DK_CTX
    call    p256_wsh
    jr      .Lhm_copy
.Lhm_hit:
    pop     hl
    call    p256_wsh
    ld      de, DK_CTX
    call    p256_wsd
.Lhm_copy:
    ld      bc, DK_CTX_LEN
    ldir
    ret
; In: A = pad byte.  DK_PAD = (key || 0^32) ^ A^64; init ctx; absorb pad.
.Lhm_keyed_init:
    ld      hl, DK_PAD
    call    p256_wsh
    ld      b, 64
.Lhm_fill:
    ld      (hl), a
    inc     hl
    djnz    .Lhm_fill
    ld      hl, (hm_key)
    ld      de, DK_PAD
    call    p256_wsd
    ld      b, 32
.Lhm_xor:
    ld      a, (de)
    xor     a, (hl)
    ld      (de), a
    inc     hl
    inc     de
    djnz    .Lhm_xor
    ld      hl, DK_CTX
    call    p256_wsh
    push    hl
    call    _tls_sha256_init
    pop     hl
    ld      hl, 64
    push    hl
    ld      hl, DK_PAD
    call    p256_wsh
    push    hl
    ld      hl, DK_CTX
    call    p256_wsh
    push    hl
    call    _tls_sha256_update_core
    pop     hl
    pop     hl
    pop     hl
    ret

; p256_det_k: RFC 6979 section 3.2 nonce for (dk_hash, dk_priv) -> __p256_k
; (big-endian, 1 <= k < n).  Uses the DK_* overlay and f[0].
p256_det_k:
    xor     a, a
    ld      (hm_ok), a
    ld      hl, DK_K
    call    p256_wsh
    ld      (hl), 0
    ld      de, DK_K + 1
    call    p256_wsd
    ld      bc, 31
    ldir                                ; K = 0x00..
    ld      hl, DK_V
    call    p256_wsh
    ld      (hl), 1
    ld      de, DK_V + 1
    call    p256_wsd
    ld      bc, 31
    ldir                                ; V = 0x01..
    ld      hl, (dk_hash)
    ld      de, PF0
    call    p256_wsd
    call    p256_rev32
    ld      hl, PF0
    call    p256_wsh
    ld      de, __p256_N
    ld      c, 0
    call    p256_reduce_top             ; bits2octets: h mod n
    ld      hl, PF0
    call    p256_wsh
    ld      de, DK_H1
    call    p256_wsd
    call    p256_rev32
    xor     a, a
    call    .Ldk_round                  ; step d/e
    ld      a, 1
    call    .Ldk_round                  ; step f/g
.Ldk_gen:
    ld      hl, DK_V
    call    p256_wsh
    ld      de, DK_K
    call    p256_wsd
    ld      bc, DK_V
    call    p256_wsb
    ld      a, 32
    call    p256_hmac                   ; V = HMAC(K, V)
    ld      hl, DK_V
    call    p256_wsh
    ld      de, __p256_k
    call    p256_wsd
    ld      bc, 32
    ldir
    ld      hl, PF0
    call    p256_wsh
    ld      de, __p256_k
    call    p256_wsd
    ld      iy, __p256_N
    ld      c, 1
    call    p256_import_be              ; accept iff 1 <= k < n
    or      a, a
    ret     nz
; p256_det_k_continue: entry point for r=0/s=0 retry (RFC 6979 §3.2 step h.3).
; K/V state in DK_K/DK_V must be valid before calling.
p256_det_k_continue:
    xor     a, a
    ld      (hm_ok), a                  ; slots may be clobbered by the ladder
    ld      hl, DK_V
    call    p256_wsh
    ld      de, DK_RFC
    call    p256_wsd
    ld      bc, 32
    ldir
    ld      (de), a                     ; V || 0x00
    ld      hl, DK_K
    call    p256_wsh
    ld      de, DK_K
    call    p256_wsd
    ld      bc, DK_RFC
    call    p256_wsb
    ld      a, 33
    call    p256_hmac                   ; K = HMAC(K, V || 0x00)
    xor     a, a
    ld      (hm_ok), a                  ; K changed
    ld      hl, DK_V
    call    p256_wsh
    ld      de, DK_K
    call    p256_wsd
    ld      bc, DK_V
    call    p256_wsb
    ld      a, 32
    call    p256_hmac                   ; V = HMAC(K, V)
    jp      .Ldk_gen
; In: A = separator byte.  K = HMAC(K, V||A||priv||h1); V = HMAC(K, V).
.Ldk_round:
    push    af
    ld      hl, DK_V
    call    p256_wsh
    ld      de, DK_RFC
    call    p256_wsd
    ld      bc, 32
    ldir
    pop     af
    ld      (de), a
    inc     de
    ld      hl, (dk_priv)
    ld      bc, 32
    ldir
    ld      hl, DK_H1
    call    p256_wsh
    ld      bc, 32
    ldir
    ld      hl, DK_K
    call    p256_wsh
    ld      de, DK_K
    call    p256_wsd
    ld      bc, DK_RFC
    call    p256_wsb
    ld      a, 97
    call    p256_hmac
    xor     a, a
    ld      (hm_ok), a                  ; K changed
    ld      hl, DK_V
    call    p256_wsh
    ld      de, DK_K
    call    p256_wsd
    ld      bc, DK_V
    call    p256_wsb
    ld      a, 32
    jp      p256_hmac

; bool tls_p256_sign(uint8_t sig[64], const uint8_t hash[32],
;                    const uint8_t priv[32])
; Stack: (ix+6)=sig, (ix+9)=hash, (ix+12)=priv.  Out: A = 1/0.
;
; KEY-RESIDUE CONTRACT (callers MUST honour):
;  - The RFC 6979 HMAC-SHA-256 work (p256_det_k) is bracketed below by
;    tls_crypto_guard_enable/disable, so the SHA-256 stack frames (which
;    lay below this function's SP) are scrubbed before the ladder runs.
;    The guard is entered AFTER p256_di, so it records "interrupts off"
;    and its disable does not ei mid-sign; p256_exit restores IFF1.
;  - Frames of the later internal routines (ladder, bingcd, ...) and
;    this function's own stack use are NOT scrubbed here.  Callers must
;    ensure the stack is scrubbed via tls_crypto_guard after return,
;    i.e. wrap the call: tls_crypto_guard_enable(); tls_p256_sign(...);
;    tls_crypto_guard_disable();
;  - _sprng_sha_mbuffer (the 256-byte SHA-256 message schedule in the
;    .saferam.rng overlay at 0xE30800) would otherwise keep the schedule of
;    the last compressed HMAC block (K/V-derived): tls_crypto_guard_disable
;    scrubs only the stack and p256_exit only __p256_scratch.  It is
;    therefore zeroed explicitly right after p256_det_k.  sha256.s keeps no
;    other state in saferam (its context is DK_CTX, wiped by p256_exit).
_tls_p256_sign_core:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_di
    ld      hl, (ix + 6)
    call    p256_null
    jp      z, .Lsg_fail
    ld      hl, (ix + 9)
    call    p256_null
    jp      z, .Lsg_fail
    ld      hl, (ix + 12)
    call    p256_null
    jp      z, .Lsg_fail
    ld      hl, PF0
    call    p256_wsh
    ld      de, (ix + 12)
    ld      iy, __p256_N
    ld      c, 1
    call    p256_import_be              ; 1 <= d < n
    or      a, a
    jp      z, .Lsg_fail
    ld      hl, (ix + 9)
    ld      (dk_hash), hl
    ld      hl, (ix + 12)
    ld      (dk_priv), hl
; RFC 6979 §3.2 step h.3: if r=0 or s=0 after scalar multiply, update K/V
; and retry.  The loop label sits here so the retry path re-enters after the
; initial p256_det_k seeding (which must run only once).
.Lsg_try:
    call    _tls_crypto_guard_enable    ; nests inside p256_di: records IFF=0
    call    p256_det_k                  ; k -> __p256_k  (first try: full init)
    call    _tls_crypto_guard_disable   ; scrub SHA-256 frames below SP; no ei
    ld      hl, _sprng_sha_mbuffer      ; wipe the SHA-256 message schedule
    ld      (hl), 0                     ; (W[0..63] of the last HMAC block,
    ld      de, _sprng_sha_mbuffer + 1  ;  K/V-derived) in saferam
    ld      bc, 64 * 4 - 1
    ldir
.Lsg_scalar:
    ; RFC 6979's SHA-256 (.sha256.reloc + .saferam.rng scratch) reuses the
    ; fast-RAM window: reload the MAC blocks before any field multiply.
    call    p256_reloc_load
    ld      hl, __p256_saved0
    call    p256_wsh
    ld      de, __p256_k
    call    p256_wsd
    call    p256_comb_mul               ; R = k G (fixed-base comb)
    ld      hl, __p256_saved0
    call    p256_wsh
    ld      de, __p256_x
    call    p256_wsd
    ld      bc, 0
    call    p256_affine_export
    or      a, a
    jp      z, .Lsg_fail
    ; Order arithmetic on plain residues: r, d, e < n; one OMUL by R^2
    ; turns r d into a plain product, and k^-1 comes back as k^-1 R, so
    ; s = OMUL(k^-1 R, e + r d) is plain too.
    ld      hl, __p256_x
    call    p256_wsh
    ld      de, PF2
    call    p256_wsd
    call    p256_rev32
    ld      hl, PF2
    call    p256_wsh
    ld      de, __p256_N
    ld      c, 0
    call    p256_reduce_top             ; f2 = r = x mod n
    ld      hl, (ix + 12)
    ld      de, PF3
    call    p256_wsd
    call    p256_rev32                  ; f3 = d (1 <= d < n checked above)
    ld      hl, (ix + 9)
    ld      de, PF4
    call    p256_wsd
    call    p256_rev32
    ld      hl, PF4
    call    p256_wsh
    ld      de, __p256_N
    ld      c, 0
    call    p256_reduce_top             ; f4 = e = hash mod n
    OMUL    PF6, PF2, WC_N_R2           ; r R
    OMUL    PF6, PF6, PF3               ; r d
    OADD    PF6, PF6, PF4               ; e + r d
    ld      hl, __p256_k
    call    p256_wsh
    ld      de, PF8
    call    p256_wsd
    call    p256_rev32                  ; f8 = k (LE)
    call    p256_ct_bingcd              ; f11 = k^-1 R
    OMUL    PF6, PF6, PF11              ; s = k^-1 (e + r d)
    ld      hl, PF2
    call    p256_wsh
    call    p256_ct_is_zero
    inc     a
    jp      z, .Lsg_retry               ; r == 0: RFC 6979 §3.2 step h.3
    ld      hl, PF6
    call    p256_wsh
    call    p256_ct_is_zero
    inc     a
    jp      z, .Lsg_retry               ; s == 0: RFC 6979 §3.2 step h.3
    ld      hl, PF2
    call    p256_wsh
    ld      de, (ix + 6)
    call    p256_rev32
    ld      hl, (ix + 6)
    ld      de, 32
    add     hl, de
    ex      de, hl
    ld      hl, PF6
    call    p256_wsh
    call    p256_rev32
    ld      a, 1
    jp      p256_exit
.Lsg_retry:
    ; r=0 or s=0: advance K/V per RFC 6979 §3.2 step h.3, then retry.
    ; DK_K/DK_V live in __p256_pq (see the DK_* equates), which the ladder
    ; and p256_ct_bingcd never touch, so they still hold the exact state the
    ; last p256_det_k / p256_det_k_continue produced.
    call    _tls_crypto_guard_enable
    call    p256_det_k_continue         ; update K/V, generate new k
    call    _tls_crypto_guard_disable
    ld      hl, _sprng_sha_mbuffer
    ld      (hl), 0
    ld      de, _sprng_sha_mbuffer + 1
    ld      bc, 64 * 4 - 1
    ldir
    jp      .Lsg_scalar
.Lsg_fail:
    xor     a, a
    jp      p256_exit

; ===========================================================================
; Relocated field-multiply code (fast RAM at 0xE30800).
;
; The field multiply is ~90% of every P-256 operation and is fetch-bound, so
; it runs from the shared safe-RAM window instead of flash.  The 32-term MAC
; block, the looped column engines (p256_mulw / p256_sqw) with their final
; reduction (p256_addcw), the byte selects (p256_point_select /
; p256_select_b) and the table-scan kernel (p256_scan_k) form ONE overlay
; member, copied in once per public entry by p256_di and again in
; tls_p256_sign after RFC 6979 (whose SHA-256 uses .sha256.reloc and the
; .saferam.rng scratch in the same window).  Between a load and the public
; entry's return nothing else may run from or write to the window; every
; P-256 entry point runs with interrupts disabled and calls no other overlay
; consumer outside the reloaded RFC 6979 bracket.  The multiply operand
; buffers (.p256.fast.scratch, nobits) follow the image in the window;
; every load zeroes them.
;
; The image references only addresses inside the window (its own labels,
; the patched MAC call operands, .p256.fast.scratch), which the assembler
; resolves against the run VMA, so the copied image is callable as-is.  The
; engines patch their own `call` operands (MAC entries, a function of the
; public column index only).
; ===========================================================================
.section .p256.mul.reloc, "ax", @progbits
_p256_reloc_run_start:

; 32-term MAC block: term n is acc += (ix+n) * (iy-n).  Each term is exactly
; 9 bytes (3+3+2+1); the entry for a c-term column is p256_mac_mul_end - 9*c.
; Uses only D, E, HL, IX, IY (read-only).  BC and A are preserved.
p256_mac_mul:
.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    ld      d, (ix + \n)
    ld      e, (iy - \n)
    mlt     de
    add     hl, de
.endr
p256_mac_mul_end:
    ret

; Column tails (see p256_mul_p): HL += 255 - q[k-28] + q[k-12] + q[k-24]
; (+ q[k-32] in phase 2), store the low byte, load the carry via mm_acc2
; (byte 3 always 0; interrupt-safe, nothing below SP), step the pointer.
; Phase 1 (k < 32): IX = mm_acopy + k - 31, q[k] = low byte; the cell is
; (\r + \dc).  The last add never carries (CF = 0 on exit).
.macro P256_TAIL1 r, dc, carry=hl
    ld      d, 0
    ld      e, (ix + MW_Q + 31 - 12)
    add     hl, de
.ifc \carry,hl
    ; Multiply only: B = 32-k. For k < 24 both q terms are zero,
    ; so add just the 255 bias. Square uses B for secret carry data.
    ld      e, 255
    ld      a, b
    cp      a, 9
    jr      nc, .Lbias\@
.endif
    ld      e, (ix + MW_Q + 31 - 24)
    add     hl, de
    ld      a, (ix + MW_Q + 31 - 28)
    cpl
    ld      e, a
.Lbias\@:
    add     hl, de
    ld      (ix + MW_Q + 31), l
    ld      (\r + \dc), hl
    ld      \carry, (\r + \dc + 1)
    inc     ix
.endm
; Phase 2 (k >= 32): IY = mm_acopy + \base + k, t[k-32] = low byte; the
; cell is (IX + MW_C), IX = mm_acopy.
.macro P256_TAIL2 base, carry=hl
    ld      d, 0
    ld      a, (iy + MW_Q - \base - 28)
    cpl
    ld      e, a
    add     hl, de
    ld      e, (iy + MW_Q - \base - 12)
    add     hl, de
    ld      e, (iy + MW_Q - \base - 24)
    add     hl, de
    ld      e, (iy + MW_Q - \base - 32)
    add     hl, de
    ld      (iy + MW_T - \base - 32), l
    ld      (ix + MW_C), hl
    ld      \carry, (ix + MW_C + 1)
    inc     iy
.endm

; p256_mulw: column engine of p256_mul_p.  Entered by jp with the stack
; holding [out, IX] above the caller's return address and a, b in mm_acopy,
; mm_bcopy.  HL' = MAC entry (stepped by DE' = -9 / +9), B = column count.
p256_mulw:
    ld      ix, mm_acopy - 31
    ld      iy, mm_bcopy + 31
    exx
    ld      hl, p256_mac_mul_end
    ld      de, -9
    exx
    ld      hl, 1               ; H_-1 = 1 (bias)
    ld      b, 32
.Lmw1:                          ; columns 0..31: k + 1 terms
    exx
    add     hl, de
    ld      (.Lmw1c + 1), hl
    exx
.Lmw1c:
    call    p256_mac_mul_end    ; operand patched above
    P256_TAIL1 iy, MW_C - MW_B - 31
    djnz    .Lmw1
    dec     ix                  ; mm_acopy
    inc     iy                  ; mm_bcopy + 32
    exx
    ld      de, 9
    exx
    ld      b, 32
.Lmw2:                          ; columns 32..63: 63 - k terms
    exx
    add     hl, de
    ld      (.Lmw2c + 1), hl
    exx
.Lmw2c:
    call    p256_mac_mul_end    ; operand patched above
    P256_TAIL2 MW_B
    djnz    .Lmw2
    ; fall through

; Final reduction: HL = H_63 = top + 1, t in mm_t, IX = mm_acopy, stack
; [out, IX].  out = (top:t >= p) ? top:t - p : t, as two p256_addcw passes
; (all-ones mask for the carry of t + c, then the real mask).
.Lw_final:
    ld      a, l
    dec     a
    neg                         ; A = top ? 0xFF : 0
    pop     iy                  ; out
    push    af
    scf
    sbc     hl, hl              ; M = 0xFFFFFF
    call    p256_addcw          ; CF = carry(t + c) = (t >= p)
    pop     bc                  ; B = top mask (flags kept)
    sbc     a, a
    or      a, b
    add     a, a
    sbc     hl, hl              ; M = (t >= p) | top ? 0xFFFFFF : 0
    call    p256_addcw          ; out = t + (c & M) mod 2^256
    pop     ix
    ret

; p256_addcw: (IY) = t + (c & M) mod 2^256 and CF = carry-out, where
; c = 2^256 - p, as 24-bit limbs (LE) 000001, 0 x3, FFFFFF x4, FFFFFE,
; 0000FF, then bytes 00 00.  In: HL = M (0 or 0xFFFFFF), IX = mm_acopy
; (t at IX + MW_T), IY = out.  Clobbers AF, BC, DE, HL.  Branch-free; the
; mask only touches constants.
p256_addcw:
    push    hl
    pop     bc                  ; BC = M
    ld      de, 0
    ld      e, c
    push    de                  ; M & 0000FF   (limb 9)
    ld      a, l
    and     a, 0xFE
    ld      l, a
    push    hl                  ; M & FFFFFE   (limb 8)
    ld      a, c
    and     a, 0x01
    ld      e, a                ; DE = M & 1   (limb 0)
    ld      hl, (ix + MW_T + 0)
    add     hl, de
    ld      (iy + 0), hl
    ld      e, d                ; DE = 0
.irp i, 1,2,3
    ld      hl, (ix + MW_T + 3*\i)
    adc     hl, de
    ld      (iy + 3*\i), hl
.endr
.irp i, 4,5,6,7
    ld      hl, (ix + MW_T + 3*\i)
    adc     hl, bc
    ld      (iy + 3*\i), hl
.endr
    pop     de
    ld      hl, (ix + MW_T + 24)
    adc     hl, de
    ld      (iy + 24), hl
    pop     de                  ; D = 0
    ld      hl, (ix + MW_T + 27)
    adc     hl, de
    ld      (iy + 27), hl
    ld      a, (ix + MW_T + 30)
    adc     a, d
    ld      (iy + 30), a
    ld      a, (ix + MW_T + 31)
    adc     a, d
    ld      (iy + 31), a
    ret

; p256_sqw: column engine of p256_sq_p (a in mm_acopy, stack as p256_mulw).
; Same pointer scheme as p256_mulw with b = a (IY = mm_acopy + 31, then
; mm_acopy + k); pairs (2j, 2j+1) share one MAC entry in phase 2 and step
; it by one term between the two columns in phase 1.  Alternate set: HL' =
; MAC entry, DE' = step, BC' = &a[j]; AF' (the other A) counts pairs.
p256_sqw:
    ld      ix, mm_acopy - 31
    ld      iy, mm_acopy + 31
    ld      bc, 1               ; H_-1 = 1, tails load carry directly into BC
    exx
    ld      hl, p256_mac_mul_end
    ld      de, -9
    ld      bc, mm_acopy
    ld      a, 16
.Lsw1:                          ; pairs j = 0..15: j and j + 1 terms
    ex      af, af'
    ld      (.Lsw1e + 1), hl
    add     hl, de
    ld      (.Lsw1o + 1), hl
    ld      a, (bc)             ; a[j]
    inc     bc
    exx
    or      a, a
    sbc     hl, hl
.Lsw1e:
    call    p256_mac_mul_end    ; operand patched above
    add     hl, hl
    add     hl, bc
    ld      d, a
    ld      e, a
    mlt     de
    add     hl, de              ; + a[j]^2
    P256_TAIL1 iy, MW_C - 31, bc
    sbc     hl, hl              ; CF = 0 after the tail
.Lsw1o:
    call    p256_mac_mul_end    ; operand patched above
    add     hl, hl
    add     hl, bc
    P256_TAIL1 iy, MW_C - 31, bc
    exx
    ex      af, af'
    dec     a
    jr      nz, .Lsw1
    dec     ix                  ; mm_acopy
    inc     iy                  ; mm_acopy + 32
    ld      de, 9
    add     hl, de              ; entry for 15 terms
    ld      a, 16
.Lsw2:                          ; pairs j = 16..31: 31 - j terms
    ex      af, af'
    ld      (.Lsw2e + 1), hl
    ld      (.Lsw2o + 1), hl
    add     hl, de
    ld      a, (bc)             ; a[j]
    inc     bc
    exx
    or      a, a
    sbc     hl, hl
.Lsw2e:
    call    p256_mac_mul_end    ; operand patched above
    add     hl, hl
    add     hl, bc
    ld      d, a
    ld      e, a
    mlt     de
    add     hl, de              ; + a[j]^2
    P256_TAIL2 0, bc
    sbc     hl, hl              ; CF = 0 after the tail
.Lsw2o:
    call    p256_mac_mul_end    ; operand patched above
    add     hl, hl
    add     hl, bc
    P256_TAIL2 0, bc
    exx
    ex      af, af'
    dec     a
    jr      nz, .Lsw2
    exx
    ld      l, c                ; final reduction consumes only L
    jp      .Lw_final

; p256_point_select: out = mask ? b : a  (96 bytes).
; In: HL=a, DE=b, IY=out, C=mask (0x00/0xFF).  out may alias a or b.
; Clobbers AF, B, DE, HL, IY.  Falls through into p256_select_b (same, B =
; byte count; ecc_curve.inc, ECC_SELECT_B).
p256_point_select:
    ld      b, 96
    ECC_SELECT_B p256

; p256_scan_k: (HL) |= (DE) & C over 2*B bytes, the comb / ECDH table-scan byte
; loop (ecc_curve.inc, ECC_SCAN_K; reached through .Lwl_or).
    ECC_SCAN_K p256_scan_k, 2
_p256_reloc_run_end:
_p256_mul_reloc_run_start = _p256_reloc_run_start
_p256_mul_reloc_run_end = _p256_reloc_run_end

.text

; p256_reloc_load: copy the whole .p256.mul.reloc member (MAC block, column
; engines, selects, scan kernel) into the fast-RAM window, unconditionally,
; and zero the .p256.fast.scratch tail that follows it.  Called from
; p256_di (every public entry, interrupts off) and after RFC 6979 in
; tls_p256_sign.  Any other overlay consumer (.sha256.reloc, RNG, AES, ...)
; that runs in between MUST be followed by another call.
; Clobbers BC, DE, HL.  Preserves AF, IX, IY.
p256_reloc_load:
    ld      hl, _p256_mul_reloc_load_start
    ld      de, _p256_mul_reloc_run_start
    ld      bc, _p256_mul_reloc_len
    ldir
    ; Zero the field-multiply scratch that follows the image: secret hygiene,
    ; the zero pads and mm_acc2[3] = 0 (other window users dirty them).
    ld      hl, __p256_fast_scratch_start
    ld      (hl), 0
    ld      de, __p256_fast_scratch_start + 1
    ld      bc, P256_FAST_SCRATCH_LEN - 1
    ldir
    ret

; ===========================================================================
; Test/profiling shims (C ABI) -- assembled only with --defsym P256_TEST=1.
; ===========================================================================
.ifdef P256_TEST
    .section .text.__p256_test,"ax",@progbits
    globl   _p256_test_mont_mul
    .type   _p256_test_mont_mul, @function
    globl   _p256_test_fe_mul
    .type   _p256_test_fe_mul, @function
    globl   _p256_test_fe_sq
    .type   _p256_test_fe_sq, @function
    globl   _p256_test_fe_add
    .type   _p256_test_fe_add, @function
    globl   _p256_test_fe_sub
    .type   _p256_test_fe_sub, @function
    globl   _p256_test_mod_add
    .type   _p256_test_mod_add, @function
    globl   _p256_test_mod_sub
    .type   _p256_test_mod_sub, @function
    globl   _p256_test_inv
    .type   _p256_test_inv, @function
    globl   _p256_test_point_double
    .type   _p256_test_point_double, @function
    globl   _p256_test_point_add
    .type   _p256_test_point_add, @function
    globl   _p256_test_scalar_mul
    .type   _p256_test_scalar_mul, @function
    globl   _p256_test_madd_vt
    .type   _p256_test_madd_vt, @function
    globl   _p256_test_jadd_vt
    .type   _p256_test_jadd_vt, @function
    globl   _p256_test_inv_vt
    .type   _p256_test_inv_vt, @function

.Lt_ctx:                        ; A = 0 -> p, else n
    or      a, a
    jp      z, p256_ctx_p
    jp      p256_ctx_n

; The field engines use the alternate register set, which the TI-OS
; interrupt handler clobbers; shims that bypass p256_di run their body with
; interrupts off.  .Lt_di: IFF1 -> p256_di_save, di (clobbers AF).
; .Lt_ei: restore IFF1 (preserves AF).
.Lt_di:
    ld      a, i                ; PV = IFF1
    di
    ld      a, 0
    jp      po, .Lt_di0
    inc     a
.Lt_di0:
    ld      (p256_di_save), a
    ret
.Lt_ei:
    push    af
    ld      a, (p256_di_save)
    or      a, a
    jr      z, .Lt_ei0
    ei
.Lt_ei0:
    pop     af
    ret

; void p256_test_mont_mul(uint8_t *out, const uint8_t *a, const uint8_t *b,
;                         uint8_t use_n)     (likewise mod_add, mod_sub)
_p256_test_mont_mul:
    ld      iy, p256_mont_core
    jr      .Lt_binop
_p256_test_mod_add:
    ld      iy, p256_modadd_core
    jr      .Lt_binop
_p256_test_mod_sub:
    ld      iy, p256_modsub_core
.Lt_binop:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_reloc_load     ; shims bypass p256_di (mont_core MAC block)
    push    iy
    ld      a, (ix + 15)
    call    .Lt_ctx
    pop     iy
    ld      bc, (ix + 6)
    ld      hl, (ix + 9)
    ld      de, (ix + 12)
    call    .Lt_jp_iy
    pop     ix
    ret
.Lt_jp_iy:
    jp      (iy)

; void p256_test_fe_mul(uint8_t *out, const uint8_t *a, const uint8_t *b)
; void p256_test_fe_sq(uint8_t *out, const uint8_t *a)      (p-specific paths)
_p256_test_fe_mul:
    ld      iy, p256_mul_p
    jr      .Lt_fe
_p256_test_fe_add:
    ld      iy, p256_fe_add
    jr      .Lt_fe
_p256_test_fe_sub:
    ld      iy, p256_fe_sub
    jr      .Lt_fe
_p256_test_fe_sq:
    ld      iy, p256_sq_p
.Lt_fe:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_reloc_load     ; shims bypass p256_di
    call    .Lt_di
    ld      bc, (ix + 6)
    ld      hl, (ix + 9)
    ld      de, (ix + 12)       ; ignored by fe_sq
    call    .Lt_jp_iy
    call    .Lt_ei
    pop     ix
    ret

; void p256_test_inv(uint8_t *out, const uint8_t *a, uint8_t use_n)
;   use_n = 0: out = a^-1 R mod p for a Montgomery a, 1 <= a < p
;   (p256_ct_inv_p).  use_n != 0: out = a^-1 R mod n for a plain LE a,
;   1 <= a < n (p256_ct_bingcd).
_p256_test_inv:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_reloc_load     ; shims bypass p256_di
    call    .Lt_di
    ld      bc, (ix + 6)
    ld      hl, (ix + 9)
    push    bc
    ld      de, PF8
    call    p256_wsd
    ld      bc, 32
    ldir
    ld      a, (ix + 12)
    or      a, a
    jr      nz, .Lti_n
    call    p256_ct_inv_p
    jr      .Lti_out
.Lti_n:
    call    p256_ct_bingcd
.Lti_out:
    ld      hl, PF11
    call    p256_wsh
    pop     de
    ld      bc, 32
    ldir
.Lt_ret:
    call    .Lt_ei
    pop     ix
    ret

; void p256_test_point_double(uint8_t out[96], const uint8_t in[96])
_p256_test_point_double:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_reloc_load     ; shims bypass p256_di
    call    .Lt_di
    ld      hl, (ix + 9)
    ld      de, __p256_saved0
    call    p256_wsd
    ld      bc, 96
    ldir
    ld      hl, (ix + 6)
    call    p256_point_double
    jr      .Lt_ret

; void p256_test_point_add(uint8_t out[96], const uint8_t p[96],
;                          const uint8_t q[96])
_p256_test_point_add:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_reloc_load     ; shims bypass p256_di
    call    .Lt_di
    ld      hl, (ix + 9)
    ld      de, __p256_saved0
    call    p256_wsd
    ld      bc, 96
    ldir
    ld      hl, (ix + 12)
    ld      de, __p256_saved1
    call    p256_wsd
    ld      bc, 96
    ldir
    ld      hl, (ix + 6)
    call    p256_point_add
    jr      .Lt_ret

; void p256_test_scalar_mul(uint8_t out[96], const uint8_t k_be[32],
;                           const uint8_t point[96])
; out, k_be and point must be caller buffers (not p256 scratch).
; Runs p256_ws_mul: requires 1 <= k < n and a point with Z = R.
_p256_test_scalar_mul:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_reloc_load     ; shims bypass p256_di
    call    .Lt_di
    ld      hl, (ix + 12)
    ld      de, __p256_pq
    call    p256_wsd
    ld      bc, 96
    ldir
    ld      de, (ix + 9)
    call    p256_ws_mul
    ld      hl, __p256_pq
    call    p256_wsh
    ld      de, (ix + 6)
    ld      bc, 96
    ldir
    jp      .Lt_ret

; uint8_t p256_test_madd_vt(uint8_t out[96], const uint8_t acc[96],
;                           const uint8_t a[96], uint8_t acc_inf)
;   a: affine X||Y in the first 64 bytes (all 96 are copied).
; uint8_t p256_test_jadd_vt(uint8_t out[96], const uint8_t acc[96],
;                           const uint8_t t[96], uint8_t acc_inf)
; Return the resulting vs_inf (1 = result is O).
_p256_test_madd_vt:
    ld      iy, p256_point_add_affine
    jr      .Lt_vtadd
_p256_test_jadd_vt:
    ld      iy, p256_point_add_vt
.Lt_vtadd:
    push    ix
    ld      ix, 0
    add     ix, sp
    call    p256_reloc_load     ; shims bypass p256_di
    call    .Lt_di
    push    iy
    ld      hl, (ix + 9)
    ld      de, __p256_saved0
    call    p256_wsd
    ld      bc, 96
    ldir
    ld      hl, (ix + 12)
    ld      de, __p256_saved1
    call    p256_wsd
    ld      bc, 96
    ldir
    ld      a, (ix + 15)
    ld      (vs_inf), a
    pop     iy
    call    .Lt_jp_iy
    ld      hl, __p256_saved0
    call    p256_wsh
    ld      de, (ix + 6)
    ld      bc, 96
    ldir
    ld      a, (vs_inf)
    call    .Lt_ei
    pop     ix
    ret

; void p256_test_inv_vt(uint8_t out[32], const uint8_t a[32],
;                       const uint8_t c[32], uint8_t use_n)
;   out = c a^-1 mod (use_n ? n : p), plain LE integers, 1 <= a < m, c < m.
_p256_test_inv_vt:
    push    ix
    ld      ix, 0
    add     ix, sp
    ld      hl, (ix + 9)
    ld      bc, (ix + 6)
    ld      de, (ix + 12)
    ld      iy, __p256_P
    ld      a, (ix + 15)
    or      a, a
    jr      z, .Lt_iv
    ld      iy, __p256_N
.Lt_iv:
    call    p256_inv_vt
    pop     ix
    ret

; bool p256_test_retry_k(uint8_t out_k[32], const uint8_t hash[32],
;                        const uint8_t priv[32])
; Reproduces the RFC 6979 §3.2 step h.3 path of tls_p256_sign: derive the
; first nonce, clobber every byte of the ladder scratch (r0, r1, saved0,
; saved1, rt) exactly as the scalar multiply and the modular inverse do, then
; advance K/V and derive the retry nonce.  A correct implementation returns
; the second RFC 6979 nonce; if K/V were kept in the ladder scratch the
; result would be unrelated to it.
    globl   _p256_test_retry_k
    .type   _p256_test_retry_k, @function
_p256_test_retry_k:
    push    ix
    ld      ix, 0
    add     ix, sp
    ld      hl, (ix + 6)
    call    p256_null
    jr      z, .Ltrk_fail
    ld      hl, (ix + 9)
    call    p256_null
    jr      z, .Ltrk_fail
    ld      hl, (ix + 12)
    call    p256_null
    jr      z, .Ltrk_fail
    call    p256_di
    ld      hl, (ix + 9)
    ld      (dk_hash), hl
    ld      hl, (ix + 12)
    ld      (dk_priv), hl
    call    p256_det_k              ; first nonce (K/V now seeded)
    ld      hl, __p256_r0           ; simulate the ladder + k^-1 scratch use
    call    p256_wsh
    ld      a, 0x5A
    ld      (hl), a
    ld      de, __p256_r0 + 1
    call    p256_wsd
    ld      bc, 96 * 5 - 1          ; r0, r1, saved0, saved1, rt
    ldir
    call    p256_det_k_continue     ; advance K/V, derive the retry nonce
    ld      hl, __p256_k
    call    p256_wsh
    ld      de, (ix + 6)
    ld      bc, 32
    ldir
    ld      a, 1
    jp      p256_exit
.Ltrk_fail:
    xor     a, a
    pop     ix
    ret
.endif

    .section .note.GNU-stack,"",@progbits

; Size of the heap workspace (ecc_ws.c allocates it per public call).
    .section .rodata._tls_p256_ws_len,"a",@progbits
    globl  _tls_p256_ws_len
_tls_p256_ws_len:
    .d24    __p256_WS_LEN
