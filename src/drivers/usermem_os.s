.assume adl=1

.section .text,"ax",@progbits

.equ ti.flags, 0xD00080
.equ ti.InsertMem, 0x020514
.equ ti.DelMem, 0x020590

globl _usermem_os_insert
.type _usermem_os_insert,@function

; void usermem_os_insert(void *at, size_t size)
; Open size bytes of RAM at `at`, shifting everything above it (variable
; data, VAT pointers) up. The caller checks free RAM first: InsertMem
; doesn't.
_usermem_os_insert:
	ld	iy, 0
	add	iy, sp
	ld	de, (iy + 3)		; at
	ld	hl, (iy + 6)		; size
	push	ix
	ld	iy, ti.flags
	call	ti.InsertMem
	pop	ix
	ret

globl _usermem_os_delete
.type _usermem_os_delete,@function

; void usermem_os_delete(void *at, size_t size)
; Remove size bytes at `at`, shifting everything above it down.
_usermem_os_delete:
	ld	iy, 0
	add	iy, sp
	ld	hl, (iy + 3)		; at
	ld	de, (iy + 6)		; size
	push	ix
	ld	iy, ti.flags
	call	ti.DelMem
	pop	ix
	ret

.section .note.GNU-stack,"",@progbits
