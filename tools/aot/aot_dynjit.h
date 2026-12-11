/* SPDX-License-Identifier: GPL-2.0-or-later
 * Chrix Checked Online Native x86-64 -> x86-64 DynJIT Engine (freestanding C17).
 *
 * Security & architecture invariants:
 *  - Single-process safe model; guest bytes NEVER execute directly on the host CPU.
 *  - Strict W^X: committed code slabs are PAGE_READWRITE only during compilation
 *    and flipped to PAGE_EXECUTE_READ before any generated instruction executes.
 *    No PAGE_EXECUTE_READWRITE mapping is ever requested.
 *  - Every guest memory read/write emits the exact checked 1-branch Sv48 soft-TLB
 *    check strictly bounded within [ram_first, ram_end) (+ read-only zero page).
 *  - Every compiled guest 4 KiB page is marked in g_is_code_frame[] and synced to
 *    C# Mmu via AOT_EXIT_MARKCODE; write_tlb NEVER caches code frames; any write
 *    to a code frame increments g_frame_gen[pg] + g_global_smc_epoch and exits
 *    cleanly at the exact next RIP (AOT_EXIT_SMC).
 *  - Zero CRT dependencies, zero callbacks into C#, SMP-safe per-vCPU code caches.
 */
#ifndef CHRIX_AOT_DYNJIT_H
#define CHRIX_AOT_DYNJIT_H

#include <stdint.h>
#include <stddef.h>

#define AOT_DYNJIT_ENTRY_ID    0xFFFFFFFFu
#define DYN_RESERVE_BYTES      (512u * 1024u * 1024u)
#define DYN_MAX_USED_BYTES     (448u * 1024u * 1024u)
#define DYN_SLAB_BYTES         (256u * 1024u)
#define DYN_TAB_SETS           131072u
#define DYN_TAB_WAYS           8u
#define DYN_TAB_MASK           (DYN_TAB_SETS - 1u)
#define DYN_MAX_INSNS          128
#define DYN_MAX_BBS            24
#define DYN_MAX_COLD           512
#define DYN_MAX_LINKS          524288u

/* Win32 VirtualAlloc/VirtualProtect/VirtualFree constants & signatures */
#define DYN_MEM_COMMIT         0x00001000u
#define DYN_MEM_RESERVE        0x00002000u
#define DYN_MEM_RELEASE        0x00008000u
#define DYN_PAGE_NOACCESS      0x01u
#define DYN_PAGE_READWRITE     0x04u
#define DYN_PAGE_EXECUTE_READ  0x20u

typedef void *(__stdcall *DynVAllocFn)(void *addr, size_t size, uint32_t alloc_type, uint32_t protect);
typedef int   (__stdcall *DynVProtectFn)(void *addr, size_t size, uint32_t new_protect, uint32_t *old_protect);
typedef int   (__stdcall *DynVFreeFn)(void *addr, size_t size, uint32_t free_type);
typedef int   (*DynEnterFn)(AotState *st, AotCtx *ctx, void *code_ptr);

/* Helper table indices stored in AotCtx::dyn_helpers[] */
enum {
    DYN_H_READ1_SLOW      = 0,
    DYN_H_READ2_SLOW      = 1,
    DYN_H_READ4_SLOW      = 2,
    DYN_H_READ8_SLOW      = 3,
    DYN_H_WRITE1_SLOW     = 4,
    DYN_H_WRITE2_SLOW     = 5,
    DYN_H_WRITE4_SLOW     = 6,
    DYN_H_WRITE8_SLOW     = 7,
    DYN_H_READ16_SLOW     = 8,
    DYN_H_WRITE16_SLOW    = 9,
    DYN_H_PROBE_WRITE     = 10,
    DYN_H_EXIT            = 11,
    DYN_H_DISPATCH        = 12,
    DYN_H_SHIFT           = 13,
    DYN_H_AUX             = 14,
    DYN_H_AUX2            = 15,
    DYN_H_CROSS_CHECK     = 16,
    DYN_H_STK_READ8_SLOW  = 17,
    DYN_H_STK_WRITE8_SLOW = 18,
    DYN_H_LINK_RESOLVE    = 19,
    DYN_H_DISPATCH_RES    = 20,
    DYN_H_READ32_SLOW     = 21,
    DYN_H_WRITE32_SLOW    = 22,
};

/* Aux opcodes for dyn_aux_helper(st, ctx, packed_op, arg) */
enum {
    DYN_AUX_IMUL_F    = 1,
    DYN_AUX_MULDIV    = 2,
    DYN_AUX_UCOMI_F64 = 3,
    DYN_AUX_UCOMI_F32 = 4,
    DYN_AUX_REP_MOVS  = 5,
    DYN_AUX_REP_STOS  = 6,
    DYN_AUX_LOCK_RMW  = 7,
    DYN_AUX_CMPXCHG   = 8,
    DYN_AUX_XADD      = 9,
    DYN_AUX_XCHG_MEM  = 10,
    DYN_AUX_SHLD_SHRD = 11,
    DYN_AUX_BSF_BSR   = 12,
    DYN_AUX_TZ_LZCNT  = 13,
    DYN_AUX_POPCNT    = 14,
    DYN_AUX_SHA       = 15,
    DYN_AUX_AES       = 16,
};

typedef struct DynLinkSlot {
    uint64_t exec_gen;
    void    *target;
} DynLinkSlot;
_Static_assert(sizeof(DynLinkSlot) == 16, "DynLinkSlot must be 16 bytes");

typedef struct DynBlockEnt {
    uint64_t pc;
    void    *code;
    uint32_t frame;
    uint32_t frame_gen;
} DynBlockEnt;

typedef struct __attribute__((aligned(128))) DynVcpuState {
    uint8_t     *base;
    DynLinkSlot *links;          /* strictly PAGE_READWRITE data-only direct-chaining slots */
    uint32_t     link_pos;
    uint32_t     committed;
    uint32_t     slab_start;
    uint32_t     slab_rx_end;    /* high-water mark of RX-sealed pages in current slab (4 KiB aligned) */
    uint32_t     pos;
    uint32_t     rw_page_start;
    uint32_t     rw_page_len;
    uint8_t      active_rx;
    uint8_t      inited;
    uint8_t      failed;
    uint8_t      rr_way;
    DynEnterFn   enter_fn;
    void        *exit_stub;
    void        *dispatch_stub;
    void        *link_stub;
    uint64_t     stat_blocks;
    uint64_t     stat_compiles;
    uint64_t     stat_flushes;
    uint64_t     stat_steps;
    DynBlockEnt *tab;            /* dynamically allocated PAGE_READWRITE 1M-entry 8-way block table (24 MiB) */
    void        *scratch;        /* per-vCPU 64 KiB compile scratch (keeps stack frame < 1 KiB with -mno-stack-arg-probe!) */
} DynVcpuState;

#ifdef CHRIX_AOT_DEFINE_RUNTIME

static DynVAllocFn   g_dyn_valloc   = NULL;
static DynVProtectFn g_dyn_vprotect = NULL;
static DynVFreeFn    g_dyn_vfree    = NULL;
static uint32_t      g_dyn_enabled  = 0u;
static uint32_t      g_dyn_max_used = DYN_MAX_USED_BYTES;
static DynVcpuState  g_dyn_vcpus[AOT_MAX_VCPUS];

/* ---------- Tiny x86-64 Host Machine-Code Emitter ---------- */

typedef struct EmitBuf {
    uint8_t *buf;
    uint32_t pos;
    uint32_t cap;
    int      oom;
} EmitBuf;

static __forceinline void eb_u8(EmitBuf *e, uint8_t v) {
    if (__builtin_expect(e->pos < e->cap, 1)) e->buf[e->pos++] = v;
    else e->oom = 1;
}
static __forceinline void eb_u16(EmitBuf *e, uint16_t v) {
    eb_u8(e, (uint8_t)v); eb_u8(e, (uint8_t)(v >> 8));
}
static __forceinline void eb_u32(EmitBuf *e, uint32_t v) {
    if (__builtin_expect(e->pos + 4u <= e->cap, 1)) {
        __builtin_memcpy(e->buf + e->pos, &v, 4);
        e->pos += 4u;
    } else e->oom = 1;
}
static __forceinline void eb_u64(EmitBuf *e, uint64_t v) {
    if (__builtin_expect(e->pos + 8u <= e->cap, 1)) {
        __builtin_memcpy(e->buf + e->pos, &v, 8);
        e->pos += 8u;
    } else e->oom = 1;
}
static __forceinline void eb_patch32(EmitBuf *e, uint32_t at, int32_t rel) {
    if (at + 4u <= e->cap) __builtin_memcpy(e->buf + at, &rel, 4);
}
static __forceinline void eb_patch_rel_here(EmitBuf *e, uint32_t disp_off) {
    int32_t rel = (int32_t)(e->pos - (disp_off + 4u));
    eb_patch32(e, disp_off, rel);
}
static __forceinline void eb_patch_rel8_here(EmitBuf *e, uint32_t disp_off) {
    if (e->oom || disp_off >= e->cap) return;
    int32_t rel = (int32_t)(e->pos - (disp_off + 1u));
    if (rel < -128 || rel > 127) { e->oom = 1; return; }
    e->buf[disp_off] = (uint8_t)(int8_t)rel;
}

/* Host register IDs */
enum {
    HR_RAX = 0, HR_RCX = 1, HR_RDX = 2, HR_RBX = 3,
    HR_RSP = 4, HR_RBP = 5, HR_RSI = 6, HR_RDI = 7,
    HR_R8  = 8, HR_R9  = 9, HR_R10 = 10, HR_R11 = 11,
    HR_R12 = 12, HR_R13 = 13, HR_R14 = 14, HR_R15 = 15,
};

static __forceinline void em_rex(EmitBuf *e, int w, int r, int x, int b) {
    uint8_t v = 0x40u | (w ? 8u : 0u) | ((r & 8) ? 4u : 0u) | ((x & 8) ? 2u : 0u) | ((b & 8) ? 1u : 0u);
    if (v != 0x40u) eb_u8(e, v);
}
static __forceinline void em_rex_force(EmitBuf *e, int w, int r, int x, int b) {
    uint8_t v = 0x40u | (w ? 8u : 0u) | ((r & 8) ? 4u : 0u) | ((x & 8) ? 2u : 0u) | ((b & 8) ? 1u : 0u);
    eb_u8(e, v);
}
static __forceinline void em_endbr64(EmitBuf *e) {
    eb_u8(e, 0xF3); eb_u8(e, 0x0F); eb_u8(e, 0x1E); eb_u8(e, 0xFA);
}
static __forceinline void em_push(EmitBuf *e, int r) {
    if (r >= 8) eb_u8(e, 0x41);
    eb_u8(e, (uint8_t)(0x50 + (r & 7)));
}
static __forceinline void em_pop(EmitBuf *e, int r) {
    if (r >= 8) eb_u8(e, 0x41);
    eb_u8(e, (uint8_t)(0x58 + (r & 7)));
}
/* [base + disp32/disp8/0] ModRM(+SIB) helper; never uses RIP-rel */
static void em_mem_disp(EmitBuf *e, int reg_field, int base, int32_t disp) {
    int r = reg_field & 7, b = base & 7;
    if (disp == 0 && b != 5) {
        eb_u8(e, (uint8_t)((r << 3) | b));
        if (b == 4) eb_u8(e, 0x24);
    } else if (disp >= -128 && disp <= 127) {
        eb_u8(e, (uint8_t)(0x40 | (r << 3) | b));
        if (b == 4) eb_u8(e, 0x24);
        eb_u8(e, (uint8_t)(int8_t)disp);
    } else {
        eb_u8(e, (uint8_t)(0x80 | (r << 3) | b));
        if (b == 4) eb_u8(e, 0x24);
        eb_u32(e, (uint32_t)disp);
    }
}
/* [base + idx*scale + disp] (scale_pow: 0,1,2,3; idx != RSP) */
static void em_mem_sib(EmitBuf *e, int reg_field, int base, int idx, int scale_pow, int32_t disp) {
    int r = reg_field & 7, b = base & 7, ix = idx & 7;
    uint8_t sib = (uint8_t)((scale_pow << 6) | (ix << 3) | b);
    if (disp == 0 && b != 5) {
        eb_u8(e, (uint8_t)((r << 3) | 4));
        eb_u8(e, sib);
    } else if (disp >= -128 && disp <= 127) {
        eb_u8(e, (uint8_t)(0x40 | (r << 3) | 4));
        eb_u8(e, sib);
        eb_u8(e, (uint8_t)(int8_t)disp);
    } else {
        eb_u8(e, (uint8_t)(0x80 | (r << 3) | 4));
        eb_u8(e, sib);
        eb_u32(e, (uint32_t)disp);
    }
}

/* mov r64, r64 */
static void em_mov64_rr(EmitBuf *e, int dst, int src) {
    if (dst == src) return;
    em_rex(e, 1, src, 0, dst);
    eb_u8(e, 0x89);
    eb_u8(e, (uint8_t)(0xC0 | ((src & 7) << 3) | (dst & 7)));
}
/* mov r32, r32 (zero-extends to 64) */
static void em_mov32_rr(EmitBuf *e, int dst, int src) {
    em_rex(e, 0, src, 0, dst);
    eb_u8(e, 0x89);
    eb_u8(e, (uint8_t)(0xC0 | ((src & 7) << 3) | (dst & 7)));
}
/* mov r64, imm64 (compact: xor for 0, mov r32 for u32, movabs for full 64) */
static void em_mov_ri64(EmitBuf *e, int dst, uint64_t imm) {
    if (imm == 0) {
        em_rex(e, 0, dst, 0, dst);
        eb_u8(e, 0x31);
        eb_u8(e, (uint8_t)(0xC0 | ((dst & 7) << 3) | (dst & 7)));
    } else if (imm <= 0xFFFFFFFFULL) {
        em_rex(e, 0, 0, 0, dst);
        eb_u8(e, (uint8_t)(0xB8 + (dst & 7)));
        eb_u32(e, (uint32_t)imm);
    } else if ((int64_t)imm >= -0x80000000LL && (int64_t)imm <= 0x7FFFFFFFLL) {
        em_rex(e, 1, 0, 0, dst);
        eb_u8(e, 0xC7);
        eb_u8(e, (uint8_t)(0xC0 | (dst & 7)));
        eb_u32(e, (uint32_t)(int32_t)imm);
    } else {
        em_rex(e, 1, 0, 0, dst);
        eb_u8(e, (uint8_t)(0xB8 + (dst & 7)));
        eb_u64(e, imm);
    }
}
/* mov r32, imm32 */
static void em_mov_ri32(EmitBuf *e, int dst, uint32_t imm) {
    if (imm == 0) {
        em_rex(e, 0, dst, 0, dst);
        eb_u8(e, 0x31);
        eb_u8(e, (uint8_t)(0xC0 | ((dst & 7) << 3) | (dst & 7)));
    } else {
        em_rex(e, 0, 0, 0, dst);
        eb_u8(e, (uint8_t)(0xB8 + (dst & 7)));
        eb_u32(e, imm);
    }
}
/* mov r64, [base + disp] */
static void em_ld64(EmitBuf *e, int dst, int base, int32_t disp) {
    em_rex(e, 1, dst, 0, base); eb_u8(e, 0x8B); em_mem_disp(e, dst, base, disp);
}
/* mov r32, [base + disp] (zero-extended) */
static void em_ld32(EmitBuf *e, int dst, int base, int32_t disp) {
    em_rex(e, 0, dst, 0, base); eb_u8(e, 0x8B); em_mem_disp(e, dst, base, disp);
}
/* movzx r32, word ptr [base + disp] */
static void em_ld16z(EmitBuf *e, int dst, int base, int32_t disp) {
    em_rex(e, 0, dst, 0, base); eb_u8(e, 0x0F); eb_u8(e, 0xB7); em_mem_disp(e, dst, base, disp);
}
/* movzx r32, byte ptr [base + disp] */
static void em_ld8z(EmitBuf *e, int dst, int base, int32_t disp) {
    em_rex(e, 0, dst, 0, base); eb_u8(e, 0x0F); eb_u8(e, 0xB6); em_mem_disp(e, dst, base, disp);
}
/* mov [base + disp], r64 */
static void em_st64(EmitBuf *e, int base, int32_t disp, int src) {
    em_rex(e, 1, src, 0, base); eb_u8(e, 0x89); em_mem_disp(e, src, base, disp);
}
/* mov [base + disp], r32 */
static void em_st32(EmitBuf *e, int base, int32_t disp, int src) {
    em_rex(e, 0, src, 0, base); eb_u8(e, 0x89); em_mem_disp(e, src, base, disp);
}
/* mov [base + disp], r16 */
static void em_st16(EmitBuf *e, int base, int32_t disp, int src) {
    eb_u8(e, 0x66); em_rex(e, 0, src, 0, base); eb_u8(e, 0x89); em_mem_disp(e, src, base, disp);
}
/* mov [base + disp], r8 */
static void em_st8(EmitBuf *e, int base, int32_t disp, int src) {
    if (src >= 4 || base >= 8) em_rex_force(e, 0, src, 0, base);
    eb_u8(e, 0x88); em_mem_disp(e, src, base, disp);
}
/* lea r64, [base + disp] */
static void em_lea64(EmitBuf *e, int dst, int base, int32_t disp) {
    em_rex(e, 1, dst, 0, base); eb_u8(e, 0x8D); em_mem_disp(e, dst, base, disp);
}
/* lea r64, [base + idx*scale + disp] */
static void em_lea64_sib(EmitBuf *e, int dst, int base, int idx, int scale_pow, int32_t disp) {
    em_rex(e, 1, dst, idx, base); eb_u8(e, 0x8D); em_mem_sib(e, dst, base, idx, scale_pow, disp);
}
/* ALU reg, imm32 (sub: 0=ADD,1=OR,2=ADC,3=SBB,4=AND,5=SUB,6=XOR,7=CMP) */
static void em_alu_ri(EmitBuf *e, int w64, int sub, int dst, int32_t imm) {
    em_rex(e, w64, 0, 0, dst);
    if (imm >= -128 && imm <= 127) {
        eb_u8(e, 0x83);
        eb_u8(e, (uint8_t)(0xC0 | (sub << 3) | (dst & 7)));
        eb_u8(e, (uint8_t)(int8_t)imm);
    } else {
        eb_u8(e, 0x81);
        eb_u8(e, (uint8_t)(0xC0 | (sub << 3) | (dst & 7)));
        eb_u32(e, (uint32_t)imm);
    }
}
/* ALU r, r (w=1,2,4,8; sub=0..7) */
static void em_alu_rr(EmitBuf *e, int w, int sub, int dst, int src) {
    uint8_t op = (uint8_t)((sub << 3) | (w == 1 ? 0 : 1));
    if (w == 2) eb_u8(e, 0x66);
    if (w == 1 && (dst >= 4 || src >= 4)) em_rex_force(e, 0, src, 0, dst);
    else em_rex(e, w == 8, src, 0, dst);
    eb_u8(e, op);
    eb_u8(e, (uint8_t)(0xC0 | ((src & 7) << 3) | (dst & 7)));
}
/* TEST r, r (w=1,2,4,8) */
static void em_test_rr(EmitBuf *e, int w, int a, int b) {
    if (w == 2) eb_u8(e, 0x66);
    if (w == 1 && (a >= 4 || b >= 4)) em_rex_force(e, 0, b, 0, a);
    else em_rex(e, w == 8, b, 0, a);
    eb_u8(e, w == 1 ? 0x84 : 0x85);
    eb_u8(e, (uint8_t)(0xC0 | ((b & 7) << 3) | (a & 7)));
}
/* TEST r32, imm32 */
static void em_test32_ri(EmitBuf *e, int r, uint32_t imm) {
    em_rex(e, 0, 0, 0, r);
    eb_u8(e, 0xF7);
    eb_u8(e, (uint8_t)(0xC0 | (r & 7)));
    eb_u32(e, imm);
}
/* SHIFT r64/r32 by imm8 (sub: 4=SHL, 5=SHR, 7=SAR) */
static void em_shift_ri(EmitBuf *e, int w64, int sub, int dst, uint8_t imm) {
    if (imm == 0) return;
    em_rex(e, w64, 0, 0, dst);
    if (imm == 1) {
        eb_u8(e, 0xD1);
        eb_u8(e, (uint8_t)(0xC0 | (sub << 3) | (dst & 7)));
    } else {
        eb_u8(e, 0xC1);
        eb_u8(e, (uint8_t)(0xC0 | (sub << 3) | (dst & 7)));
        eb_u8(e, imm);
    }
}
/* call qword ptr [base + disp] */
static void em_call_mem(EmitBuf *e, int base, int32_t disp) {
    em_rex(e, 0, 0, 0, base); eb_u8(e, 0xFF); em_mem_disp(e, 2, base, disp);
}
/* jmp qword ptr [base + disp] */
static void em_jmp_mem(EmitBuf *e, int base, int32_t disp) {
    em_rex(e, 0, 0, 0, base); eb_u8(e, 0xFF); em_mem_disp(e, 4, base, disp);
}
/* jmp rel32 (returns offset of disp32 for patching) */
static uint32_t em_jmp_rel32(EmitBuf *e) {
    eb_u8(e, 0xE9); uint32_t at = e->pos; eb_u32(e, 0); return at;
}
/* jcc rel32 (cc: 0..15, returns offset of disp32 for patching) */
static uint32_t em_jcc_rel32(EmitBuf *e, int cc) {
    eb_u8(e, 0x0F); eb_u8(e, (uint8_t)(0x80 + (cc & 15))); uint32_t at = e->pos; eb_u32(e, 0); return at;
}
/* jmp rel8 (returns offset of disp8) */
static uint32_t em_jmp_rel8(EmitBuf *e) {
    eb_u8(e, 0xEB); uint32_t at = e->pos; eb_u8(e, 0); return at;
}
/* jcc rel8 (returns offset of disp8) */
static uint32_t em_jcc_rel8(EmitBuf *e, int cc) {
    eb_u8(e, (uint8_t)(0x70 + (cc & 15))); uint32_t at = e->pos; eb_u8(e, 0); return at;
}
/* movdqu xmm, [base + disp] / [base + disp], xmm */
static void em_movdqu_ld(EmitBuf *e, int xmm, int base, int32_t disp) {
    eb_u8(e, 0xF3); em_rex(e, 0, xmm, 0, base); eb_u8(e, 0x0F); eb_u8(e, 0x6F); em_mem_disp(e, xmm, base, disp);
}
static void em_movdqu_st(EmitBuf *e, int base, int32_t disp, int xmm) {
    eb_u8(e, 0xF3); em_rex(e, 0, xmm, 0, base); eb_u8(e, 0x0F); eb_u8(e, 0x7F); em_mem_disp(e, xmm, base, disp);
}
/* DynJIT v3: 5 permanently pinned hottest SysV x86-64 guest GPRs in Win64 callee-saved host GPRs!
 * RAX(0)=R14, RSP(4)=R13, RBP(5)=R12, RSI(6)=RSI, RDI(7)=RDI; RBP=st, RBX=&ctx->read_tlb[0], R15d=rflags. */
static __forceinline int dyn_pin_hr(int greg) {
    switch (greg) {
        case 0: return HR_R14; /* guest RAX */
        case 4: return HR_R13; /* guest RSP */
        case 5: return HR_R12; /* guest RBP */
        case 6: return HR_RSI; /* guest RSI */
        case 7: return HR_RDI; /* guest RDI */
        default: return -1;
    }
}
static void em_flush_pinned(EmitBuf *e) {
    em_st64(e, HR_RBP, 0 * 8, HR_R14);
    em_st64(e, HR_RBP, 4 * 8, HR_R13);
    em_st64(e, HR_RBP, 5 * 8, HR_R12);
    em_st64(e, HR_RBP, 6 * 8, HR_RSI);
    em_st64(e, HR_RBP, 7 * 8, HR_RDI);
}
static void em_reload_pinned(EmitBuf *e) {
    em_ld64(e, HR_R14, HR_RBP, 0 * 8);
    em_ld64(e, HR_R13, HR_RBP, 4 * 8);
    em_ld64(e, HR_R12, HR_RBP, 5 * 8);
    em_ld64(e, HR_RSI, HR_RBP, 6 * 8);
    em_ld64(e, HR_RDI, HR_RBP, 7 * 8);
}
/* sub qword ptr [rbx + AOT_OFF_REM], steps (sets SF/ZF/OF for immediate jle!) */
static void em_sub_rem(EmitBuf *e, int32_t steps) {
    if (steps <= 0) return;
    if (steps <= 127) {
        eb_u8(e, 0x48); eb_u8(e, 0x83); em_mem_disp(e, 5, HR_RBX, AOT_OFF_REM); eb_u8(e, (uint8_t)steps);
    } else {
        eb_u8(e, 0x48); eb_u8(e, 0x81); em_mem_disp(e, 5, HR_RBX, AOT_OFF_REM); eb_u32(e, (uint32_t)steps);
    }
}
/* Call helper index in ctx->dyn_helpers[hi] (via RBX - 576 + hi*8) */
static void em_call_helper(EmitBuf *e, int hi) {
    em_call_mem(e, HR_RBX, AOT_OFF_HELPERS_BASE + hi * 8);
}
/* Guest GPR load/store (transparently uses pinned host regs or [rbp + greg*8]) */
static void em_get_gr(EmitBuf *e, int hreg, int greg, int w, int is_hi8) {
    if (is_hi8) {
        if (greg == 4) { /* AH = bits[15:8] of pinned guest RAX (HR_R14) */
            em_mov32_rr(e, hreg, HR_R14);
            em_shift_ri(e, 0, 5, hreg, 8);
            em_alu_ri(e, 0, 4, hreg, 0xFF);
            return;
        }
        em_ld8z(e, hreg, HR_RBP, (int32_t)((greg - 4) * 8 + 1));
        return;
    }
    int p = dyn_pin_hr(greg);
    if (p >= 0) {
        if (w == 8) em_mov64_rr(e, hreg, p);
        else if (w == 4) em_mov32_rr(e, hreg, p);
        else if (w == 2) {
            em_rex(e, 0, hreg, 0, p); eb_u8(e, 0x0F); eb_u8(e, 0xB7);
            eb_u8(e, (uint8_t)(0xC0 | ((hreg & 7) << 3) | (p & 7)));
        } else {
            em_rex_force(e, 0, hreg, 0, p); eb_u8(e, 0x0F); eb_u8(e, 0xB6);
            eb_u8(e, (uint8_t)(0xC0 | ((hreg & 7) << 3) | (p & 7)));
        }
        return;
    }
    int32_t off = (int32_t)(greg * 8);
    if (w == 8) em_ld64(e, hreg, HR_RBP, off);
    else if (w == 4) em_ld32(e, hreg, HR_RBP, off);
    else if (w == 2) em_ld16z(e, hreg, HR_RBP, off);
    else em_ld8z(e, hreg, HR_RBP, off);
}
static void em_put_gr(EmitBuf *e, int greg, int hreg, int w, int is_hi8) {
    if (is_hi8) {
        if (greg == 4) { /* AH -> bits[15:8] of pinned guest RAX (HR_R14), clobbers HR_R11 */
            em_mov32_rr(e, HR_R11, hreg);
            em_alu_ri(e, 0, 4, HR_R11, 0xFF);
            em_shift_ri(e, 0, 4, HR_R11, 8);
            em_alu_ri(e, 1, 4, HR_R14, ~(int32_t)0xFF00);
            em_alu_rr(e, 8, 1, HR_R14, HR_R11);
            return;
        }
        em_st8(e, HR_RBP, (int32_t)((greg - 4) * 8 + 1), hreg);
        return;
    }
    int p = dyn_pin_hr(greg);
    if (p >= 0) {
        if (w == 8) em_mov64_rr(e, p, hreg);
        else if (w == 4) em_mov32_rr(e, p, hreg);
        else if (w == 2) {
            if (p != hreg) {
                eb_u8(e, 0x66); em_rex(e, 0, hreg, 0, p); eb_u8(e, 0x89);
                eb_u8(e, (uint8_t)(0xC0 | ((hreg & 7) << 3) | (p & 7)));
            }
        } else {
            if (p != hreg) {
                em_rex_force(e, 0, hreg, 0, p); eb_u8(e, 0x88);
                eb_u8(e, (uint8_t)(0xC0 | ((hreg & 7) << 3) | (p & 7)));
            }
        }
        return;
    }
    int32_t off = (int32_t)(greg * 8);
    if (w == 8) em_st64(e, HR_RBP, off, hreg);
    else if (w == 4) { em_mov32_rr(e, hreg, hreg); em_st64(e, HR_RBP, off, hreg); }
    else if (w == 2) em_st16(e, HR_RBP, off, hreg);
    else em_st8(e, HR_RBP, off, hreg);
}

/* Capture host hardware flags into r15d (clobbers rax, rcx) */
static void em_save_flags_arith(EmitBuf *e) {
    /* lahf; seto al; movzx ecx, ah; and ecx, 0xd5; and eax, 1; shl eax, 11; or ecx, eax; and r15d, ~0x8d5; or r15d, ecx */
    eb_u8(e, 0x9F);                                     /* lahf */
    eb_u8(e, 0x0F); eb_u8(e, 0x90); eb_u8(e, 0xC0);     /* seto al */
    eb_u8(e, 0x0F); eb_u8(e, 0xB6); eb_u8(e, 0xCC);     /* movzx ecx, ah */
    em_alu_ri(e, 0, 4, HR_RCX, 0xD5);                   /* and ecx, 0xd5 */
    em_alu_ri(e, 0, 4, HR_RAX, 1);                      /* and eax, 1 */
    em_shift_ri(e, 0, 4, HR_RAX, 11);                   /* shl eax, 11 */
    em_alu_rr(e, 4, 1, HR_RCX, HR_RAX);                 /* or ecx, eax */
    em_alu_ri(e, 0, 4, HR_R15, ~(int32_t)0x8D5);        /* and r15d, ~0x8d5 */
    em_alu_rr(e, 4, 1, HR_R15, HR_RCX);                 /* or r15d, ecx */
}
static void em_save_flags_logic(EmitBuf *e) {
    /* lahf; movzx ecx, ah; and ecx, 0xc4; and r15d, ~0x8d5; or r15d, ecx */
    eb_u8(e, 0x9F);                                     /* lahf */
    eb_u8(e, 0x0F); eb_u8(e, 0xB6); eb_u8(e, 0xCC);     /* movzx ecx, ah */
    em_alu_ri(e, 0, 4, HR_RCX, 0xC4);                   /* and ecx, 0xc4 */
    em_alu_ri(e, 0, 4, HR_R15, ~(int32_t)0x8D5);        /* and r15d, ~0x8d5 */
    em_alu_rr(e, 4, 1, HR_R15, HR_RCX);                 /* or r15d, ecx */
}
static void em_save_flags_incdec(EmitBuf *e) {
    /* preserves CF! mask = 0x8d4 */
    eb_u8(e, 0x9F);                                     /* lahf */
    eb_u8(e, 0x0F); eb_u8(e, 0x90); eb_u8(e, 0xC0);     /* seto al */
    eb_u8(e, 0x0F); eb_u8(e, 0xB6); eb_u8(e, 0xCC);     /* movzx ecx, ah */
    em_alu_ri(e, 0, 4, HR_RCX, 0xD4);                   /* and ecx, 0xd4 */
    em_alu_ri(e, 0, 4, HR_RAX, 1);                      /* and eax, 1 */
    em_shift_ri(e, 0, 4, HR_RAX, 11);                   /* shl eax, 11 */
    em_alu_rr(e, 4, 1, HR_RCX, HR_RAX);                 /* or ecx, eax */
    em_alu_ri(e, 0, 4, HR_R15, ~(int32_t)0x8D4);        /* and r15d, ~0x8d4 */
    em_alu_rr(e, 4, 1, HR_R15, HR_RCX);                 /* or r15d, ecx */
}
static void em_save_flags_shift1(EmitBuf *e) {
    /* shift by 1: updates CF|PF|ZF|SF|OF (0x8c5), preserves AF */
    eb_u8(e, 0x9F);
    eb_u8(e, 0x0F); eb_u8(e, 0x90); eb_u8(e, 0xC0);
    eb_u8(e, 0x0F); eb_u8(e, 0xB6); eb_u8(e, 0xCC);
    em_alu_ri(e, 0, 4, HR_RCX, 0xC5);
    em_alu_ri(e, 0, 4, HR_RAX, 1);
    em_shift_ri(e, 0, 4, HR_RAX, 11);
    em_alu_rr(e, 4, 1, HR_RCX, HR_RAX);
    em_alu_ri(e, 0, 4, HR_R15, ~(int32_t)0x8C5);
    em_alu_rr(e, 4, 1, HR_R15, HR_RCX);
}
static void em_save_flags_shiftN(EmitBuf *e) {
    /* shift by >1: updates CF|PF|ZF|SF (0x0c5), preserves OF & AF */
    eb_u8(e, 0x9F);
    eb_u8(e, 0x0F); eb_u8(e, 0xB6); eb_u8(e, 0xCC);
    em_alu_ri(e, 0, 4, HR_RCX, 0xC5);
    em_alu_ri(e, 0, 4, HR_R15, ~(int32_t)0x0C5);
    em_alu_rr(e, 4, 1, HR_R15, HR_RCX);
}

/* Test guest condition cc (0..15) in r15d; sets host ZF so that returning host_cc
 * (either 5=JNZ or 4=JZ) is TRUE iff guest condition cc is TRUE! Clobbers rax, rcx. */
static int em_test_cond_r15(EmitBuf *e, int cc) {
    int inv = cc & 1;
    switch (cc >> 1) {
        case 0: em_test32_ri(e, HR_R15, 0x800u); break;          /* OF */
        case 1: em_test32_ri(e, HR_R15, 0x001u); break;          /* CF */
        case 2: em_test32_ri(e, HR_R15, 0x040u); break;          /* ZF */
        case 3: em_test32_ri(e, HR_R15, 0x041u); break;          /* CF|ZF */
        case 4: em_test32_ri(e, HR_R15, 0x080u); break;          /* SF */
        case 5: em_test32_ri(e, HR_R15, 0x004u); break;          /* PF */
        case 6: /* SF != OF: ((r15 >> 4) ^ r15) & 0x80 */
            em_mov32_rr(e, HR_RAX, HR_R15);
            em_shift_ri(e, 0, 5, HR_RAX, 4);
            em_alu_rr(e, 4, 6, HR_RAX, HR_R15);
            em_test32_ri(e, HR_RAX, 0x080u);
            break;
        default: /* (SF != OF) | ZF: (((r15 >> 4) ^ r15) & 0x80) | (r15 & 0x40) */
            em_mov32_rr(e, HR_RAX, HR_R15);
            em_shift_ri(e, 0, 5, HR_RAX, 4);
            em_alu_rr(e, 4, 6, HR_RAX, HR_R15);
            em_alu_ri(e, 0, 4, HR_RAX, 0x080);
            em_mov32_rr(e, HR_RCX, HR_R15);
            em_alu_ri(e, 0, 4, HR_RCX, 0x040);
            em_alu_rr(e, 4, 1, HR_RAX, HR_RCX); /* sets ZF=0 iff true */
            break;
    }
    return inv ? 4 : 5; /* 4=JZ (E), 5=JNZ (NE) */
}

/* ---------- C Helpers Called from DynJIT Cold / Complex Paths ---------- */

static uint64_t dyn_shift_helper(AotState *st, uint64_t val, uint64_t packed, uint64_t cnt) {
    AOT_PROF_START(_t);
    /* packed: bits[0..7]=k (0=ROL,1=ROR,4=SHL,5=SHR,7=SAR), bits[8..15]=w (1,2,4,8) */
    int k = (int)(packed & 0xFFu);
    int w = (int)((packed >> 8) & 0xFFu);
    uint32_t fl = st->rflags;
    uint64_t res = aot_shift_f(k, w, val, (int)(cnt & 0xFFu), &fl);
    st->rflags = fl;
    AOT_PROF_END(_t, 8, 9);
    return res;
}

static int dyn_aux_helper_impl(AotState *st, AotCtx *ctx, uint64_t packed, uint64_t arg);
static int dyn_aux_helper(AotState *st, AotCtx *ctx, uint64_t packed, uint64_t arg) {
    AOT_PROF_START(_t);
    int _rc = dyn_aux_helper_impl(st, ctx, packed, arg);
    AOT_PROF_END(_t, 8, 9);
    return _rc;
}
static int dyn_aux_helper_impl(AotState *st, AotCtx *ctx, uint64_t packed, uint64_t arg) {
    /* packed: bits[0..7]=op, [8..15]=sub, [16..23]=w, [24..31]=dst, [32..39]=src, [40..47]=imm */
    uint32_t op  = (uint32_t)(packed & 0xFFu);
    int sub      = (int)((packed >> 8) & 0xFFu);
    int w        = (int)((packed >> 16) & 0xFFu);
    int dst      = (int)((packed >> 24) & 0xFFu);
    int src      = (int)((packed >> 32) & 0xFFu);
    uint32_t imm = (uint32_t)((packed >> 40) & 0xFFu);
    uint32_t fl  = st->rflags;
    switch (op) {
        case DYN_AUX_IMUL_F: {
            uint64_t res = aot_imul_f(w, st->r[src], arg, &fl);
            st->rflags = fl;
            if (w == 8) st->r[dst] = res;
            else if (w == 4) st->r[dst] = (uint32_t)res;
            else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)res;
            return AOT_CONT;
        }
        case DYN_AUX_MULDIV: {
            int err = aot_muldiv(sub, w, &st->r[0], &st->r[2], arg, &fl);
            st->rflags = fl;
            return err ? AOT_EXIT_DE : AOT_CONT;
        }
        case DYN_AUX_UCOMI_F64: {
            double a, b;
            __builtin_memcpy(&a, &st->xmm[dst][0], 8);
            __builtin_memcpy(&b, &arg, 8);
            int unmasked = 0;
            uint32_t mx = st->mxcsr;
            aot_ucomi_f64(a, b, sub, &fl, &mx, &unmasked);
            if (unmasked) return AOT_EXIT_FALLBACK;
            st->rflags = fl; st->mxcsr = mx;
            return AOT_CONT;
        }
        case DYN_AUX_UCOMI_F32: {
            float a, b;
            uint32_t a32 = (uint32_t)st->xmm[dst][0], b32 = (uint32_t)arg;
            __builtin_memcpy(&a, &a32, 4);
            __builtin_memcpy(&b, &b32, 4);
            int unmasked = 0;
            uint32_t mx = st->mxcsr;
            aot_ucomi_f32(a, b, sub, &fl, &mx, &unmasked);
            if (unmasked) return AOT_EXIT_FALLBACK;
            st->rflags = fl; st->mxcsr = mx;
            return AOT_CONT;
        }
        case DYN_AUX_REP_MOVS: {
            uint64_t done = 0;
            int rc = aot_rep_movs(st, ctx, w, &st->r[7], &st->r[6], &st->r[1], fl, arg, &done);
            ctx->slow_val = done;
            return rc;
        }
        case DYN_AUX_REP_STOS: {
            uint64_t done = 0;
            int rc = aot_rep_stos(st, ctx, w, &st->r[7], st->r[0], &st->r[1], fl, arg, &done);
            ctx->slow_val = done;
            return rc;
        }
        case DYN_AUX_LOCK_RMW: {
            uint64_t val = (dst == 255) ? ctx->slow_val : st->r[src];
            int wr = aot_lock_rmw_mem(st, ctx, arg, w, (uint32_t)sub, val, &fl);
            st->rflags = fl;
            return wr;
        }
        case DYN_AUX_CMPXCHG: {
            int wr = aot_cmpxchg_mem(st, ctx, arg, w, &st->r[0], st->r[src], &fl);
            st->rflags = fl;
            return wr;
        }
        case DYN_AUX_XADD: {
            int wr = aot_xadd_mem(st, ctx, arg, w, &st->r[src], &fl);
            st->rflags = fl;
            return wr;
        }
        case DYN_AUX_XCHG_MEM: {
            return aot_xchg_mem(st, ctx, arg, w, &st->r[src]);
        }
        case DYN_AUX_SHLD_SHRD: {
            int is_right = sub & 1;
            int cnt = (sub & 2) ? (int)(st->r[1] & 255u) : (int)imm;
            uint64_t res = aot_shld_shrd_f(is_right, w, st->r[dst], st->r[src], cnt, &fl);
            st->rflags = fl;
            if (w == 8) st->r[dst] = res;
            else if (w == 4) st->r[dst] = (uint32_t)res;
            else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)res;
            return AOT_CONT;
        }
        case DYN_AUX_BSF_BSR: {
            uint64_t mask = (w == 8) ? ~0ULL : (w == 4 ? 0xFFFFFFFFULL : 0xFFFFULL);
            uint64_t v = arg & mask;
            if (v == 0) { fl |= RFL_ZF; }
            else {
                fl &= ~RFL_ZF;
                uint64_t bit = sub ? (uint64_t)(63 - __builtin_clzll(v)) : (uint64_t)__builtin_ctzll(v);
                if (w == 8) st->r[dst] = bit;
                else if (w == 4) st->r[dst] = (uint32_t)bit;
                else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)bit;
            }
            st->rflags = fl;
            return AOT_CONT;
        }
        case DYN_AUX_TZ_LZCNT: {
            int bits = w * 8;
            uint64_t mask = (w == 8) ? ~0ULL : (w == 4 ? 0xFFFFFFFFULL : 0xFFFFULL);
            uint64_t v = arg & mask;
            if (st->v3_active) {
                uint64_t c = (v == 0) ? (uint64_t)bits : (sub ? (uint64_t)(__builtin_clzll(v) - (64 - bits)) : (uint64_t)__builtin_ctzll(v));
                if (w == 8) st->r[dst] = c;
                else if (w == 4) st->r[dst] = (uint32_t)c;
                else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)c;
                fl = (fl & ~RFL_ARITH) | (v == 0 ? RFL_CF : 0u) | (c == 0 ? RFL_ZF : 0u);
            } else {
                if (v == 0) fl |= RFL_ZF;
                else {
                    fl &= ~RFL_ZF;
                    uint64_t bit = sub ? (uint64_t)(63 - __builtin_clzll(v)) : (uint64_t)__builtin_ctzll(v);
                    if (w == 8) st->r[dst] = bit;
                    else if (w == 4) st->r[dst] = (uint32_t)bit;
                    else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)bit;
                }
            }
            st->rflags = fl;
            return AOT_CONT;
        }
        case DYN_AUX_POPCNT: {
            uint64_t mask = (w == 8) ? ~0ULL : (w == 4 ? 0xFFFFFFFFULL : 0xFFFFULL);
            uint64_t v = arg & mask;
            uint64_t c = (uint64_t)__builtin_popcountll(v);
            if (w == 8) st->r[dst] = c;
            else if (w == 4) st->r[dst] = (uint32_t)c;
            else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)c;
            st->rflags = (fl & ~RFL_ARITH) | (v == 0 ? RFL_ZF : 0u);
            return AOT_CONT;
        }
        case DYN_AUX_SHA:
            return aot_sha_op(st, ctx, sub, dst, src, (uint8_t)imm, arg, w);
        case DYN_AUX_AES:
            return aot_aes_op(st, ctx, sub, dst, src, (uint8_t)imm, arg, w);
        default: return AOT_EXIT_FALLBACK;
    }
}

/* Pack / unpack descriptor for dyn_vex_helper(st, ctx, desc, ea):
 *  bits  0..7  : vop      bits  8..9  : map (1=0F,2=0F38,3=0F3A)
 *  bits 10..11 : pp       bit  12     : L (0=128,1=256)
 *  bit  13     : W        bit  14     : is_mem
 *  bit  15     : has_imm  bits 16..19 : reg
 *  bits 20..23 : vvvv     bits 24..27 : rm
 *  bits 28..35 : imm8     bits 36..38 : sub3
 */
static __forceinline uint64_t dyn_pack_vex(uint8_t vop, uint8_t map, uint8_t pp, uint8_t L, uint8_t W,
                                           uint8_t is_mem, uint8_t has_imm, uint8_t reg, uint8_t vvvv,
                                           uint8_t rm, uint8_t imm8, uint8_t sub3) {
    return (uint64_t)vop | ((uint64_t)(map & 3u) << 8) | ((uint64_t)(pp & 3u) << 10) |
           ((uint64_t)(L & 1u) << 12) | ((uint64_t)(W & 1u) << 13) | ((uint64_t)(is_mem & 1u) << 14) |
           ((uint64_t)(has_imm & 1u) << 15) | ((uint64_t)(reg & 15u) << 16) |
           ((uint64_t)(vvvv & 15u) << 20) | ((uint64_t)(rm & 15u) << 24) |
           ((uint64_t)imm8 << 28) | ((uint64_t)(sub3 & 7u) << 36);
}

static __attribute__((noinline)) int dyn_vex_helper_impl(AotState *st, AotCtx *ctx, uint64_t desc, uint64_t ea);
static __attribute__((noinline)) int dyn_vex_helper(AotState *st, AotCtx *ctx, uint64_t desc, uint64_t ea) {
    AOT_PROF_START(_t);
    int r = dyn_vex_helper_impl(st, ctx, desc, ea);
    AOT_PROF_END(_t, 6, 7);
    return r;
}
static __attribute__((noinline)) int dyn_vex_helper_impl(AotState *st, AotCtx *ctx, uint64_t desc, uint64_t ea) {
    if (__builtin_expect(!st->v3_active, 0)) return AOT_EXIT_FALLBACK;
    uint32_t vop    = (uint32_t)(desc & 0xFFu);
    uint32_t map    = (uint32_t)((desc >> 8) & 3u);
    uint32_t pp     = (uint32_t)((desc >> 10) & 3u);
    uint32_t L      = (uint32_t)((desc >> 12) & 1u);
    uint32_t W      = (uint32_t)((desc >> 13) & 1u);
    uint32_t is_mem = (uint32_t)((desc >> 14) & 1u);
    uint32_t reg    = (uint32_t)((desc >> 16) & 15u);
    uint32_t vvvv   = (uint32_t)((desc >> 20) & 15u);
    uint32_t rm     = (uint32_t)((desc >> 24) & 15u);
    uint32_t imm8   = (uint32_t)((desc >> 28) & 0xFFu);
    uint32_t sub3   = (uint32_t)((desc >> 36) & 7u);

    #define VEX_RD128(OUT) do { \
        if (is_mem) { if (!aot_read16v(st, ctx, ea, &(OUT))) return AOT_EXIT_FAULT; } \
        else (OUT) = aot_get_xmm(st, (int)rm); \
    } while(0)
    #define VEX_RD256(OUT) do { \
        if (is_mem) { if (!aot_read32v(st, ctx, ea, &(OUT))) return AOT_EXIT_FAULT; } \
        else (OUT) = aot_get_ymm(st, (int)rm); \
    } while(0)
    #define VEX_WR_CHECK(RC) do { \
        int _w = (RC); \
        if (__builtin_expect(_w != 0, 0)) return (_w == AOT_WR_FAULT) ? AOT_EXIT_FAULT : AOT_EXIT_SMC; \
    } while(0)
    #define VEX_MXCSR_OK() do { if (__builtin_expect((st->mxcsr & 0xFFC0u) != 0x1F80u, 0)) return AOT_EXIT_FALLBACK; } while(0)

    /* ---------- MAP 2 (0F 38): BMI1/BMI2 + AVX2 + FMA ---------- */
    if (map == 2u) {
        /* BMI1 / BMI2 (L=0) */
        if (!L && (vop == 0xF2u || vop == 0xF3u || vop == 0xF5u || vop == 0xF6u || vop == 0xF7u)) {
            int w = W ? 8 : 4;
            uint64_t sv = 0;
            if (is_mem) {
                if (w == 8) { if (!aot_read8(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
                else { if (!aot_read4(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            } else {
                sv = st->r[rm];
            }
            if (vop == 0xF2u && pp == 0u) { /* ANDN */
                if (W) {
                    uint64_t res = (~st->r[vvvv]) & sv;
                    st->r[reg] = res;
                    st->rflags = (st->rflags & ~RFL_ARITH) | (res == 0 ? RFL_ZF : 0u) | ((res >> 63) ? RFL_SF : 0u);
                } else {
                    uint32_t res = (~(uint32_t)st->r[vvvv]) & (uint32_t)sv;
                    st->r[reg] = res;
                    st->rflags = (st->rflags & ~RFL_ARITH) | (res == 0 ? RFL_ZF : 0u) | ((res >> 31) ? RFL_SF : 0u);
                }
                return AOT_CONT;
            }
            if (vop == 0xF3u && pp == 0u && (sub3 >= 1u && sub3 <= 3u)) { /* BLSR / BLSMSK / BLSI */
                if (W) {
                    uint64_t a = sv;
                    uint64_t res = (sub3 == 1u) ? (a & (a - 1ULL)) : (sub3 == 2u) ? (a ^ (a - 1ULL)) : (a & (0ULL - a));
                    uint32_t cf = (sub3 == 3u) ? (a != 0 ? RFL_CF : 0u) : (a == 0 ? RFL_CF : 0u);
                    st->r[vvvv] = res;
                    st->rflags = (st->rflags & ~RFL_ARITH) | cf | (res == 0 ? RFL_ZF : 0u) | ((res >> 63) ? RFL_SF : 0u);
                } else {
                    uint32_t a = (uint32_t)sv;
                    uint32_t res = (sub3 == 1u) ? (a & (a - 1u)) : (sub3 == 2u) ? (a ^ (a - 1u)) : (a & (0u - a));
                    uint32_t cf = (sub3 == 3u) ? (a != 0 ? RFL_CF : 0u) : (a == 0 ? RFL_CF : 0u);
                    st->r[vvvv] = res;
                    st->rflags = (st->rflags & ~RFL_ARITH) | cf | (res == 0 ? RFL_ZF : 0u) | ((res >> 31) ? RFL_SF : 0u);
                }
                return AOT_CONT;
            }
            if (vop == 0xF5u) {
                if (pp == 0u) { /* BZHI */
                    unsigned ix = (unsigned)(st->r[vvvv] & 0xFFu);
                    if (W) {
                        uint64_t res = _bzhi_u64(sv, ix);
                        st->r[reg] = res;
                        st->rflags = (st->rflags & ~RFL_ARITH) | (ix >= 64u ? RFL_CF : 0u) | (res == 0 ? RFL_ZF : 0u) | ((res >> 63) ? RFL_SF : 0u);
                    } else {
                        uint32_t res = _bzhi_u32((uint32_t)sv, ix);
                        st->r[reg] = res;
                        st->rflags = (st->rflags & ~RFL_ARITH) | (ix >= 32u ? RFL_CF : 0u) | (res == 0 ? RFL_ZF : 0u) | ((res >> 31) ? RFL_SF : 0u);
                    }
                    return AOT_CONT;
                }
                if (pp == 2u) { /* PEXT */
                    if (W) st->r[reg] = _pext_u64(st->r[vvvv], sv);
                    else   st->r[reg] = _pext_u32((uint32_t)st->r[vvvv], (uint32_t)sv);
                    return AOT_CONT;
                }
                if (pp == 3u) { /* PDEP */
                    if (W) st->r[reg] = _pdep_u64(st->r[vvvv], sv);
                    else   st->r[reg] = _pdep_u32((uint32_t)st->r[vvvv], (uint32_t)sv);
                    return AOT_CONT;
                }
            }
            if (vop == 0xF6u && pp == 3u) { /* MULX */
                if (W) {
                    __uint128_t p = (__uint128_t)st->r[2] * (__uint128_t)sv;
                    st->r[vvvv] = (uint64_t)p;
                    st->r[reg]  = (uint64_t)(p >> 64);
                } else {
                    uint64_t p = (uint64_t)(uint32_t)st->r[2] * (uint64_t)(uint32_t)sv;
                    st->r[vvvv] = (uint32_t)p;
                    st->r[reg]  = (uint32_t)(p >> 32);
                }
                return AOT_CONT;
            }
            if (vop == 0xF7u) {
                if (pp == 0u) { /* BEXTR */
                    uint64_t c = st->r[vvvv];
                    if (W) {
                        uint64_t res = _bextr_u64(sv, (unsigned)(c & 0xFFu), (unsigned)((c >> 8) & 0xFFu));
                        st->r[reg] = res;
                        st->rflags = (st->rflags & ~RFL_ARITH) | (res == 0 ? RFL_ZF : 0u);
                    } else {
                        uint32_t res = _bextr_u32((uint32_t)sv, (unsigned)(c & 0xFFu), (unsigned)((c >> 8) & 0xFFu));
                        st->r[reg] = res;
                        st->rflags = (st->rflags & ~RFL_ARITH) | (res == 0 ? RFL_ZF : 0u);
                    }
                    return AOT_CONT;
                }
                if (pp == 1u) { /* SHLX */
                    if (W) st->r[reg] = sv << (st->r[vvvv] & 63u);
                    else   st->r[reg] = (uint32_t)((uint32_t)sv << (st->r[vvvv] & 31u));
                    return AOT_CONT;
                }
                if (pp == 2u) { /* SARX */
                    if (W) st->r[reg] = (uint64_t)((int64_t)sv >> (st->r[vvvv] & 63u));
                    else   st->r[reg] = (uint32_t)((int32_t)(uint32_t)sv >> (st->r[vvvv] & 31u));
                    return AOT_CONT;
                }
                if (pp == 3u) { /* SHRX */
                    if (W) st->r[reg] = sv >> (st->r[vvvv] & 63u);
                    else   st->r[reg] = (uint32_t)((uint32_t)sv >> (st->r[vvvv] & 31u));
                    return AOT_CONT;
                }
            }
            return AOT_EXIT_FALLBACK;
        }
        if (pp != 1u) return AOT_EXIT_FALLBACK;
        /* VPTEST / VTESTPS / VTESTPD */
        if (vop == 0x17u || vop == 0x0Eu || vop == 0x0Fu) {
            int tz, tc;
            if (L) {
                __m256i a = aot_get_ymm(st, (int)reg), b;
                VEX_RD256(b);
                if (vop == 0x17u) { tz = _mm256_testz_si256(a, b); tc = _mm256_testc_si256(a, b); }
                else if (vop == 0x0Eu) { tz = _mm256_testz_ps(_mm256_castsi256_ps(a), _mm256_castsi256_ps(b)); tc = _mm256_testc_ps(_mm256_castsi256_ps(a), _mm256_castsi256_ps(b)); }
                else { tz = _mm256_testz_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b)); tc = _mm256_testc_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b)); }
            } else {
                __m128i a = aot_get_xmm(st, (int)reg), b;
                VEX_RD128(b);
                if (vop == 0x17u) { tz = _mm_testz_si128(a, b); tc = _mm_testc_si128(a, b); }
                else if (vop == 0x0Eu) { tz = _mm_testz_ps(_mm_castsi128_ps(a), _mm_castsi128_ps(b)); tc = _mm_testc_ps(_mm_castsi128_ps(a), _mm_castsi128_ps(b)); }
                else { tz = _mm_testz_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b)); tc = _mm_testc_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b)); }
            }
            st->rflags = (st->rflags & ~RFL_ARITH) | (tz ? RFL_ZF : 0u) | (tc ? RFL_CF : 0u);
            return AOT_CONT;
        }
        /* Broadcasts: 0x18/0x58 (32b), 0x19/0x59 (64b), 0x78 (8b), 0x79 (16b), 0x1A/0x5A (128b->256b) */
        if (vop == 0x18u || vop == 0x58u) {
            uint64_t sv = 0;
            if (is_mem) { if (!aot_read4(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            else sv = (uint32_t)st->xmm[rm][0];
            if (L) aot_set_ymm(st, (int)reg, _mm256_set1_epi32((int)(uint32_t)sv));
            else   aot_set_xmm_vex(st, (int)reg, _mm_set1_epi32((int)(uint32_t)sv));
            return AOT_CONT;
        }
        if (vop == 0x19u || vop == 0x59u) {
            uint64_t sv = 0;
            if (is_mem) { if (!aot_read8(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            else sv = st->xmm[rm][0];
            if (L) aot_set_ymm(st, (int)reg, _mm256_set1_epi64x((long long)sv));
            else   aot_set_xmm_vex(st, (int)reg, _mm_set1_epi64x((long long)sv));
            return AOT_CONT;
        }
        if (vop == 0x78u) {
            uint64_t sv = 0;
            if (is_mem) { if (!aot_read1(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            else sv = (uint8_t)st->xmm[rm][0];
            if (L) aot_set_ymm(st, (int)reg, _mm256_set1_epi8((char)(uint8_t)sv));
            else   aot_set_xmm_vex(st, (int)reg, _mm_set1_epi8((char)(uint8_t)sv));
            return AOT_CONT;
        }
        if (vop == 0x79u) {
            uint64_t sv = 0;
            if (is_mem) { if (!aot_read2(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            else sv = (uint16_t)st->xmm[rm][0];
            if (L) aot_set_ymm(st, (int)reg, _mm256_set1_epi16((short)(uint16_t)sv));
            else   aot_set_xmm_vex(st, (int)reg, _mm_set1_epi16((short)(uint16_t)sv));
            return AOT_CONT;
        }
        if ((vop == 0x1Au || vop == 0x5Au) && L && is_mem) {
            __m128i v; if (!aot_read16v(st, ctx, ea, &v)) return AOT_EXIT_FAULT;
            aot_set_ymm(st, (int)reg, _mm256_broadcastsi128_si256(v));
            return AOT_CONT;
        }
        /* VPMOVSX / VPMOVZX (0x20..0x25, 0x30..0x35) */
        if ((vop >= 0x20u && vop <= 0x25u) || (vop >= 0x30u && vop <= 0x35u)) {
            uint32_t nb = (vop == 0x20u || vop == 0x30u || vop == 0x23u || vop == 0x33u || vop == 0x25u || vop == 0x35u) ? (L ? 16u : 8u)
                        : (vop == 0x21u || vop == 0x31u || vop == 0x24u || vop == 0x34u) ? (L ? 8u : 4u) : (L ? 4u : 2u);
            __m128i s;
            if (is_mem) {
                if (nb == 16u) { if (!aot_read16v(st, ctx, ea, &s)) return AOT_EXIT_FAULT; }
                else if (nb == 8u) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_cvtsi64_si128((long long)t); }
                else if (nb == 4u) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_cvtsi32_si128((int)(uint32_t)t); }
                else { uint64_t t=0; if (!aot_read2(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_cvtsi32_si128((int)(uint32_t)t); }
            } else s = aot_get_xmm(st, (int)rm);
            if (L) {
                __m256i r;
                switch (vop) {
                    case 0x20u: r = _mm256_cvtepi8_epi16(s); break; case 0x21u: r = _mm256_cvtepi8_epi32(s); break;
                    case 0x22u: r = _mm256_cvtepi8_epi64(s); break; case 0x23u: r = _mm256_cvtepi16_epi32(s); break;
                    case 0x24u: r = _mm256_cvtepi16_epi64(s); break; case 0x25u: r = _mm256_cvtepi32_epi64(s); break;
                    case 0x30u: r = _mm256_cvtepu8_epi16(s); break; case 0x31u: r = _mm256_cvtepu8_epi32(s); break;
                    case 0x32u: r = _mm256_cvtepu8_epi64(s); break; case 0x33u: r = _mm256_cvtepu16_epi32(s); break;
                    case 0x34u: r = _mm256_cvtepu16_epi64(s); break; default:    r = _mm256_cvtepu32_epi64(s); break;
                }
                aot_set_ymm(st, (int)reg, r);
            } else {
                __m128i r;
                switch (vop) {
                    case 0x20u: r = _mm_cvtepi8_epi16(s); break; case 0x21u: r = _mm_cvtepi8_epi32(s); break;
                    case 0x22u: r = _mm_cvtepi8_epi64(s); break; case 0x23u: r = _mm_cvtepi16_epi32(s); break;
                    case 0x24u: r = _mm_cvtepi16_epi64(s); break; case 0x25u: r = _mm_cvtepi32_epi64(s); break;
                    case 0x30u: r = _mm_cvtepu8_epi16(s); break; case 0x31u: r = _mm_cvtepu8_epi32(s); break;
                    case 0x32u: r = _mm_cvtepu8_epi64(s); break; case 0x33u: r = _mm_cvtepu16_epi32(s); break;
                    case 0x34u: r = _mm_cvtepu16_epi64(s); break; default:    r = _mm_cvtepu32_epi64(s); break;
                }
                aot_set_xmm_vex(st, (int)reg, r);
            }
            return AOT_CONT;
        }
        /* FMA3 scalar (L=0): 99/9B/9D/9F, A9/AB/AD/AF, B9/BB/BD/BF */
        if (!L && ((vop >= 0x99u && vop <= 0xBFu) && ((vop & 0x0Fu) == 9u || (vop & 0x0Fu) == 0xBu || (vop & 0x0Fu) == 0xDu || (vop & 0x0Fu) == 0xFu))) {
            VEX_MXCSR_OK();
            uint32_t lon = vop & 0x0Fu;
            int ord = (vop <= 0x9Fu) ? 132 : (vop <= 0xAFu) ? 213 : 231;
            if (W) {
                __m128d a = _mm_castsi128_pd(aot_get_xmm(st, (int)reg));
                __m128d b = _mm_castsi128_pd(aot_get_xmm(st, (int)vvvv));
                __m128d c;
                if (is_mem) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; c = _mm_castsi128_pd(_mm_cvtsi64_si128((long long)t)); }
                else c = _mm_castsi128_pd(aot_get_xmm(st, (int)rm));
                __m128d x = (ord == 132) ? a : b, y = (ord == 213) ? a : c, z = (ord == 132) ? b : (ord == 213) ? c : a;
                __m128d r = (lon == 9u) ? _mm_fmadd_sd(x, y, z) : (lon == 0xBu) ? _mm_fmsub_sd(x, y, z) : (lon == 0xDu) ? _mm_fnmadd_sd(x, y, z) : _mm_fnmsub_sd(x, y, z);
                aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(_mm_move_sd(a, r)));
            } else {
                __m128 a = _mm_castsi128_ps(aot_get_xmm(st, (int)reg));
                __m128 b = _mm_castsi128_ps(aot_get_xmm(st, (int)vvvv));
                __m128 c;
                if (is_mem) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; c = _mm_castsi128_ps(_mm_cvtsi32_si128((int)(uint32_t)t)); }
                else c = _mm_castsi128_ps(aot_get_xmm(st, (int)rm));
                __m128 x = (ord == 132) ? a : b, y = (ord == 213) ? a : c, z = (ord == 132) ? b : (ord == 213) ? c : a;
                __m128 r = (lon == 9u) ? _mm_fmadd_ss(x, y, z) : (lon == 0xBu) ? _mm_fmsub_ss(x, y, z) : (lon == 0xDu) ? _mm_fnmadd_ss(x, y, z) : _mm_fnmsub_ss(x, y, z);
                aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(_mm_move_ss(a, r)));
            }
            return AOT_CONT;
        }
        /* AVX2 packed 0F38 ALU */
        if (L) {
            __m256i a = aot_get_ymm(st, (int)vvvv), b, r;
            VEX_RD256(b);
            switch (vop) {
                case 0x00u: r = _mm256_shuffle_epi8(a, b); break;
                case 0x29u: r = _mm256_cmpeq_epi64(a, b); break;
                case 0x37u: r = _mm256_cmpgt_epi64(a, b); break;
                case 0x38u: r = _mm256_min_epi8(a, b); break;
                case 0x39u: r = _mm256_min_epi32(a, b); break;
                case 0x3Au: r = _mm256_min_epu16(a, b); break;
                case 0x3Bu: r = _mm256_min_epu32(a, b); break;
                case 0x3Cu: r = _mm256_max_epi8(a, b); break;
                case 0x3Du: r = _mm256_max_epi32(a, b); break;
                case 0x3Eu: r = _mm256_max_epu16(a, b); break;
                case 0x3Fu: r = _mm256_max_epu32(a, b); break;
                case 0x40u: r = _mm256_mullo_epi32(a, b); break;
                case 0x45u: r = W ? _mm256_srlv_epi64(a, b) : _mm256_srlv_epi32(a, b); break;
                case 0x46u: r = _mm256_srav_epi32(a, b); break;
                case 0x47u: r = W ? _mm256_sllv_epi64(a, b) : _mm256_sllv_epi32(a, b); break;
                default: return AOT_EXIT_FALLBACK;
            }
            aot_set_ymm(st, (int)reg, r);
            return AOT_CONT;
        } else {
            __m128i a = aot_get_xmm(st, (int)vvvv), b, r;
            VEX_RD128(b);
            switch (vop) {
                case 0x00u: r = _mm_shuffle_epi8(a, b); break;
                case 0x29u: r = _mm_cmpeq_epi64(a, b); break;
                case 0x37u: r = _mm_cmpgt_epi64(a, b); break;
                case 0x38u: r = _mm_min_epi8(a, b); break;
                case 0x39u: r = _mm_min_epi32(a, b); break;
                case 0x3Au: r = _mm_min_epu16(a, b); break;
                case 0x3Bu: r = _mm_min_epu32(a, b); break;
                case 0x3Cu: r = _mm_max_epi8(a, b); break;
                case 0x3Du: r = _mm_max_epi32(a, b); break;
                case 0x3Eu: r = _mm_max_epu16(a, b); break;
                case 0x3Fu: r = _mm_max_epu32(a, b); break;
                case 0x40u: r = _mm_mullo_epi32(a, b); break;
                case 0x45u: r = W ? _mm_srlv_epi64(a, b) : _mm_srlv_epi32(a, b); break;
                case 0x46u: r = _mm_srav_epi32(a, b); break;
                case 0x47u: r = W ? _mm_sllv_epi64(a, b) : _mm_sllv_epi32(a, b); break;
                default: return AOT_EXIT_FALLBACK;
            }
            aot_set_xmm_vex(st, (int)reg, r);
            return AOT_CONT;
        }
    }

    /* ---------- MAP 3 (0F 3A): RORX + VROUNDSD/SS + VINSERT/EXTRACT + VPALIGNR + VPERMQ ---------- */
    if (map == 3u) {
        if (!L && pp == 3u && vop == 0xF0u) { /* RORX */
            uint64_t sv = 0;
            if (is_mem) {
                if (W) { if (!aot_read8(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
                else { if (!aot_read4(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            } else sv = st->r[rm];
            if (W) {
                unsigned c = imm8 & 63u;
                st->r[reg] = c ? ((sv >> c) | (sv << (64u - c))) : sv;
            } else {
                uint32_t a = (uint32_t)sv; unsigned c = imm8 & 31u;
                st->r[reg] = c ? ((a >> c) | (a << (32u - c))) : a;
            }
            return AOT_CONT;
        }
        if (pp != 1u) return AOT_EXIT_FALLBACK;
        if (L && (vop == 0x18u || vop == 0x38u)) { /* VINSERTF128/I128 */
            __m128i b; VEX_RD128(b);
            __m256i a = aot_get_ymm(st, (int)vvvv);
            aot_set_ymm(st, (int)reg, (imm8 & 1u) ? _mm256_inserti128_si256(a, b, 1) : _mm256_inserti128_si256(a, b, 0));
            return AOT_CONT;
        }
        if (L && (vop == 0x19u || vop == 0x39u)) { /* VEXTRACTF128/I128 */
            __m256i a = aot_get_ymm(st, (int)reg);
            __m128i v = (imm8 & 1u) ? _mm256_extracti128_si256(a, 1) : _mm256_extracti128_si256(a, 0);
            if (is_mem) { VEX_WR_CHECK(aot_write16v(st, ctx, ea, v)); }
            else aot_set_xmm_vex(st, (int)rm, v);
            return AOT_CONT;
        }
        if (!L && (vop == 0x0Au || vop == 0x0Bu)) { /* VROUNDSS / VROUNDSD */
            VEX_MXCSR_OK();
            uint32_t mode = imm8 & 15u;
            if (vop == 0x0Bu) {
                __m128d a = _mm_castsi128_pd(aot_get_xmm(st, (int)vvvv)), b, r;
                if (is_mem) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; b = _mm_castsi128_pd(_mm_cvtsi64_si128((long long)t)); }
                else b = _mm_castsi128_pd(aot_get_xmm(st, (int)rm));
                switch (mode) {
                    case 0: r = _mm_round_sd(a, b, 0); break; case 1: r = _mm_round_sd(a, b, 1); break;
                    case 2: r = _mm_round_sd(a, b, 2); break; case 3: r = _mm_round_sd(a, b, 3); break;
                    case 4: r = _mm_round_sd(a, b, 4); break; case 8: r = _mm_round_sd(a, b, 8); break;
                    case 9: r = _mm_round_sd(a, b, 9); break; case 10: r = _mm_round_sd(a, b, 10); break;
                    case 11: r = _mm_round_sd(a, b, 11); break; case 12: r = _mm_round_sd(a, b, 12); break;
                    default: return AOT_EXIT_FALLBACK;
                }
                aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(r));
            } else {
                __m128 a = _mm_castsi128_ps(aot_get_xmm(st, (int)vvvv)), b, r;
                if (is_mem) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; b = _mm_castsi128_ps(_mm_cvtsi32_si128((int)(uint32_t)t)); }
                else b = _mm_castsi128_ps(aot_get_xmm(st, (int)rm));
                switch (mode) {
                    case 0: r = _mm_round_ss(a, b, 0); break; case 1: r = _mm_round_ss(a, b, 1); break;
                    case 2: r = _mm_round_ss(a, b, 2); break; case 3: r = _mm_round_ss(a, b, 3); break;
                    case 4: r = _mm_round_ss(a, b, 4); break; case 8: r = _mm_round_ss(a, b, 8); break;
                    case 9: r = _mm_round_ss(a, b, 9); break; case 10: r = _mm_round_ss(a, b, 10); break;
                    case 11: r = _mm_round_ss(a, b, 11); break; case 12: r = _mm_round_ss(a, b, 12); break;
                    default: return AOT_EXIT_FALLBACK;
                }
                aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(r));
            }
            return AOT_CONT;
        }
        if (vop == 0x0Fu) { /* VPALIGNR */
            uint8_t s = (uint8_t)(imm8 & 255u);
            if (L) {
                __m256i a = aot_get_ymm(st, (int)vvvv), b; VEX_RD256(b);
                uint8_t ba[32], bb[32], out[32];
                _mm256_storeu_si256((__m256i *)ba, a); _mm256_storeu_si256((__m256i *)bb, b);
                for (int lane = 0; lane < 2; lane++) {
                    for (int i = 0; i < 16; i++) {
                        int k = i + (int)s;
                        out[lane * 16 + i] = (k < 16) ? bb[lane * 16 + k] : (k < 32) ? ba[lane * 16 + k - 16] : 0u;
                    }
                }
                aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)out));
            } else {
                __m128i a = aot_get_xmm(st, (int)vvvv), b; VEX_RD128(b);
                uint8_t ba[16], bb[16], out[16];
                _mm_storeu_si128((__m128i *)ba, a); _mm_storeu_si128((__m128i *)bb, b);
                for (int i = 0; i < 16; i++) {
                    int k = i + (int)s;
                    out[i] = (k < 16) ? bb[k] : (k < 32) ? ba[k - 16] : 0u;
                }
                aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)out));
            }
            return AOT_CONT;
        }
        if (L && W && (vop == 0x00u || vop == 0x01u)) { /* VPERMQ / VPERMPD */
            __m256i b; VEX_RD256(b);
            uint64_t q[4], o[4];
            _mm256_storeu_si256((__m256i *)q, b);
            for (int i = 0; i < 4; i++) o[i] = q[(imm8 >> (i * 2)) & 3u];
            aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)o));
            return AOT_CONT;
        }
        if (!L && vop == 0x16u) { /* VPEXTRD / VPEXTRQ */
            uint64_t v = W ? st->xmm[reg][imm8 & 1u] : ((uint32_t *)(&st->xmm[reg][0]))[imm8 & 3u];
            if (is_mem) { VEX_WR_CHECK(W ? aot_write8(st, ctx, ea, v) : aot_write4(st, ctx, ea, (uint32_t)v)); }
            else st->r[rm] = W ? v : (uint32_t)v;
            return AOT_CONT;
        }
        if (!L && vop == 0x22u) { /* VPINSRD / VPINSRQ */
            uint64_t v = 0;
            if (is_mem) {
                if (W) { if (!aot_read8(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
                else { if (!aot_read4(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
            } else v = st->r[rm];
            uint64_t o[2] = { st->xmm[vvvv][0], st->xmm[vvvv][1] };
            if (W) o[imm8 & 1u] = v;
            else ((uint32_t *)o)[imm8 & 3u] = (uint32_t)v;
            aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)o));
            return AOT_CONT;
        }
        if (!L && vop == 0x44u) { /* VPCLMULQDQ */
            __m128i a = aot_get_xmm(st, (int)vvvv), b, r;
            VEX_RD128(b);
            switch (imm8 & 0x11u) {
                case 0x00u: r = _mm_clmulepi64_si128(a, b, 0x00); break;
                case 0x01u: r = _mm_clmulepi64_si128(a, b, 0x01); break;
                case 0x10u: r = _mm_clmulepi64_si128(a, b, 0x10); break;
                default:    r = _mm_clmulepi64_si128(a, b, 0x11); break;
            }
            aot_set_xmm_vex(st, (int)reg, r);
            return AOT_CONT;
        }
        if (L && (vop == 0x46u || vop == 0x06u)) { /* VPERM2I128 / VPERM2F128 */
            __m256i a = aot_get_ymm(st, (int)vvvv), b;
            VEX_RD256(b);
            uint64_t sa[4], sb[4], so[4];
            _mm256_storeu_si256((__m256i *)sa, a);
            _mm256_storeu_si256((__m256i *)sb, b);
            for (int lane = 0; lane < 2; lane++) {
                uint8_t sel = (imm8 >> (lane * 4)) & 15u;
                if (sel & 8u) { so[lane * 2] = 0; so[lane * 2 + 1] = 0; }
                else {
                    const uint64_t *src = (sel & 2u) ? sb : sa;
                    int sl = (sel & 1u) * 2;
                    so[lane * 2] = src[sl]; so[lane * 2 + 1] = src[sl + 1];
                }
            }
            aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)so));
            return AOT_CONT;
        }
        if (vop == 0x02u) { /* VPBLENDD */
            if (L) {
                __m256i a = aot_get_ymm(st, (int)vvvv), b; VEX_RD256(b);
                uint32_t da[8], db[8], out[8];
                _mm256_storeu_si256((__m256i *)da, a); _mm256_storeu_si256((__m256i *)db, b);
                for (int i = 0; i < 8; i++) out[i] = ((imm8 >> i) & 1u) ? db[i] : da[i];
                aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)out));
            } else {
                __m128i a = aot_get_xmm(st, (int)vvvv), b; VEX_RD128(b);
                uint32_t da[4], db[4], out[4];
                _mm_storeu_si128((__m128i *)da, a); _mm_storeu_si128((__m128i *)db, b);
                for (int i = 0; i < 4; i++) out[i] = ((imm8 >> i) & 1u) ? db[i] : da[i];
                aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)out));
            }
            return AOT_CONT;
        }
        if (vop == 0x0Eu) { /* VPBLENDW */
            if (L) {
                __m256i a = aot_get_ymm(st, (int)vvvv), b; VEX_RD256(b);
                uint16_t wa[16], wb[16], out[16];
                _mm256_storeu_si256((__m256i *)wa, a); _mm256_storeu_si256((__m256i *)wb, b);
                for (int i = 0; i < 16; i++) out[i] = ((imm8 >> (i & 7)) & 1u) ? wb[i] : wa[i];
                aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)out));
            } else {
                __m128i a = aot_get_xmm(st, (int)vvvv), b; VEX_RD128(b);
                uint16_t wa[8], wb[8], out[8];
                _mm_storeu_si128((__m128i *)wa, a); _mm_storeu_si128((__m128i *)wb, b);
                for (int i = 0; i < 8; i++) out[i] = ((imm8 >> i) & 1u) ? wb[i] : wa[i];
                aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)out));
            }
            return AOT_CONT;
        }
        if (!L && (vop == 0x14u || vop == 0x15u)) { /* VPEXTRB / VPEXTRW */
            if (vop == 0x14u) {
                uint8_t v = ((const uint8_t *)&st->xmm[reg][0])[imm8 & 15u];
                if (is_mem) { VEX_WR_CHECK(aot_write1(st, ctx, ea, v)); }
                else st->r[rm] = (uint64_t)v;
            } else {
                uint16_t v = ((const uint16_t *)&st->xmm[reg][0])[imm8 & 7u];
                if (is_mem) { VEX_WR_CHECK(aot_write2(st, ctx, ea, v)); }
                else st->r[rm] = (uint64_t)v;
            }
            return AOT_CONT;
        }
        if (!L && vop == 0x20u) { /* VPINSRB */
            uint64_t v = 0;
            if (is_mem) { if (!aot_read1(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
            else v = st->r[rm];
            uint8_t o[16]; __builtin_memcpy(o, &st->xmm[vvvv][0], 16);
            o[imm8 & 15u] = (uint8_t)v;
            aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)o));
            return AOT_CONT;
        }
        return AOT_EXIT_FALLBACK;
    }

    /* ---------- MAP 1 (0F): VEX Moves, Scalar/Packed FP, AVX2 Packed Int ---------- */
    if (map != 1u) return AOT_EXIT_FALLBACK;

    /* VMOVUPS/UPD/APS/APD/DQA/DQU (0x10/11/28/29/6F/7F) */
    if (vop == 0x10u || vop == 0x11u || vop == 0x28u || vop == 0x29u || vop == 0x6Fu || vop == 0x7Fu) {
        int is_st = (vop == 0x11u || vop == 0x29u || vop == 0x7Fu);
        /* Scalar VMOVSS (pp=2) / VMOVSD (pp=3) on 0x10/0x11 with L=0 */
        if ((vop == 0x10u || vop == 0x11u) && (pp == 2u || pp == 3u) && !L) {
            int is_d = (pp == 3u);
            if (!is_st) {
                if (is_mem) {
                    if (is_d) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; aot_set_xmm_vex(st, (int)reg, _mm_cvtsi64_si128((long long)t)); }
                    else      { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; aot_set_xmm_vex(st, (int)reg, _mm_cvtsi32_si128((int)(uint32_t)t)); }
                } else {
                    if (is_d) aot_set_xmm_vex(st, (int)reg, _mm_set_epi64x((long long)st->xmm[vvvv][1], (long long)st->xmm[rm][0]));
                    else      aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(_mm_move_ss(_mm_castsi128_ps(aot_get_xmm(st, (int)vvvv)), _mm_castsi128_ps(aot_get_xmm(st, (int)rm)))));
                }
            } else {
                if (is_mem) {
                    if (is_d) { VEX_WR_CHECK(aot_write8(st, ctx, ea, st->xmm[reg][0])); }
                    else      { VEX_WR_CHECK(aot_write4(st, ctx, ea, (uint32_t)st->xmm[reg][0])); }
                } else {
                    if (is_d) aot_set_xmm_vex(st, (int)rm, _mm_set_epi64x((long long)st->xmm[vvvv][1], (long long)st->xmm[reg][0]));
                    else      aot_set_xmm_vex(st, (int)rm, _mm_castps_si128(_mm_move_ss(_mm_castsi128_ps(aot_get_xmm(st, (int)vvvv)), _mm_castsi128_ps(aot_get_xmm(st, (int)reg)))));
                }
            }
            return AOT_CONT;
        }
        /* Vector 128/256 move */
        int aligned = (vop == 0x28u || vop == 0x29u || ((vop == 0x6Fu || vop == 0x7Fu) && pp == 1u));
        if (is_mem && aligned && (ea & (L ? 31u : 15u)) != 0u) {
            st->fault_va = ea; st->fault_access = (uint32_t)is_st; st->misaligned = 1u;
            return AOT_EXIT_ALIGN;
        }
        if (!is_st) {
            if (L) { __m256i v; VEX_RD256(v); aot_set_ymm(st, (int)reg, v); }
            else   { __m128i v; VEX_RD128(v); aot_set_xmm_vex(st, (int)reg, v); }
        } else {
            if (is_mem) {
                if (L) { VEX_WR_CHECK(aot_write32v(st, ctx, ea, aot_get_ymm(st, (int)reg))); }
                else   { VEX_WR_CHECK(aot_write16v(st, ctx, ea, aot_get_xmm(st, (int)reg))); }
            } else {
                if (L) aot_set_ymm(st, (int)rm, aot_get_ymm(st, (int)reg));
                else   aot_set_xmm_vex(st, (int)rm, aot_get_xmm(st, (int)reg));
            }
        }
        return AOT_CONT;
    }

    /* VMOVD / VMOVQ (0x6E, 0x7E, 0xD6) */
    if (!L && vop == 0x6Eu && pp == 1u) {
        uint64_t v = 0;
        if (is_mem) {
            if (W) { if (!aot_read8(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
            else   { if (!aot_read4(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
        } else v = W ? st->r[rm] : (uint32_t)st->r[rm];
        aot_set_xmm_vex(st, (int)reg, _mm_cvtsi64_si128((long long)v));
        return AOT_CONT;
    }
    if (!L && vop == 0x7Eu && pp == 1u) {
        uint64_t v = W ? st->xmm[reg][0] : (uint32_t)st->xmm[reg][0];
        if (is_mem) { VEX_WR_CHECK(W ? aot_write8(st, ctx, ea, v) : aot_write4(st, ctx, ea, (uint32_t)v)); }
        else st->r[rm] = v;
        return AOT_CONT;
    }
    if (!L && vop == 0x7Eu && pp == 2u) { /* VMOVQ xmm, xmm/m64 */
        uint64_t v = 0;
        if (is_mem) { if (!aot_read8(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
        else v = st->xmm[rm][0];
        aot_set_xmm_vex(st, (int)reg, _mm_cvtsi64_si128((long long)v));
        return AOT_CONT;
    }
    if (!L && vop == 0xD6u && pp == 1u) { /* VMOVQ xmm/m64, xmm */
        uint64_t v = st->xmm[reg][0];
        if (is_mem) { VEX_WR_CHECK(aot_write8(st, ctx, ea, v)); }
        else aot_set_xmm_vex(st, (int)rm, _mm_cvtsi64_si128((long long)v));
        return AOT_CONT;
    }

    /* VMOVLPS/LPD/HLPS/HPS/HPD/LHPS/DDUP (0x12/13/16/17) */
    if (vop == 0x12u && pp == 3u) { /* VMOVDDUP */
        if (L) { __m256i v; VEX_RD256(v); aot_set_ymm(st, (int)reg, _mm256_castpd_si256(_mm256_movedup_pd(_mm256_castsi256_pd(v)))); }
        else {
            uint64_t t = 0;
            if (is_mem) { if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; }
            else t = st->xmm[rm][0];
            aot_set_xmm_vex(st, (int)reg, _mm_set1_epi64x((long long)t));
        }
        return AOT_CONT;
    }
    if (!L && (vop == 0x12u || vop == 0x13u || vop == 0x16u || vop == 0x17u) && (pp == 0u || pp == 1u)) {
        if (vop == 0x12u) {
            uint64_t lo = 0;
            if (is_mem) { if (!aot_read8(st, ctx, ea, &lo)) return AOT_EXIT_FAULT; }
            else lo = st->xmm[rm][1];
            aot_set_xmm_vex(st, (int)reg, _mm_set_epi64x((long long)st->xmm[vvvv][1], (long long)lo));
        } else if (vop == 0x13u && is_mem) {
            VEX_WR_CHECK(aot_write8(st, ctx, ea, st->xmm[reg][0]));
        } else if (vop == 0x16u) {
            uint64_t hi = 0;
            if (is_mem) { if (!aot_read8(st, ctx, ea, &hi)) return AOT_EXIT_FAULT; }
            else hi = st->xmm[rm][0];
            aot_set_xmm_vex(st, (int)reg, _mm_set_epi64x((long long)hi, (long long)st->xmm[vvvv][0]));
        } else if (vop == 0x17u && is_mem) {
            VEX_WR_CHECK(aot_write8(st, ctx, ea, st->xmm[reg][1]));
        } else return AOT_EXIT_FALLBACK;
        return AOT_CONT;
    }

    /* VUCOMIS/VCOMIS (0x2E/0x2F, L=0, pp=0/1) */
    if (!L && (vop == 0x2Eu || vop == 0x2Fu) && (pp == 0u || pp == 1u)) {
        int quiet = (vop == 0x2Eu), xm = 0;
        if (pp == 1u) {
            uint64_t bb = 0;
            if (is_mem) { if (!aot_read8(st, ctx, ea, &bb)) return AOT_EXIT_FAULT; }
            else bb = st->xmm[rm][0];
            double fa, fb; __builtin_memcpy(&fa, &st->xmm[reg][0], 8); __builtin_memcpy(&fb, &bb, 8);
            aot_ucomi_f64(fa, fb, quiet, &st->rflags, &st->mxcsr, &xm);
        } else {
            uint64_t bb64 = 0;
            if (is_mem) { if (!aot_read4(st, ctx, ea, &bb64)) return AOT_EXIT_FAULT; }
            else bb64 = (uint32_t)st->xmm[rm][0];
            float fa, fb; uint32_t ba = (uint32_t)st->xmm[reg][0], bb = (uint32_t)bb64;
            __builtin_memcpy(&fa, &ba, 4); __builtin_memcpy(&fb, &bb, 4);
            aot_ucomi_f32(fa, fb, quiet, &st->rflags, &st->mxcsr, &xm);
        }
        return xm ? AOT_EXIT_FALLBACK : AOT_CONT;
    }

    /* Scalar FP Arith & Convert (L=0, pp=2/3) */
    if (!L && (pp == 2u || pp == 3u) &&
        (vop == 0x51u || vop == 0x58u || vop == 0x59u || vop == 0x5Cu || vop == 0x5Du || vop == 0x5Eu || vop == 0x5Fu ||
         vop == 0x2Au || vop == 0x2Cu || vop == 0x2Du || vop == 0x5Au || vop == 0xC2u)) {
        VEX_MXCSR_OK();
        int is_d = (pp == 3u);
        if (vop == 0x2Au) { /* VCVTSI2SS/SD */
            uint64_t iv = 0;
            if (is_mem) {
                if (W) { if (!aot_read8(st, ctx, ea, &iv)) return AOT_EXIT_FAULT; }
                else   { if (!aot_read4(st, ctx, ea, &iv)) return AOT_EXIT_FAULT; }
            } else iv = st->r[rm];
            if (is_d) {
                __m128d a = _mm_castsi128_pd(aot_get_xmm(st, (int)vvvv));
                aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(W ? _mm_cvtsi64_sd(a, (long long)iv) : _mm_cvtsi32_sd(a, (int)(uint32_t)iv)));
            } else {
                __m128 a = _mm_castsi128_ps(aot_get_xmm(st, (int)vvvv));
                aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(W ? _mm_cvtsi64_ss(a, (long long)iv) : _mm_cvtsi32_ss(a, (int)(uint32_t)iv)));
            }
            return AOT_CONT;
        }
        if (vop == 0x2Cu || vop == 0x2Du) { /* VCVTT/CVT SS/SD -> SI */
            int trunc = (vop == 0x2Cu);
            if (is_d) {
                __m128d s;
                if (is_mem) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_castsi128_pd(_mm_cvtsi64_si128((long long)t)); }
                else s = _mm_castsi128_pd(aot_get_xmm(st, (int)rm));
                if (W) st->r[reg] = (uint64_t)(trunc ? _mm_cvttsd_si64(s) : _mm_cvtsd_si64(s));
                else   st->r[reg] = (uint32_t)(trunc ? _mm_cvttsd_si32(s) : _mm_cvtsd_si32(s));
            } else {
                __m128 s;
                if (is_mem) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_castsi128_ps(_mm_cvtsi32_si128((int)(uint32_t)t)); }
                else s = _mm_castsi128_ps(aot_get_xmm(st, (int)rm));
                if (W) st->r[reg] = (uint64_t)(trunc ? _mm_cvttss_si64(s) : _mm_cvtss_si64(s));
                else   st->r[reg] = (uint32_t)(trunc ? _mm_cvttss_si32(s) : _mm_cvtss_si32(s));
            }
            return AOT_CONT;
        }
        if (vop == 0x5Au) { /* VCVTSD2SS / VCVTSS2SD */
            if (is_d) {
                __m128d s;
                if (is_mem) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_castsi128_pd(_mm_cvtsi64_si128((long long)t)); }
                else s = _mm_castsi128_pd(aot_get_xmm(st, (int)rm));
                aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(_mm_cvtsd_ss(_mm_castsi128_ps(aot_get_xmm(st, (int)vvvv)), s)));
            } else {
                __m128 s;
                if (is_mem) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_castsi128_ps(_mm_cvtsi32_si128((int)(uint32_t)t)); }
                else s = _mm_castsi128_ps(aot_get_xmm(st, (int)rm));
                aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(_mm_cvtss_sd(_mm_castsi128_pd(aot_get_xmm(st, (int)vvvv)), s)));
            }
            return AOT_CONT;
        }
        if (is_d) {
            __m128d a = _mm_castsi128_pd(aot_get_xmm(st, (int)vvvv)), b, r;
            if (is_mem) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; b = _mm_castsi128_pd(_mm_cvtsi64_si128((long long)t)); }
            else b = _mm_castsi128_pd(aot_get_xmm(st, (int)rm));
            switch (vop) {
                case 0x58u: r = _mm_add_sd(a, b); break; case 0x5Cu: r = _mm_sub_sd(a, b); break;
                case 0x59u: r = _mm_mul_sd(a, b); break; case 0x5Eu: r = _mm_div_sd(a, b); break;
                case 0x51u: r = _mm_sqrt_sd(a, b); break; case 0x5Du: r = _mm_min_sd(a, b); break;
                case 0x5Fu: r = _mm_max_sd(a, b); break;
                case 0xC2u: {
                    switch (imm8 & 31u) {
                        case 0: r = _mm_cmp_sd(a, b, 0); break; case 1: r = _mm_cmp_sd(a, b, 1); break;
                        case 2: r = _mm_cmp_sd(a, b, 2); break; case 3: r = _mm_cmp_sd(a, b, 3); break;
                        case 4: r = _mm_cmp_sd(a, b, 4); break; case 5: r = _mm_cmp_sd(a, b, 5); break;
                        case 6: r = _mm_cmp_sd(a, b, 6); break; case 7: r = _mm_cmp_sd(a, b, 7); break;
                        default: return AOT_EXIT_FALLBACK;
                    }
                    break;
                }
                default: return AOT_EXIT_FALLBACK;
            }
            aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(r));
        } else {
            __m128 a = _mm_castsi128_ps(aot_get_xmm(st, (int)vvvv)), b, r;
            if (is_mem) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; b = _mm_castsi128_ps(_mm_cvtsi32_si128((int)(uint32_t)t)); }
            else b = _mm_castsi128_ps(aot_get_xmm(st, (int)rm));
            switch (vop) {
                case 0x58u: r = _mm_add_ss(a, b); break; case 0x5Cu: r = _mm_sub_ss(a, b); break;
                case 0x59u: r = _mm_mul_ss(a, b); break; case 0x5Eu: r = _mm_div_ss(a, b); break;
                case 0x51u: r = _mm_move_ss(a, _mm_sqrt_ss(b)); break; case 0x5Du: r = _mm_min_ss(a, b); break;
                case 0x5Fu: r = _mm_max_ss(a, b); break;
                case 0xC2u: {
                    switch (imm8 & 31u) {
                        case 0: r = _mm_cmp_ss(a, b, 0); break; case 1: r = _mm_cmp_ss(a, b, 1); break;
                        case 2: r = _mm_cmp_ss(a, b, 2); break; case 3: r = _mm_cmp_ss(a, b, 3); break;
                        case 4: r = _mm_cmp_ss(a, b, 4); break; case 5: r = _mm_cmp_ss(a, b, 5); break;
                        case 6: r = _mm_cmp_ss(a, b, 6); break; case 7: r = _mm_cmp_ss(a, b, 7); break;
                        default: return AOT_EXIT_FALLBACK;
                    }
                    break;
                }
                default: return AOT_EXIT_FALLBACK;
            }
            aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(r));
        }
        return AOT_CONT;
    }

    /* VPMOVMSKB / VMOVMSKPS / VMOVMSKPD */
    if (vop == 0xD7u && pp == 1u && !is_mem) {
        st->r[reg] = (uint32_t)(L ? _mm256_movemask_epi8(aot_get_ymm(st, (int)rm)) : _mm_movemask_epi8(aot_get_xmm(st, (int)rm)));
        return AOT_CONT;
    }
    if (vop == 0x50u && (pp == 0u || pp == 1u) && !is_mem) {
        int m = (pp == 1u)
            ? (L ? _mm256_movemask_pd(_mm256_castsi256_pd(aot_get_ymm(st, (int)rm))) : _mm_movemask_pd(_mm_castsi128_pd(aot_get_xmm(st, (int)rm))))
            : (L ? _mm256_movemask_ps(_mm256_castsi256_ps(aot_get_ymm(st, (int)rm))) : _mm_movemask_ps(_mm_castsi128_ps(aot_get_xmm(st, (int)rm))));
        st->r[reg] = (uint32_t)m;
        return AOT_CONT;
    }

    /* VPSHUFD / VPSHUFLW / VPSHUFHW (0x70) */
    if (vop == 0x70u && (pp == 1u || pp == 2u || pp == 3u)) {
        if (L) {
            __m256i b; VEX_RD256(b);
            uint8_t src[32], dst[32]; _mm256_storeu_si256((__m256i *)src, b);
            for (int lane = 0; lane < 2; lane++) {
                if (pp == 1u) {
                    uint32_t *s32 = (uint32_t *)(src + lane * 16), *d32 = (uint32_t *)(dst + lane * 16);
                    for (int i = 0; i < 4; i++) d32[i] = s32[(imm8 >> (i * 2)) & 3u];
                } else if (pp == 3u) {
                    uint16_t *s16 = (uint16_t *)(src + lane * 16), *d16 = (uint16_t *)(dst + lane * 16);
                    for (int i = 0; i < 4; i++) d16[i] = s16[(imm8 >> (i * 2)) & 3u];
                    for (int i = 4; i < 8; i++) d16[i] = s16[i];
                } else {
                    uint16_t *s16 = (uint16_t *)(src + lane * 16), *d16 = (uint16_t *)(dst + lane * 16);
                    for (int i = 0; i < 4; i++) d16[i] = s16[i];
                    for (int i = 0; i < 4; i++) d16[4 + i] = s16[4 + ((imm8 >> (i * 2)) & 3u)];
                }
            }
            aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)dst));
        } else {
            __m128i b; VEX_RD128(b);
            uint8_t src[16], dst[16]; _mm_storeu_si128((__m128i *)src, b);
            if (pp == 1u) {
                uint32_t *s32 = (uint32_t *)src, *d32 = (uint32_t *)dst;
                for (int i = 0; i < 4; i++) d32[i] = s32[(imm8 >> (i * 2)) & 3u];
            } else if (pp == 3u) {
                uint16_t *s16 = (uint16_t *)src, *d16 = (uint16_t *)dst;
                for (int i = 0; i < 4; i++) d16[i] = s16[(imm8 >> (i * 2)) & 3u];
                for (int i = 4; i < 8; i++) d16[i] = s16[i];
            } else {
                uint16_t *s16 = (uint16_t *)src, *d16 = (uint16_t *)dst;
                for (int i = 0; i < 4; i++) d16[i] = s16[i];
                for (int i = 0; i < 4; i++) d16[4 + i] = s16[4 + ((imm8 >> (i * 2)) & 3u)];
            }
            aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)dst));
        }
        return AOT_CONT;
    }

    /* VEX shift-imm (0x71/0x72/0x73, pp=1, !is_mem, dst=vvvv, src=rm) */
    if ((vop == 0x71u || vop == 0x72u || vop == 0x73u) && pp == 1u && !is_mem) {
        if (L) {
            __m256i a = aot_get_ymm(st, (int)rm), r;
            if (vop == 0x73u && (sub3 == 3u || sub3 == 7u)) {
                uint8_t sa[32], out[32]; __builtin_memset(out, 0, 32);
                _mm256_storeu_si256((__m256i *)sa, a);
                if (imm8 < 16u) {
                    for (int lane = 0; lane < 2; lane++) {
                        if (sub3 == 3u) __builtin_memcpy(out + lane * 16, sa + lane * 16 + imm8, 16u - imm8);
                        else            __builtin_memcpy(out + lane * 16 + imm8, sa + lane * 16, 16u - imm8);
                    }
                }
                r = _mm256_loadu_si256((const __m256i *)out);
            } else {
                __m128i cnt = _mm_cvtsi32_si128((int)imm8);
                if (vop == 0x71u) r = (sub3 == 2u) ? _mm256_srl_epi16(a, cnt) : (sub3 == 4u) ? _mm256_sra_epi16(a, cnt) : _mm256_sll_epi16(a, cnt);
                else if (vop == 0x72u) r = (sub3 == 2u) ? _mm256_srl_epi32(a, cnt) : (sub3 == 4u) ? _mm256_sra_epi32(a, cnt) : _mm256_sll_epi32(a, cnt);
                else r = (sub3 == 2u) ? _mm256_srl_epi64(a, cnt) : _mm256_sll_epi64(a, cnt);
            }
            aot_set_ymm(st, (int)vvvv, r);
        } else {
            __m128i a = aot_get_xmm(st, (int)rm), r;
            if (vop == 0x73u && (sub3 == 3u || sub3 == 7u)) {
                uint8_t sa[16], out[16]; __builtin_memset(out, 0, 16);
                _mm_storeu_si128((__m128i *)sa, a);
                if (imm8 < 16u) {
                    if (sub3 == 3u) __builtin_memcpy(out, sa + imm8, 16u - imm8);
                    else            __builtin_memcpy(out + imm8, sa, 16u - imm8);
                }
                r = _mm_loadu_si128((const __m128i *)out);
            } else {
                __m128i cnt = _mm_cvtsi32_si128((int)imm8);
                if (vop == 0x71u) r = (sub3 == 2u) ? _mm_srl_epi16(a, cnt) : (sub3 == 4u) ? _mm_sra_epi16(a, cnt) : _mm_sll_epi16(a, cnt);
                else if (vop == 0x72u) r = (sub3 == 2u) ? _mm_srl_epi32(a, cnt) : (sub3 == 4u) ? _mm_sra_epi32(a, cnt) : _mm_sll_epi32(a, cnt);
                else r = (sub3 == 2u) ? _mm_srl_epi64(a, cnt) : _mm_sll_epi64(a, cnt);
            }
            aot_set_xmm_vex(st, (int)vvvv, r);
        }
        return AOT_CONT;
    }

    /* Vector 128/256 Logic + Packed FP + Packed Integer ALU */
    if ((pp == 0u || pp == 1u) && (vop == 0x51u || vop == 0x58u || vop == 0x59u || vop == 0x5Cu || vop == 0x5Du || vop == 0x5Eu || vop == 0x5Fu)) {
        VEX_MXCSR_OK();
    }
    if (L) {
        __m256i a = aot_get_ymm(st, (int)vvvv), b, r;
        VEX_RD256(b);
        if ((pp <= 1u && vop == 0x54u) || (pp == 1u && vop == 0xDBu)) r = _mm256_and_si256(a, b);
        else if ((pp <= 1u && vop == 0x55u) || (pp == 1u && vop == 0xDFu)) r = _mm256_andnot_si256(a, b);
        else if ((pp <= 1u && vop == 0x56u) || (pp == 1u && vop == 0xEBu)) r = _mm256_or_si256(a, b);
        else if ((pp <= 1u && vop == 0x57u) || (pp == 1u && vop == 0xEFu)) r = _mm256_xor_si256(a, b);
        else if (pp == 0u) {
            __m256 af = _mm256_castsi256_ps(a), bf = _mm256_castsi256_ps(b), rf;
            switch (vop) {
                case 0x51u: rf = _mm256_sqrt_ps(bf); break; case 0x58u: rf = _mm256_add_ps(af, bf); break;
                case 0x59u: rf = _mm256_mul_ps(af, bf); break; case 0x5Cu: rf = _mm256_sub_ps(af, bf); break;
                case 0x5Du: rf = _mm256_min_ps(af, bf); break; case 0x5Eu: rf = _mm256_div_ps(af, bf); break;
                case 0x5Fu: rf = _mm256_max_ps(af, bf); break; default: return AOT_EXIT_FALLBACK;
            }
            r = _mm256_castps_si256(rf);
        } else if (pp == 1u) {
            switch (vop) {
                case 0x51u: r = _mm256_castpd_si256(_mm256_sqrt_pd(_mm256_castsi256_pd(b))); break;
                case 0x58u: r = _mm256_castpd_si256(_mm256_add_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x59u: r = _mm256_castpd_si256(_mm256_mul_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x5Cu: r = _mm256_castpd_si256(_mm256_sub_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x5Du: r = _mm256_castpd_si256(_mm256_min_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x5Eu: r = _mm256_castpd_si256(_mm256_div_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x5Fu: r = _mm256_castpd_si256(_mm256_max_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x60u: r = _mm256_unpacklo_epi8(a, b); break;  case 0x61u: r = _mm256_unpacklo_epi16(a, b); break;
                case 0x62u: r = _mm256_unpacklo_epi32(a, b); break; case 0x63u: r = _mm256_packs_epi16(a, b); break;
                case 0x64u: r = _mm256_cmpgt_epi8(a, b); break;     case 0x65u: r = _mm256_cmpgt_epi16(a, b); break;
                case 0x66u: r = _mm256_cmpgt_epi32(a, b); break;    case 0x67u: r = _mm256_packus_epi16(a, b); break;
                case 0x68u: r = _mm256_unpackhi_epi8(a, b); break;  case 0x69u: r = _mm256_unpackhi_epi16(a, b); break;
                case 0x6Au: r = _mm256_unpackhi_epi32(a, b); break; case 0x6Bu: r = _mm256_packs_epi32(a, b); break;
                case 0x6Cu: r = _mm256_unpacklo_epi64(a, b); break; case 0x6Du: r = _mm256_unpackhi_epi64(a, b); break;
                case 0x74u: r = _mm256_cmpeq_epi8(a, b); break;     case 0x75u: r = _mm256_cmpeq_epi16(a, b); break;
                case 0x76u: r = _mm256_cmpeq_epi32(a, b); break;    case 0xD4u: r = _mm256_add_epi64(a, b); break;
                case 0xDAu: r = _mm256_min_epu8(a, b); break;       case 0xDEu: r = _mm256_max_epu8(a, b); break;
                case 0xEAu: r = _mm256_min_epi16(a, b); break;      case 0xEEu: r = _mm256_max_epi16(a, b); break;
                case 0xF8u: r = _mm256_sub_epi8(a, b); break;       case 0xF9u: r = _mm256_sub_epi16(a, b); break;
                case 0xFAu: r = _mm256_sub_epi32(a, b); break;      case 0xFBu: r = _mm256_sub_epi64(a, b); break;
                case 0xFCu: r = _mm256_add_epi8(a, b); break;       case 0xFDu: r = _mm256_add_epi16(a, b); break;
                case 0xFEu: r = _mm256_add_epi32(a, b); break;      default: return AOT_EXIT_FALLBACK;
            }
        } else return AOT_EXIT_FALLBACK;
        aot_set_ymm(st, (int)reg, r);
        return AOT_CONT;
    } else {
        __m128i a = aot_get_xmm(st, (int)vvvv), b, r;
        VEX_RD128(b);
        if ((pp <= 1u && vop == 0x54u) || (pp == 1u && vop == 0xDBu)) r = _mm_and_si128(a, b);
        else if ((pp <= 1u && vop == 0x55u) || (pp == 1u && vop == 0xDFu)) r = _mm_andnot_si128(a, b);
        else if ((pp <= 1u && vop == 0x56u) || (pp == 1u && vop == 0xEBu)) r = _mm_or_si128(a, b);
        else if ((pp <= 1u && vop == 0x57u) || (pp == 1u && vop == 0xEFu)) r = _mm_xor_si128(a, b);
        else if (pp == 0u) {
            __m128 af = _mm_castsi128_ps(a), bf = _mm_castsi128_ps(b), rf;
            switch (vop) {
                case 0x51u: rf = _mm_sqrt_ps(bf); break; case 0x58u: rf = _mm_add_ps(af, bf); break;
                case 0x59u: rf = _mm_mul_ps(af, bf); break; case 0x5Cu: rf = _mm_sub_ps(af, bf); break;
                case 0x5Du: rf = _mm_min_ps(af, bf); break; case 0x5Eu: rf = _mm_div_ps(af, bf); break;
                case 0x5Fu: rf = _mm_max_ps(af, bf); break; default: return AOT_EXIT_FALLBACK;
            }
            r = _mm_castps_si128(rf);
        } else if (pp == 1u) {
            switch (vop) {
                case 0x51u: r = _mm_castpd_si128(_mm_sqrt_pd(_mm_castsi128_pd(b))); break;
                case 0x58u: r = _mm_castpd_si128(_mm_add_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x59u: r = _mm_castpd_si128(_mm_mul_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x5Cu: r = _mm_castpd_si128(_mm_sub_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x5Du: r = _mm_castpd_si128(_mm_min_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x5Eu: r = _mm_castpd_si128(_mm_div_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x5Fu: r = _mm_castpd_si128(_mm_max_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x60u: r = _mm_unpacklo_epi8(a, b); break;  case 0x61u: r = _mm_unpacklo_epi16(a, b); break;
                case 0x62u: r = _mm_unpacklo_epi32(a, b); break; case 0x63u: r = _mm_packs_epi16(a, b); break;
                case 0x64u: r = _mm_cmpgt_epi8(a, b); break;     case 0x65u: r = _mm_cmpgt_epi16(a, b); break;
                case 0x66u: r = _mm_cmpgt_epi32(a, b); break;    case 0x67u: r = _mm_packus_epi16(a, b); break;
                case 0x68u: r = _mm_unpackhi_epi8(a, b); break;  case 0x69u: r = _mm_unpackhi_epi16(a, b); break;
                case 0x6Au: r = _mm_unpackhi_epi32(a, b); break; case 0x6Bu: r = _mm_packs_epi32(a, b); break;
                case 0x6Cu: r = _mm_unpacklo_epi64(a, b); break; case 0x6Du: r = _mm_unpackhi_epi64(a, b); break;
                case 0x74u: r = _mm_cmpeq_epi8(a, b); break;     case 0x75u: r = _mm_cmpeq_epi16(a, b); break;
                case 0x76u: r = _mm_cmpeq_epi32(a, b); break;    case 0xD4u: r = _mm_add_epi64(a, b); break;
                case 0xDAu: r = _mm_min_epu8(a, b); break;       case 0xDEu: r = _mm_max_epu8(a, b); break;
                case 0xEAu: r = _mm_min_epi16(a, b); break;      case 0xEEu: r = _mm_max_epi16(a, b); break;
                case 0xF8u: r = _mm_sub_epi8(a, b); break;       case 0xF9u: r = _mm_sub_epi16(a, b); break;
                case 0xFAu: r = _mm_sub_epi32(a, b); break;      case 0xFBu: r = _mm_sub_epi64(a, b); break;
                case 0xFCu: r = _mm_add_epi8(a, b); break;       case 0xFDu: r = _mm_add_epi16(a, b); break;
                case 0xFEu: r = _mm_add_epi32(a, b); break;      default: return AOT_EXIT_FALLBACK;
            }
        } else return AOT_EXIT_FALLBACK;
        aot_set_xmm_vex(st, (int)reg, r);
        return AOT_CONT;
    }
    #undef VEX_RD128
    #undef VEX_RD256
    #undef VEX_WR_CHECK
    #undef VEX_MXCSR_OK
}

/* ---------- Strict W^X Slab Allocator & Shared Stubs ---------- */

static void *aot_dynjit_get_or_compile_ex(AotState *st, AotCtx *ctx, uint64_t pc, uint32_t frame, int allow_flush);
static int aot_dynjit_run_trampoline(AotState *st, AotCtx *ctx, uint64_t code_addr, uint32_t entry_id);
static __forceinline void *dyn_tab_lookup(DynVcpuState *dv, uint64_t pc, uint32_t frame, uint32_t fg);

static int dyn_verify_cross_page(AotState *st, AotCtx *ctx, uint64_t next_page_va, uint64_t exp_fg_frame) {
    uint32_t exp_frame = (uint32_t)exp_fg_frame;
    uint32_t exp_fg = (uint32_t)(exp_fg_frame >> 32);
    uint32_t nf = 0u;
    if (aot_translate_exec(st, ctx, next_page_va, &nf) &&
        nf == exp_frame &&
        aot_is_code_frame(nf) &&
        __atomic_load_n(&g_frame_gen[nf >> 12], __ATOMIC_ACQUIRE) == exp_fg) {
        return 1;
    }
    /* Next page mapping/generation changed: invalidate current page's stale trace so it recompiles cleanly! */
    uint32_t cf = 0u;
    if (aot_translate_exec(st, ctx, next_page_va - 4096ULL, &cf) && cf != st->ram_zero && (cf >> 12) < AOT_MAX_PAGES) {
        __atomic_fetch_add(&g_frame_gen[cf >> 12], 1u, __ATOMIC_RELEASE);
        aot_bump_exec_gen(ctx);
    }
    return 0;
}

static __forceinline int dyn_vprotect(void *addr, size_t sz, uint32_t prot, uint32_t *oldp) {
    AOT_PROF_START(_t);
    int r = g_dyn_vprotect(addr, sz, prot, oldp);
    AOT_PROF_END(_t, 2, 3);
    return r;
}

/* Zero-alloc, zero-VirtualProtect lookup in dv->tab: populates pc_cache and chains directly without exiting dyn_enter! */
static void *dyn_dispatch_resolve(AotState *st, AotCtx *ctx, uint64_t target_pc) {
    AOT_PROF_START(_t);
    uint32_t frame = 0u;
    if (!aot_translate_exec(st, ctx, target_pc, &frame)) { AOT_PROF_END(_t, 10, 11); return NULL; }
    if (frame == st->ram_zero || (frame >> 12) >= AOT_MAX_PAGES) { AOT_PROF_END(_t, 10, 11); return NULL; }
    if (!aot_is_code_frame(frame)) { AOT_PROF_END(_t, 10, 11); return NULL; }
    if (g_aot_page_count != 0u) {
        int need_mark = 0;
        if (aot_verify_frame(st, frame, &need_mark) >= 0 || need_mark) { AOT_PROF_END(_t, 10, 11); return NULL; }
    }
    uint32_t vid = st->vcpu_id < AOT_MAX_VCPUS ? st->vcpu_id : 0u;
    DynVcpuState *dv = &g_dyn_vcpus[vid];
    uint32_t pg = frame >> 12;
    uint32_t fg = (__atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE) << 1) | (st->v3_active & 1u);
    void *code = dyn_tab_lookup(dv, target_pc, frame, fg);
    if (code == NULL) { AOT_PROF_END(_t, 10, 11); return NULL; }
    uint32_t h = (uint32_t)((target_pc * 0x9e3779b1u) >> 16) & AOT_PC_CACHE_MK;
    ctx->pc_cache[h].pc = target_pc;
    ctx->pc_cache[h].base_va = (uint64_t)(uintptr_t)code;
    ctx->pc_cache[h].fn = aot_dynjit_run_trampoline;
    ctx->pc_cache[h].gen = (uint32_t)ctx->exec_gen;
    ctx->pc_cache[h].entry_id = AOT_DYNJIT_ENTRY_ID;
    AOT_PROF_END(_t, 10, 11);
    return code;
}

/* Lazy RW-slot direct-chaining resolver (100% strict W^X: writes ONLY to PAGE_READWRITE DynLinkSlot;
 * never allocates/compiles while an RX page is on the stack, so top-level compile packs traces 100% densely!). */
static void *dyn_link_resolve(AotState *st, AotCtx *ctx, DynLinkSlot *slot, uint64_t target_pc) {
    void *code = dyn_dispatch_resolve(st, ctx, target_pc);
    if (code == NULL) return NULL;
    slot->target = code;
    slot->exec_gen = ctx->exec_gen;
    return code;
}

static void dyn_init_helpers(AotCtx *ctx, DynVcpuState *dv) {
    ctx->dyn_helpers[DYN_H_READ1_SLOW]      = (const void *)(uintptr_t)&aot_read1_slow;
    ctx->dyn_helpers[DYN_H_READ2_SLOW]      = (const void *)(uintptr_t)&aot_read2_slow;
    ctx->dyn_helpers[DYN_H_READ4_SLOW]      = (const void *)(uintptr_t)&aot_read4_slow;
    ctx->dyn_helpers[DYN_H_READ8_SLOW]      = (const void *)(uintptr_t)&aot_read8_slow;
    ctx->dyn_helpers[DYN_H_WRITE1_SLOW]     = (const void *)(uintptr_t)&aot_write1_slow;
    ctx->dyn_helpers[DYN_H_WRITE2_SLOW]     = (const void *)(uintptr_t)&aot_write2_slow;
    ctx->dyn_helpers[DYN_H_WRITE4_SLOW]     = (const void *)(uintptr_t)&aot_write4_slow;
    ctx->dyn_helpers[DYN_H_WRITE8_SLOW]     = (const void *)(uintptr_t)&aot_write8_slow;
    ctx->dyn_helpers[DYN_H_READ16_SLOW]     = (const void *)(uintptr_t)&aot_read16_slow;
    ctx->dyn_helpers[DYN_H_WRITE16_SLOW]    = (const void *)(uintptr_t)&aot_write16_slow;
    ctx->dyn_helpers[DYN_H_PROBE_WRITE]     = (const void *)(uintptr_t)&aot_probe_write;
    ctx->dyn_helpers[DYN_H_EXIT]            = dv->exit_stub;
    ctx->dyn_helpers[DYN_H_DISPATCH]        = dv->dispatch_stub;
    ctx->dyn_helpers[DYN_H_SHIFT]           = (const void *)(uintptr_t)&dyn_shift_helper;
    ctx->dyn_helpers[DYN_H_AUX]             = (const void *)(uintptr_t)&dyn_aux_helper;
    ctx->dyn_helpers[DYN_H_AUX2]            = (const void *)(uintptr_t)&dyn_vex_helper;
    ctx->dyn_helpers[DYN_H_CROSS_CHECK]     = (const void *)(uintptr_t)&dyn_verify_cross_page;
    ctx->dyn_helpers[DYN_H_STK_READ8_SLOW]  = (const void *)(uintptr_t)&aot_stk_read8_slow;
    ctx->dyn_helpers[DYN_H_STK_WRITE8_SLOW] = (const void *)(uintptr_t)&aot_stk_write8_slow;
    ctx->dyn_helpers[DYN_H_LINK_RESOLVE]    = (const void *)(uintptr_t)&dyn_link_resolve;
    ctx->dyn_helpers[DYN_H_DISPATCH_RES]    = (const void *)(uintptr_t)&dyn_dispatch_resolve;
    ctx->dyn_helpers[DYN_H_READ32_SLOW]     = (const void *)(uintptr_t)&aot_read32_slow;
    ctx->dyn_helpers[DYN_H_WRITE32_SLOW]    = (const void *)(uintptr_t)&aot_write32_slow;
    ctx->exit_stub_ptr                      = dv->exit_stub;
    ctx->dispatch_stub_ptr                  = dv->dispatch_stub;
    ctx->link_resolve_ptr                   = (void *)(uintptr_t)&dyn_link_resolve;
    ctx->dispatch_resolve_ptr               = (void *)(uintptr_t)&dyn_dispatch_resolve;
    ctx->link_stub_ptr                      = dv->link_stub;
}

/* Seal ONLY the 4 KiB pages covering [range_start, range_end) (plus any reopened RX pages) to PAGE_EXECUTE_READ. */
static int dyn_seal_range_rx(DynVcpuState *dv, uint32_t range_start, uint32_t range_end) {
    uint32_t p0 = range_start & ~4095u;
    uint32_t p1 = (range_end + 4095u) & ~4095u;
    if (p0 < dv->slab_rx_end && p1 < dv->slab_rx_end) p1 = dv->slab_rx_end;
    uint32_t slab_end = dv->slab_start + DYN_SLAB_BYTES;
    if (p1 > slab_end) p1 = slab_end;
    if (p1 > p0) {
        uint32_t oldp = 0;
        if (!dyn_vprotect(dv->base + p0, p1 - p0, DYN_PAGE_EXECUTE_READ, &oldp)) return 0;
        if (p1 > dv->slab_rx_end) dv->slab_rx_end = p1;
    }
    dv->rw_page_len = 0u;
    dv->active_rx = 1;
    return 1;
}

static int dyn_seal_slab_rx(DynVcpuState *dv) {
    if (!dv->active_rx && dv->rw_page_len > 0u) {
        uint32_t end = dv->slab_rx_end;
        if (end > dv->rw_page_start) {
            return dyn_seal_range_rx(dv, dv->rw_page_start, end);
        }
        dv->rw_page_len = 0u;
        dv->active_rx = 1;
    }
    return 1;
}

static int dyn_ensure_slab_rw(AotCtx *ctx, DynVcpuState *dv, uint32_t need, int allow_flush, uint32_t *out_code_start) {
    /* Pack every trace tightly at 16-byte alignment for maximum L1i/L2i/iTLB density & zero waste! */
    uint32_t aligned_pos = (dv->pos + 15u) & ~15u;
    uint32_t slab_end = dv->slab_start + DYN_SLAB_BYTES;
    if (!allow_flush && aligned_pos < dv->slab_rx_end) {
        aligned_pos = dv->slab_rx_end;
    }
    if (aligned_pos + need > slab_end) {
        if (!dyn_seal_slab_rx(dv)) return 0;
        uint32_t next_slab = dv->slab_start + DYN_SLAB_BYTES;
        if (next_slab + DYN_SLAB_BYTES > g_dyn_max_used) {
            if (!allow_flush) return 0;
            /* Code cache full: recycle from slab 1 (keep slab 0 shared stubs intact!) */
            if (dv->tab) __builtin_memset(dv->tab, 0, DYN_TAB_SETS * DYN_TAB_WAYS * sizeof(DynBlockEnt));
            dv->link_pos = 0u;
            aot_bump_exec_gen(ctx);
            dv->stat_flushes++;
            next_slab = DYN_SLAB_BYTES;
            dv->active_rx = 1;
            dv->rw_page_len = 0u;
        }
        dv->slab_start = next_slab;
        dv->slab_rx_end = next_slab;
        dv->pos = next_slab;
        aligned_pos = next_slab;
        slab_end = next_slab + DYN_SLAB_BYTES;
        if (slab_end > dv->committed) {
            if (!g_dyn_valloc(dv->base + next_slab, DYN_SLAB_BYTES, DYN_MEM_COMMIT, DYN_PAGE_READWRITE)) return 0;
            dv->committed = slab_end;
        } else {
            /* Recycled slab was previously RX: flip whole slab once to RW (still never executed until sealed!) */
            uint32_t oldp = 0;
            if (!dyn_vprotect(dv->base + next_slab, DYN_SLAB_BYTES, DYN_PAGE_READWRITE, &oldp)) return 0;
        }
        dv->rw_page_start = next_slab;
        dv->rw_page_len = DYN_SLAB_BYTES;
        dv->active_rx = 0;
        *out_code_start = aligned_pos;
        return 1;
    }
    /* Fast path: aligned_pos >= dv->slab_rx_end -> ALREADY PAGE_READWRITE, ZERO VirtualProtect!! */
    if (aligned_pos >= dv->slab_rx_end) {
        dv->rw_page_start = aligned_pos & ~4095u;
        dv->rw_page_len = slab_end - dv->rw_page_start;
        dv->active_rx = 0;
        *out_code_start = aligned_pos;
        return 1;
    }
    /* Packing into an already-RX page: temporarily flip ONLY the overlapping RX tail page(s) up to slab_rx_end to RW */
    uint32_t p0 = aligned_pos & ~4095u;
    uint32_t p1 = dv->slab_rx_end;
    if (p1 > p0) {
        uint32_t oldp = 0;
        if (!dyn_vprotect(dv->base + p0, p1 - p0, DYN_PAGE_READWRITE, &oldp)) return 0;
    }
    dv->rw_page_start = p0;
    dv->rw_page_len = slab_end - p0;
    dv->active_rx = 0;
    *out_code_start = aligned_pos;
    return 1;
}

static int dyn_init_vcpu(DynVcpuState *dv, AotCtx *ctx) {
    if (dv->inited) {
        if (ctx->dyn_helpers[DYN_H_EXIT] == NULL) dyn_init_helpers(ctx, dv);
        return 1;
    }
    if (dv->failed || !g_dyn_enabled || !g_dyn_valloc || !g_dyn_vprotect) return 0;
    uint8_t *base = (uint8_t *)g_dyn_valloc(NULL, DYN_RESERVE_BYTES, DYN_MEM_RESERVE, DYN_PAGE_NOACCESS);
    if (!base) { dv->failed = 1; return 0; }
    /* Commit slab 0 (permanent shared enter/exit/dispatch stubs) and slab 1 (first code slab) */
    if (!g_dyn_valloc(base, DYN_SLAB_BYTES * 2u, DYN_MEM_COMMIT, DYN_PAGE_READWRITE)) {
        if (g_dyn_vfree) g_dyn_vfree(base, 0, DYN_MEM_RELEASE);
        dv->failed = 1;
        return 0;
    }
    /* Allocate strictly non-executable PAGE_READWRITE data-only direct-chaining link slots, block table & compile scratch */
    dv->links   = (DynLinkSlot *)g_dyn_valloc(NULL, DYN_MAX_LINKS * sizeof(DynLinkSlot), DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    dv->tab     = (DynBlockEnt *)g_dyn_valloc(NULL, DYN_TAB_SETS * DYN_TAB_WAYS * sizeof(DynBlockEnt), DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    dv->scratch = g_dyn_valloc(NULL, 65536u, DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    if (!dv->tab || !dv->scratch) {
        if (dv->scratch && g_dyn_vfree) g_dyn_vfree(dv->scratch, 0, DYN_MEM_RELEASE);
        if (dv->tab && g_dyn_vfree) g_dyn_vfree(dv->tab, 0, DYN_MEM_RELEASE);
        if (dv->links && g_dyn_vfree) g_dyn_vfree(dv->links, 0, DYN_MEM_RELEASE);
        if (g_dyn_vfree) g_dyn_vfree(base, 0, DYN_MEM_RELEASE);
        dv->scratch = NULL; dv->tab = NULL; dv->links = NULL; dv->failed = 1; return 0;
    }
    dv->link_pos = 0u;
    dv->base = base;
    dv->committed = DYN_SLAB_BYTES * 2u;

    /* Emit permanent shared stubs into slab 0 (flipped RX once and NEVER writable again!) */
    EmitBuf eb = { base, 0, DYN_SLAB_BYTES, 0 };

    /* 1. dyn_enter(rcx=st, rdx=ctx, r8=code_ptr) */
    dv->enter_fn = (DynEnterFn)(uintptr_t)(eb.buf + eb.pos);
    em_endbr64(&eb);
    em_push(&eb, HR_RBX); em_push(&eb, HR_RBP); em_push(&eb, HR_RDI); em_push(&eb, HR_RSI);
    em_push(&eb, HR_R12); em_push(&eb, HR_R13); em_push(&eb, HR_R14); em_push(&eb, HR_R15);
    em_alu_ri(&eb, 1, 5, HR_RSP, 0x48); /* sub rsp, 0x48 -> 16B aligned + shadow + scratch + [rsp+0x40] */
    em_mov64_rr(&eb, HR_RBP, HR_RCX);   /* rbp = st */
    em_lea64(&eb, HR_RBX, HR_RDX, AOT_CTX_RBX_BIAS); /* rbx = &ctx->read_tlb[0] */
    em_ld64(&eb, HR_RAX, HR_RBP, (int32_t)offsetof(AotState, budget));
    em_ld64(&eb, HR_RCX, HR_RBP, (int32_t)offsetof(AotState, poll_at));
    em_alu_rr(&eb, 8, 5, HR_RAX, HR_RCX); /* rax = budget - poll_at */
    em_st64(&eb, HR_RSP, 0x40, HR_RAX);   /* save init_rem */
    em_st64(&eb, HR_RBX, AOT_OFF_REM, HR_RAX); /* ctx->rem */
    em_ld32(&eb, HR_R15, HR_RBP, (int32_t)offsetof(AotState, rflags));
    em_reload_pinned(&eb);              /* load gRAX->r14, gRSP->r13, gRBP->r12, gRSI->rsi, gRDI->rdi */
    /* jmp r8 */
    eb_u8(&eb, 0x41); eb_u8(&eb, 0xFF); eb_u8(&eb, 0xE0);

    /* Align to 16B */
    while (eb.pos & 15u) eb_u8(&eb, 0x90);

    /* 2. dyn_exit_stub: eax=exit_rc, r10=exit_rip, r15d=rflags */
    dv->exit_stub = (void *)(eb.buf + eb.pos);
    em_endbr64(&eb);
    em_flush_pinned(&eb);               /* store 5 pinned guest GPRs back to st->r[] */
    em_st64(&eb, HR_RBP, (int32_t)offsetof(AotState, rip), HR_R10);
    em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, rflags), HR_R15);
    em_ld64(&eb, HR_RCX, HR_RSP, 0x40); /* init_rem */
    em_ld64(&eb, HR_RDX, HR_RBX, AOT_OFF_REM); /* ctx->rem */
    em_alu_rr(&eb, 8, 5, HR_RCX, HR_RDX); /* done = init_rem - rem */
    /* st->steps_done += done; st->budget -= done */
    em_ld64(&eb, HR_RDX, HR_RBP, (int32_t)offsetof(AotState, steps_done));
    em_alu_rr(&eb, 8, 0, HR_RDX, HR_RCX);
    em_st64(&eb, HR_RBP, (int32_t)offsetof(AotState, steps_done), HR_RDX);
    em_ld64(&eb, HR_RDX, HR_RBP, (int32_t)offsetof(AotState, budget));
    em_alu_rr(&eb, 8, 5, HR_RDX, HR_RCX);
    em_st64(&eb, HR_RBP, (int32_t)offsetof(AotState, budget), HR_RDX);
    em_alu_ri(&eb, 1, 0, HR_RSP, 0x48);
    em_pop(&eb, HR_R15); em_pop(&eb, HR_R14); em_pop(&eb, HR_R13); em_pop(&eb, HR_R12);
    em_pop(&eb, HR_RSI); em_pop(&eb, HR_RDI); em_pop(&eb, HR_RBP); em_pop(&eb, HR_RBX);
    eb_u8(&eb, 0xC3); /* ret */

    while (eb.pos & 15u) eb_u8(&eb, 0x90);

    /* 3. dyn_dispatch_stub: r10=target_pc, ctx->rem already updated */
    dv->dispatch_stub = (void *)(eb.buf + eb.pos);
    em_endbr64(&eb);
    /* cmp qword ptr [rbx + AOT_OFF_REM], 0; jle budget_exit */
    eb_u8(&eb, 0x48); eb_u8(&eb, 0x83); em_mem_disp(&eb, 7, HR_RBX, AOT_OFF_REM); eb_u8(&eb, 0);
    uint32_t j_bud = em_jcc_rel32(&eb, 14); /* jle budget_exit */
    /* eax = ((uint32_t)(r10 * 0x9e3779b1u) >> 16) & AOT_PC_CACHE_MK */
    eb_u8(&eb, 0x41); eb_u8(&eb, 0x69); eb_u8(&eb, 0xC2); eb_u32(&eb, 0x9E3779B1u);
    em_shift_ri(&eb, 0, 5, HR_RAX, 16);
    em_alu_ri(&eb, 0, 4, HR_RAX, (int32_t)AOT_PC_CACHE_MK);
    em_shift_ri(&eb, 0, 4, HR_RAX, 5); /* * 32 */
    em_lea64_sib(&eb, HR_RCX, HR_RBX, HR_RAX, 0, (int32_t)offsetof(AotCtx, pc_cache) - AOT_CTX_RBX_BIAS);
    /* cmp [rcx + 0], r10 */
    em_rex(&eb, 1, HR_R10, 0, HR_RCX); eb_u8(&eb, 0x39); em_mem_disp(&eb, HR_R10, HR_RCX, 0);
    uint32_t j_m1 = em_jcc_rel8(&eb, 5); /* jne try_resolve */
    em_ld32(&eb, HR_RDX, HR_RBX, AOT_OFF_EXEC_GEN);
    /* cmp [rcx + 24], edx */
    em_rex(&eb, 0, HR_RDX, 0, HR_RCX); eb_u8(&eb, 0x39); em_mem_disp(&eb, HR_RDX, HR_RCX, 24);
    uint32_t j_m2 = em_jcc_rel8(&eb, 5); /* jne try_resolve */
    /* cmp dword ptr [rcx + 28], -1 (AOT_DYNJIT_ENTRY_ID) */
    eb_u8(&eb, 0x83); em_mem_disp(&eb, 7, HR_RCX, 28); eb_u8(&eb, 0xFF);
    uint32_t j_m3 = em_jcc_rel8(&eb, 5); /* jne try_resolve */
    /* Direct chain to next DynJIT block! jmp qword ptr [rcx + 8] */
    em_jmp_mem(&eb, HR_RCX, 8);
    /* try_resolve: lookup in dv->tab & fill pc_cache without exiting dyn_enter! */
    eb_patch_rel8_here(&eb, j_m1);
    eb_patch_rel8_here(&eb, j_m2);
    eb_patch_rel8_here(&eb, j_m3);
    em_st64(&eb, HR_RSP, 0x30, HR_R10);
    em_mov64_rr(&eb, HR_RCX, HR_RBP);
    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
    em_mov64_rr(&eb, HR_R8, HR_R10);
    em_call_mem(&eb, HR_RBX, AOT_OFF_DISPATCH_RES);
    em_test_rr(&eb, 8, HR_RAX, HR_RAX);
    uint32_t j_miss = em_jcc_rel8(&eb, 4); /* jz exit_cont */
    eb_u8(&eb, 0xFF); eb_u8(&eb, 0xE0);    /* jmp rax */
    eb_patch_rel8_here(&eb, j_miss);
    em_ld64(&eb, HR_R10, HR_RSP, 0x30);
    em_mov_ri32(&eb, HR_RAX, AOT_CONT);
    eb_u8(&eb, 0xE9); eb_u32(&eb, (uint32_t)((int32_t)((uintptr_t)dv->exit_stub - (uintptr_t)(eb.buf + eb.pos + 4u))));
    /* budget_exit: */
    eb_patch_rel_here(&eb, j_bud);
    em_mov_ri32(&eb, HR_RAX, AOT_EXIT_BUDGET);
    eb_u8(&eb, 0xE9); eb_u32(&eb, (uint32_t)((int32_t)((uintptr_t)dv->exit_stub - (uintptr_t)(eb.buf + eb.pos + 4u))));

    while (eb.pos & 15u) eb_u8(&eb, 0x90);

    /* 4. dyn_link_resolve_stub (shared Slab-0 cold stub: shrinks every kind 11 stub by 32 B!): r8=slot, r9=target_pc */
    dv->link_stub = (void *)(eb.buf + eb.pos);
    em_endbr64(&eb);
    em_st64(&eb, HR_RSP, 0x30, HR_R9);
    em_mov64_rr(&eb, HR_RCX, HR_RBP);
    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
    em_call_mem(&eb, HR_RBX, AOT_OFF_LINK_RESOLVE);
    em_test_rr(&eb, 8, HR_RAX, HR_RAX);
    uint32_t j_lfb = em_jcc_rel8(&eb, 4); /* jz dispatch_fallback */
    eb_u8(&eb, 0xFF); eb_u8(&eb, 0xE0);   /* jmp rax */
    eb_patch_rel8_here(&eb, j_lfb);
    em_ld64(&eb, HR_R10, HR_RSP, 0x30);
    em_jmp_mem(&eb, HR_RBX, AOT_OFF_DISPATCH_STUB);

    /* Seal slab 0 permanently as PAGE_EXECUTE_READ! */
    uint32_t oldp = 0;
    if (eb.oom || !g_dyn_vprotect(base, DYN_SLAB_BYTES, DYN_PAGE_EXECUTE_READ, &oldp)) {
        if (dv->scratch && g_dyn_vfree) g_dyn_vfree(dv->scratch, 0, DYN_MEM_RELEASE);
        if (dv->tab && g_dyn_vfree) g_dyn_vfree(dv->tab, 0, DYN_MEM_RELEASE);
        if (dv->links && g_dyn_vfree) g_dyn_vfree(dv->links, 0, DYN_MEM_RELEASE);
        if (g_dyn_vfree) g_dyn_vfree(base, 0, DYN_MEM_RELEASE);
        dv->scratch = NULL;
        dv->tab = NULL;
        dv->links = NULL;
        dv->base = NULL;
        dv->failed = 1;
        return 0;
    }
    dv->slab_start = DYN_SLAB_BYTES;
    dv->slab_rx_end = DYN_SLAB_BYTES;
    dv->pos = DYN_SLAB_BYTES;
    dv->rw_page_start = DYN_SLAB_BYTES;
    dv->rw_page_len = DYN_SLAB_BYTES;
    dv->active_rx = 0; /* slab 1 is RW initially, sealed page-by-page before execution */
    dv->inited = 1;
    dyn_init_helpers(ctx, dv);
    return 1;
}

/* ---------- Fast Guest x86-64 Instruction Decoder ---------- */

enum {
    DOP_FALLBACK = 0,
    DOP_NOP,
    DOP_MOV,          /* reg <- reg */
    DOP_IMM,          /* reg <- imm */
    DOP_LEA,          /* reg <- ea */
    DOP_LOAD,         /* reg <- [ea] */
    DOP_STORE,        /* [ea] <- reg */
    DOP_STORE_IMM,    /* [ea] <- imm */
    DOP_MOVZX,        /* reg <- zx(reg/[ea], sub=src_w) */
    DOP_MOVSX,        /* reg <- sx(reg/[ea], sub=src_w) */
    DOP_PUSH,         /* push reg */
    DOP_PUSH_IMM,     /* push imm */
    DOP_PUSH_MEM,     /* push [ea] */
    DOP_POP,          /* pop reg */
    DOP_POP_MEM,      /* pop [ea] */
    DOP_LEAVE,
    DOP_ALU_RR,       /* dst op= src (sub=0..7) */
    DOP_ALU_RI,       /* dst op= imm (sub=0..7) */
    DOP_ALU_RM,       /* dst op= [ea] (sub=0..7) */
    DOP_ALU_MR,       /* [ea] op= src (sub=0..7; sub=7 is CMP_MR) */
    DOP_ALU_MI,       /* [ea] op= imm (sub=0..7; sub=7 is CMP_MI) */
    DOP_TEST_RR,
    DOP_TEST_RI,
    DOP_TEST_MR,
    DOP_TEST_MI,
    DOP_INCDEC_R,     /* sub: 0=INC, 1=DEC */
    DOP_INCDEC_M,
    DOP_NOT_R,
    DOP_NEG_R,
    DOP_SHIFT_RI,     /* sub: 0,1,4,5,7 */
    DOP_SHIFT_CL,
    DOP_SHLD_SHRD,    /* sub: bit0=right, bit1=cl */
    DOP_IMUL_R,       /* dst = dst * (src/[ea]) */
    DOP_IMUL_I,       /* dst = (src/[ea]) * imm */
    DOP_MULDIV,       /* sub: 4=MUL,5=IMUL,6=DIV,7=IDIV */
    DOP_CMOV,         /* sub: cc 0..15 */
    DOP_SETCC,        /* sub: cc 0..15 */
    DOP_BSWAP,
    DOP_SIGNEXT,      /* sub: 0=CBW/CWDE/CDQE, 1=CWD/CDQ/CQO */
    DOP_XCHG_R,
    DOP_XCHG_M,
    DOP_CMPXCHG,
    DOP_XADD,
    DOP_LOCK_RMW,     /* sub: aot_lock_rmw_mem op */
    DOP_BT_R,         /* sub: low3=4..7, 0x80=imm */
    DOP_BSF_BSR,      /* sub: 0=BSF, 1=BSR */
    DOP_TZ_LZCNT,     /* sub: 0=TZCNT, 1=LZCNT */
    DOP_POPCNT,
    DOP_CRC32,
    DOP_REP_MOVS,
    DOP_REP_STOS,
    DOP_SSE_MOV,      /* sub: 0=MOVUPS/DQU ld, 1=st, 2=MOVAPS/DQA ld, 3=st, 4=MOVSD/Q ld, 5=MOVSD/Q st, 6=MOVSS ld, 7=st, 8=MOVD/Q x<-r/m, 9=MOVD/Q r/m<-x */
    DOP_SSE_LOGIC,    /* sub: 0=AND,1=ANDN,2=OR,3=XOR (128-bit) */
    DOP_SSE_SCALAR,   /* sub: bit8=is_sd(64)/ss(32), low8=0x58 ADD,0x59 MUL,0x5C SUB,0x5E DIV,0x51 SQRT,0x5D MIN,0x5F MAX */
    DOP_SSE_UCOMI,    /* sub: bit0=quiet(UCOMI), bit1=is_sd */
    DOP_SSE_CVT,      /* sub: 0=CVTSI2SD,1=CVTSI2SS,2=CVTTSD2SI,3=CVTTSS2SI,4=CVTSD2SS,5=CVTSS2SD */
    DOP_SSE_MOVMSK,   /* sub: 0=PMOVMSKB, 1=MOVMSKPS, 2=MOVMSKPD */
    DOP_SSE_PACKED,   /* sub: low8=op, bit8=is_0f38, bit9=has_imm(70), bit10=shift_imm(71..73), bits11..12=pfx(0=66,1=F2,2=F3), bits13..15=sub3 */
    DOP_SSE_HALF,     /* sub: 0=12(MOVLPS/LPD/HLPS), 1=13(MOVLPS/LPD st), 2=16(MOVHPS/HPD/LHPS), 3=17(MOVHPS/HPD st) */
    DOP_VZERO,        /* sub: 0=VZEROUPPER, 1=VZEROALL */
    DOP_VEX,          /* imm = dyn_pack_vex(...), sub = touches_flags */
    DOP_FLAGOP,       /* sub: 0=CLC, 1=STC, 2=CLD, 3=STD */
    DOP_SSE_PACKFP,   /* sub: low8=op(51/58/59/5C/5D/5E/5F/14/15/C6), bit8=is_pd(66), bit9=has_imm(C6) */
    DOP_FENCE,        /* sub: 0=LFENCE, 1=MFENCE, 2=SFENCE */
    DOP_SHIFT_MEM,    /* sub: low3=k(0,1,4,5,7), bit7=use_cl */
    DOP_SHA_AES,      /* sub: bit8=is_aes, low4=kind */
    DOP_MOVBE,        /* sub: 0=load, 1=store; w=2,4,8 */
    DOP_JMP,
    DOP_JCC,
    DOP_CALL_REL,
    DOP_CALL_IND,
    DOP_JMP_IND,
    DOP_RET,
    DOP_SYSCALL,
};

typedef struct DynInsn {
    uint16_t off;       /* byte offset within 4 KiB page */
    uint16_t end;       /* end byte offset within 4 KiB page (<= 4096) */
    uint8_t  op;
    uint8_t  w;         /* 1, 2, 4, 8 */
    uint8_t  dst;       /* 0..15 */
    uint8_t  src;       /* 0..15 */
    uint16_t sub;
    int8_t   base;      /* -1 none, 0..15 */
    int8_t   index;     /* -1 none, 0..15 */
    uint8_t  scale;     /* 0,1,2,3 (power of 2) */
    uint8_t  seg;       /* 0 none, 1 FS, 2 GS */
    uint8_t  flags;     /* bit0=is_mem, bit1=rip_rel, bit2=addr32, bit3=dst_hi8, bit4=src_hi8, bit5=locked, bit6=dead_fl, bit7=skip_fused */
    uint8_t  pad;
    int64_t  disp;
    int64_t  imm;
} DynInsn;

#define DF_MEM     1u
#define DF_RIP     2u
#define DF_A32     4u
#define DF_DHI8    8u
#define DF_SHI8    16u
#define DF_LOCK    32u
#define DF_DEADFL  64u
#define DF_SKIP    128u

static __forceinline int dyn_is_term(uint8_t op) {
    return op == DOP_JMP || op == DOP_JCC || op == DOP_CALL_REL || op == DOP_CALL_IND ||
           op == DOP_JMP_IND || op == DOP_RET || op == DOP_SYSCALL || op == DOP_FALLBACK;
}
static __forceinline int dyn_reads_fl(const DynInsn *d) {
    if (d->op == DOP_JCC || d->op == DOP_CMOV || d->op == DOP_SETCC || d->op == DOP_REP_MOVS || d->op == DOP_REP_STOS) return 1;
    if ((d->op >= DOP_ALU_RR && d->op <= DOP_ALU_MI) && (d->sub == 2 || d->sub == 3)) return 1;
    return 0;
}
static __forceinline int dyn_defines_all_fl(const DynInsn *d) {
    if (d->op >= DOP_ALU_RR && d->op <= DOP_TEST_MI) return !(d->sub == 2 || d->sub == 3);
    if (d->op == DOP_NEG_R || d->op == DOP_SSE_UCOMI) return 1;
    return 0;
}
static __forceinline int dyn_may_exit(const DynInsn *d) {
    if ((d->flags & DF_MEM) || (d->pad & 0x80u)) return 1;
    if (d->op == DOP_PUSH || d->op == DOP_PUSH_IMM || d->op == DOP_PUSH_MEM || d->op == DOP_POP ||
        d->op == DOP_POP_MEM || d->op == DOP_LEAVE || d->op == DOP_MULDIV || d->op == DOP_REP_MOVS ||
        d->op == DOP_REP_STOS || d->op == DOP_SSE_SCALAR || d->op == DOP_SSE_UCOMI || d->op == DOP_SSE_CVT ||
        d->op == DOP_SSE_PACKFP || d->op == DOP_VZERO || d->op == DOP_VEX)
        return 1;
    return dyn_is_term(d->op);
}
static __forceinline int dyn_is_pure_load(const DynInsn *d) {
    return (d->op == DOP_LOAD || d->op == DOP_MOVZX || d->op == DOP_MOVSX || d->op == DOP_POP) && !(d->pad & 0x80u);
}
static __forceinline int dyn_may_exit_nonload(const DynInsn *d) {
    if (dyn_is_pure_load(d)) return 0;
    return dyn_may_exit(d);
}

static int dyn_read_u_lim(const uint8_t *page, uint32_t lim, uint32_t *pos, uint32_t start, int n, uint64_t *out) {
    if (*pos + (uint32_t)n > lim || (*pos - start) + (uint32_t)n > 15u) return 0;
    uint64_t v = 0;
    __builtin_memcpy(&v, page + *pos, (size_t)n);
    *pos += (uint32_t)n;
    *out = v;
    return 1;
}
#define dyn_read_u(PAGE, POSP, START, N, OUTP) dyn_read_u_lim((PAGE), buf_lim, (POSP), (START), (N), (OUTP))
static __forceinline int64_t dyn_sext(uint64_t v, int bytes) {
    if (bytes == 1) return (int64_t)(int8_t)v;
    if (bytes == 2) return (int64_t)(int16_t)v;
    if (bytes == 4) return (int64_t)(int32_t)v;
    return (int64_t)v;
}

static int dyn_parse_ea_lim(const uint8_t *page, uint32_t buf_lim, uint32_t *pos, uint32_t start, uint8_t spec, uint8_t rex, DynInsn *di) {
    uint8_t mod = spec >> 6;
    uint8_t rm = (uint8_t)((spec & 7u) + ((rex & 1u) << 3));
    di->base = -1; di->index = -1; di->scale = 0; di->disp = 0;
    if (mod == 3u) {
        di->src = rm;
        return 1;
    }
    di->flags |= DF_MEM;
    if ((spec & 7u) == 4u) {
        uint64_t sb = 0;
        if (!dyn_read_u(page, pos, start, 1, &sb)) return 0;
        uint8_t sib = (uint8_t)sb;
        di->scale = sib >> 6;
        uint8_t ix = (uint8_t)(((sib >> 3) & 7u) + ((rex & 2u) << 2));
        uint8_t bs = (uint8_t)((sib & 7u) + ((rex & 1u) << 3));
        if (ix != 4u) di->index = (int8_t)ix;
        if (mod == 0u && (sib & 7u) == 5u) {
            uint64_t dv = 0;
            if (!dyn_read_u(page, pos, start, 4, &dv)) return 0;
            di->disp = dyn_sext(dv, 4);
            return 1;
        }
        di->base = (int8_t)bs;
    } else if (mod == 0u && (spec & 7u) == 5u) {
        uint64_t dv = 0;
        if (!dyn_read_u(page, pos, start, 4, &dv)) return 0;
        di->flags |= DF_RIP;
        di->disp = dyn_sext(dv, 4);
        return 1;
    } else {
        di->base = (int8_t)rm;
    }
    if (mod == 1u) {
        uint64_t dv = 0;
        if (!dyn_read_u(page, pos, start, 1, &dv)) return 0;
        di->disp = dyn_sext(dv, 1);
    } else if (mod == 2u) {
        uint64_t dv = 0;
        if (!dyn_read_u(page, pos, start, 4, &dv)) return 0;
        di->disp = dyn_sext(dv, 4);
    }
    return 1;
}
#define dyn_parse_ea(PAGE, POSP, START, SPEC, REX, DI) dyn_parse_ea_lim((PAGE), buf_lim, (POSP), (START), (SPEC), (REX), (DI))

static void dyn_decode_one_buf(const uint8_t *page, uint32_t buf_lim, uint32_t start, DynInsn *di) {
    __builtin_memset(di, 0, sizeof(*di));
    di->off = (uint16_t)start;
    di->end = (uint16_t)(start + 1u);
    di->op = DOP_FALLBACK;
    di->base = -1; di->index = -1;

    uint32_t pos = start;
    uint8_t rex = 0, has_rex = 0, p66 = 0, f2 = 0, f3 = 0, locked = 0, seg = 0, addr32 = 0;
    uint64_t tb = 0;
    if (!dyn_read_u(page, &pos, start, 1, &tb)) return;
    uint8_t b = (uint8_t)tb;
    for (;;) {
        if (b >= 0x40u && b <= 0x4Fu) {
            has_rex = 1; rex = (uint8_t)(b - 0x40u);
            if (!dyn_read_u(page, &pos, start, 1, &tb)) return;
            b = (uint8_t)tb; continue;
        }
        if (b == 0xF0u) locked = 1;
        else if (b == 0xF3u) { f3 = 1; f2 = 0; }
        else if (b == 0xF2u) { f2 = 1; f3 = 0; }
        else if (b == 0x67u) addr32 = 1;
        else if (b == 0x66u) p66 = 1;
        else if (b == 0x64u) seg = 1;
        else if (b == 0x65u) seg = 2;
        else if (b == 0x26u || b == 0x2Eu || b == 0x36u || b == 0x3Eu) { /* ignored seg hints */ }
        else break;
        has_rex = 0; rex = 0;
        if (!dyn_read_u(page, &pos, start, 1, &tb)) return;
        b = (uint8_t)tb;
    }

    uint8_t op = b;
    uint8_t w = (rex & 8u) ? 8u : (p66 ? 2u : 4u);
    di->seg = seg;
    if (addr32) di->flags |= DF_A32;
    if (locked) di->flags |= DF_LOCK;

    #define HI8(r) (!has_rex && (r) >= 4u && (r) <= 7u)
    #define FINISH(OPK) do { di->op = (OPK); di->end = (uint16_t)pos; return; } while(0)

    /* NOPs, PREFETCH (0F 18), Fences (0F AE /5../7), & ENDBR64 */
    if (!locked && !f2) {
        if (op == 0x90u && !f3 && (rex & 1u) == 0u) FINISH(DOP_NOP);
        if (op == 0x0Fu && f3 && pos + 2u <= buf_lim && page[pos] == 0x1Eu && page[pos + 1u] == 0xFAu) {
            pos += 2u; if (pos - start <= 15u) FINISH(DOP_NOP);
            return;
        }
        if (op == 0x0Fu && !f3 && pos < buf_lim && (page[pos] == 0x1Fu || page[pos] == 0x18u)) {
            pos++;
            uint64_t sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            di->flags = 0; FINISH(DOP_NOP);
        }
        if (op == 0x0Fu && !f3 && !p66 && pos + 1u < buf_lim && page[pos] == 0xAEu &&
            (page[pos + 1u] >= 0xE8u && page[pos + 1u] <= 0xFFu)) {
            pos += 2u; if (pos - start <= 15u) FINISH(DOP_NOP);
            return;
        }
    }

    /* REP MOVS / STOS */
    if (f3 && !locked && (op == 0xA4u || op == 0xA5u || op == 0xAAu || op == 0xABu) && !addr32 && seg == 0) {
        di->w = (op == 0xA4u || op == 0xAAu) ? 1u : w;
        FINISH((op == 0xA4u || op == 0xA5u) ? DOP_REP_MOVS : DOP_REP_STOS);
    }

    /* LOCK-prefixed atomic RMW */
    if (locked) {
        if (f2 || f3) return;
        if (op == 0x0Fu) {
            uint64_t s2 = 0, sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &s2) || !dyn_read_u(page, &pos, start, 1, &sp)) return;
            if (sp >= 0xC0u) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
            if (s2 == 0xB0u || s2 == 0xB1u) {
                di->w = (s2 == 0xB0u) ? 1u : w;
                if (di->w == 1u && HI8(rg)) return;
                di->src = rg; FINISH(DOP_CMPXCHG);
            }
            if (s2 == 0xC0u || s2 == 0xC1u) {
                di->w = (s2 == 0xC0u) ? 1u : w;
                if (di->w == 1u && HI8(rg)) return;
                di->src = rg; FINISH(DOP_XADD);
            }
            return;
        }
        if (op <= 0x3Du && (op & 7u) <= 1u) {
            uint8_t k = op >> 3;
            if (k != 0 && k != 1 && k != 4 && k != 5 && k != 6) return;
            uint64_t sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sp) || sp >= 0xC0u) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
            di->w = (op & 1u) ? w : 1u;
            if (di->w == 1u && HI8(rg)) return;
            di->sub = k; di->src = rg; di->dst = 0; FINISH(DOP_LOCK_RMW);
        }
        if (op == 0x80u || op == 0x81u || op == 0x83u) {
            uint64_t sp = 0, iv = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sp) || sp >= 0xC0u) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            uint8_t k = (uint8_t)((sp >> 3) & 7u);
            if (k != 0 && k != 1 && k != 4 && k != 5 && k != 6) return;
            uint8_t cw = (op == 0x80u) ? 1u : w;
            int ib = (op == 0x80u || op == 0x83u) ? 1 : (cw < 4 ? cw : 4);
            if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
            di->w = cw; di->sub = k; di->dst = 255; /* imm marker */
            di->imm = (op == 0x80u) ? (int64_t)iv : dyn_sext(iv, ib);
            FINISH(DOP_LOCK_RMW);
        }
        if (op == 0xFEu || op == 0xFFu) {
            uint64_t sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sp) || sp >= 0xC0u) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            uint8_t sub2 = (uint8_t)((sp >> 3) & 7u);
            if (sub2 > 1u) return;
            di->w = (op == 0xFEu) ? 1u : w;
            di->sub = (uint16_t)(8u + sub2); di->dst = 255; di->imm = 1;
            FINISH(DOP_LOCK_RMW);
        }
        if (op == 0x86u || op == 0x87u) {
            uint64_t sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sp) || sp >= 0xC0u) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
            di->w = (op == 0x86u) ? 1u : w;
            if (di->w == 1u && HI8(rg)) return;
            di->src = rg; FINISH(DOP_XCHG_M);
        }
        return;
    }

    /* VEX 2-byte (C5) & 3-byte (C4) prefixes (AVX/AVX2/BMI1/BMI2/FMA) */
    if (!locked && !has_rex && !p66 && !f2 && !f3 && (op == 0xC5u || op == 0xC4u)) {
        uint8_t vR, vX = 0, vB = 0, vMap = 1, vW = 0, vVvvv, vL, vPp;
        if (op == 0xC5u) {
            uint64_t b1v = 0; if (!dyn_read_u(page, &pos, start, 1, &b1v)) return;
            uint8_t b1 = (uint8_t)b1v;
            vR = ((b1 >> 7) ^ 1u) & 1u;
            vVvvv = ((~b1) >> 3) & 15u;
            vL = (b1 >> 2) & 1u;
            vPp = b1 & 3u;
        } else {
            uint64_t b1v = 0, b2v = 0;
            if (!dyn_read_u(page, &pos, start, 1, &b1v) || !dyn_read_u(page, &pos, start, 1, &b2v)) return;
            uint8_t b1 = (uint8_t)b1v, b2 = (uint8_t)b2v;
            vR = ((b1 >> 7) ^ 1u) & 1u;
            vX = ((b1 >> 6) ^ 1u) & 1u;
            vB = ((b1 >> 5) ^ 1u) & 1u;
            vMap = b1 & 31u;
            if (vMap < 1u || vMap > 3u) return;
            vW = (b2 >> 7) & 1u;
            vVvvv = ((~b2) >> 3) & 15u;
            vL = (b2 >> 2) & 1u;
            vPp = b2 & 3u;
        }
        uint64_t vopv = 0; if (!dyn_read_u(page, &pos, start, 1, &vopv)) return;
        uint8_t vop = (uint8_t)vopv;
        /* VZEROUPPER / VZEROALL (no ModRM!) */
        if (vMap == 1u && vop == 0x77u && vPp == 0u && vVvvv == 0u) {
            di->sub = vL;
            FINISH(DOP_VZERO);
        }
        uint64_t spv = 0; if (!dyn_read_u(page, &pos, start, 1, &spv)) return;
        uint8_t sp = (uint8_t)spv;
        uint8_t vrex = (uint8_t)((vW << 3) | (vR << 2) | (vX << 1) | vB);
        if (!dyn_parse_ea(page, &pos, start, sp, vrex, di)) return;
        uint8_t rg = (uint8_t)(((sp >> 3) & 7u) | (vR << 3));
        uint8_t sub3 = (sp >> 3) & 7u;
        uint8_t im = (di->flags & DF_MEM) ? 1u : 0u;
        uint8_t rm = im ? 0u : di->src;
        uint8_t has_imm = 0u, touches_fl = 0u, ok = 0u;

        if (vMap == 1u) {
            if (vop == 0x10u || vop == 0x11u) {
                if ((vPp <= 1u) || ((vPp == 2u || vPp == 3u) && !vL)) ok = 1u;
            } else if (vop == 0x28u || vop == 0x29u) {
                if (vPp <= 1u) ok = 1u;
            } else if (vop == 0x6Fu || vop == 0x7Fu) {
                if (vPp == 1u || vPp == 2u) ok = 1u;
            } else if (!vL && ((vop == 0x6Eu && vPp == 1u) || (vop == 0x7Eu && (vPp == 1u || vPp == 2u)) || (vop == 0xD6u && vPp == 1u))) {
                ok = 1u;
            } else if (vop == 0x12u && vPp == 3u) {
                ok = 1u;
            } else if (!vL && (vPp <= 1u) && (vop == 0x12u || vop == 0x16u || ((vop == 0x13u || vop == 0x17u) && im))) {
                ok = 1u;
            } else if (!vL && (vop == 0x2Eu || vop == 0x2Fu) && vPp <= 1u) {
                ok = 1u; touches_fl = 1u;
            } else if (!vL && (vPp == 2u || vPp == 3u) &&
                       (vop == 0x51u || vop == 0x58u || vop == 0x59u || vop == 0x5Cu || vop == 0x5Du || vop == 0x5Eu || vop == 0x5Fu ||
                        vop == 0x2Au || vop == 0x2Cu || vop == 0x2Du || vop == 0x5Au)) {
                ok = 1u;
            } else if (!vL && (vPp == 2u || vPp == 3u) && vop == 0xC2u) {
                ok = 1u; has_imm = 1u;
            } else if (vop == 0xD7u && vPp == 1u && !im) {
                ok = 1u;
            } else if (vop == 0x50u && vPp <= 1u && !im) {
                ok = 1u;
            } else if (vop == 0x70u && vPp >= 1u) {
                ok = 1u; has_imm = 1u;
            } else if ((vop == 0x71u || vop == 0x72u || vop == 0x73u) && vPp == 1u && !im) {
                if (sub3 == 2u || sub3 == 6u || (vop != 0x73u && sub3 == 4u) || (vop == 0x73u && (sub3 == 3u || sub3 == 7u))) {
                    ok = 1u; has_imm = 1u;
                }
            } else if ((vPp <= 1u && (vop == 0x51u || (vop >= 0x54u && vop <= 0x59u) || (vop >= 0x5Cu && vop <= 0x5Fu))) ||
                       (vPp == 1u && (vop == 0xDBu || vop == 0xDFu || vop == 0xEBu || vop == 0xEFu ||
                        (vop >= 0x60u && vop <= 0x6Du) || vop == 0x74u || vop == 0x75u || vop == 0x76u ||
                        vop == 0xD4u || vop == 0xDAu || vop == 0xDEu || vop == 0xEAu || vop == 0xEEu ||
                        (vop >= 0xF8u && vop <= 0xFEu)))) {
                ok = 1u;
            }
        } else if (vMap == 2u) {
            if (!vL && vop == 0xF2u && vPp == 0u) { ok = 1u; touches_fl = 1u; }
            else if (!vL && vop == 0xF3u && vPp == 0u && sub3 >= 1u && sub3 <= 3u) { ok = 1u; touches_fl = 1u; }
            else if (!vL && vop == 0xF5u && (vPp == 0u || vPp == 2u || vPp == 3u)) { ok = 1u; touches_fl = (vPp == 0u); }
            else if (!vL && vop == 0xF6u && vPp == 3u) { ok = 1u; }
            else if (!vL && vop == 0xF7u) { ok = 1u; touches_fl = (vPp == 0u); }
            else if (vPp == 1u) {
                if (vop == 0x17u || vop == 0x0Eu || vop == 0x0Fu) { ok = 1u; touches_fl = 1u; }
                else if (vop == 0x18u || vop == 0x58u || vop == 0x19u || vop == 0x59u || vop == 0x78u || vop == 0x79u ||
                         ((vop == 0x1Au || vop == 0x5Au) && vL && im) ||
                         (vop >= 0x20u && vop <= 0x25u) || (vop >= 0x30u && vop <= 0x35u) ||
                         vop == 0x00u || vop == 0x29u || vop == 0x37u || (vop >= 0x38u && vop <= 0x40u) ||
                         vop == 0x45u || vop == 0x46u || vop == 0x47u ||
                         (!vL && vop >= 0x99u && vop <= 0xBFu && ((vop & 0x0Fu) == 9u || (vop & 0x0Fu) == 0xBu || (vop & 0x0Fu) == 0xDu || (vop & 0x0Fu) == 0xFu))) {
                    ok = 1u;
                }
            }
        } else if (vMap == 3u) {
            if (!vL && vPp == 3u && vop == 0xF0u) { ok = 1u; has_imm = 1u; }
            else if (vPp == 1u && ((vL && (vop == 0x18u || vop == 0x19u || vop == 0x38u || vop == 0x39u || vop == 0x06u || vop == 0x46u || (vW && (vop == 0x00u || vop == 0x01u)))) ||
                                   (!vL && (vop == 0x0Au || vop == 0x0Bu || vop == 0x14u || vop == 0x15u || vop == 0x16u || vop == 0x20u || vop == 0x22u || vop == 0x44u)) ||
                                   vop == 0x02u || vop == 0x0Eu || vop == 0x0Fu)) {
                ok = 1u; has_imm = 1u;
            }
        }
        if (!ok) return;
        uint64_t iv = 0;
        if (has_imm) {
            if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            /* Reject unsupported VCMPSD/SS or VROUNDSD/SS imm8 up front so fallback is immediate */
            if (vMap == 1u && vop == 0xC2u && (iv & 31u) > 7u) return;
            if (vMap == 3u && (vop == 0x0Au || vop == 0x0Bu) && ((iv & 15u) > 12u || ((iv & 15u) >= 5u && (iv & 15u) <= 7u))) return;
        }
        di->sub = touches_fl;
        di->imm = (int64_t)dyn_pack_vex(vop, vMap, vPp, vL, vW, im, has_imm, rg, vVvvv, rm, (uint8_t)iv, sub3);
        FINISH(DOP_VEX);
    }

    /* Two-byte 0F opcodes */
    if (op == 0x0Fu) {
        uint64_t s2v = 0;
        if (!dyn_read_u(page, &pos, start, 1, &s2v)) return;
        uint8_t s2 = (uint8_t)s2v;

        if (s2 == 0x05u && !p66 && !f2 && !f3) FINISH(DOP_SYSCALL);

        /* Jcc rel32 */
        if (s2 >= 0x80u && s2 <= 0x8Fu && !p66 && !f2 && !f3) {
            uint64_t dv = 0;
            if (!dyn_read_u(page, &pos, start, 4, &dv)) return;
            di->sub = (uint16_t)(s2 - 0x80u);
            di->imm = dyn_sext(dv, 4);
            FINISH(DOP_JCC);
        }

        /* BSWAP r32/r64 */
        if (s2 >= 0xC8u && s2 <= 0xCFu && !p66 && !f2 && !f3) {
            di->w = (rex & 8u) ? 8u : 4u;
            di->dst = (uint8_t)((s2 - 0xC8u) + ((rex & 1u) << 3));
            FINISH(DOP_BSWAP);
        }

        /* CRC32 (F2 0F 38 F0/F1), SHA-NI (0F 38 C8..CD), AES-NI (66 0F 38 DB..DF), & SSSE3/SSE4.1 (66 0F 38 xx) */
        if (s2 == 0x38u && !f3) {
            uint64_t s3 = 0, sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &s3)) return;
            if (f2) {
                if (s3 != 0xF0u && s3 != 0xF1u) return;
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                uint8_t cw = (s3 == 0xF0u) ? 1u : w;
                if (cw == 1u && !(di->flags & DF_MEM) && HI8(di->src)) return;
                di->w = cw; di->dst = rg;
                FINISH(DOP_CRC32);
            }
            if (s3 == 0xF0u || s3 == 0xF1u) { /* MOVBE r, m / m, r */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!(di->flags & DF_MEM)) return;
                uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->w = w;
                if (s3 == 0xF0u) { di->dst = rg; di->sub = 0u; }
                else             { di->src = rg; di->sub = 1u; }
                FINISH(DOP_MOVBE);
            }
            if (!p66 && s3 >= 0xC8u && s3 <= 0xCDu) { /* SHA-NI: SHA1NEXTE/MSG1/MSG2, SHA256RNDS2/MSG1/MSG2 */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)(s3 - 0xC8u);
                FINISH(DOP_SHA_AES);
            }
            if (p66 && s3 >= 0xDBu && s3 <= 0xDFu) { /* AES-NI: AESIMC/AESENC/AESENCLAST/AESDEC/AESDECLAST */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)(0x100u | (s3 - 0xDBu));
                FINISH(DOP_SHA_AES);
            }
            if (p66 && (s3 == 0x00u || s3 == 0x17u || (s3 >= 0x1Cu && s3 <= 0x1Eu) ||
                        s3 == 0x28u || s3 == 0x29u || s3 == 0x2Bu || s3 == 0x37u || (s3 >= 0x38u && s3 <= 0x40u))) {
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)(0x100u | (uint16_t)s3);
                FINISH(DOP_SSE_PACKED);
            }
            return;
        }
        /* Legacy 0F 3A: PALIGNR (66 0F 3A 0F), BLENDPS/PD/PBLENDW (66 0F 3A 0C/0D/0E), PCLMULQDQ (66 0F 3A 44), SHA1RNDS4 (0F 3A CC) */
        if (s2 == 0x3Au && !f2 && !f3) {
            uint64_t s3 = 0, sp = 0, iv = 0;
            if (!dyn_read_u(page, &pos, start, 1, &s3)) return;
            if (!p66 && s3 == 0xCCu) { /* SHA1RNDS4 */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = 6u; di->imm = (int64_t)iv;
                FINISH(DOP_SHA_AES);
            }
            if (p66 && s3 == 0x44u) { /* PCLMULQDQ */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = 0x105u; di->imm = (int64_t)iv;
                FINISH(DOP_SHA_AES);
            }
            if (p66 && (s3 == 0x0Cu || s3 == 0x0Du || s3 == 0x0Eu || s3 == 0x0Fu)) {
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)(0x800u | (uint16_t)s3);
                di->imm = (int64_t)iv;
                FINISH(DOP_SSE_PACKED);
            }
            return;
        }
        /* LFENCE (0F AE E8), MFENCE (0F AE F0), SFENCE (0F AE F8) */
        if (s2 == 0xAEu && !p66 && !f2 && !f3) {
            uint64_t spf = 0;
            if (!dyn_read_u(page, &pos, start, 1, &spf)) return;
            if ((spf & 0xF8u) == 0xE8u || (spf & 0xF8u) == 0xF0u || (spf & 0xF8u) == 0xF8u) {
                di->sub = ((spf & 0xF8u) == 0xE8u) ? 0u : ((spf & 0xF8u) == 0xF0u) ? 1u : 2u;
                FINISH(DOP_FENCE);
            }
            return;
        }

        /* ModRM-based 0F instructions */
        uint64_t spv = 0;
        if (!dyn_read_u(page, &pos, start, 1, &spv)) return;
        uint8_t sp = (uint8_t)spv;
        if (!dyn_parse_ea(page, &pos, start, sp, rex, di)) return;
        uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
        uint8_t sub3 = (sp >> 3) & 7u;

        /* Hot SSE2 scalar & 128-bit moves / logic / FP / ucomi / cvt / movmsk */
        if (s2 == 0x10u || s2 == 0x11u || s2 == 0x28u || s2 == 0x29u || s2 == 0x6Fu || s2 == 0x7Fu) {
            uint8_t is_st = (s2 == 0x11u || s2 == 0x29u || s2 == 0x7Fu);
            if (f2 && (s2 == 0x10u || s2 == 0x11u)) { /* MOVSD */
                di->dst = is_st ? di->src : rg; di->src = is_st ? rg : di->src;
                di->sub = is_st ? 5u : 4u; FINISH(DOP_SSE_MOV);
            }
            if (f3 && (s2 == 0x10u || s2 == 0x11u)) { /* MOVSS */
                di->dst = is_st ? di->src : rg; di->src = is_st ? rg : di->src;
                di->sub = is_st ? 7u : 6u; FINISH(DOP_SSE_MOV);
            }
            if ((s2 == 0x10u || s2 == 0x11u) && !f2 && !f3) { /* MOVUPS/MOVUPD */
                di->dst = is_st ? di->src : rg; di->src = is_st ? rg : di->src;
                di->sub = is_st ? 1u : 0u; FINISH(DOP_SSE_MOV);
            }
            if ((s2 == 0x28u || s2 == 0x29u) && !f2 && !f3) { /* MOVAPS/MOVAPD */
                di->dst = is_st ? di->src : rg; di->src = is_st ? rg : di->src;
                di->sub = is_st ? 3u : 2u; FINISH(DOP_SSE_MOV);
            }
            if ((s2 == 0x6Fu || s2 == 0x7Fu) && (p66 || f3) && !f2) { /* MOVDQA / MOVDQU */
                di->dst = is_st ? di->src : rg; di->src = is_st ? rg : di->src;
                if (f3) di->sub = is_st ? 1u : 0u;
                else    di->sub = is_st ? 3u : 2u;
                FINISH(DOP_SSE_MOV);
            }
            return;
        }
        if (s2 == 0x6Eu && p66 && !f2 && !f3) { /* MOVD/MOVQ xmm, r/m */
            di->w = (rex & 8u) ? 8u : 4u; di->dst = rg; di->sub = 8u; FINISH(DOP_SSE_MOV);
        }
        if (s2 == 0x7Eu && !f2) {
            if (p66 && !f3) { /* MOVD/MOVQ r/m, xmm */
                di->w = (rex & 8u) ? 8u : 4u; di->dst = di->src; di->src = rg; di->sub = 9u; FINISH(DOP_SSE_MOV);
            }
            if (f3) { /* MOVQ xmm, xmm/m64 (zeroes upper 64b even for reg-reg) */
                di->dst = rg; di->sub = 10u; FINISH(DOP_SSE_MOV);
            }
        }
        if (s2 == 0xD6u && p66 && !f2 && !f3) { /* MOVQ xmm/m64, xmm (zeroes upper 64b on reg-reg) */
            di->dst = di->src; di->src = rg; di->sub = 11u; FINISH(DOP_SSE_MOV);
        }
        if (!f2 && !f3 && (s2 == 0x54u || s2 == 0x55u || s2 == 0x56u || s2 == 0x57u)) { /* AND/ANDN/OR/XORPS/PD */
            di->dst = rg; di->sub = (uint16_t)(s2 - 0x54u); FINISH(DOP_SSE_LOGIC);
        }
        if (p66 && !f2 && !f3 && (s2 == 0xDBu || s2 == 0xDFu || s2 == 0xEBu || s2 == 0xEFu)) { /* PAND/PANDN/POR/PXOR */
            di->dst = rg;
            di->sub = (s2 == 0xDBu) ? 0u : (s2 == 0xDFu) ? 1u : (s2 == 0xEBu) ? 2u : 3u;
            FINISH(DOP_SSE_LOGIC);
        }
        if ((f2 || f3) && (s2 == 0x51u || s2 == 0x58u || s2 == 0x59u || s2 == 0x5Cu || s2 == 0x5Du || s2 == 0x5Eu || s2 == 0x5Fu)) {
            di->dst = rg; di->sub = (uint16_t)((f2 ? 0x100u : 0u) | s2); FINISH(DOP_SSE_SCALAR);
        }
        /* Legacy SSE/SSE2 packed FP ALU + UNPCKL/H + SHUFPS/PD */
        if (!f2 && !f3 && (s2 == 0x51u || s2 == 0x58u || s2 == 0x59u || s2 == 0x5Cu || s2 == 0x5Du || s2 == 0x5Eu || s2 == 0x5Fu || s2 == 0x14u || s2 == 0x15u || s2 == 0xC6u)) {
            if (s2 == 0xC6u) {
                uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->imm = (int64_t)iv;
            }
            di->dst = rg; di->sub = (uint16_t)((p66 ? 0x100u : 0u) | (s2 == 0xC6u ? 0x200u : 0u) | s2);
            FINISH(DOP_SSE_PACKFP);
        }
        if ((s2 == 0x2Eu || s2 == 0x2Fu) && !f2 && !f3) { /* UCOMIS/COMIS */
            di->dst = rg; di->sub = (uint16_t)((s2 == 0x2Eu ? 1u : 0u) | (p66 ? 2u : 0u)); FINISH(DOP_SSE_UCOMI);
        }
        if ((s2 == 0x2Au || s2 == 0x2Cu || s2 == 0x2Du) && (f2 || f3)) { /* CVTSI2SD/SS, CVTTSD2SI/SS2SI, CVTSD2SI/SS2SI */
            di->w = (rex & 8u) ? 8u : 4u; di->dst = rg;
            di->sub = (s2 == 0x2Au) ? (f2 ? 0u : 1u) : (s2 == 0x2Cu) ? (f2 ? 2u : 3u) : (f2 ? 6u : 7u);
            FINISH(DOP_SSE_CVT);
        }
        if (s2 == 0x5Au && (f2 || f3)) { /* CVTSD2SS / CVTSS2SD */
            di->dst = rg; di->sub = f2 ? 4u : 5u; FINISH(DOP_SSE_CVT);
        }
        if (s2 == 0xD7u && p66 && !f2 && !f3 && !(di->flags & DF_MEM)) { /* PMOVMSKB */
            di->dst = rg; di->sub = 0u; FINISH(DOP_SSE_MOVMSK);
        }
        if (s2 == 0x50u && !f2 && !f3 && !(di->flags & DF_MEM)) { /* MOVMSKPS/PD */
            di->dst = rg; di->sub = p66 ? 2u : 1u; FINISH(DOP_SSE_MOVMSK);
        }
        /* Legacy SSE 64-bit half-XMM moves: 0F 12/13/16/17 (MOVLPS/LPD/HLPS/HPS/HPD/LHPS) */
        if (!f2 && !f3 && (s2 == 0x12u || s2 == 0x13u || s2 == 0x16u || s2 == 0x17u)) {
            int im = (di->flags & DF_MEM) != 0;
            if (s2 == 0x12u && (im || !p66)) { di->dst = rg; di->sub = 0u; FINISH(DOP_SSE_HALF); }
            if (s2 == 0x13u && im)          { di->src = rg; di->sub = 1u; FINISH(DOP_SSE_HALF); }
            if (s2 == 0x16u && (im || !p66)) { di->dst = rg; di->sub = 2u; FINISH(DOP_SSE_HALF); }
            if (s2 == 0x17u && im)          { di->src = rg; di->sub = 3u; FINISH(DOP_SSE_HALF); }
            return;
        }
        /* MOVDDUP (F2 0F 12), MOVSLDUP (F3 0F 12), MOVSHDUP (F3 0F 16) */
        if (f2 && s2 == 0x12u) { di->dst = rg; di->sub = 4u; FINISH(DOP_SSE_HALF); }
        if (f3 && (s2 == 0x12u || s2 == 0x16u)) { di->dst = rg; di->sub = (s2 == 0x12u) ? 5u : 6u; FINISH(DOP_SSE_HALF); }
        /* Legacy SSE2 packed ALU / compare / unpack / pack / mul / sat-add / shift-reg (66 0F xx) */
        if (p66 && !f2 && !f3 &&
            ((s2 >= 0x60u && s2 <= 0x6Du) || s2 == 0x74u || s2 == 0x75u || s2 == 0x76u ||
             s2 == 0xD1u || s2 == 0xD2u || s2 == 0xD3u || s2 == 0xD4u || s2 == 0xD5u ||
             s2 == 0xD8u || s2 == 0xD9u || s2 == 0xDAu || s2 == 0xDCu || s2 == 0xDDu || s2 == 0xDEu ||
             s2 == 0xE0u || s2 == 0xE1u || s2 == 0xE2u || s2 == 0xE3u || s2 == 0xE4u || s2 == 0xE5u ||
             s2 == 0xE8u || s2 == 0xE9u || s2 == 0xEAu || s2 == 0xECu || s2 == 0xEDu || s2 == 0xEEu ||
             s2 == 0xF1u || s2 == 0xF2u || s2 == 0xF3u || s2 == 0xF4u || s2 == 0xF5u || s2 == 0xF6u ||
             (s2 >= 0xF8u && s2 <= 0xFEu))) {
            di->dst = rg; di->sub = s2; FINISH(DOP_SSE_PACKED);
        }
        /* PSHUFD / PSHUFLW / PSHUFHW (66/F2/F3 0F 70 imm8) */
        if (s2 == 0x70u && (p66 || f2 || f3)) {
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            uint16_t pfx = f2 ? 1u : (f3 ? 2u : 0u);
            di->dst = rg; di->sub = (uint16_t)(0x200u | (pfx << 11) | 0x70u); di->imm = (int64_t)iv;
            FINISH(DOP_SSE_PACKED);
        }
        /* PSRL/PSRA/PSLL W/D/Q/DQ imm8 (66 0F 71/72/73 reg, imm8) */
        if (p66 && !f2 && !f3 && (s2 == 0x71u || s2 == 0x72u || s2 == 0x73u) && !(di->flags & DF_MEM)) {
            if (sub3 == 2u || sub3 == 6u || (s2 != 0x73u && sub3 == 4u) || (s2 == 0x73u && (sub3 == 3u || sub3 == 7u))) {
                uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->dst = di->src; di->sub = (uint16_t)(0x400u | ((uint16_t)sub3 << 13) | s2); di->imm = (int64_t)iv;
                FINISH(DOP_SSE_PACKED);
            }
            return;
        }

        if (f3 && !f2 && (s2 == 0xBCu || s2 == 0xBDu || s2 == 0xB8u)) {
            di->w = w; di->dst = rg;
            if (s2 == 0xB8u) FINISH(DOP_POPCNT);
            di->sub = (s2 == 0xBDu) ? 1u : 0u;
            FINISH(DOP_TZ_LZCNT);
        }
        if (f2 || f3) return;

        /* CMOVcc */
        if (s2 >= 0x40u && s2 <= 0x4Fu) {
            di->w = w; di->dst = rg; di->sub = (uint16_t)(s2 - 0x40u);
            FINISH(DOP_CMOV);
        }
        /* SETcc */
        if (s2 >= 0x90u && s2 <= 0x9Fu) {
            di->w = 1; di->sub = (uint16_t)(s2 - 0x90u);
            if (!(di->flags & DF_MEM)) {
                di->dst = di->src;
                if (HI8(di->dst)) di->flags |= DF_DHI8;
            }
            FINISH(DOP_SETCC);
        }
        /* MOVZX / MOVSX */
        if (s2 == 0xB6u || s2 == 0xB7u || s2 == 0xBEu || s2 == 0xBFu) {
            uint8_t sw = (s2 == 0xB6u || s2 == 0xBEu) ? 1u : 2u;
            if (sw == 1u && !(di->flags & DF_MEM) && HI8(di->src)) di->flags |= DF_SHI8;
            di->w = w; di->dst = rg; di->sub = sw;
            FINISH((s2 == 0xB6u || s2 == 0xB7u) ? DOP_MOVZX : DOP_MOVSX);
        }
        /* IMUL r, r/m */
        if (s2 == 0xAFu) {
            di->w = w; di->dst = rg; FINISH(DOP_IMUL_R);
        }
        /* SHLD/SHRD */
        if ((s2 == 0xA4u || s2 == 0xA5u || s2 == 0xACu || s2 == 0xADu) && !(di->flags & DF_MEM)) {
            int uses_cl = (s2 == 0xA5u || s2 == 0xADu);
            uint64_t iv = 0;
            if (!uses_cl && !dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->w = w; di->dst = di->src; di->src = rg;
            di->sub = (uint16_t)(((s2 >= 0xACu) ? 1u : 0u) | (uses_cl ? 2u : 0u));
            di->imm = (int64_t)iv;
            FINISH(DOP_SHLD_SHRD);
        }
        /* BT/BTS/BTR/BTC reg */
        if ((s2 == 0xA3u || s2 == 0xABu || s2 == 0xB3u || s2 == 0xBBu) && !(di->flags & DF_MEM)) {
            di->w = w; di->dst = di->src; di->src = rg;
            di->sub = (s2 == 0xA3u) ? 4u : (s2 == 0xABu) ? 5u : (s2 == 0xB3u) ? 6u : 7u;
            FINISH(DOP_BT_R);
        }
        if (s2 == 0xBAu && sub3 >= 4u && !(di->flags & DF_MEM)) {
            uint64_t iv = 0;
            if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->w = w; di->dst = di->src; di->sub = (uint16_t)(sub3 | 0x80u); di->imm = (int64_t)iv;
            FINISH(DOP_BT_R);
        }
        /* BSF / BSR */
        if (s2 == 0xBCu || s2 == 0xBDu) {
            di->w = w; di->dst = rg; di->sub = (s2 == 0xBDu) ? 1u : 0u;
            FINISH(DOP_BSF_BSR);
        }
        /* CMPXCHG / XADD without LOCK */
        if (s2 == 0xB0u || s2 == 0xB1u) {
            di->w = (s2 == 0xB0u) ? 1u : w;
            if (di->w == 1u && (HI8(rg) || (!(di->flags & DF_MEM) && HI8(di->src)))) return;
            if (!(di->flags & DF_MEM)) di->dst = di->src;
            di->src = rg; FINISH(DOP_CMPXCHG);
        }
        if (s2 == 0xC0u || s2 == 0xC1u) {
            di->w = (s2 == 0xC0u) ? 1u : w;
            if (di->w == 1u && (HI8(rg) || (!(di->flags & DF_MEM) && HI8(di->src)))) return;
            if (!(di->flags & DF_MEM)) di->dst = di->src;
            di->src = rg; FINISH(DOP_XADD);
        }
        /* MOVNTI m32/64, r32/64 (0F C3) -> regular store */
        if (s2 == 0xC3u && !p66 && (di->flags & DF_MEM)) {
            di->w = (rex & 8u) ? 8u : 4u; di->src = rg; FINISH(DOP_STORE);
        }
        return;
    }

    /* REPZ RET (F3 C3) — branch-predictor padding return used by glibc/GCC */
    if (f3 && !f2 && !p66 && op == 0xC3u) {
        di->imm = 0; FINISH(DOP_RET);
    }
    if (f2 || f3) return;

    /* 1-byte opcodes without ModRM */
    if (op >= 0x50u && op <= 0x57u && !p66) {
        di->w = 8; di->src = (uint8_t)((op - 0x50u) + ((rex & 1u) << 3)); FINISH(DOP_PUSH);
    }
    if (op >= 0x58u && op <= 0x5Fu && !p66) {
        di->w = 8; di->dst = (uint8_t)((op - 0x58u) + ((rex & 1u) << 3)); FINISH(DOP_POP);
    }
    if ((op == 0x68u || op == 0x6Au) && !p66) {
        uint64_t iv = 0; int ib = (op == 0x6Au) ? 1 : 4;
        if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = 8; di->imm = dyn_sext(iv, ib); FINISH(DOP_PUSH_IMM);
    }
    if (op >= 0xB0u && op <= 0xB7u) {
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
        uint8_t r = (uint8_t)((op - 0xB0u) + ((rex & 1u) << 3));
        di->w = 1; di->dst = r; if (HI8(r)) di->flags |= DF_DHI8;
        di->imm = (int64_t)iv; FINISH(DOP_IMM);
    }
    if (op >= 0xB8u && op <= 0xBFu) {
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, w, &iv)) return;
        di->w = w; di->dst = (uint8_t)((op - 0xB8u) + ((rex & 1u) << 3));
        di->imm = (int64_t)iv; FINISH(DOP_IMM);
    }
    if (op >= 0x70u && op <= 0x7Fu && !p66) {
        uint64_t dv = 0; if (!dyn_read_u(page, &pos, start, 1, &dv)) return;
        di->sub = (uint16_t)(op - 0x70u); di->imm = dyn_sext(dv, 1); FINISH(DOP_JCC);
    }
    if ((op == 0xEBu || op == 0xE9u) && !p66) {
        int ib = (op == 0xEBu) ? 1 : 4; uint64_t dv = 0;
        if (!dyn_read_u(page, &pos, start, ib, &dv)) return;
        di->imm = dyn_sext(dv, ib); FINISH(DOP_JMP);
    }
    if (op == 0xE8u && !p66) {
        uint64_t dv = 0; if (!dyn_read_u(page, &pos, start, 4, &dv)) return;
        di->imm = dyn_sext(dv, 4); FINISH(DOP_CALL_REL);
    }
    if ((op == 0xC3u || op == 0xC2u) && !p66) {
        uint64_t iv = 0;
        if (op == 0xC2u && !dyn_read_u(page, &pos, start, 2, &iv)) return;
        di->imm = (int64_t)iv; FINISH(DOP_RET);
    }
    if (op == 0xC9u && !p66) FINISH(DOP_LEAVE);
    if (op == 0xF8u || op == 0xF9u || op == 0xFCu || op == 0xFDu) {
        di->sub = (op == 0xF8u) ? 0u : (op == 0xF9u) ? 1u : (op == 0xFCu) ? 2u : 3u;
        FINISH(DOP_FLAGOP);
    }
    if (op == 0x98u || op == 0x99u) {
        di->w = w; di->sub = (op == 0x99u) ? 1u : 0u; FINISH(DOP_SIGNEXT);
    }
    if (op >= 0x91u && op <= 0x97u) {
        di->w = w; di->dst = 0; di->src = (uint8_t)((op - 0x90u) + ((rex & 1u) << 3)); FINISH(DOP_XCHG_R);
    }
    /* ALU AL/RAX, imm */
    if (op <= 0x3Du && ((op & 7u) == 4u || (op & 7u) == 5u)) {
        uint8_t k = op >> 3; uint8_t aw = (op & 1u) ? w : 1u;
        int ib = (aw == 1u) ? 1 : (aw == 2u ? 2 : 4);
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = aw; di->dst = 0; di->sub = k;
        di->imm = (aw == 1u) ? (int64_t)iv : dyn_sext(iv, ib);
        FINISH(DOP_ALU_RI);
    }
    /* MOV AL/AX/EAX/RAX <-> moffs64/32 (A0..A3) — heavily used by V8 JIT! */
    if (op >= 0xA0u && op <= 0xA3u) {
        int ab = addr32 ? 4 : 8;
        uint64_t mv = 0; if (!dyn_read_u(page, &pos, start, ab, &mv)) return;
        di->w = (op & 1u) ? w : 1u;
        di->flags |= DF_MEM;
        di->disp = (int64_t)mv;
        if (op <= 0xA1u) { di->dst = 0; FINISH(DOP_LOAD); }
        di->src = 0; FINISH(DOP_STORE);
    }
    /* TEST AL/RAX, imm */
    if (op == 0xA8u || op == 0xA9u) {
        uint8_t aw = (op == 0xA8u) ? 1u : w;
        int ib = (aw == 1u) ? 1 : (aw == 2u ? 2 : 4);
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = aw; di->dst = 0;
        di->imm = (aw == 1u) ? (int64_t)iv : dyn_sext(iv, ib);
        FINISH(DOP_TEST_RI);
    }

    /* ModRM-based 1-byte opcodes */
    uint64_t spv = 0;
    if (!dyn_read_u(page, &pos, start, 1, &spv)) return;
    uint8_t sp = (uint8_t)spv;
    if (!dyn_parse_ea(page, &pos, start, sp, rex, di)) return;
    uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
    uint8_t sub3 = (sp >> 3) & 7u;
    int im = (di->flags & DF_MEM) != 0;

    /* MOV r/m, r and MOV r, r/m */
    if (op >= 0x88u && op <= 0x8Bu) {
        uint8_t mw = (op & 1u) ? w : 1u;
        int to_reg = (op & 2u) != 0;
        di->w = mw;
        if (!im) {
            di->dst = to_reg ? rg : di->src;
            di->src = to_reg ? di->src : rg;
            if (mw == 1u) {
                if (HI8(di->dst)) di->flags |= DF_DHI8;
                if (HI8(di->src)) di->flags |= DF_SHI8;
            }
            FINISH(DOP_MOV);
        }
        if (to_reg) {
            di->dst = rg;
            if (mw == 1u && HI8(rg)) di->flags |= DF_DHI8;
            FINISH(DOP_LOAD);
        }
        di->src = rg;
        if (mw == 1u && HI8(rg)) di->flags |= DF_SHI8;
        FINISH(DOP_STORE);
    }
    /* MOV r/m, imm */
    if ((op == 0xC6u || op == 0xC7u) && sub3 == 0u) {
        uint8_t mw = (op == 0xC6u) ? 1u : w;
        int ib = (mw == 1u) ? 1 : (mw == 2u ? 2 : 4);
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = mw;
        di->imm = (mw == 1u) ? (int64_t)iv : dyn_sext(iv, ib);
        if (!im) {
            di->dst = di->src;
            if (mw == 1u && HI8(di->dst)) di->flags |= DF_DHI8;
            FINISH(DOP_IMM);
        }
        FINISH(DOP_STORE_IMM);
    }
    /* LEA */
    if (op == 0x8Du && im) {
        di->w = w; di->dst = rg; di->seg = 0; FINISH(DOP_LEA);
    }
    /* MOVSXD */
    if (op == 0x63u) {
        di->w = w; di->dst = rg; di->sub = 4; FINISH(DOP_MOVSX);
    }
    /* ALU 00..3B */
    if (op <= 0x3Bu && (op & 7u) <= 3u) {
        uint8_t k = op >> 3, aw = (op & 1u) ? w : 1u;
        int to_reg = (op & 2u) != 0;
        di->w = aw; di->sub = k;
        if (!im) {
            di->dst = to_reg ? rg : di->src;
            di->src = to_reg ? di->src : rg;
            if (aw == 1u) {
                if (HI8(di->dst)) di->flags |= DF_DHI8;
                if (HI8(di->src)) di->flags |= DF_SHI8;
            }
            FINISH(DOP_ALU_RR);
        }
        if (to_reg) {
            di->dst = rg;
            if (aw == 1u && HI8(rg)) di->flags |= DF_DHI8;
            FINISH(DOP_ALU_RM);
        }
        di->src = rg;
        if (aw == 1u && HI8(rg)) di->flags |= DF_SHI8;
        FINISH(DOP_ALU_MR);
    }
    /* ALU r/m, imm (80/81/83) */
    if (op == 0x80u || op == 0x81u || op == 0x83u) {
        uint8_t aw = (op == 0x80u) ? 1u : w;
        int ib = (op == 0x80u || op == 0x83u) ? 1 : (aw == 2u ? 2 : 4);
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = aw; di->sub = sub3;
        di->imm = (op == 0x80u) ? (int64_t)iv : dyn_sext(iv, ib);
        if (!im) {
            di->dst = di->src;
            if (aw == 1u && HI8(di->dst)) di->flags |= DF_DHI8;
            FINISH(DOP_ALU_RI);
        }
        FINISH(DOP_ALU_MI);
    }
    /* TEST r/m, r */
    if (op == 0x84u || op == 0x85u) {
        uint8_t tw = (op == 0x84u) ? 1u : w;
        di->w = tw;
        if (!im) {
            di->dst = di->src; di->src = rg;
            if (tw == 1u) {
                if (HI8(di->dst)) di->flags |= DF_DHI8;
                if (HI8(di->src)) di->flags |= DF_SHI8;
            }
            FINISH(DOP_TEST_RR);
        }
        di->src = rg;
        if (tw == 1u && HI8(rg)) di->flags |= DF_SHI8;
        FINISH(DOP_TEST_MR);
    }
    /* Group 3: F6 / F7 (TEST imm, NOT, NEG, MUL, IMUL, DIV, IDIV) */
    if (op == 0xF6u || op == 0xF7u) {
        uint8_t tw = (op == 0xF6u) ? 1u : w;
        di->w = tw;
        if (sub3 == 0u || sub3 == 1u) {
            int ib = (tw == 1u) ? 1 : (tw == 2u ? 2 : 4);
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
            di->imm = (tw == 1u) ? (int64_t)iv : dyn_sext(iv, ib);
            if (!im) {
                di->dst = di->src;
                if (tw == 1u && HI8(di->dst)) di->flags |= DF_DHI8;
                FINISH(DOP_TEST_RI);
            }
            FINISH(DOP_TEST_MI);
        }
        if (!im && (sub3 == 2u || sub3 == 3u)) {
            di->dst = di->src;
            if (tw == 1u && HI8(di->dst)) di->flags |= DF_DHI8;
            FINISH(sub3 == 2u ? DOP_NOT_R : DOP_NEG_R);
        }
        if (sub3 >= 4u && sub3 <= 7u) {
            if (!im && tw == 1u && HI8(di->src)) di->flags |= DF_SHI8;
            di->sub = sub3; FINISH(DOP_MULDIV);
        }
        return;
    }
    /* IMUL r, r/m, imm */
    if (op == 0x69u || op == 0x6Bu) {
        int ib = (op == 0x6Bu) ? 1 : (w == 2u ? 2 : 4);
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = w; di->dst = rg; di->imm = dyn_sext(iv, ib); FINISH(DOP_IMUL_I);
    }
    /* Shifts C0/C1/D0/D1/D2/D3 (reg AND mem!) */
    if (op == 0xC0u || op == 0xC1u || op == 0xD0u || op == 0xD1u || op == 0xD2u || op == 0xD3u) {
        if (sub3 == 2u || sub3 == 3u || sub3 == 6u) return; /* RCL/RCR/undoc */
        uint8_t sw = (op == 0xC0u || op == 0xD0u || op == 0xD2u) ? 1u : w;
        if (!im) {
            if (sw == 1u && HI8(di->src)) return;
            di->w = sw; di->dst = di->src; di->sub = sub3;
            if (op == 0xD2u || op == 0xD3u) FINISH(DOP_SHIFT_CL);
            if (op == 0xD0u || op == 0xD1u) { di->imm = 1; FINISH(DOP_SHIFT_RI); }
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->imm = (int64_t)iv; FINISH(DOP_SHIFT_RI);
        } else {
            di->w = sw;
            if (op == 0xD2u || op == 0xD3u) { di->sub = (uint16_t)(sub3 | 0x80u); FINISH(DOP_SHIFT_MEM); }
            if (op == 0xD0u || op == 0xD1u) { di->sub = sub3; di->imm = 1; FINISH(DOP_SHIFT_MEM); }
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->sub = sub3; di->imm = (int64_t)iv; FINISH(DOP_SHIFT_MEM);
        }
    }
    /* XCHG r/m, r */
    if (op == 0x86u || op == 0x87u) {
        uint8_t xw = (op == 0x86u) ? 1u : w;
        di->w = xw;
        if (!im) {
            di->dst = di->src; di->src = rg;
            if (xw == 1u && (HI8(di->dst) || HI8(di->src))) return;
            FINISH(DOP_XCHG_R);
        }
        if (xw == 1u && HI8(rg)) return;
        di->src = rg; FINISH(DOP_XCHG_M);
    }
    /* POP [ea] */
    if (op == 0x8Fu && sub3 == 0u && im && !p66) {
        di->w = 8; FINISH(DOP_POP_MEM);
    }
    /* Group 4/5: FE/FF (INC, DEC, CALL ind, JMP ind, PUSH mem) */
    if (op == 0xFEu && sub3 <= 1u) {
        di->w = 1; di->sub = sub3;
        if (!im) {
            di->dst = di->src;
            if (HI8(di->dst)) di->flags |= DF_DHI8;
            FINISH(DOP_INCDEC_R);
        }
        FINISH(DOP_INCDEC_M);
    }
    if (op == 0xFFu) {
        if (sub3 <= 1u) {
            di->w = w; di->sub = sub3;
            if (!im) { di->dst = di->src; FINISH(DOP_INCDEC_R); }
            FINISH(DOP_INCDEC_M);
        }
        if (sub3 == 2u && !p66) { di->w = 8; FINISH(DOP_CALL_IND); }
        if (sub3 == 4u && !p66) { di->w = 8; FINISH(DOP_JMP_IND); }
        if (sub3 == 6u && im && !p66) { di->w = 8; FINISH(DOP_PUSH_MEM); }
    }

    #undef HI8
    #undef FINISH
}
#undef dyn_read_u
#undef dyn_parse_ea

static __forceinline void dyn_decode_one(const uint8_t *page, uint32_t start, DynInsn *di) {
    dyn_decode_one_buf(page, 4096u, start, di);
}

/* ---------- Trace Compiler (Intra-Page Superblock + Cold-Tail Slow Paths) ---------- */

typedef struct DynColdFixup {
    uint8_t  kind;      /* 0=read, 1=write, 2=read16, 3=write16, 4=exit, 5=align, 6=rmw_probe, 7=atomic, 8=vex, 9/10=cross, 11=link, 12=rsb_miss */
    uint8_t  w;         /* 1,2,4,8,16 or exit code */
    uint8_t  flags;     /* bit0=sub_r13_8_on_smc, bit1=smc_rip_in_rsp28, bit2=add_r13_8_on_smc/is_write_align, bit3=use_stk_slow */
    uint8_t  dst_reg;   /* target host reg (kind 0), src host reg (kind 1), or xmm index (kind 2/3) */
    uint16_t steps_pre;
    uint16_t steps_post;
    uint32_t jcc_off;   /* disp32 in hot code jumping to this cold stub */
    uint32_t resume_off;/* offset in hot code to jump back to */
    uint64_t ins_va;
    uint64_t next_va;
    uint64_t smc_va;
} DynColdFixup;

typedef struct DynBranchFixup {
    uint32_t disp_off;
    uint16_t target_bb;
} DynBranchFixup;

typedef struct DynRsbFixup {
    uint32_t imm64_off; /* offset in eb.buf of 8-byte ret_code immediate to patch */
    uint16_t ret_bb;
} DynRsbFixup;

typedef struct DynCompileScratch {
    DynInsn        insns[DYN_MAX_INSNS];
    DynColdFixup   colds[DYN_MAX_COLD];
    DynBranchFixup brfix[DYN_MAX_BBS * 2];
    DynRsbFixup    rsbfix[DYN_MAX_BBS];
} DynCompileScratch;
_Static_assert(sizeof(DynCompileScratch) <= 65536u, "DynCompileScratch must fit in 64 KiB");

static __forceinline int dyn_is_stack_ea(const DynInsn *di) {
    /* Strictly 8-byte aligned [rsp + 8*k] ONLY! Never include RBP (often a heap pointer in V8/glibc -> L0 thrash!). */
    return !(di->flags & (DF_RIP | DF_A32)) && di->seg == 0 && di->base == 4 && di->index < 0 && (di->disp & 7) == 0;
}

/* Emit guest EA into host reg `out` (typically HR_R8); directly uses pinned GPRs! Clobbers HR_RCX if index/seg used. */
static void dyn_emit_ea(EmitBuf *e, const DynInsn *di, uint64_t page_va, int out) {
    if (di->flags & DF_RIP) {
        uint64_t ea = page_va + (uint64_t)di->end + (uint64_t)di->disp;
        if (di->flags & DF_A32) ea = (uint32_t)ea;
        em_mov_ri64(e, out, ea);
        if (di->seg != 0) {
            em_ld64(e, HR_RCX, HR_RBP, di->seg == 1 ? (int32_t)offsetof(AotState, fs) : (int32_t)offsetof(AotState, gs));
            em_alu_rr(e, 8, 0, out, HR_RCX);
        }
        return;
    }
    int has_b = di->base >= 0, has_i = di->index >= 0;
    if (!has_b && !has_i) {
        uint64_t ea = (di->flags & DF_A32) ? (uint32_t)di->disp : (uint64_t)di->disp;
        em_mov_ri64(e, out, ea);
        if (di->seg != 0) {
            em_ld64(e, HR_RCX, HR_RBP, di->seg == 1 ? (int32_t)offsetof(AotState, fs) : (int32_t)offsetof(AotState, gs));
            em_alu_rr(e, 8, 0, out, HR_RCX);
        }
        return;
    }
    int bh = has_b ? dyn_pin_hr(di->base) : -1;
    int ih = has_i ? dyn_pin_hr(di->index) : -1;
    int disp32_ok = (di->disp >= -0x80000000LL && di->disp <= 0x7FFFFFFFLL);
    /* Ultra-fast 1-instruction LEA path when base (and optional index) are pinned! */
    if (has_b && bh >= 0 && !has_i && disp32_ok && !(di->flags & DF_A32) && di->seg == 0) {
        if (di->disp == 0) em_mov64_rr(e, out, bh);
        else em_lea64(e, out, bh, (int32_t)di->disp);
        return;
    }
    if (has_b && bh >= 0 && has_i && ih >= 0 && ih != HR_RSP && disp32_ok && !(di->flags & DF_A32) && di->seg == 0) {
        em_lea64_sib(e, out, bh, ih, di->scale, (int32_t)di->disp);
        return;
    }
    if (has_b) {
        if (bh >= 0) em_mov64_rr(e, out, bh);
        else em_ld64(e, out, HR_RBP, di->base * 8);
    } else {
        em_mov_ri64(e, out, 0);
    }
    int disp_done = 0;
    if (has_i) {
        if (ih >= 0 && ih != HR_RSP && disp32_ok) {
            em_lea64_sib(e, out, out, ih, di->scale, (int32_t)di->disp);
            disp_done = 1;
        } else {
            if (ih >= 0) em_mov64_rr(e, HR_RCX, ih);
            else em_ld64(e, HR_RCX, HR_RBP, di->index * 8);
            if (di->scale) em_shift_ri(e, 1, 4, HR_RCX, di->scale);
            em_alu_rr(e, 8, 0, out, HR_RCX);
        }
    }
    if (di->disp != 0 && !disp_done) {
        if (disp32_ok) {
            em_alu_ri(e, 1, 0, out, (int32_t)di->disp);
        } else {
            em_mov_ri64(e, HR_RCX, (uint64_t)di->disp);
            em_alu_rr(e, 8, 0, out, HR_RCX);
        }
    }
    if (di->flags & DF_A32) em_mov32_rr(e, out, out);
    if (di->seg != 0) {
        em_ld64(e, HR_RCX, HR_RBP, di->seg == 1 ? (int32_t)offsetof(AotState, fs) : (int32_t)offsetof(AotState, gs));
        em_alu_rr(e, 8, 0, out, HR_RCX);
    }
}

/* Emit L0 stack-page 8B read (6 insns!): ea in HR_R8 -> value in dst_hreg (clobbers rcx, rdx).
 * Proof: ror64(va,3)&~511 has bits[8:0]==0 (never equals invalid 1ULL), bits[63:61]==va[2:0] (must be 0,
 * proving 8B-aligned & non-cross-page), bits[60:9]==va[63:12] (exact 4 KiB page match < 2^48). */
static int dyn_emit_stk_read8_to(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre, int dst_hreg) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    em_mov64_rr(e, HR_RCX, HR_R8);
    em_rex(e, 1, 0, 0, HR_RCX); eb_u8(e, 0xC1); eb_u8(e, 0xC9); eb_u8(e, 3); /* ror rcx, 3 */
    em_alu_ri(e, 1, 4, HR_RCX, -512);                                       /* and rcx, -512 */
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x3B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_STK_R_TAG);
    uint32_t jmiss = em_jcc_rel32(e, 5);                                    /* jne cold_stk_read8 */
    em_ld64(e, HR_RDX, HR_RBX, AOT_OFF_STK_R_DELTA);
    em_rex(e, 1, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x8B); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 0; cf->w = 8; cf->flags = 8; cf->dst_reg = (uint8_t)dst_hreg;
    cf->steps_pre = steps_pre; cf->jcc_off = jmiss; cf->resume_off = e->pos; cf->ins_va = ins_va;
    return 1;
}

/* Emit L0 stack-page 8B write (6 insns!): ea in HR_R8, val in src_hreg (clobbers rcx, rdx). */
static int dyn_emit_stk_write8_from(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint64_t next_va,
                                    uint16_t steps_pre, uint8_t post_flags, uint64_t smc_va, int src_hreg) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    em_mov64_rr(e, HR_RCX, HR_R8);
    em_rex(e, 1, 0, 0, HR_RCX); eb_u8(e, 0xC1); eb_u8(e, 0xC9); eb_u8(e, 3); /* ror rcx, 3 */
    em_alu_ri(e, 1, 4, HR_RCX, -512);                                       /* and rcx, -512 */
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x3B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_STK_W_TAG);
    uint32_t jmiss = em_jcc_rel32(e, 5);                                    /* jne cold_stk_write8 */
    em_ld64(e, HR_RDX, HR_RBX, AOT_OFF_STK_W_DELTA);
    em_rex(e, 1, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x89); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 1; cf->w = 8; cf->flags = (uint8_t)(post_flags | 8u); cf->dst_reg = (uint8_t)src_hreg;
    cf->steps_pre = steps_pre; cf->steps_post = (uint16_t)(steps_pre + 1u);
    cf->jcc_off = jmiss; cf->resume_off = e->pos;
    cf->ins_va = ins_va; cf->next_va = next_va; cf->smc_va = smc_va;
    return 1;
}

/* Emit checked 1-branch inline read with compressed 3-insn TLB index: ea in HR_R8 -> dst_hreg (clobbers rcx, rdx) */
static int dyn_emit_read_to(EmitBuf *e, DynColdFixup *colds, int *ncold, int w, uint64_t ins_va, uint16_t steps_pre, int dst_hreg) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    if (w == 1) em_mov64_rr(e, HR_RCX, HR_R8);
    else em_lea64(e, HR_RCX, HR_R8, w - 1);
    em_mov32_rr(e, HR_RDX, HR_R8);                                          /* mov edx, r8d */
    em_shift_ri(e, 1, 5, HR_RCX, 12);                                       /* shr rcx, 12 */
    em_shift_ri(e, 0, 5, HR_RDX, 8);                                        /* shr edx, 8 */
    /* or rcx, [rbx + AOT_OFF_GEN_SHIFT] (disp8, 1 fused uop!) */
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));               /* and edx, MASK*16 */
    /* cmp [rbx + rdx], rcx */
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, 0);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    /* mov rdx, [rbx + rdx + 8] */
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, 8);
    if (w == 8) {
        em_rex(e, 1, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x8B); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    } else if (w == 4) {
        em_rex(e, 0, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x8B); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    } else if (w == 2) {
        em_rex(e, 0, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x0F); eb_u8(e, 0xB7); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    } else {
        em_rex(e, 0, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x0F); eb_u8(e, 0xB6); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    }
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 0; cf->w = (uint8_t)w; cf->dst_reg = (uint8_t)dst_hreg; cf->steps_pre = steps_pre;
    cf->jcc_off = jmiss; cf->resume_off = e->pos; cf->ins_va = ins_va;
    return 1;
}
static __forceinline int dyn_emit_read(EmitBuf *e, DynColdFixup *colds, int *ncold, int w, uint64_t ins_va, uint16_t steps_pre) {
    return dyn_emit_read_to(e, colds, ncold, w, ins_va, steps_pre, HR_RAX);
}

/* Emit checked 1-branch inline write: ea in HR_R8, val in src_hreg (clobbers rcx, rdx) */
static int dyn_emit_write_from(EmitBuf *e, DynColdFixup *colds, int *ncold, int w, uint64_t ins_va, uint64_t next_va,
                               uint16_t steps_pre, uint8_t post_flags, uint64_t smc_va, int src_hreg) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    if (w == 1) em_mov64_rr(e, HR_RCX, HR_R8);
    else em_lea64(e, HR_RCX, HR_R8, w - 1);
    em_mov32_rr(e, HR_RDX, HR_R8);
    em_shift_ri(e, 1, 5, HR_RCX, 12);
    em_shift_ri(e, 0, 5, HR_RDX, 8);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB + 8);
    if (w == 8) {
        em_rex(e, 1, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x89); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    } else if (w == 4) {
        em_rex(e, 0, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x89); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    } else if (w == 2) {
        eb_u8(e, 0x66); em_rex(e, 0, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x89); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    } else {
        em_rex_force(e, 0, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x88); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    }
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 1; cf->w = (uint8_t)w; cf->flags = post_flags; cf->dst_reg = (uint8_t)src_hreg;
    cf->steps_pre = steps_pre; cf->steps_post = (uint16_t)(steps_pre + 1u);
    cf->jcc_off = jmiss; cf->resume_off = e->pos;
    cf->ins_va = ins_va; cf->next_va = next_va; cf->smc_va = smc_va;
    return 1;
}
static __forceinline int dyn_emit_write(EmitBuf *e, DynColdFixup *colds, int *ncold, int w, uint64_t ins_va, uint64_t next_va,
                                        uint16_t steps_pre, uint8_t post_flags, uint64_t smc_va) {
    return dyn_emit_write_from(e, colds, ncold, w, ins_va, next_va, steps_pre, post_flags, smc_va, HR_R9);
}

/* Emit checked 16B read: ea in HR_R8 -> xmm0 */
static int dyn_emit_read16(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre, int aligned, int dst_xmm) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    if (aligned) {
        em_test32_ri(e, HR_R8, 15u);
        uint32_t jbad = em_jcc_rel32(e, 5);
        DynColdFixup *af = &colds[(*ncold)++];
        __builtin_memset(af, 0, sizeof(*af));
        af->kind = 5; af->steps_pre = steps_pre; af->jcc_off = jbad; af->ins_va = ins_va;
        if (*ncold >= DYN_MAX_COLD) return 0;
    }
    em_lea64(e, HR_RCX, HR_R8, 15);
    em_mov32_rr(e, HR_RDX, HR_R8);
    em_shift_ri(e, 1, 5, HR_RCX, 12);
    em_shift_ri(e, 0, 5, HR_RDX, 8);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, 0);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, 8);
    /* movdqu xmm0, [rdx + r8] */
    eb_u8(e, 0xF3); em_rex(e, 0, 0, HR_R8, HR_RDX); eb_u8(e, 0x0F); eb_u8(e, 0x6F); em_mem_sib(e, 0, HR_RDX, HR_R8, 0, 0);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 2; cf->w = 16; cf->dst_reg = (uint8_t)dst_xmm; cf->steps_pre = steps_pre;
    cf->jcc_off = jmiss; cf->resume_off = e->pos; cf->ins_va = ins_va;
    return 1;
}

/* Emit checked 16B write: ea in HR_R8, src in st->xmm[src_xmm] (already loaded in xmm0) */
static int dyn_emit_write16(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint64_t next_va, uint16_t steps_pre, int aligned, int src_xmm) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    if (aligned) {
        em_test32_ri(e, HR_R8, 15u);
        uint32_t jbad = em_jcc_rel32(e, 5);
        DynColdFixup *af = &colds[(*ncold)++];
        __builtin_memset(af, 0, sizeof(*af));
        af->kind = 5; af->flags = 4; af->steps_pre = steps_pre; af->jcc_off = jbad; af->ins_va = ins_va;
        if (*ncold >= DYN_MAX_COLD) return 0;
    }
    em_lea64(e, HR_RCX, HR_R8, 15);
    em_mov32_rr(e, HR_RDX, HR_R8);
    em_shift_ri(e, 1, 5, HR_RCX, 12);
    em_shift_ri(e, 0, 5, HR_RDX, 8);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB + 8);
    /* movdqu [rdx + r8], xmm0 */
    eb_u8(e, 0xF3); em_rex(e, 0, 0, HR_R8, HR_RDX); eb_u8(e, 0x0F); eb_u8(e, 0x7F); em_mem_sib(e, 0, HR_RDX, HR_R8, 0, 0);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 3; cf->w = 16; cf->dst_reg = (uint8_t)src_xmm;
    cf->steps_pre = steps_pre; cf->steps_post = (uint16_t)(steps_pre + 1u);
    cf->jcc_off = jmiss; cf->resume_off = e->pos;
    cf->ins_va = ins_va; cf->next_va = next_va; cf->smc_va = next_va;
    return 1;
}

/* AVX2 / YMM / VEX 128 & 256 emitters (only used when v3_on == 1) */
static void em_vzeroupper(EmitBuf *e) {
    eb_u8(e, 0xC5); eb_u8(e, 0xF8); eb_u8(e, 0x77);
}
static void dyn_emit_mark_ymm_dirty(EmitBuf *e) {
    eb_u8(e, 0x83); em_mem_disp(e, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty)); eb_u8(e, 3);
}
static void em_vmovdqu_ld256(EmitBuf *e, int yreg, int base, int32_t disp) {
    eb_u8(e, 0xC5); eb_u8(e, 0xFE); eb_u8(e, 0x6F); em_mem_disp(e, yreg, base, disp);
}
static void em_vmovdqu_st256(EmitBuf *e, int base, int32_t disp, int yreg) {
    eb_u8(e, 0xC5); eb_u8(e, 0xFE); eb_u8(e, 0x7F); em_mem_disp(e, yreg, base, disp);
}
static void em_vmovdqu_ld256_sib(EmitBuf *e, int yreg, int base, int idx) {
    uint8_t b1 = (uint8_t)(((yreg < 8) ? 0x80u : 0u) | ((idx < 8) ? 0x40u : 0u) | ((base < 8) ? 0x20u : 0u) | 1u);
    eb_u8(e, 0xC4); eb_u8(e, b1); eb_u8(e, 0x7E); eb_u8(e, 0x6F); em_mem_sib(e, yreg, base, idx, 0, 0);
}
static void em_vmovdqu_st256_sib(EmitBuf *e, int base, int idx, int yreg) {
    uint8_t b1 = (uint8_t)(((yreg < 8) ? 0x80u : 0u) | ((idx < 8) ? 0x40u : 0u) | ((base < 8) ? 0x20u : 0u) | 1u);
    eb_u8(e, 0xC4); eb_u8(e, b1); eb_u8(e, 0x7E); eb_u8(e, 0x7F); em_mem_sib(e, yreg, base, idx, 0, 0);
}
static void em_ymm_ld(EmitBuf *e, int yreg, int g_idx) {
    int32_t xoff = (int32_t)(offsetof(AotState, xmm)  + (size_t)g_idx * 16u);
    int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g_idx * 16u);
    eb_u8(e, 0xC5); eb_u8(e, 0xFA); eb_u8(e, 0x6F); em_mem_disp(e, yreg, HR_RBP, xoff);
    eb_u8(e, 0xC4); eb_u8(e, 0xE3); eb_u8(e, (uint8_t)((((~yreg) & 15) << 3) | 5));
    eb_u8(e, 0x38); em_mem_disp(e, yreg, HR_RBP, yoff); eb_u8(e, 1);
}
static void em_ymm_st(EmitBuf *e, int g_idx, int yreg) {
    int32_t xoff = (int32_t)(offsetof(AotState, xmm)  + (size_t)g_idx * 16u);
    int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g_idx * 16u);
    eb_u8(e, 0xC5); eb_u8(e, 0xFA); eb_u8(e, 0x7F); em_mem_disp(e, yreg, HR_RBP, xoff);
    eb_u8(e, 0xC4); eb_u8(e, 0xE3); eb_u8(e, 0x7D);
    eb_u8(e, 0x39); em_mem_disp(e, yreg, HR_RBP, yoff); eb_u8(e, 1);
    dyn_emit_mark_ymm_dirty(e);
}
static void em_xmm_vex_st(EmitBuf *e, int g_idx, int xreg) {
    int32_t xoff = (int32_t)(offsetof(AotState, xmm)  + (size_t)g_idx * 16u);
    int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g_idx * 16u);
    eb_u8(e, 0xC5); eb_u8(e, 0xFA); eb_u8(e, 0x7F); em_mem_disp(e, xreg, HR_RBP, xoff);
    eb_u8(e, 0xC5); eb_u8(e, 0xE9); eb_u8(e, 0xEF); eb_u8(e, 0xD2); /* vpxor xmm2, xmm2, xmm2 */
    eb_u8(e, 0xC5); eb_u8(e, 0xFA); eb_u8(e, 0x7F); em_mem_disp(e, 2, HR_RBP, yoff);
    dyn_emit_mark_ymm_dirty(e);
}

/* Emit checked 32B read: ea in HR_R8 -> ymm0 */
static int dyn_emit_read32(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre, int aligned) {
    if (*ncold + 2 > DYN_MAX_COLD) return 0;
    if (aligned) {
        em_test32_ri(e, HR_R8, 31u);
        uint32_t jbad = em_jcc_rel32(e, 5);
        DynColdFixup *af = &colds[(*ncold)++];
        __builtin_memset(af, 0, sizeof(*af));
        af->kind = 5; af->steps_pre = steps_pre; af->jcc_off = jbad; af->ins_va = ins_va;
    }
    em_lea64(e, HR_RCX, HR_R8, 31);
    em_mov32_rr(e, HR_RDX, HR_R8);
    em_shift_ri(e, 1, 5, HR_RCX, 12);
    em_shift_ri(e, 0, 5, HR_RDX, 8);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, 0);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, 8);
    em_vmovdqu_ld256_sib(e, 0, HR_RDX, HR_R8);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 13; cf->w = 32; cf->steps_pre = steps_pre;
    cf->jcc_off = jmiss; cf->resume_off = e->pos; cf->ins_va = ins_va;
    return 1;
}

/* Emit checked 32B write: ea in HR_R8, src in ymm0 */
static int dyn_emit_write32(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint64_t next_va, uint16_t steps_pre, int aligned) {
    if (*ncold + 2 > DYN_MAX_COLD) return 0;
    if (aligned) {
        em_test32_ri(e, HR_R8, 31u);
        uint32_t jbad = em_jcc_rel32(e, 5);
        DynColdFixup *af = &colds[(*ncold)++];
        __builtin_memset(af, 0, sizeof(*af));
        af->kind = 5; af->flags = 4; af->steps_pre = steps_pre; af->jcc_off = jbad; af->ins_va = ins_va;
    }
    em_lea64(e, HR_RCX, HR_R8, 31);
    em_mov32_rr(e, HR_RDX, HR_R8);
    em_shift_ri(e, 1, 5, HR_RCX, 12);
    em_shift_ri(e, 0, 5, HR_RDX, 8);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB + 8);
    em_vmovdqu_st256_sib(e, HR_RDX, HR_R8, 0);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 14; cf->w = 32;
    cf->steps_pre = steps_pre; cf->steps_post = (uint16_t)(steps_pre + 1u);
    cf->jcc_off = jmiss; cf->resume_off = e->pos;
    cf->ins_va = ins_va; cf->next_va = next_va; cf->smc_va = next_va;
    return 1;
}

static void dyn_emit_exit_const(EmitBuf *e, uint64_t rip, uint16_t steps, uint32_t code) {
    if (steps) em_sub_rem(e, (int32_t)steps);
    em_mov_ri64(e, HR_R10, rip);
    em_mov_ri32(e, HR_RAX, code);
    em_jmp_mem(e, HR_RBX, AOT_OFF_EXIT_STUB);
}

static void dyn_emit_trace_exit(EmitBuf *e, uint64_t page_va, uint64_t rip, uint16_t steps, uint32_t code,
                                uint32_t off_fault, uint32_t off_smc, uint32_t off_budget) {
    uint64_t diff = rip - page_va;
    uint32_t tgt = (code == AOT_EXIT_FAULT) ? off_fault : (code == AOT_EXIT_SMC) ? off_smc : (code == AOT_EXIT_BUDGET) ? off_budget : 0u;
    if (tgt != 0u && diff < 65536ULL) {
        em_mov_ri32(e, HR_R10, ((uint32_t)steps << 16) | (uint32_t)diff);
        uint32_t at = em_jmp_rel32(e);
        eb_patch32(e, at, (int32_t)(tgt - (at + 4u)));
        return;
    }
    dyn_emit_exit_const(e, rip, steps, code);
}

static void dyn_emit_dispatch_const(EmitBuf *e, uint64_t target, uint16_t steps) {
    if (steps) em_sub_rem(e, (int32_t)steps);
    em_mov_ri64(e, HR_R10, target);
    em_jmp_mem(e, HR_RBX, AOT_OFF_DISPATCH_STUB);
}

static void dyn_emit_dispatch_r10(EmitBuf *e, uint16_t steps) {
    if (steps) em_sub_rem(e, (int32_t)steps);
    em_jmp_mem(e, HR_RBX, AOT_OFF_DISPATCH_STUB);
}

/* Emit strict-W^X RW-slot direct-chained cross-trace jump (dedicated BTB entry, zero pc_cache!) */
static int dyn_emit_link_chain(EmitBuf *e, DynVcpuState *dv, DynColdFixup *colds, int *ncold, uint64_t target, uint16_t steps) {
    if (dv->links != NULL && dv->link_pos < DYN_MAX_LINKS && *ncold + 2 <= DYN_MAX_COLD) {
        DynLinkSlot *slot = &dv->links[dv->link_pos++];
        slot->exec_gen = 0ULL;
        slot->target = NULL;
        em_sub_rem(e, (int32_t)steps);
        uint32_t jb = em_jcc_rel32(e, 14); /* jle cold_budget */
        DynColdFixup *bf = &colds[(*ncold)++];
        __builtin_memset(bf, 0, sizeof(*bf));
        bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = target;
        em_mov_ri64(e, HR_RAX, (uint64_t)(uintptr_t)slot);
        em_ld64(e, HR_RCX, HR_RBX, AOT_OFF_EXEC_GEN);
        /* cmp [rax], rcx */
        em_rex(e, 1, HR_RCX, 0, HR_RAX); eb_u8(e, 0x39); em_mem_disp(e, HR_RCX, HR_RAX, 0);
        uint32_t jres = em_jcc_rel32(e, 5); /* jne cold_link_resolve */
        em_jmp_mem(e, HR_RAX, 8);           /* jmp qword ptr [slot->target] */
        DynColdFixup *lf = &colds[(*ncold)++];
        __builtin_memset(lf, 0, sizeof(*lf));
        lf->kind = 11; lf->jcc_off = jres; lf->ins_va = target; lf->smc_va = (uint64_t)(uintptr_t)slot;
        return 1;
    }
    dyn_emit_dispatch_const(e, target, steps);
    return 1;
}

static void dyn_emit_mxcsr_guard(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre) {
    /* if ((st->mxcsr & 0xffc0) != 0x1f80) fallback */
    em_ld32(e, HR_RAX, HR_RBP, (int32_t)offsetof(AotState, mxcsr));
    em_alu_ri(e, 0, 4, HR_RAX, 0xFFC0);
    em_alu_ri(e, 0, 7, HR_RAX, 0x1F80);
    uint32_t jbad = em_jcc_rel32(e, 5);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 4; cf->w = AOT_EXIT_FALLBACK; cf->steps_pre = steps_pre;
    cf->jcc_off = jbad; cf->ins_va = ins_va;
}

static void dyn_emit_mark_xmm_dirty(EmitBuf *e) {
    /* or dword ptr [rbp + offsetof(xmm_dirty)], 1 */
    eb_u8(e, 0x83); em_mem_disp(e, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty)); eb_u8(e, 1);
}

static __forceinline void *dyn_tab_lookup(DynVcpuState *dv, uint64_t pc, uint32_t frame, uint32_t fg) {
    if (!dv->tab) return NULL;
    uint32_t s = (uint32_t)(((pc * 0x9E3779B1ULL) ^ ((uint64_t)frame * 0x85EBCA6BULL)) >> 16) & DYN_TAB_MASK;
    DynBlockEnt *way = dv->tab + ((size_t)s * DYN_TAB_WAYS);
    for (uint32_t i = 0; i < DYN_TAB_WAYS; i++) {
        if (way[i].pc == pc && way[i].frame == frame && way[i].frame_gen == fg && way[i].code != NULL)
            return way[i].code;
    }
    return NULL;
}

static __forceinline void dyn_tab_put(DynVcpuState *dv, uint64_t pc, uint32_t frame, uint32_t fg, void *code) {
    if (!dv->tab) return;
    uint32_t s = (uint32_t)(((pc * 0x9E3779B1ULL) ^ ((uint64_t)frame * 0x85EBCA6BULL)) >> 16) & DYN_TAB_MASK;
    DynBlockEnt *way = dv->tab + ((size_t)s * DYN_TAB_WAYS);
    int empty = -1;
    for (uint32_t i = 0; i < DYN_TAB_WAYS; i++) {
        if (way[i].pc == pc && way[i].frame == frame) {
            way[i].frame_gen = fg; way[i].code = code; return;
        }
        if (empty < 0) {
            if (way[i].code == NULL) empty = (int)i;
            else {
                uint32_t wpg = way[i].frame >> 12;
                if (wpg >= AOT_MAX_PAGES || (way[i].frame_gen >> 1) != __atomic_load_n(&g_frame_gen[wpg], __ATOMIC_RELAXED))
                    empty = (int)i;
            }
        }
    }
    uint32_t slot = (empty >= 0) ? (uint32_t)empty : ((dv->rr_way++) & (DYN_TAB_WAYS - 1u));
    way[slot].pc = pc; way[slot].frame = frame; way[slot].frame_gen = fg; way[slot].code = code;
}

static int dyn_target_kills_fl(const uint8_t *page, uint32_t off) {
    DynInsn d;
    for (int k = 0; k < 4 && off < 4096u; k++) {
        dyn_decode_one(page, off, &d);
        if (d.op == DOP_FALLBACK || dyn_reads_fl(&d) || dyn_may_exit_nonload(&d)) return 0;
        if (dyn_defines_all_fl(&d)) return 1;
        off = d.end;
    }
    return 0;
}

/* Compile an intra-page trace starting at `start_pc` on verified physical `frame`.
 * Returns executable code pointer (inside strict-W^X RX slab) or NULL if first insn is unsupported. */
static void *dynjit_compile_trace(AotState *st, AotCtx *ctx, DynVcpuState *dv, uint64_t start_pc, uint32_t frame, uint32_t fg, int allow_flush) {
    const uint8_t *page = ((const uint8_t *)(uintptr_t)st->ram_origin) + frame;
    uint64_t page_va = start_pc & ~4095ULL;
    uint32_t start_off = (uint32_t)(start_pc & 4095u);
    int v3_on = (fg & 1u) != 0u;

    /* Phase 1: Decode connected intra-page basic blocks (BFS up to DYN_MAX_BBS / DYN_MAX_INSNS) */
    DynCompileScratch *sc = (DynCompileScratch *)dv->scratch;
    if (!sc) return NULL;
    uint16_t bb_off[DYN_MAX_BBS];
    uint16_t bb_start_i[DYN_MAX_BBS];
    uint16_t bb_len[DYN_MAX_BBS];
    int n_bb = 0, n_ins = 0;
    DynInsn *insns = sc->insns;
    uint32_t cross_next_frame = 0u, cross_next_fg = 0u;
    int has_cross = 0;

    bb_off[n_bb++] = (uint16_t)start_off;
    for (int bi = 0; bi < n_bb; bi++) {
        uint32_t cur = bb_off[bi];
        bb_start_i[bi] = (uint16_t)n_ins;
        uint16_t cnt = 0;
        while (n_ins < DYN_MAX_INSNS && cur < 4096u) {
            /* Stop if we fell into an already-queued BB start or already-compiled block (zero duplication!) */
            if (cnt > 0) {
                int hit = 0;
                for (int k = 0; k < n_bb; k++) if (bb_off[k] == cur) { hit = 1; break; }
                if (hit || dyn_tab_lookup(dv, page_va + cur, frame, fg) != NULL) break;
            }
            DynInsn *di = &insns[n_ins];
            dyn_decode_one(page, cur, di);
            /* Cross-page instruction bridge (straddling offset 4095 -> 4096) with airtight pgd+serial+fg guard */
            if (di->op == DOP_FALLBACK && cur >= 4081u) {
                uint32_t nf = 0u;
                if (aot_translate_exec(st, ctx, page_va + 4096ULL, &nf) &&
                    nf != st->ram_zero && (nf >> 12) < AOT_MAX_PAGES) {
                    if (!aot_is_code_frame(nf)) {
                        aot_set_code_frame(nf);
                        aot_invalidate_write_tlb(ctx);
                        st->new_code_frame = nf;
                        return (void *)(uintptr_t)1;
                    }
                    uint32_t tail = 4096u - cur;
                    uint8_t xbuf[32];
                    __builtin_memcpy(xbuf, page + cur, tail);
                    __builtin_memcpy(xbuf + tail, ((const uint8_t *)(uintptr_t)st->ram_origin) + nf, 16u);
                    dyn_decode_one_buf(xbuf, tail + 16u, 0u, di);
                    if (di->op != DOP_FALLBACK && di->end > tail) {
                        di->off = (uint16_t)cur;
                        di->end = (uint16_t)(cur + di->end);
                        di->pad |= 0x80u;
                        cross_next_frame = nf;
                        cross_next_fg = __atomic_load_n(&g_frame_gen[nf >> 12], __ATOMIC_ACQUIRE);
                        has_cross = 1;
                    } else {
                        di->op = DOP_FALLBACK;
                        di->off = (uint16_t)cur;
                        di->end = (uint16_t)(cur + 1u);
                    }
                } else {
                    /* Next page not demand-paged yet! NEVER bake a permanent FALLBACK here: stop BB right
                     * before `cur` so fallthrough links to `page_va + cur` and compiles once page P+1 is mapped! */
                    if (bi == 0 && cnt == 0) return NULL;
                    break;
                }
            }
            if (di->op == DOP_FALLBACK) {
                if (bi == 0 && cnt == 0) return NULL; /* First instruction unsupported -> clean fallback */
                /* Keep FALLBACK as block terminator so execution reaches it cleanly */
                n_ins++; cnt++;
                break;
            }
            n_ins++; cnt++;
            cur = di->end;
            if (dyn_is_term(di->op)) {
                if ((di->op == DOP_JMP || di->op == DOP_JCC) && n_bb < DYN_MAX_BBS) {
                    int64_t tgt = (int64_t)di->end + di->imm;
                    if (tgt >= 0 && tgt < 4096 && dyn_tab_lookup(dv, page_va + (uint64_t)tgt, frame, fg) == NULL) {
                        int dup = 0;
                        for (int k = 0; k < n_bb; k++) if (bb_off[k] == (uint16_t)tgt) { dup = 1; break; }
                        if (!dup && n_bb < DYN_MAX_BBS) bb_off[n_bb++] = (uint16_t)tgt;
                    }
                    if (di->op == DOP_JCC && di->end < 4096u && n_bb < DYN_MAX_BBS &&
                        dyn_tab_lookup(dv, page_va + di->end, frame, fg) == NULL) {
                        int dup = 0;
                        for (int k = 0; k < n_bb; k++) if (bb_off[k] == di->end) { dup = 1; break; }
                        if (!dup && n_bb < DYN_MAX_BBS) bb_off[n_bb++] = di->end;
                    }
                } else if ((di->op == DOP_CALL_REL || di->op == DOP_CALL_IND) && di->end < 4096u && n_bb < DYN_MAX_BBS &&
                           dyn_tab_lookup(dv, page_va + di->end, frame, fg) == NULL) {
                    /* Queue post-CALL continuation BB so whole functions compile in 1 trace & RSB gets compile-time ret_code! */
                    int dup = 0;
                    for (int k = 0; k < n_bb; k++) if (bb_off[k] == di->end) { dup = 1; break; }
                    if (!dup && n_bb < DYN_MAX_BBS) bb_off[n_bb++] = di->end;
                }
                break;
            }
        }
        bb_len[bi] = cnt;
    }
    /* Drop any queued BBs that hit DYN_MAX_INSNS before decoding any instruction
     * so FIND_BB() routes them cleanly through dyn_dispatch_stub instead of falling into cold stubs! */
    while (n_bb > 0 && bb_len[n_bb - 1] == 0) n_bb--;
    if (n_bb == 0 || bb_len[0] == 0) return NULL;

    /* Helper to locate intra-trace non-empty BB index by page offset */
    #define FIND_BB(OFF_VAL) ({ int _r = -1; for (int _k = 0; _k < n_bb; _k++) if (bb_len[_k] > 0u && bb_off[_k] == (OFF_VAL)) { _r = _k; break; } _r; })

    /* Phase 2: Per-block backward dead-flags liveness & CMP/TEST + JCC hardware fusion */
    int8_t fused_jcc[DYN_MAX_BBS];
    for (int bi = 0; bi < n_bb; bi++) {
        fused_jcc[bi] = -1;
        uint16_t s = bb_start_i[bi], len = bb_len[bi];
        if (len == 0) continue;
        int live = 1; /* conservative at BB exit */
        /* Check CMP/TEST + JCC fusion at block tail (safe when target is NOT reading old flags? Wait:
         * hardware CMP/TEST sets ALL arith flags identical to architectural RFLAGS; if we fuse, we ONLY
         * skip writing r15d when flags are overwritten at BOTH successors — OR even better: we compute
         * intra-trace BB flag liveness first, or check if both successors immediately kill flags!
         * Even simpler and 100% EXACT: run a 10-line intra-trace backward flag liveness pass across the <=16 BBs!) */
        (void)live; (void)s;
    }

    /* Exact intra-trace backward flag liveness across all n_bb (<= 16) blocks */
    uint8_t bb_gen[DYN_MAX_BBS], bb_kill[DYN_MAX_BBS], bb_live_in[DYN_MAX_BBS], bb_live_out[DYN_MAX_BBS];
    int8_t  bb_succ0[DYN_MAX_BBS], bb_succ1[DYN_MAX_BBS];
    for (int bi = 0; bi < n_bb; bi++) {
        bb_gen[bi] = 0; bb_kill[bi] = 0; bb_live_in[bi] = 1; bb_live_out[bi] = 1;
        bb_succ0[bi] = -1; bb_succ1[bi] = -1;
        uint16_t s = bb_start_i[bi], len = bb_len[bi];
        for (uint16_t i = 0; i < len; i++) {
            const DynInsn *d = &insns[s + i];
            if (dyn_reads_fl(d) || dyn_may_exit_nonload(d)) { bb_gen[bi] = 1; break; }
            if (dyn_defines_all_fl(d)) { bb_kill[bi] = 1; break; }
        }
        if (len > 0) {
            const DynInsn *last = &insns[s + len - 1u];
            if (last->op == DOP_JMP) {
                int64_t t = (int64_t)last->end + last->imm;
                if (t >= 0 && t < 4096) bb_succ0[bi] = (int8_t)FIND_BB((uint16_t)t);
            } else if (last->op == DOP_JCC) {
                int64_t t = (int64_t)last->end + last->imm;
                if (t >= 0 && t < 4096) bb_succ0[bi] = (int8_t)FIND_BB((uint16_t)t);
                if (last->end < 4096u) bb_succ1[bi] = (int8_t)FIND_BB(last->end);
            } else if (!dyn_is_term(last->op) && last->end < 4096u) {
                bb_succ0[bi] = (int8_t)FIND_BB(last->end);
            }
        }
    }
    for (int iter = 0; iter < n_bb + 1; iter++) {
        int chg = 0;
        for (int bi = n_bb - 1; bi >= 0; bi--) {
            uint16_t s = bb_start_i[bi], len = bb_len[bi];
            uint8_t lo = 0;
            if (len == 0) lo = 1;
            else {
                const DynInsn *last = &insns[s + len - 1u];
                if (last->op == DOP_JMP) {
                    if (bb_succ0[bi] >= 0) lo = bb_live_in[bb_succ0[bi]];
                    else {
                        int64_t t = (int64_t)last->end + last->imm;
                        lo = (t >= 0 && t < 4096 && dyn_target_kills_fl(page, (uint32_t)t)) ? 0u : 1u;
                    }
                } else if (last->op == DOP_JCC) {
                    uint8_t l0, l1;
                    if (bb_succ0[bi] >= 0) l0 = bb_live_in[bb_succ0[bi]];
                    else {
                        int64_t t = (int64_t)last->end + last->imm;
                        l0 = (t >= 0 && t < 4096 && dyn_target_kills_fl(page, (uint32_t)t)) ? 0u : 1u;
                    }
                    if (bb_succ1[bi] >= 0) l1 = bb_live_in[bb_succ1[bi]];
                    else l1 = (last->end < 4096u && dyn_target_kills_fl(page, last->end)) ? 0u : 1u;
                    lo = (uint8_t)(l0 | l1);
                } else if (!dyn_is_term(last->op)) {
                    if (bb_succ0[bi] >= 0) lo = bb_live_in[bb_succ0[bi]];
                    else lo = (last->end < 4096u && dyn_target_kills_fl(page, last->end)) ? 0u : 1u;
                } else lo = 1u;
            }
            uint8_t li = (uint8_t)(bb_gen[bi] | (lo & (uint8_t)(!bb_kill[bi])));
            if (lo != bb_live_out[bi] || li != bb_live_in[bi]) { bb_live_out[bi] = lo; bb_live_in[bi] = li; chg = 1; }
        }
        if (!chg) break;
    }

    for (int bi = 0; bi < n_bb; bi++) {
        uint16_t s = bb_start_i[bi], len = bb_len[bi];
        if (len == 0) continue;
        int live = bb_live_out[bi];
        int skip_i = -1;
        /* Fuse CMP/TEST/ALU/INCDEC + JCC directly to host hardware flags when flags are dead after JCC! */
        if (!live && len >= 2u && insns[s + len - 1u].op == DOP_JCC) {
            uint16_t jcc_cc = insns[s + len - 1u].sub;
            DynInsn *prev = &insns[s + len - 2u];
            if ((prev->op == DOP_ALU_RR || prev->op == DOP_ALU_RI || prev->op == DOP_ALU_RM ||
                 prev->op == DOP_ALU_MR || prev->op == DOP_ALU_MI) && prev->sub == 7u) {
                fused_jcc[bi] = (int8_t)(len - 2u);
                prev->flags |= DF_SKIP;
                skip_i = (int)(len - 2u);
            } else if (prev->op >= DOP_TEST_RR && prev->op <= DOP_TEST_MI) {
                fused_jcc[bi] = (int8_t)(len - 2u);
                prev->flags |= DF_SKIP;
                skip_i = (int)(len - 2u);
            } else if ((prev->op == DOP_ALU_RR || prev->op == DOP_ALU_RI || prev->op == DOP_ALU_RM) &&
                       (prev->sub == 0u || prev->sub == 1u || prev->sub == 4u || prev->sub == 5u || prev->sub == 6u) &&
                       !(prev->flags & DF_DHI8)) {
                fused_jcc[bi] = (int8_t)(len - 2u);
                prev->flags |= DF_SKIP;
                skip_i = (int)(len - 2u);
            } else if (prev->op == DOP_INCDEC_R && !(prev->flags & DF_DHI8) &&
                       (jcc_cc >> 1) != 1u && (jcc_cc >> 1) != 3u) {
                fused_jcc[bi] = (int8_t)(len - 2u);
                prev->flags |= DF_SKIP;
                skip_i = (int)(len - 2u);
            }
        }
        for (int i = (int)len - 1; i >= 0; i--) {
            if (i == skip_i) { live = 0; continue; }
            DynInsn *d = &insns[s + i];
            int reads = dyn_reads_fl(d);
            int exits = dyn_may_exit_nonload(d);
            int defs  = dyn_defines_all_fl(d);
            if (!live) {
                if (!exits) {
                    if ((d->op == DOP_ALU_RR || d->op == DOP_ALU_RI) && (d->sub == 0 || d->sub == 1 || d->sub == 4 || d->sub == 5 || d->sub == 6))
                        d->flags |= DF_DEADFL;
                    else if (d->op == DOP_INCDEC_R || d->op == DOP_NEG_R)
                        d->flags |= DF_DEADFL;
                    else if (d->op == DOP_SHIFT_RI && d->w >= 4 && (d->sub == 0 || d->sub == 1 || d->sub == 4 || d->sub == 5 || d->sub == 7))
                        d->flags |= DF_DEADFL;
                    else if (d->op == DOP_SHIFT_CL && d->w >= 4 && (d->sub == 4 || d->sub == 5 || d->sub == 7))
                        d->flags |= DF_DEADFL;
                } else if (d->op == DOP_ALU_RM && (d->sub == 0 || d->sub == 1 || d->sub == 4 || d->sub == 5 || d->sub == 6)) {
                    /* Memory load faults BEFORE ALU executes, leaving previous r15d intact on fault! */
                    d->flags |= DF_DEADFL;
                }
            }
            if (reads || exits) live = 1;
            else if (defs) live = 0;
        }
    }

    /* Phase 3: Reserve page-granular strict-W^X RW space (compact estimate, retries once on OOM) */
    uint32_t est_bytes = (uint32_t)n_ins * 72u + 512u;
    int emit_try = 0;
    uint32_t saved_link_pos = dv->link_pos;
retry_emit:
    dv->link_pos = saved_link_pos;
    if (est_bytes > DYN_SLAB_BYTES - 256u) est_bytes = DYN_SLAB_BYTES - 256u;
    uint32_t code_start = 0u;
    if (!dyn_ensure_slab_rw(ctx, dv, est_bytes, allow_flush, &code_start)) return NULL;

    uint32_t rw_end = dv->slab_start + DYN_SLAB_BYTES;
    if (code_start >= rw_end) { (void)dyn_seal_slab_rx(dv); return NULL; }
    EmitBuf eb = { dv->base + code_start, 0, rw_end - code_start, 0 };

    uint32_t bb_code_off[DYN_MAX_BBS];
    DynColdFixup *colds = sc->colds;
    int ncold = 0;
    DynBranchFixup *brfix = sc->brfix;
    int nbrfix = 0;
    DynRsbFixup *rsbfix = sc->rsbfix;
    int nrsbfix = 0;
    (void)has_cross;

    for (int bi = 0; bi < n_bb; bi++) {
        bb_code_off[bi] = eb.pos;
        uint16_t s = bb_start_i[bi], len = bb_len[bi];
        if (len == 0) continue;
        em_endbr64(&eb);
        for (uint16_t idx = 0; idx < len; idx++) {
            const DynInsn *di = &insns[s + idx];
            if (di->flags & DF_SKIP) continue;
            uint64_t ins_va = page_va + di->off;
            uint64_t next_va = page_va + di->end;
            int w = di->w;
            int dhi = (di->flags & DF_DHI8) != 0;
            int shi = (di->flags & DF_SHI8) != 0;
            int dead = (di->flags & DF_DEADFL) != 0;

            /* Airtight exec_tlb + frame_gen guard for cross-page instructions */
            if (di->pad & 0x80u) {
                if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                uint64_t next_pg_va = page_va + 4096ULL;
                uint32_t tidx = (uint32_t)((next_pg_va >> 12) & AOT_TLB_MASK);
                em_mov_ri64(&eb, HR_RAX, next_pg_va >> 12);
                /* or rax, [rbx + AOT_OFF_GEN_SHIFT] */
                em_rex(&eb, 1, HR_RAX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RAX, HR_RBX, AOT_OFF_GEN_SHIFT);
                em_rex(&eb, 1, HR_RAX, 0, HR_RBX); eb_u8(&eb, 0x39);
                em_mem_disp(&eb, HR_RAX, HR_RBX, (int32_t)(offsetof(AotCtx, exec_tag) + (size_t)tidx * 8u) - AOT_CTX_RBX_BIAS);
                uint32_t j1 = em_jcc_rel32(&eb, 5);
                eb_u8(&eb, 0x81); em_mem_disp(&eb, 7, HR_RBX, (int32_t)(offsetof(AotCtx, exec_frame) + (size_t)tidx * 4u) - AOT_CTX_RBX_BIAS);
                eb_u32(&eb, cross_next_frame);
                uint32_t j2 = em_jcc_rel32(&eb, 5);
                em_mov_ri64(&eb, HR_RAX, (uint64_t)(uintptr_t)&g_frame_gen[cross_next_frame >> 12]);
                eb_u8(&eb, 0x81); em_mem_disp(&eb, 7, HR_RAX, 0);
                eb_u32(&eb, cross_next_fg);
                uint32_t j3 = em_jcc_rel32(&eb, 5);
                uint32_t xres = eb.pos;
                DynColdFixup *c1 = &colds[ncold++]; __builtin_memset(c1, 0, sizeof(*c1));
                c1->kind = 9; c1->steps_pre = idx; c1->jcc_off = j1; c1->resume_off = xres;
                c1->ins_va = ins_va; c1->next_va = next_pg_va;
                c1->smc_va = ((uint64_t)cross_next_fg << 32) | (uint64_t)cross_next_frame;
                DynColdFixup *c2 = &colds[ncold++]; __builtin_memset(c2, 0, sizeof(*c2));
                c2->kind = 10; c2->jcc_off = j2;
                DynColdFixup *c3 = &colds[ncold++]; __builtin_memset(c3, 0, sizeof(*c3));
                c3->kind = 10; c3->jcc_off = j3;
            }

            switch (di->op) {
                case DOP_NOP:
                    break;
                case DOP_FENCE:
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xAE);
                    eb_u8(&eb, di->sub == 0u ? 0xE8u : (di->sub == 1u ? 0xF0u : 0xF8u));
                    break;
                case DOP_FLAGOP:
                    if (di->sub == 0u) em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)RFL_CF);
                    else if (di->sub == 1u) em_alu_ri(&eb, 0, 1, HR_R15, (int32_t)RFL_CF);
                    else if (di->sub == 2u) em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)RFL_DF);
                    else em_alu_ri(&eb, 0, 1, HR_R15, (int32_t)RFL_DF);
                    break;
                case DOP_MOV: {
                    int dh = (!dhi) ? dyn_pin_hr(di->dst) : -1;
                    int sh = (!shi) ? dyn_pin_hr(di->src) : -1;
                    if (dh >= 0 && (w == 8 || w == 4)) {
                        if (sh >= 0) { if (w == 8) em_mov64_rr(&eb, dh, sh); else em_mov32_rr(&eb, dh, sh); }
                        else em_get_gr(&eb, dh, di->src, w, shi);
                    } else if (sh >= 0 && !dhi && (w == 8 || w == 2 || w == 1)) {
                        em_put_gr(&eb, di->dst, sh, w, 0);
                    } else {
                        em_get_gr(&eb, HR_RAX, di->src, w, shi);
                        em_put_gr(&eb, di->dst, HR_RAX, w, dhi);
                    }
                    break;
                }
                case DOP_IMM: {
                    int dh = (!dhi) ? dyn_pin_hr(di->dst) : -1;
                    if (dh >= 0 && w == 8) em_mov_ri64(&eb, dh, (uint64_t)di->imm);
                    else if (dh >= 0 && w == 4) em_mov_ri32(&eb, dh, (uint32_t)di->imm);
                    else { em_mov_ri64(&eb, HR_RAX, (uint64_t)di->imm); em_put_gr(&eb, di->dst, HR_RAX, w, dhi); }
                    break;
                }
                case DOP_LEA: {
                    int dh = dyn_pin_hr(di->dst);
                    int idx_alias = (dh >= 0 && di->index >= 0 && dyn_pin_hr(di->index) == dh);
                    if (dh >= 0 && !idx_alias && w == 8) { dyn_emit_ea(&eb, di, page_va, dh); }
                    else if (dh >= 0 && !idx_alias && w == 4) { dyn_emit_ea(&eb, di, page_va, dh); em_mov32_rr(&eb, dh, dh); }
                    else { dyn_emit_ea(&eb, di, page_va, HR_RAX); em_put_gr(&eb, di->dst, HR_RAX, w, 0); }
                    break;
                }
                case DOP_LOAD: {
                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_pin_hr(di->dst) : -1;
                    int dst_hr = (dh >= 0) ? dh : HR_RAX;
                    if (w == 8 && dyn_is_stack_ea(di)) {
                        if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, dst_hr)) goto fail_emit;
                    } else {
                        if (!dyn_emit_read_to(&eb, colds, &ncold, w, ins_va, idx, dst_hr)) goto fail_emit;
                    }
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RAX, w, dhi);
                    break;
                }
                case DOP_STORE: {
                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                    int sh = (!shi) ? dyn_pin_hr(di->src) : -1;
                    int src_hr = (sh >= 0) ? sh : HR_R9;
                    if (sh < 0) em_get_gr(&eb, HR_R9, di->src, w, shi);
                    if (w == 8 && dyn_is_stack_ea(di)) {
                        if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 0, next_va, src_hr)) goto fail_emit;
                    } else {
                        if (!dyn_emit_write_from(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va, src_hr)) goto fail_emit;
                    }
                    break;
                }
                case DOP_STORE_IMM:
                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                    em_mov_ri64(&eb, HR_R9, (uint64_t)di->imm);
                    if (w == 8 && dyn_is_stack_ea(di)) {
                        if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 0, next_va, HR_R9)) goto fail_emit;
                    } else {
                        if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    }
                    break;
                case DOP_MOVZX: {
                    int dh = (w == 8 || w == 4) ? dyn_pin_hr(di->dst) : -1;
                    int dst_hr = (dh >= 0) ? dh : HR_RAX;
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read_to(&eb, colds, &ncold, di->sub, ins_va, idx, dst_hr)) goto fail_emit;
                    } else {
                        em_get_gr(&eb, dst_hr, di->src, di->sub, shi);
                    }
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    break;
                }
                case DOP_MOVSX:
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, di->sub, ins_va, idx)) goto fail_emit;
                    } else {
                        em_get_gr(&eb, HR_RAX, di->src, di->sub, shi);
                    }
                    if (di->sub == 1) { eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBE); eb_u8(&eb, 0xC0); }
                    else if (di->sub == 2) { eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBF); eb_u8(&eb, 0xC0); }
                    else { eb_u8(&eb, 0x48); eb_u8(&eb, 0x63); eb_u8(&eb, 0xC0); }
                    em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    break;
                case DOP_PUSH: {
                    int sh = dyn_pin_hr(di->src);
                    int src_hr = (sh >= 0) ? sh : HR_R9;
                    if (sh < 0) em_ld64(&eb, HR_R9, HR_RBP, di->src * 8);
                    em_lea64(&eb, HR_R8, HR_R13, -8);
                    if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 1, next_va, src_hr)) goto fail_emit;
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);
                    break;
                }
                case DOP_PUSH_IMM:
                    em_mov_ri64(&eb, HR_R9, (uint64_t)di->imm);
                    em_lea64(&eb, HR_R8, HR_R13, -8);
                    if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 1, next_va, HR_R9)) goto fail_emit;
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);
                    break;
                case DOP_PUSH_MEM:
                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                    if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                    em_mov64_rr(&eb, HR_R9, HR_RAX);
                    em_lea64(&eb, HR_R8, HR_R13, -8);
                    if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 1, next_va, HR_R9)) goto fail_emit;
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);
                    break;
                case DOP_POP: {
                    em_mov64_rr(&eb, HR_R8, HR_R13);
                    if (di->dst == 4) {
                        if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_R13)) goto fail_emit;
                    } else {
                        int dh = dyn_pin_hr(di->dst);
                        int dst_hr = (dh >= 0) ? dh : HR_RAX;
                        if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, dst_hr)) goto fail_emit;
                        em_alu_ri(&eb, 1, 0, HR_R13, 8);
                        if (dh < 0) em_st64(&eb, HR_RBP, di->dst * 8, HR_RAX);
                    }
                    break;
                }
                case DOP_POP_MEM:
                    em_mov64_rr(&eb, HR_R8, HR_R13);
                    if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_RAX)) goto fail_emit;
                    em_st64(&eb, HR_RSP, 0x20, HR_RAX);      /* popped val */
                    em_alu_ri(&eb, 1, 0, HR_R13, 8);         /* speculatively advance RSP for EA calc */
                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);         /* restore old RSP before faultable write */
                    em_ld64(&eb, HR_R9, HR_RSP, 0x20);
                    if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 4 /* add r13, 8 on SMC */, next_va)) goto fail_emit;
                    em_alu_ri(&eb, 1, 0, HR_R13, 8);
                    break;
                case DOP_LEAVE:
                    em_mov64_rr(&eb, HR_R8, HR_R12);
                    if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_RAX)) goto fail_emit;
                    em_lea64(&eb, HR_R13, HR_R12, 8);
                    em_mov64_rr(&eb, HR_R12, HR_RAX);
                    break;
                case DOP_ALU_RR:
                case DOP_ALU_RI:
                case DOP_ALU_RM: {
                    int sub = di->sub;
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_pin_hr(di->dst) : -1;
                    /* Zeroing idiom: xor r, r (w=4/8) avoids loading dst/src and lahf! */
                    if (di->op == DOP_ALU_RR && sub == 6 && di->dst == di->src && !dhi && !shi && (w == 4 || w == 8)) {
                        if (dh >= 0) em_mov_ri32(&eb, dh, 0u);
                        else { em_mov_ri32(&eb, HR_RAX, 0u); em_st64(&eb, HR_RBP, di->dst * 8, HR_RAX); }
                        if (!dead) {
                            em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x8D5);
                            em_alu_ri(&eb, 0, 1, HR_R15, 0x44); /* ZF | PF */
                        }
                        break;
                    }
                    if (dh >= 0 && di->op == DOP_ALU_RI && di->imm >= -0x80000000LL && di->imm <= 0x7FFFFFFFLL) {
                        if (sub == 2 || sub == 3) { eb_u8(&eb, 0x41); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBA); eb_u8(&eb, 0xE7); eb_u8(&eb, 0); }
                        em_alu_ri(&eb, w == 8, sub, dh, (int32_t)di->imm);
                        if (!dead) {
                            if (sub == 1 || sub == 4 || sub == 6) em_save_flags_logic(&eb);
                            else em_save_flags_arith(&eb);
                        }
                        break;
                    }
                    if (dh >= 0 && di->op == DOP_ALU_RR && !shi) {
                        int sh = dyn_pin_hr(di->src);
                        if (sh >= 0) {
                            if (sub == 2 || sub == 3) { eb_u8(&eb, 0x41); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBA); eb_u8(&eb, 0xE7); eb_u8(&eb, 0); }
                            em_alu_rr(&eb, w, sub, dh, sh);
                            if (!dead) {
                                if (sub == 1 || sub == 4 || sub == 6) em_save_flags_logic(&eb);
                                else em_save_flags_arith(&eb);
                            }
                            break;
                        }
                    }
                    if (di->op == DOP_ALU_RM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (w == 8 && dyn_is_stack_ea(di)) {
                            if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_R10)) goto fail_emit;
                        } else {
                            if (!dyn_emit_read_to(&eb, colds, &ncold, w, ins_va, idx, HR_R10)) goto fail_emit;
                        }
                    } else if (di->op == DOP_ALU_RR) {
                        em_get_gr(&eb, HR_R10, di->src, w, shi);
                    } else {
                        em_mov_ri64(&eb, HR_R10, (uint64_t)di->imm);
                    }
                    int lhs = (dh >= 0) ? dh : HR_RDX;
                    if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, dhi);
                    if (sub == 2 || sub == 3) {
                        eb_u8(&eb, 0x41); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBA); eb_u8(&eb, 0xE7); eb_u8(&eb, 0);
                    }
                    em_alu_rr(&eb, w, sub, lhs, HR_R10);
                    if (!dead) {
                        if (sub == 1 || sub == 4 || sub == 6) em_save_flags_logic(&eb);
                        else em_save_flags_arith(&eb);
                    }
                    if (sub != 7 && dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, dhi);
                    break;
                }
                case DOP_ALU_MR:
                case DOP_ALU_MI: {
                    int sub = di->sub;
                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                    if (sub == 7) {
                        if (w == 8 && dyn_is_stack_ea(di)) {
                            if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_RAX)) goto fail_emit;
                        } else {
                            if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        }
                        if (di->op == DOP_ALU_MR) em_get_gr(&eb, HR_R10, di->src, w, shi);
                        else em_mov_ri64(&eb, HR_R10, (uint64_t)di->imm);
                        em_alu_rr(&eb, w, 7, HR_RAX, HR_R10);
                        em_save_flags_arith(&eb);
                    } else {
                        /* RMW memory op: save ea in [rsp+0x28], probe write if write_tlb misses! */
                        em_st64(&eb, HR_RSP, 0x28, HR_R8);
                        if (w == 1) em_mov64_rr(&eb, HR_RCX, HR_R8);
                        else em_lea64(&eb, HR_RCX, HR_R8, w - 1);
                        em_mov32_rr(&eb, HR_RDX, HR_R8);
                        em_shift_ri(&eb, 1, 5, HR_RCX, 12);
                        em_shift_ri(&eb, 0, 5, HR_RDX, 8);
                        em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
                        em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
                        em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
                        uint32_t j_p = em_jcc_rel32(&eb, 5);
                        if (ncold >= DYN_MAX_COLD) goto fail_emit;
                        DynColdFixup *pf = &colds[ncold++];
                        __builtin_memset(pf, 0, sizeof(*pf));
                        pf->kind = 6; pf->w = (uint8_t)w; pf->steps_pre = idx;
                        pf->jcc_off = j_p; pf->resume_off = eb.pos; pf->ins_va = ins_va;
                        em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        em_mov64_rr(&eb, HR_R9, HR_RAX);
                        if (di->op == DOP_ALU_MR) em_get_gr(&eb, HR_R10, di->src, w, shi);
                        else em_mov_ri64(&eb, HR_R10, (uint64_t)di->imm);
                        if (sub == 2 || sub == 3) {
                            eb_u8(&eb, 0x41); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBA); eb_u8(&eb, 0xE7); eb_u8(&eb, 0);
                        }
                        em_alu_rr(&eb, w, sub, HR_R9, HR_R10);
                        if (sub == 1 || sub == 4 || sub == 6) em_save_flags_logic(&eb);
                        else em_save_flags_arith(&eb);
                        em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                        if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    }
                    break;
                }
                case DOP_TEST_RR:
                case DOP_TEST_RI: {
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_pin_hr(di->dst) : -1;
                    int lhs = (dh >= 0) ? dh : HR_RDX;
                    if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, dhi);
                    if (di->op == DOP_TEST_RR) {
                        int sh = (!shi && (w == 8 || w == 4)) ? dyn_pin_hr(di->src) : -1;
                        if (sh >= 0) em_test_rr(&eb, w, lhs, sh);
                        else { em_get_gr(&eb, HR_R10, di->src, w, shi); em_test_rr(&eb, w, lhs, HR_R10); }
                    } else {
                        em_mov_ri64(&eb, HR_R10, (uint64_t)di->imm);
                        em_test_rr(&eb, w, lhs, HR_R10);
                    }
                    em_save_flags_logic(&eb);
                    break;
                }
                case DOP_TEST_MR:
                case DOP_TEST_MI:
                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                    if (w == 8 && dyn_is_stack_ea(di)) {
                        if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_RAX)) goto fail_emit;
                    } else {
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                    }
                    if (di->op == DOP_TEST_MR) em_get_gr(&eb, HR_R10, di->src, w, shi);
                    else em_mov_ri64(&eb, HR_R10, (uint64_t)di->imm);
                    em_test_rr(&eb, w, HR_RAX, HR_R10);
                    em_save_flags_logic(&eb);
                    break;
                case DOP_INCDEC_R: {
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_pin_hr(di->dst) : -1;
                    int reg = (dh >= 0) ? dh : HR_RDX;
                    if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, dhi);
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, 0, 0, reg);
                    eb_u8(&eb, w == 1 ? 0xFE : 0xFF);
                    eb_u8(&eb, (uint8_t)(0xC0 | ((di->sub & 1u) << 3) | (reg & 7)));
                    if (!dead) em_save_flags_incdec(&eb);
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, dhi);
                    break;
                }
                case DOP_INCDEC_M: {
                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                    em_st64(&eb, HR_RSP, 0x28, HR_R8);
                    if (w == 1) em_mov64_rr(&eb, HR_RCX, HR_R8);
                    else em_lea64(&eb, HR_RCX, HR_R8, w - 1);
                    em_mov32_rr(&eb, HR_RDX, HR_R8);
                    em_shift_ri(&eb, 1, 5, HR_RCX, 12);
                    em_shift_ri(&eb, 0, 5, HR_RDX, 8);
                    em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
                    em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
                    em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
                    uint32_t j_p = em_jcc_rel32(&eb, 5);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *pf = &colds[ncold++];
                    __builtin_memset(pf, 0, sizeof(*pf));
                    pf->kind = 6; pf->w = (uint8_t)w; pf->steps_pre = idx;
                    pf->jcc_off = j_p; pf->resume_off = eb.pos; pf->ins_va = ins_va;
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                    em_mov64_rr(&eb, HR_R9, HR_RAX);
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, 0, 0, HR_R9);
                    eb_u8(&eb, w == 1 ? 0xFE : 0xFF);
                    eb_u8(&eb, (uint8_t)(0xC0 | ((di->sub & 1u) << 3) | (HR_R9 & 7)));
                    em_save_flags_incdec(&eb);
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    break;
                }
                case DOP_NOT_R: {
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_pin_hr(di->dst) : -1;
                    int reg = (dh >= 0) ? dh : HR_RDX;
                    if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, dhi);
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, 0, 0, reg);
                    eb_u8(&eb, w == 1 ? 0xF6 : 0xF7);
                    eb_u8(&eb, (uint8_t)(0xD0 | (reg & 7)));
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, dhi);
                    break;
                }
                case DOP_NEG_R: {
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_pin_hr(di->dst) : -1;
                    int reg = (dh >= 0) ? dh : HR_RDX;
                    if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, dhi);
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, 0, 0, reg);
                    eb_u8(&eb, w == 1 ? 0xF6 : 0xF7);
                    eb_u8(&eb, (uint8_t)(0xD8 | (reg & 7)));
                    if (!dead) em_save_flags_arith(&eb);
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, dhi);
                    break;
                }
                case DOP_SHIFT_RI:
                    if (w >= 4 && (di->sub == 0 || di->sub == 1 || di->sub == 4 || di->sub == 5 || di->sub == 7)) {
                        uint8_t cnt = (uint8_t)(di->imm & (w == 8 ? 63 : 31));
                        int dh = dyn_pin_hr(di->dst);
                        int reg = (dh >= 0) ? dh : HR_RDX;
                        if (cnt == 0u) {
                            if (w == 4 && dh >= 0) em_mov32_rr(&eb, dh, dh);
                            else if (w == 4) { em_ld32(&eb, HR_RAX, HR_RBP, di->dst * 8); em_st64(&eb, HR_RBP, di->dst * 8, HR_RAX); }
                            break;
                        }
                        if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                        em_shift_ri(&eb, w == 8, di->sub, reg, cnt);
                        if (!dead) {
                            if (di->sub <= 1) { /* ROL/ROR: CF always, OF iff cnt==1 */
                                eb_u8(&eb, 0x0F); eb_u8(&eb, 0x92); eb_u8(&eb, 0xC0); /* setc al */
                                if (cnt == 1u) {
                                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0x90); eb_u8(&eb, 0xC1); /* seto cl */
                                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0); /* movzx eax, al */
                                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC9); /* movzx ecx, cl */
                                    em_shift_ri(&eb, 0, 4, HR_RCX, 11);
                                    em_alu_rr(&eb, 4, 1, HR_RAX, HR_RCX);
                                    em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x801);
                                    em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                                } else {
                                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                                    em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x001);
                                    em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                                }
                            } else {
                                if (cnt == 1u) em_save_flags_shift1(&eb);
                                else em_save_flags_shiftN(&eb);
                            }
                        }
                        if (dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                        break;
                    }
                    /* fall through to exact shift helper */
                case DOP_SHIFT_CL: {
                    if (di->op == DOP_SHIFT_CL && (w == 4 || w == 8) && (di->sub == 4 || di->sub == 5 || di->sub == 7)) {
                        int dh = dyn_pin_hr(di->dst);
                        int reg = (dh >= 0) ? dh : HR_RDX;
                        if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                        em_ld8z(&eb, HR_RCX, HR_RBP, 1 * 8);
                        if (dead) {
                            em_rex(&eb, w == 8, 0, 0, reg); eb_u8(&eb, 0xD3);
                            eb_u8(&eb, (uint8_t)(0xC0 | ((di->sub & 7u) << 3) | (reg & 7)));
                        } else {
                            em_alu_ri(&eb, 0, 4, HR_RCX, w == 8 ? 63 : 31);
                            uint32_t jz_skip = em_jcc_rel8(&eb, 4); /* jz cnt==0 */
                            em_rex(&eb, w == 8, 0, 0, reg); eb_u8(&eb, 0xD3);
                            eb_u8(&eb, (uint8_t)(0xC0 | ((di->sub & 7u) << 3) | (reg & 7)));
                            em_mov32_rr(&eb, HR_R8, HR_RCX); /* preserve cnt across ah extraction */
                            eb_u8(&eb, 0x9F);                                     /* lahf */
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0x90); eb_u8(&eb, 0xC0); /* seto al */
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xCC); /* movzx ecx, ah */
                            em_alu_ri(&eb, 0, 4, HR_RCX, 0xC5);
                            em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x0C5);
                            em_alu_rr(&eb, 4, 1, HR_R15, HR_RCX);
                            em_alu_ri(&eb, 0, 7, HR_R8, 1);
                            uint32_t jne_of = em_jcc_rel8(&eb, 5);
                            em_alu_ri(&eb, 0, 4, HR_RAX, 1);
                            em_shift_ri(&eb, 0, 4, HR_RAX, 11);
                            em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x800);
                            em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                            eb_patch_rel8_here(&eb, jne_of);
                            eb_patch_rel8_here(&eb, jz_skip);
                            if (w == 4 && dh >= 0) em_mov32_rr(&eb, dh, dh);
                        }
                        if (dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                        break;
                    }
                    em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, rflags), HR_R15);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                    em_mov_ri64(&eb, HR_R8, (uint64_t)((uint32_t)di->sub | ((uint32_t)w << 8)));
                    if (di->op == DOP_SHIFT_CL) em_ld8z(&eb, HR_R9, HR_RBP, 1 * 8);
                    else em_mov_ri32(&eb, HR_R9, (uint32_t)(di->imm & 255));
                    em_call_helper(&eb, DYN_H_SHIFT);
                    em_ld32(&eb, HR_R15, HR_RBP, (int32_t)offsetof(AotState, rflags));
                    em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    break;
                }
                case DOP_SHIFT_MEM: {
                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                    em_st64(&eb, HR_RSP, 0x28, HR_R8);
                    if (w == 1) em_mov64_rr(&eb, HR_RCX, HR_R8);
                    else em_lea64(&eb, HR_RCX, HR_R8, w - 1);
                    em_mov32_rr(&eb, HR_RDX, HR_R8);
                    em_shift_ri(&eb, 1, 5, HR_RCX, 12);
                    em_shift_ri(&eb, 0, 5, HR_RDX, 8);
                    em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
                    em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
                    em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
                    uint32_t j_p = em_jcc_rel32(&eb, 5);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *pf = &colds[ncold++];
                    __builtin_memset(pf, 0, sizeof(*pf));
                    pf->kind = 6; pf->w = (uint8_t)w; pf->steps_pre = idx;
                    pf->jcc_off = j_p; pf->resume_off = eb.pos; pf->ins_va = ins_va;
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                    em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, rflags), HR_R15);
                    em_mov64_rr(&eb, HR_RDX, HR_RAX);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_mov_ri64(&eb, HR_R8, (uint64_t)(((uint32_t)di->sub & 7u) | ((uint32_t)w << 8)));
                    if (di->sub & 0x80u) em_ld8z(&eb, HR_R9, HR_RBP, 1 * 8);
                    else em_mov_ri32(&eb, HR_R9, (uint32_t)(di->imm & 255));
                    em_call_helper(&eb, DYN_H_SHIFT);
                    em_ld32(&eb, HR_R15, HR_RBP, (int32_t)offsetof(AotState, rflags));
                    em_mov64_rr(&eb, HR_R9, HR_RAX);
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    break;
                }
                case DOP_IMUL_R:
                case DOP_IMUL_I: {
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        em_mov64_rr(&eb, HR_R9, HR_RAX);
                    } else {
                        em_get_gr(&eb, HR_R9, di->src, w, 0);
                    }
                    if (di->op == DOP_IMUL_I) {
                        em_mov_ri64(&eb, HR_RDX, (uint64_t)di->imm);
                    } else {
                        em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                    }
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, HR_RDX, 0, HR_R9);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xAF);
                    eb_u8(&eb, (uint8_t)(0xC0 | ((HR_RDX & 7) << 3) | (HR_R9 & 7)));
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0x90); eb_u8(&eb, 0xC0);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                    eb_u8(&eb, 0x69); eb_u8(&eb, 0xC0); eb_u32(&eb, 0x801u);
                    em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x801);
                    em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                    em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                    break;
                }
                case DOP_MULDIV: {
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        em_mov64_rr(&eb, HR_R9, HR_RAX);
                    } else {
                        em_get_gr(&eb, HR_R9, di->src, w, shi);
                    }
                    if ((di->sub == 4 || di->sub == 5) && (w == 4 || w == 8)) {
                        /* Fast inline MUL/IMUL (never raises #DE; zero C call, zero pin flush!) */
                        if (w == 8) em_mov64_rr(&eb, HR_RAX, HR_R14);
                        else em_mov32_rr(&eb, HR_RAX, HR_R14);
                        em_rex(&eb, w == 8, 0, 0, HR_R9); eb_u8(&eb, 0xF7);
                        eb_u8(&eb, (uint8_t)(0xC0 | ((di->sub & 7u) << 3) | (HR_R9 & 7)));
                        em_mov64_rr(&eb, HR_R14, HR_RAX);
                        em_st64(&eb, HR_RBP, 2 * 8, HR_RDX);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x90); eb_u8(&eb, 0xC0); /* seto al */
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0); /* movzx eax, al */
                        eb_u8(&eb, 0x69); eb_u8(&eb, 0xC0); eb_u32(&eb, 0x801u);
                        em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x801);
                        em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                        break;
                    }
                    em_flush_pinned(&eb);
                    em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, rflags), HR_R15);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    uint64_t pk = (uint64_t)DYN_AUX_MULDIV | ((uint64_t)di->sub << 8) | ((uint64_t)w << 16);
                    em_mov_ri64(&eb, HR_R8, pk);
                    em_call_helper(&eb, DYN_H_AUX);
                    em_reload_pinned(&eb);
                    em_ld32(&eb, HR_R15, HR_RBP, (int32_t)offsetof(AotState, rflags));
                    em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                    uint32_t jde = em_jcc_rel32(&eb, 5);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *df = &colds[ncold++];
                    __builtin_memset(df, 0, sizeof(*df));
                    df->kind = 4; df->w = AOT_EXIT_DE; df->steps_pre = idx; df->jcc_off = jde; df->ins_va = ins_va;
                    break;
                }
                case DOP_CMOV: {
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        em_mov64_rr(&eb, HR_R10, HR_RAX);
                    } else {
                        em_get_gr(&eb, HR_R10, di->src, w, 0);
                    }
                    int hcc = em_test_cond_r15(&eb, di->sub);
                    uint32_t jskip = em_jcc_rel8(&eb, hcc ^ 1);
                    em_put_gr(&eb, di->dst, HR_R10, w, 0);
                    if (w == 4) {
                        uint32_t jdone = em_jmp_rel8(&eb);
                        eb_patch_rel8_here(&eb, jskip);
                        int dh = dyn_pin_hr(di->dst);
                        if (dh >= 0) em_mov32_rr(&eb, dh, dh);
                        else { em_ld32(&eb, HR_RAX, HR_RBP, di->dst * 8); em_st64(&eb, HR_RBP, di->dst * 8, HR_RAX); }
                        eb_patch_rel8_here(&eb, jdone);
                    } else {
                        eb_patch_rel8_here(&eb, jskip);
                    }
                    break;
                }
                case DOP_SETCC: {
                    int hcc = em_test_cond_r15(&eb, di->sub);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, (uint8_t)(0x90 + (hcc & 15))); eb_u8(&eb, 0xC0);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                    if (di->flags & DF_MEM) {
                        em_mov64_rr(&eb, HR_R9, HR_RAX);
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_write(&eb, colds, &ncold, 1, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    } else {
                        em_put_gr(&eb, di->dst, HR_RAX, 1, dhi);
                    }
                    break;
                }
                case DOP_BSWAP: {
                    int dh = dyn_pin_hr(di->dst);
                    int reg = (dh >= 0) ? dh : HR_RAX;
                    if (dh < 0) em_get_gr(&eb, HR_RAX, di->dst, w, 0);
                    em_rex(&eb, w == 8, 0, 0, reg); eb_u8(&eb, 0x0F); eb_u8(&eb, (uint8_t)(0xC8 + (reg & 7)));
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    break;
                }
                case DOP_MOVBE: {
                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                    if (di->sub == 0u) {
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        if (w == 2) { eb_u8(&eb, 0x66); eb_u8(&eb, 0xC1); eb_u8(&eb, 0xC0); eb_u8(&eb, 0x08); }
                        else { em_rex(&eb, w == 8, 0, 0, HR_RAX); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xC8); }
                        em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    } else {
                        em_get_gr(&eb, HR_R9, di->src, w, 0);
                        if (w == 2) { eb_u8(&eb, 0x66); eb_u8(&eb, 0x41); eb_u8(&eb, 0xC1); eb_u8(&eb, 0xC1); eb_u8(&eb, 0x08); }
                        else { em_rex(&eb, w == 8, 0, 0, HR_R9); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xC9); }
                        if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    }
                    break;
                }
                case DOP_SIGNEXT:
                    em_get_gr(&eb, HR_RAX, 0, 8, 0);
                    if (di->sub == 0) {
                        if (w == 2) { eb_u8(&eb, 0x66); eb_u8(&eb, 0x98); }
                        else if (w == 4) { eb_u8(&eb, 0x98); }
                        else { eb_u8(&eb, 0x48); eb_u8(&eb, 0x98); }
                        em_put_gr(&eb, 0, HR_RAX, w, 0);
                    } else {
                        if (w == 2) { eb_u8(&eb, 0x66); eb_u8(&eb, 0x99); }
                        else if (w == 4) { eb_u8(&eb, 0x99); }
                        else { eb_u8(&eb, 0x48); eb_u8(&eb, 0x99); }
                        em_put_gr(&eb, 2, HR_RDX, w, 0);
                    }
                    break;
                case DOP_XCHG_R:
                    em_get_gr(&eb, HR_RAX, di->dst, w, 0);
                    em_get_gr(&eb, HR_RCX, di->src, w, 0);
                    em_put_gr(&eb, di->dst, HR_RCX, w, 0);
                    em_put_gr(&eb, di->src, HR_RAX, w, 0);
                    break;
                case DOP_BT_R: {
                    int k = di->sub & 7;
                    uint8_t bmask = (uint8_t)(w * 8 - 1);
                    em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                    if (di->sub & 0x80u) em_mov_ri32(&eb, HR_RCX, (uint32_t)(di->imm & bmask));
                    else { em_get_gr(&eb, HR_RCX, di->src, 4, 0); em_alu_ri(&eb, 0, 4, HR_RCX, bmask); }
                    uint8_t btop = (k == 4) ? 0xA3u : (k == 5) ? 0xABu : (k == 6) ? 0xB3u : 0xBBu;
                    em_rex(&eb, 1, HR_RCX, 0, HR_RDX); eb_u8(&eb, 0x0F); eb_u8(&eb, btop);
                    eb_u8(&eb, (uint8_t)(0xC0 | ((HR_RCX & 7) << 3) | HR_RDX));
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0x92); eb_u8(&eb, 0xC0);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                    em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)1);
                    em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                    if (k != 4) em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                    break;
                }
                case DOP_CRC32: {
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        em_mov64_rr(&eb, HR_RCX, HR_RAX);
                    } else {
                        em_get_gr(&eb, HR_RCX, di->src, w, 0);
                    }
                    em_get_gr(&eb, HR_RAX, di->dst, w == 8 ? 8 : 4, 0);
                    eb_u8(&eb, 0xF2);
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, HR_RAX, 0, HR_RCX);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0x38); eb_u8(&eb, w == 1 ? 0xF0 : 0xF1);
                    eb_u8(&eb, (uint8_t)(0xC0 | ((HR_RAX & 7) << 3) | HR_RCX));
                    em_put_gr(&eb, di->dst, HR_RAX, w == 8 ? 8 : 4, 0);
                    break;
                }
                case DOP_BSF_BSR:
                case DOP_TZ_LZCNT:
                case DOP_POPCNT: {
                    /* Inline hardware POPCNT / TZCNT / LZCNT / BSF / BSR for 32/64-bit (zero C call!) */
                    if (w >= 4) {
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                            em_mov64_rr(&eb, HR_RCX, HR_RAX);
                        } else {
                            em_get_gr(&eb, HR_RCX, di->src, w, 0);
                        }
                        if (di->op == DOP_POPCNT) {
                            /* F3 [48] 0F B8 D1 -> popcnt rdx/edx, rcx/ecx */
                            eb_u8(&eb, 0xF3); em_rex(&eb, w == 8, HR_RDX, 0, HR_RCX);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB8); eb_u8(&eb, 0xD1);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0x94); eb_u8(&eb, 0xC0); /* setz al */
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                            em_shift_ri(&eb, 0, 4, HR_RAX, 6); /* ZF = bit 6 */
                            em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x8D5);
                            em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                            em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                            break;
                        }
                        if (di->op == DOP_TZ_LZCNT && v3_on) {
                            /* F3 [48] 0F BC/BD D1 -> tzcnt/lzcnt rdx/edx, rcx/ecx (exact CF & ZF!) */
                            eb_u8(&eb, 0xF3); em_rex(&eb, w == 8, HR_RDX, 0, HR_RCX);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, di->sub ? 0xBDu : 0xBCu); eb_u8(&eb, 0xD1);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0x92); eb_u8(&eb, 0xC0); /* setc al */
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0x94); eb_u8(&eb, 0xC4); /* setz ah */
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xCC); /* movzx ecx, ah */
                            em_alu_ri(&eb, 0, 4, HR_RAX, 1);
                            em_shift_ri(&eb, 0, 4, HR_RCX, 6);
                            em_alu_rr(&eb, 4, 1, HR_RAX, HR_RCX);
                            em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x8D5);
                            em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                            em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                            break;
                        }
                        /* BSF / BSR (or TZCNT/LZCNT when v3_active==0): if src==0 -> ZF=1 & dst untouched */
                        em_test_rr(&eb, w, HR_RCX, HR_RCX);
                        uint32_t jz = em_jcc_rel8(&eb, 4);
                        em_rex(&eb, w == 8, HR_RDX, 0, HR_RCX);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, di->sub ? 0xBDu : 0xBCu); eb_u8(&eb, 0xD1);
                        em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)RFL_ZF);
                        em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                        uint32_t jdone = em_jmp_rel8(&eb);
                        eb_patch_rel8_here(&eb, jz);
                        em_alu_ri(&eb, 0, 1, HR_R15, (int32_t)RFL_ZF);
                        eb_patch_rel8_here(&eb, jdone);
                        break;
                    }
                    /* fall through for 16-bit */
                }
                case DOP_SHLD_SHRD: {
                    uint8_t aop = (di->op == DOP_SHLD_SHRD) ? DYN_AUX_SHLD_SHRD
                                : (di->op == DOP_BSF_BSR)   ? DYN_AUX_BSF_BSR
                                : (di->op == DOP_TZ_LZCNT)  ? DYN_AUX_TZ_LZCNT : DYN_AUX_POPCNT;
                    if (di->op != DOP_SHLD_SHRD) {
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                            em_mov64_rr(&eb, HR_R9, HR_RAX);
                        } else {
                            em_get_gr(&eb, HR_R9, di->src, w, 0);
                        }
                    } else {
                        em_mov_ri64(&eb, HR_R9, 0);
                    }
                    em_flush_pinned(&eb);
                    em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, rflags), HR_R15);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    uint64_t pk = (uint64_t)aop | ((uint64_t)di->sub << 8) | ((uint64_t)w << 16) |
                                  ((uint64_t)di->dst << 24) | ((uint64_t)di->src << 32) | (((uint64_t)di->imm & 0xFFu) << 40);
                    em_mov_ri64(&eb, HR_R8, pk);
                    em_call_helper(&eb, DYN_H_AUX);
                    em_reload_pinned(&eb);
                    em_ld32(&eb, HR_R15, HR_RBP, (int32_t)offsetof(AotState, rflags));
                    break;
                }
                case DOP_LOCK_RMW:
                case DOP_CMPXCHG:
                case DOP_XADD:
                case DOP_XCHG_M: {
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R9);
                        if (di->op == DOP_LOCK_RMW && di->dst == 255) {
                            em_mov_ri64(&eb, HR_RAX, (uint64_t)di->imm);
                            em_st64(&eb, HR_RBX, AOT_OFF_SLOW_VAL, HR_RAX);
                        }
                        em_flush_pinned(&eb);
                        em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, rflags), HR_R15);
                        em_mov64_rr(&eb, HR_RCX, HR_RBP);
                        em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                        uint8_t aop = (di->op == DOP_LOCK_RMW) ? DYN_AUX_LOCK_RMW
                                    : (di->op == DOP_CMPXCHG)  ? DYN_AUX_CMPXCHG
                                    : (di->op == DOP_XADD)     ? DYN_AUX_XADD : DYN_AUX_XCHG_MEM;
                        uint64_t pk = (uint64_t)aop | ((uint64_t)di->sub << 8) | ((uint64_t)w << 16) |
                                      ((uint64_t)di->dst << 24) | ((uint64_t)di->src << 32);
                        em_mov_ri64(&eb, HR_R8, pk);
                        em_call_helper(&eb, DYN_H_AUX);
                        em_reload_pinned(&eb);
                        em_ld32(&eb, HR_R15, HR_RBP, (int32_t)offsetof(AotState, rflags));
                        em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                        uint32_t jerr = em_jcc_rel32(&eb, 5);
                        if (ncold >= DYN_MAX_COLD) goto fail_emit;
                        DynColdFixup *wf = &colds[ncold++];
                        __builtin_memset(wf, 0, sizeof(*wf));
                        wf->kind = 7; wf->steps_pre = idx; wf->steps_post = (uint16_t)(idx + 1u);
                        wf->jcc_off = jerr; wf->ins_va = ins_va; wf->next_va = next_va; wf->smc_va = next_va;
                    } else if (di->op == DOP_CMPXCHG) {
                        em_get_gr(&eb, HR_RAX, 0, w, 0);
                        em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                        em_alu_rr(&eb, w, 7, HR_RAX, HR_RDX);
                        em_save_flags_arith(&eb);
                        em_test32_ri(&eb, HR_R15, RFL_ZF);
                        uint32_t jne = em_jcc_rel8(&eb, 4);
                        em_get_gr(&eb, HR_RCX, di->src, w, 0);
                        em_put_gr(&eb, di->dst, HR_RCX, w, 0);
                        uint32_t je = em_jmp_rel8(&eb);
                        eb_patch_rel8_here(&eb, jne);
                        em_put_gr(&eb, 0, HR_RDX, w, 0);
                        eb_patch_rel8_here(&eb, je);
                    } else {
                        em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                        em_get_gr(&eb, HR_R9, di->src, w, 0);
                        em_mov64_rr(&eb, HR_R10, HR_RDX);
                        em_alu_rr(&eb, w, 0, HR_RDX, HR_R9);
                        em_save_flags_arith(&eb);
                        em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                        if (di->dst != di->src) em_put_gr(&eb, di->src, HR_R10, w, 0);
                    }
                    break;
                }
                case DOP_REP_MOVS:
                case DOP_REP_STOS: {
                    /* Compute remaining budget for this REP op in HR_R9 */
                    em_ld64(&eb, HR_R9, HR_RBX, AOT_OFF_REM);
                    if (idx) em_alu_ri(&eb, 1, 5, HR_R9, (int32_t)idx);
                    em_alu_ri(&eb, 1, 7, HR_R9, 1);
                    uint32_t jge = em_jcc_rel8(&eb, 13);
                    em_mov_ri32(&eb, HR_R9, 1);
                    eb_patch_rel8_here(&eb, jge);
                    em_flush_pinned(&eb);
                    em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, rflags), HR_R15);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    uint8_t aop = (di->op == DOP_REP_MOVS) ? DYN_AUX_REP_MOVS : DYN_AUX_REP_STOS;
                    em_mov_ri64(&eb, HR_R8, (uint64_t)aop | ((uint64_t)w << 16));
                    em_call_helper(&eb, DYN_H_AUX);
                    em_reload_pinned(&eb);
                    em_ld64(&eb, HR_RCX, HR_RBX, AOT_OFF_SLOW_VAL); /* done */
                    em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                    uint32_t j_done = em_jcc_rel8(&eb, 4); /* jz ok */
                    /* Non-CONT exit: ctx->rem -= (idx + done); rip = (rc==SMC && r1==0) ? next_va : ins_va */
                    if (idx) em_sub_rem(&eb, (int32_t)idx);
                    /* sub qword ptr [rbx + AOT_OFF_REM], rcx */
                    em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x29); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_REM);
                    em_mov_ri64(&eb, HR_R10, ins_va);
                    em_alu_ri(&eb, 0, 7, HR_RAX, AOT_EXIT_SMC);
                    uint32_t j_nsmc = em_jcc_rel8(&eb, 5);
                    em_ld64(&eb, HR_RDX, HR_RBP, 1 * 8);
                    em_test_rr(&eb, 8, HR_RDX, HR_RDX);
                    uint32_t j_nz = em_jcc_rel8(&eb, 5);
                    em_mov_ri64(&eb, HR_R10, next_va);
                    eb_patch_rel8_here(&eb, j_nsmc);
                    eb_patch_rel8_here(&eb, j_nz);
                    em_jmp_mem(&eb, HR_RBX, AOT_OFF_EXIT_STUB);
                    eb_patch_rel8_here(&eb, j_done);
                    /* if done > 1: ctx->rem -= (done - 1) */
                    em_alu_ri(&eb, 1, 7, HR_RCX, 1);
                    uint32_t j_le1 = em_jcc_rel8(&eb, 6);
                    em_alu_ri(&eb, 1, 5, HR_RCX, 1);
                    em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x29); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_REM);
                    eb_patch_rel8_here(&eb, j_le1);
                    break;
                }
                case DOP_SSE_MOV: {
                    int sk = di->sub;
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                    if (sk == 0 || sk == 2) { /* 16B load */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, sk == 2, di->dst)) goto fail_emit;
                            em_movdqu_st(&eb, HR_RBP, xoff_d, 0);
                        } else {
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                            em_movdqu_st(&eb, HR_RBP, xoff_d, 0);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (sk == 1 || sk == 3) { /* 16B store */
                        if (di->flags & DF_MEM) {
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_write16(&eb, colds, &ncold, ins_va, next_va, idx, sk == 3, di->src)) goto fail_emit;
                        } else {
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                            em_movdqu_st(&eb, HR_RBP, xoff_d, 0);
                            dyn_emit_mark_xmm_dirty(&eb);
                        }
                    } else if (sk == 4 || sk == 10) { /* 4=MOVSD ld, 10=MOVQ ld (zeroes hi64 on reg-reg too) */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                            em_mov_ri64(&eb, HR_RCX, 0);
                            em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX);
                        } else {
                            em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                            if (sk == 10) { em_mov_ri64(&eb, HR_RCX, 0); em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX); }
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (sk == 5 || sk == 11) { /* 5=MOVSD st, 11=MOVQ st (zeroes hi64 on reg-reg too) */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            em_ld64(&eb, HR_R9, HR_RBP, xoff_s);
                            if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                        } else {
                            em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                            if (sk == 11) { em_mov_ri64(&eb, HR_RCX, 0); em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX); }
                            dyn_emit_mark_xmm_dirty(&eb);
                        }
                    } else if (sk == 6) { /* MOVSS ld */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, 4, ins_va, idx)) goto fail_emit;
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                            em_mov_ri64(&eb, HR_RCX, 0);
                            em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX);
                        } else {
                            em_ld32(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_st32(&eb, HR_RBP, xoff_d, HR_RAX);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (sk == 7) { /* MOVSS st */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            em_ld32(&eb, HR_R9, HR_RBP, xoff_s);
                            if (!dyn_emit_write(&eb, colds, &ncold, 4, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                        } else {
                            em_ld32(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_st32(&eb, HR_RBP, xoff_d, HR_RAX);
                            dyn_emit_mark_xmm_dirty(&eb);
                        }
                    } else if (sk == 8) { /* MOVD/Q xmm, r/m */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_RAX, di->src, w, 0);
                        }
                        em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        em_mov_ri64(&eb, HR_RCX, 0);
                        em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX);
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else { /* sk == 9: MOVD/Q r/m, xmm */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (w == 8) em_ld64(&eb, HR_R9, HR_RBP, xoff_s);
                            else em_ld32(&eb, HR_R9, HR_RBP, xoff_s);
                            if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                        } else {
                            if (w == 8) em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                            else em_ld32(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                        }
                    }
                    break;
                }
                case DOP_SSE_LOGIC: {
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->src)) goto fail_emit;
                        /* xmm0 = src; load dst into xmm1, apply op xmm1, xmm0 (Wait: ANDN is dst = ~dst & src!) */
                        em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                    } else {
                        int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                        em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                        em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                    }
                    /* 66 0F (DB/DF/EB/EF) C8 = op xmm1, xmm0 */
                    uint8_t lop = (di->sub == 0) ? 0xDBu : (di->sub == 1) ? 0xDFu : (di->sub == 2) ? 0xEBu : 0xEFu;
                    eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, lop); eb_u8(&eb, 0xC8);
                    em_movdqu_st(&eb, HR_RBP, xoff_d, 1);
                    dyn_emit_mark_xmm_dirty(&eb);
                    break;
                }
                case DOP_SSE_SCALAR: {
                    if (ncold + 2 >= DYN_MAX_COLD) goto fail_emit;
                    dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                    int is_sd = (di->sub & 0x100u) != 0;
                    uint8_t fop = (uint8_t)(di->sub & 0xFFu);
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, is_sd ? 8 : 4, ins_va, idx)) goto fail_emit;
                        /* movq xmm0, rax */
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                    } else {
                        int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                        em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                    }
                    em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                    /* F2/F3 0F fop C8 -> op xmm1, xmm0 */
                    eb_u8(&eb, is_sd ? 0xF2u : 0xF3u); eb_u8(&eb, 0x0F); eb_u8(&eb, fop); eb_u8(&eb, 0xC8);
                    if (is_sd) {
                        /* movq rax, xmm1; mov [rbp+xoff_d], rax (preserves upper 64 bits!) */
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC8);
                        em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                    } else {
                        /* movd eax, xmm1; mov [rbp+xoff_d], eax (preserves upper 96 bits!) */
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC8);
                        em_st32(&eb, HR_RBP, xoff_d, HR_RAX);
                    }
                    dyn_emit_mark_xmm_dirty(&eb);
                    break;
                }
                case DOP_SSE_UCOMI: {
                    if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                    dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                    int is_sd = (di->sub & 2u) != 0;
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, is_sd ? 8 : 4, ins_va, idx)) goto fail_emit;
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0); /* movq xmm0, rax */
                    } else {
                        int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                        em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                    }
                    em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                    if (is_sd) eb_u8(&eb, 0x66);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0x2E); eb_u8(&eb, 0xC8); /* ucomisd/ss xmm1, xmm0 */
                    eb_u8(&eb, 0x9F);                                     /* lahf */
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC4); /* movzx eax, ah */
                    em_alu_ri(&eb, 0, 4, HR_RAX, 0x45);                   /* ZF | PF | CF */
                    em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x8D5);
                    em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                    break;
                }
                case DOP_SSE_CVT: {
                    if (ncold + 2 >= DYN_MAX_COLD) goto fail_emit;
                    dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                    int sk = di->sub;
                    if (sk == 0 || sk == 1) { /* CVTSI2SD / CVTSI2SS */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_RAX, di->src, w, 0);
                        }
                        int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                        /* F2/F3 [48] 0F 2A C0 -> cvtsi2sd/ss xmm0, rax/eax */
                        eb_u8(&eb, sk == 0 ? 0xF2u : 0xF3u);
                        if (w == 8) eb_u8(&eb, 0x48);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x2A); eb_u8(&eb, 0xC0);
                        if (sk == 0) {
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC0);
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        } else {
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC0);
                            em_st32(&eb, HR_RBP, xoff_d, HR_RAX);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (sk == 2 || sk == 3 || sk == 6 || sk == 7) { /* CVTT/CVT SD/SS -> SI */
                        int is_sd = (sk == 2 || sk == 6);
                        uint8_t cop = (sk == 2 || sk == 3) ? 0x2Cu : 0x2Du;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, is_sd ? 8 : 4, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                        } else {
                            int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                        }
                        eb_u8(&eb, is_sd ? 0xF2u : 0xF3u);
                        if (w == 8) eb_u8(&eb, 0x48);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, cop); eb_u8(&eb, 0xC0); /* cvtt/cvt sd/ss2si rax/eax, xmm0 */
                        em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    } else { /* sk==4 CVTSD2SS, sk==5 CVTSS2SD */
                        int sd2ss = (sk == 4);
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, sd2ss ? 8 : 4, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                        } else {
                            int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                        }
                        int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                        eb_u8(&eb, sd2ss ? 0xF2u : 0xF3u); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x5A); eb_u8(&eb, 0xC0);
                        if (sd2ss) {
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC0);
                            em_st32(&eb, HR_RBP, xoff_d, HR_RAX);
                        } else {
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC0);
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    }
                    break;
                }
                case DOP_SSE_MOVMSK: {
                    int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                    em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                    if (di->sub == 0) { eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xD7); eb_u8(&eb, 0xC0); }
                    else if (di->sub == 1) { eb_u8(&eb, 0x0F); eb_u8(&eb, 0x50); eb_u8(&eb, 0xC0); }
                    else { eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x50); eb_u8(&eb, 0xC0); }
                    em_put_gr(&eb, di->dst, HR_RAX, 4, 0);
                    break;
                }
                case DOP_SSE_HALF: {
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                    if (di->sub == 0u) { /* 0F 12: MOVLPS/LPD ld or MOVHLPS reg */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        } else {
                            em_ld64(&eb, HR_RAX, HR_RBP, xoff_s + 8);
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (di->sub == 1u) { /* 0F 13: MOVLPS/LPD st */
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        em_ld64(&eb, HR_R9, HR_RBP, xoff_s);
                        if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    } else if (di->sub == 2u) { /* 0F 16: MOVHPS/HPD ld or MOVLHPS reg */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                            em_st64(&eb, HR_RBP, xoff_d + 8, HR_RAX);
                        } else {
                            em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_st64(&eb, HR_RBP, xoff_d + 8, HR_RAX);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (di->sub == 3u) { /* 0F 17: MOVHPS/HPD st */
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        em_ld64(&eb, HR_R9, HR_RBP, xoff_s + 8);
                        if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    } else if (di->sub == 4u) { /* F2 0F 12: MOVDDUP xmm, xmm/m64 */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                        } else {
                            em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                        }
                        em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        em_st64(&eb, HR_RBP, xoff_d + 8, HR_RAX);
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else { /* sub 5=MOVSLDUP (F3 0F 12), sub 6=MOVSHDUP (F3 0F 16) */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 0, di->dst)) goto fail_emit;
                        } else {
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                        }
                        eb_u8(&eb, 0xF3); eb_u8(&eb, 0x0F); eb_u8(&eb, di->sub == 5u ? 0x12u : 0x16u); eb_u8(&eb, 0xC0);
                        em_movdqu_st(&eb, HR_RBP, xoff_d, 0);
                        dyn_emit_mark_xmm_dirty(&eb);
                    }
                    break;
                }
                case DOP_SHA_AES: {
                    int is_mem = (di->flags & DF_MEM) != 0;
                    if (is_mem) dyn_emit_ea(&eb, di, page_va, HR_R9);
                    else em_mov_ri32(&eb, HR_R9, 0u);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    uint8_t aop = (di->sub & 0x100u) ? DYN_AUX_AES : DYN_AUX_SHA;
                    uint64_t pk = (uint64_t)aop | (((uint64_t)di->sub & 0xFFu) << 8) | ((uint64_t)is_mem << 16) |
                                  ((uint64_t)di->dst << 24) | ((uint64_t)di->src << 32) | (((uint64_t)di->imm & 0xFFu) << 40);
                    em_mov_ri64(&eb, HR_R8, pk);
                    em_call_helper(&eb, DYN_H_AUX);
                    em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                    uint32_t jerr = em_jcc_rel32(&eb, 5);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *sf = &colds[ncold++];
                    __builtin_memset(sf, 0, sizeof(*sf));
                    sf->kind = 8; sf->steps_pre = idx; sf->steps_post = (uint16_t)(idx + 1u);
                    sf->jcc_off = jerr; sf->ins_va = ins_va; sf->smc_va = next_va;
                    break;
                }
                case DOP_SSE_PACKED: {
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    uint8_t opb = (uint8_t)(di->sub & 0xFFu);
                    if (di->sub & 0x400u) { /* 66 0F 71/72/73 reg, imm8 */
                        uint8_t s3 = (uint8_t)((di->sub >> 13) & 7u);
                        em_movdqu_ld(&eb, 0, HR_RBP, xoff_d);
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, opb);
                        eb_u8(&eb, (uint8_t)(0xC0u | (s3 << 3)));
                        eb_u8(&eb, (uint8_t)(di->imm & 0xFF));
                        em_movdqu_st(&eb, HR_RBP, xoff_d, 0);
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (di->sub & 0x200u) { /* 66/F2/F3 0F 70 xmm, xmm/m128, imm8 */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->dst)) goto fail_emit;
                        } else {
                            int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                        }
                        uint8_t pfx = (uint8_t)((di->sub >> 11) & 3u);
                        eb_u8(&eb, pfx == 1u ? 0xF2u : (pfx == 2u ? 0xF3u : 0x66u));
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x70); eb_u8(&eb, 0xC0);
                        eb_u8(&eb, (uint8_t)(di->imm & 0xFF));
                        em_movdqu_st(&eb, HR_RBP, xoff_d, 0);
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else {
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->src)) goto fail_emit;
                        } else {
                            int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                        }
                        em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F);
                        if (di->sub & 0x800u) eb_u8(&eb, 0x3A);
                        else if (di->sub & 0x100u) eb_u8(&eb, 0x38);
                        eb_u8(&eb, opb); eb_u8(&eb, 0xC8); /* op xmm1, xmm0 */
                        if (di->sub & 0x800u) eb_u8(&eb, (uint8_t)(di->imm & 0xFF));
                        if (di->sub == 0x117u) { /* PTEST sets ZF/CF, clears OF/SF/AF/PF */
                            em_save_flags_arith(&eb);
                        } else {
                            em_movdqu_st(&eb, HR_RBP, xoff_d, 1);
                            dyn_emit_mark_xmm_dirty(&eb);
                        }
                    }
                    break;
                }
                case DOP_SSE_PACKFP: {
                    uint8_t opb = (uint8_t)(di->sub & 0xFFu);
                    int is_pd = (di->sub & 0x100u) != 0;
                    int is_shuf = (di->sub & 0x200u) != 0;
                    int need_mx = (opb != 0x14u && opb != 0x15u && opb != 0xC6u);
                    if (need_mx) {
                        if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                        dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                    }
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->src)) goto fail_emit;
                    } else {
                        int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                        em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                    }
                    em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                    if (is_pd) eb_u8(&eb, 0x66);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, opb); eb_u8(&eb, 0xC8); /* op xmm1, xmm0 */
                    if (is_shuf) eb_u8(&eb, (uint8_t)(di->imm & 0xFF));
                    em_movdqu_st(&eb, HR_RBP, xoff_d, 1);
                    dyn_emit_mark_xmm_dirty(&eb);
                    break;
                }
                case DOP_VZERO: {
                    if (!v3_on) {
                        dyn_emit_exit_const(&eb, ins_va, idx, AOT_EXIT_FALLBACK);
                        break;
                    }
                    /* Zero ymmh (256B = 8 ymm) and optionally xmm (256B = 8 ymm) via AVX2 (preserves pinned HR_RDI!) */
                    eb_u8(&eb, 0xC5); eb_u8(&eb, 0xF9); eb_u8(&eb, 0xEF); eb_u8(&eb, 0xC0); /* vpxor xmm0, xmm0, xmm0 */
                    for (int off = 0; off < 256; off += 32) {
                        eb_u8(&eb, 0xC5); eb_u8(&eb, 0xFE); eb_u8(&eb, 0x7F);
                        em_mem_disp(&eb, 0, HR_RBP, (int32_t)offsetof(AotState, ymmh) + off);
                    }
                    if (di->sub) {
                        for (int off = 0; off < 256; off += 32) {
                            eb_u8(&eb, 0xC5); eb_u8(&eb, 0xFE); eb_u8(&eb, 0x7F);
                            em_mem_disp(&eb, 0, HR_RBP, (int32_t)offsetof(AotState, xmm) + off);
                        }
                    }
                    eb_u8(&eb, 0xC5); eb_u8(&eb, 0xF8); eb_u8(&eb, 0x77); /* vzeroupper */
                    eb_u8(&eb, 0x83); em_mem_disp(&eb, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty));
                    eb_u8(&eb, di->sub ? 3u : 2u);
                    break;
                }
                case DOP_VEX: {
                    if (!v3_on) {
                        dyn_emit_exit_const(&eb, ins_va, idx, AOT_EXIT_FALLBACK);
                        break;
                    }
                    uint64_t desc = (uint64_t)di->imm;
                    uint32_t vop  = (uint32_t)(desc & 0xFFu);
                    uint32_t map  = (uint32_t)((desc >> 8) & 3u);
                    uint32_t pp   = (uint32_t)((desc >> 10) & 3u);
                    uint32_t vL   = (uint32_t)((desc >> 12) & 1u);
                    uint32_t vW   = (uint32_t)((desc >> 13) & 1u);
                    uint32_t vreg = (uint32_t)((desc >> 16) & 15u);
                    uint32_t vvvv = (uint32_t)((desc >> 20) & 15u);
                    uint32_t vrm  = (uint32_t)((desc >> 24) & 15u);
                    uint32_t vim8 = (uint32_t)((desc >> 28) & 0xFFu);
                    /* Fast inline BMI2 SHLX/SARX/SHRX, RORX & BMI1 ANDN (zero C call!) */
                    if (!vL && map == 2u && vop == 0xF7u && (pp == 1u || pp == 2u || pp == 3u)) {
                        int bw = vW ? 8 : 4;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read_to(&eb, colds, &ncold, bw, ins_va, idx, HR_R10)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_R10, (int)vrm, bw, 0);
                        }
                        em_get_gr(&eb, HR_RCX, (int)vvvv, bw, 0);
                        /* VEX.LZ.pp.0F38.W F7 /r -> shlx/sarx/shrx rdx/edx, r10/r10d, rcx/ecx */
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC2);
                        eb_u8(&eb, (uint8_t)((vW << 7) | 0x70u | pp));
                        eb_u8(&eb, 0xF7); eb_u8(&eb, 0xD2);
                        em_put_gr(&eb, (int)vreg, HR_RDX, bw, 0);
                        break;
                    }
                    if (!vL && map == 3u && pp == 3u && vop == 0xF0u) { /* BMI2 RORX */
                        int bw = vW ? 8 : 4;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read_to(&eb, colds, &ncold, bw, ins_va, idx, HR_R10)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_R10, (int)vrm, bw, 0);
                        }
                        /* VEX.LZ.F2.0F3A.W F0 /r ib -> rorx rdx/edx, r10/r10d, imm8 */
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC3);
                        eb_u8(&eb, (uint8_t)((vW << 7) | 0x7Bu));
                        eb_u8(&eb, 0xF0); eb_u8(&eb, 0xD2); eb_u8(&eb, (uint8_t)vim8);
                        em_put_gr(&eb, (int)vreg, HR_RDX, bw, 0);
                        break;
                    }
                    if (!vL && map == 2u && pp == 0u && vop == 0xF2u) { /* BMI1 ANDN */
                        int bw = vW ? 8 : 4;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read_to(&eb, colds, &ncold, bw, ins_va, idx, HR_R10)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_R10, (int)vrm, bw, 0);
                        }
                        em_get_gr(&eb, HR_RCX, (int)vvvv, bw, 0);
                        /* VEX.LZ.0F38.W F2 /r -> andn rdx/edx, rcx/ecx, r10/r10d */
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC2);
                        eb_u8(&eb, (uint8_t)((vW << 7) | 0x70u));
                        eb_u8(&eb, 0xF2); eb_u8(&eb, 0xD2);
                        /* Exact SF|ZF (clears CF/PF/AF/OF matching dyn_vex_helper) */
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x98); eb_u8(&eb, 0xC0); /* sets al */
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x94); eb_u8(&eb, 0xC4); /* setz ah */
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xCC); /* movzx ecx, ah */
                        em_alu_ri(&eb, 0, 4, HR_RAX, 1);
                        em_shift_ri(&eb, 0, 4, HR_RAX, 7);
                        em_shift_ri(&eb, 0, 4, HR_RCX, 6);
                        em_alu_rr(&eb, 4, 1, HR_RAX, HR_RCX);
                        em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x8D5);
                        em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                        em_put_gr(&eb, (int)vreg, HR_RDX, bw, 0);
                        break;
                    }
                    /* Fast inline AVX2/VEX moves, comparisons, logic, broadcasts, vpmovmskb, vptest, vucomisd/ss */
                    int is_vmem = (di->flags & DF_MEM) != 0;
                    if (map == 1u && (vop == 0x10u || vop == 0x11u || vop == 0x28u || vop == 0x29u || vop == 0x6Fu || vop == 0x7Fu)) {
                        int is_st = (vop == 0x11u || vop == 0x29u || vop == 0x7Fu);
                        if ((vop == 0x10u || vop == 0x11u) && (pp == 2u || pp == 3u) && !vL) {
                            /* Scalar VMOVSS (pp=2) / VMOVSD (pp=3) */
                            int is_d = (pp == 3u);
                            int32_t xoff_reg = (int32_t)(offsetof(AotState, xmm)  + (size_t)vreg * 16u);
                            int32_t yoff_reg = (int32_t)(offsetof(AotState, ymmh) + (size_t)vreg * 16u);
                            if (!is_st && is_vmem) {
                                dyn_emit_ea(&eb, di, page_va, HR_R8);
                                if (!dyn_emit_read(&eb, colds, &ncold, is_d ? 8 : 4, ins_va, idx)) goto fail_emit;
                                em_st64(&eb, HR_RBP, xoff_reg, HR_RAX);
                                em_mov_ri32(&eb, HR_RCX, 0u);
                                em_st64(&eb, HR_RBP, xoff_reg + 8, HR_RCX);
                                em_st64(&eb, HR_RBP, yoff_reg, HR_RCX);
                                em_st64(&eb, HR_RBP, yoff_reg + 8, HR_RCX);
                                dyn_emit_mark_ymm_dirty(&eb);
                            } else if (is_st && is_vmem) {
                                dyn_emit_ea(&eb, di, page_va, HR_R8);
                                if (is_d) em_ld64(&eb, HR_R9, HR_RBP, xoff_reg);
                                else      em_ld32(&eb, HR_R9, HR_RBP, xoff_reg);
                                if (!dyn_emit_write(&eb, colds, &ncold, is_d ? 8 : 4, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                            } else {
                                int dst_r = is_st ? (int)vrm : (int)vreg;
                                int src_r = is_st ? (int)vreg : (int)vrm;
                                int32_t xoff_d = (int32_t)(offsetof(AotState, xmm)  + (size_t)dst_r * 16u);
                                int32_t yoff_d = (int32_t)(offsetof(AotState, ymmh) + (size_t)dst_r * 16u);
                                int32_t xoff_s = (int32_t)(offsetof(AotState, xmm)  + (size_t)src_r * 16u);
                                int32_t xoff_v = (int32_t)(offsetof(AotState, xmm)  + (size_t)vvvv  * 16u);
                                if (is_d) {
                                    em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                                    em_ld64(&eb, HR_RCX, HR_RBP, xoff_v + 8);
                                    em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                                    em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX);
                                    em_mov_ri32(&eb, HR_RCX, 0u);
                                    em_st64(&eb, HR_RBP, yoff_d, HR_RCX);
                                    em_st64(&eb, HR_RBP, yoff_d + 8, HR_RCX);
                                    dyn_emit_mark_ymm_dirty(&eb);
                                } else {
                                    em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                                    em_movdqu_ld(&eb, 1, HR_RBP, xoff_v);
                                    eb_u8(&eb, 0xC5); eb_u8(&eb, 0xF2); eb_u8(&eb, 0x10); eb_u8(&eb, 0xC0); /* vmovss xmm0, xmm1, xmm0 */
                                    em_xmm_vex_st(&eb, dst_r, 0);
                                }
                            }
                            break;
                        }
                        int aligned = (vop == 0x28u || vop == 0x29u || ((vop == 0x6Fu || vop == 0x7Fu) && pp == 1u));
                        if (!is_st) {
                            if (vL) {
                                if (is_vmem) {
                                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                                    if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, aligned)) goto fail_emit;
                                } else {
                                    em_ymm_ld(&eb, 0, (int)vrm);
                                }
                                em_ymm_st(&eb, (int)vreg, 0);
                                em_vzeroupper(&eb);
                            } else {
                                if (is_vmem) {
                                    dyn_emit_ea(&eb, di, page_va, HR_R8);
                                    if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, aligned, (int)vreg)) goto fail_emit;
                                } else {
                                    em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                                }
                                em_xmm_vex_st(&eb, (int)vreg, 0);
                            }
                        } else if (is_vmem) {
                            if (vL) {
                                dyn_emit_ea(&eb, di, page_va, HR_R8);
                                em_ymm_ld(&eb, 0, (int)vreg);
                                if (!dyn_emit_write32(&eb, colds, &ncold, ins_va, next_va, idx, aligned)) goto fail_emit;
                                em_vzeroupper(&eb);
                            } else {
                                em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vreg * 16u));
                                dyn_emit_ea(&eb, di, page_va, HR_R8);
                                if (!dyn_emit_write16(&eb, colds, &ncold, ins_va, next_va, idx, aligned, (int)vreg)) goto fail_emit;
                            }
                        } else {
                            if (vL) { em_ymm_ld(&eb, 0, (int)vreg); em_ymm_st(&eb, (int)vrm, 0); em_vzeroupper(&eb); }
                            else { em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vreg * 16u)); em_xmm_vex_st(&eb, (int)vrm, 0); }
                        }
                        break;
                    }
                    if (map == 1u && !vL && ((vop == 0x6Eu && pp == 1u) || (vop == 0x7Eu && (pp == 1u || pp == 2u)) || (vop == 0xD6u && pp == 1u))) {
                        /* VMOVD / VMOVQ */
                        int32_t xoff_reg = (int32_t)(offsetof(AotState, xmm)  + (size_t)vreg * 16u);
                        int32_t yoff_reg = (int32_t)(offsetof(AotState, ymmh) + (size_t)vreg * 16u);
                        if (vop == 0x6Eu) {
                            int bw = vW ? 8 : 4;
                            if (is_vmem) { dyn_emit_ea(&eb, di, page_va, HR_R8); if (!dyn_emit_read(&eb, colds, &ncold, bw, ins_va, idx)) goto fail_emit; }
                            else em_get_gr(&eb, HR_RAX, (int)vrm, bw, 0);
                            em_st64(&eb, HR_RBP, xoff_reg, HR_RAX);
                            em_mov_ri32(&eb, HR_RCX, 0u);
                            em_st64(&eb, HR_RBP, xoff_reg + 8, HR_RCX);
                            em_st64(&eb, HR_RBP, yoff_reg, HR_RCX);
                            em_st64(&eb, HR_RBP, yoff_reg + 8, HR_RCX);
                            dyn_emit_mark_ymm_dirty(&eb);
                        } else if (vop == 0x7Eu && pp == 1u) {
                            int bw = vW ? 8 : 4;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, page_va, HR_R8);
                                if (bw == 8) em_ld64(&eb, HR_R9, HR_RBP, xoff_reg); else em_ld32(&eb, HR_R9, HR_RBP, xoff_reg);
                                if (!dyn_emit_write(&eb, colds, &ncold, bw, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                            } else {
                                if (bw == 8) em_ld64(&eb, HR_RAX, HR_RBP, xoff_reg); else em_ld32(&eb, HR_RAX, HR_RBP, xoff_reg);
                                em_put_gr(&eb, (int)vrm, HR_RAX, bw, 0);
                            }
                        } else if (vop == 0x7Eu && pp == 2u) {
                            if (is_vmem) { dyn_emit_ea(&eb, di, page_va, HR_R8); if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit; }
                            else em_ld64(&eb, HR_RAX, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                            em_st64(&eb, HR_RBP, xoff_reg, HR_RAX);
                            em_mov_ri32(&eb, HR_RCX, 0u);
                            em_st64(&eb, HR_RBP, xoff_reg + 8, HR_RCX);
                            em_st64(&eb, HR_RBP, yoff_reg, HR_RCX);
                            em_st64(&eb, HR_RBP, yoff_reg + 8, HR_RCX);
                            dyn_emit_mark_ymm_dirty(&eb);
                        } else { /* 0xD6 pp=1 */
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, page_va, HR_R8);
                                em_ld64(&eb, HR_R9, HR_RBP, xoff_reg);
                                if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                            } else {
                                int32_t xoff_rm = (int32_t)(offsetof(AotState, xmm)  + (size_t)vrm * 16u);
                                int32_t yoff_rm = (int32_t)(offsetof(AotState, ymmh) + (size_t)vrm * 16u);
                                em_ld64(&eb, HR_RAX, HR_RBP, xoff_reg);
                                em_st64(&eb, HR_RBP, xoff_rm, HR_RAX);
                                em_mov_ri32(&eb, HR_RCX, 0u);
                                em_st64(&eb, HR_RBP, xoff_rm + 8, HR_RCX);
                                em_st64(&eb, HR_RBP, yoff_rm, HR_RCX);
                                em_st64(&eb, HR_RBP, yoff_rm + 8, HR_RCX);
                                dyn_emit_mark_ymm_dirty(&eb);
                            }
                        }
                        break;
                    }
                    if (map == 1u && pp == 1u && vop == 0xD7u && !is_vmem) { /* VPMOVMSKB */
                        if (vL) {
                            em_ymm_ld(&eb, 0, (int)vrm);
                            eb_u8(&eb, 0xC5); eb_u8(&eb, 0xFD); eb_u8(&eb, 0xD7); eb_u8(&eb, 0xC0);
                            em_vzeroupper(&eb);
                        } else {
                            em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                            eb_u8(&eb, 0xC5); eb_u8(&eb, 0xF9); eb_u8(&eb, 0xD7); eb_u8(&eb, 0xC0);
                        }
                        em_put_gr(&eb, (int)vreg, HR_RAX, 4, 0);
                        break;
                    }
                    if (map == 1u && !vL && pp <= 1u && (vop == 0x2Eu || vop == 0x2Fu)) { /* VUCOMIS/VCOMIS */
                        if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                        dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                        int is_sd = (pp == 1u);
                        if (is_vmem) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, is_sd ? 8 : 4, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                        } else {
                            em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                        }
                        em_movdqu_ld(&eb, 1, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vreg * 16u));
                        if (is_sd) eb_u8(&eb, 0x66);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x2E); eb_u8(&eb, 0xC8);
                        eb_u8(&eb, 0x9F);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC4);
                        em_alu_ri(&eb, 0, 4, HR_RAX, 0x45);
                        em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x8D5);
                        em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                        break;
                    }
                    if (map == 1u &&
                        ((pp <= 1u && (vop == 0x54u || vop == 0x55u || vop == 0x56u || vop == 0x57u)) ||
                         (pp == 1u && (vop == 0xDBu || vop == 0xDFu || vop == 0xEBu || vop == 0xEFu ||
                          (vop >= 0x60u && vop <= 0x6Du) || vop == 0x74u || vop == 0x75u || vop == 0x76u ||
                          vop == 0xD4u || vop == 0xDAu || vop == 0xDEu || vop == 0xEAu || vop == 0xEEu ||
                          (vop >= 0xF8u && vop <= 0xFEu))))) {
                        /* Zeroing idiom: vpxor/vxorps/vxorpd reg, r, r */
                        if (!is_vmem && vvvv == vrm && (vop == 0xEFu || vop == 0x57u)) {
                            int32_t xoff_d = (int32_t)(offsetof(AotState, xmm)  + (size_t)vreg * 16u);
                            int32_t yoff_d = (int32_t)(offsetof(AotState, ymmh) + (size_t)vreg * 16u);
                            eb_u8(&eb, 0xC5); eb_u8(&eb, 0xF9); eb_u8(&eb, 0xEF); eb_u8(&eb, 0xC0); /* vpxor xmm0, xmm0, xmm0 */
                            eb_u8(&eb, 0xC5); eb_u8(&eb, 0xFA); eb_u8(&eb, 0x7F); em_mem_disp(&eb, 0, HR_RBP, xoff_d);
                            eb_u8(&eb, 0xC5); eb_u8(&eb, 0xFA); eb_u8(&eb, 0x7F); em_mem_disp(&eb, 0, HR_RBP, yoff_d);
                            dyn_emit_mark_ymm_dirty(&eb);
                            break;
                        }
                        if (vL) {
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, page_va, HR_R8);
                                if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit;
                            } else {
                                em_ymm_ld(&eb, 0, (int)vrm);
                            }
                            em_ymm_ld(&eb, 1, (int)vvvv);
                            eb_u8(&eb, 0xC5); eb_u8(&eb, (uint8_t)(0xF4u | pp)); eb_u8(&eb, (uint8_t)vop); eb_u8(&eb, 0xC0);
                            em_ymm_st(&eb, (int)vreg, 0);
                            em_vzeroupper(&eb);
                        } else {
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, page_va, HR_R8);
                                if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit;
                            } else {
                                em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                            }
                            em_movdqu_ld(&eb, 1, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vvvv * 16u));
                            eb_u8(&eb, 0xC5); eb_u8(&eb, (uint8_t)(0xF0u | pp)); eb_u8(&eb, (uint8_t)vop); eb_u8(&eb, 0xC0);
                            em_xmm_vex_st(&eb, (int)vreg, 0);
                        }
                        break;
                    }
                    if (map == 2u && pp == 1u && (vop == 0x18u || vop == 0x58u || vop == 0x19u || vop == 0x59u || vop == 0x78u || vop == 0x79u)) {
                        /* VPBROADCAST B/W/D/Q + VBROADCASTSS/SD */
                        int bsz = (vop == 0x78u) ? 1 : (vop == 0x79u) ? 2 : (vop == 0x18u || vop == 0x58u) ? 4 : 8;
                        uint8_t bop = (vop == 0x78u) ? 0x78u : (vop == 0x79u) ? 0x79u : (vop == 0x18u || vop == 0x58u) ? 0x58u : 0x59u;
                        if (is_vmem) {
                            dyn_emit_ea(&eb, di, page_va, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, bsz, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0); /* vmovq xmm0, rax */
                        } else {
                            em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                        }
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE2); eb_u8(&eb, (uint8_t)(0x79u | (vL << 2))); eb_u8(&eb, bop); eb_u8(&eb, 0xC0);
                        if (vL) { em_ymm_st(&eb, (int)vreg, 0); em_vzeroupper(&eb); }
                        else em_xmm_vex_st(&eb, (int)vreg, 0);
                        break;
                    }
                    if (map == 2u && pp == 1u && vop == 0x17u) { /* VPTEST */
                        if (vL) {
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, page_va, HR_R8);
                                if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit;
                            } else em_ymm_ld(&eb, 0, (int)vrm);
                            em_ymm_ld(&eb, 1, (int)vreg);
                            eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE2); eb_u8(&eb, 0x7D); eb_u8(&eb, 0x17); eb_u8(&eb, 0xC8);
                            em_vzeroupper(&eb);
                        } else {
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, page_va, HR_R8);
                                if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit;
                            } else em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                            em_movdqu_ld(&eb, 1, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vreg * 16u));
                            eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE2); eb_u8(&eb, 0x79); eb_u8(&eb, 0x17); eb_u8(&eb, 0xC8);
                        }
                        eb_u8(&eb, 0x9F);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC4);
                        em_alu_ri(&eb, 0, 4, HR_RAX, 0x41); /* ZF | CF */
                        em_alu_ri(&eb, 0, 4, HR_R15, ~(int32_t)0x8D5);
                        em_alu_rr(&eb, 4, 1, HR_R15, HR_RAX);
                        break;
                    }
                    if (map == 2u && pp == 1u && vop == 0x00u) { /* VPSHUFB */
                        if (vL) {
                            if (is_vmem) { dyn_emit_ea(&eb, di, page_va, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; }
                            else em_ymm_ld(&eb, 0, (int)vrm);
                            em_ymm_ld(&eb, 1, (int)vvvv);
                            eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE2); eb_u8(&eb, 0x75); eb_u8(&eb, 0x00); eb_u8(&eb, 0xC0);
                            em_ymm_st(&eb, (int)vreg, 0); em_vzeroupper(&eb);
                        } else {
                            if (is_vmem) { dyn_emit_ea(&eb, di, page_va, HR_R8); if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; }
                            else em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                            em_movdqu_ld(&eb, 1, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vvvv * 16u));
                            eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE2); eb_u8(&eb, 0x71); eb_u8(&eb, 0x00); eb_u8(&eb, 0xC0);
                            em_xmm_vex_st(&eb, (int)vreg, 0);
                        }
                        break;
                    }
                    if (map == 3u && pp == 1u && vop == 0x0Fu) { /* VPALIGNR */
                        if (vL) {
                            if (is_vmem) { dyn_emit_ea(&eb, di, page_va, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; }
                            else em_ymm_ld(&eb, 0, (int)vrm);
                            em_ymm_ld(&eb, 1, (int)vvvv);
                            eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE3); eb_u8(&eb, 0x75); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xC0); eb_u8(&eb, (uint8_t)vim8);
                            em_ymm_st(&eb, (int)vreg, 0); em_vzeroupper(&eb);
                        } else {
                            if (is_vmem) { dyn_emit_ea(&eb, di, page_va, HR_R8); if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; }
                            else em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                            em_movdqu_ld(&eb, 1, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vvvv * 16u));
                            eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE3); eb_u8(&eb, 0x71); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xC0); eb_u8(&eb, (uint8_t)vim8);
                            em_xmm_vex_st(&eb, (int)vreg, 0);
                        }
                        break;
                    }
                    if (di->flags & DF_MEM) dyn_emit_ea(&eb, di, page_va, HR_R9);
                    else em_mov_ri32(&eb, HR_R9, 0u);
                    em_flush_pinned(&eb);
                    if (di->sub) em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, rflags), HR_R15);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    em_mov_ri64(&eb, HR_R8, (uint64_t)di->imm);
                    em_call_helper(&eb, DYN_H_AUX2);
                    em_reload_pinned(&eb);
                    if (di->sub) em_ld32(&eb, HR_R15, HR_RBP, (int32_t)offsetof(AotState, rflags));
                    em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                    uint32_t jvex = em_jcc_rel32(&eb, 5); /* jne cold_vex_exit */
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *vx = &colds[ncold++];
                    __builtin_memset(vx, 0, sizeof(*vx));
                    vx->kind = 8; vx->steps_pre = idx; vx->steps_post = (uint16_t)(idx + 1u);
                    vx->jcc_off = jvex; vx->ins_va = ins_va; vx->smc_va = next_va;
                    break;
                }

                /* ---------- Control Flow ---------- */
                case DOP_JMP: {
                    uint64_t tgt_va = (uint64_t)((int64_t)next_va + di->imm);
                    int64_t rel_off = (int64_t)di->end + di->imm;
                    int tbb = (rel_off >= 0 && rel_off < 4096) ? FIND_BB((uint16_t)rel_off) : -1;
                    if (tbb >= 0) {
                        em_sub_rem(&eb, (int32_t)(idx + 1u));
                        if (tbb <= bi || rel_off <= (int64_t)bb_off[bi]) {
                            uint32_t jb = em_jcc_rel32(&eb, 14); /* jle budget */
                            if (ncold >= DYN_MAX_COLD) goto fail_emit;
                            DynColdFixup *bf = &colds[ncold++];
                            __builtin_memset(bf, 0, sizeof(*bf));
                            bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = tgt_va;
                        }
                        if (tbb <= bi) {
                            uint32_t at = em_jmp_rel32(&eb);
                            eb_patch32(&eb, at, (int32_t)(bb_code_off[tbb] - (at + 4u)));
                        } else {
                            brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)tbb };
                        }
                    } else {
                        if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, tgt_va, (uint16_t)(idx + 1u))) goto fail_emit;
                    }
                    break;
                }
                case DOP_JCC: {
                    uint64_t tgt_va = (uint64_t)((int64_t)next_va + di->imm);
                    int64_t rel_off = (int64_t)di->end + di->imm;
                    int tbb = (rel_off >= 0 && rel_off < 4096) ? FIND_BB((uint16_t)rel_off) : -1;
                    int fbb = (di->end < 4096u) ? FIND_BB(di->end) : -1;
                    int hcc;
                    if (fused_jcc[bi] >= 0) {
                        const DynInsn *pr = &insns[s + fused_jcc[bi]];
                        int pw = pr->w;
                        int pdhi = (pr->flags & DF_DHI8) != 0, pshi = (pr->flags & DF_SHI8) != 0;
                        uint64_t pr_va = page_va + pr->off;
                        if (pr->op >= DOP_ALU_RR && pr->op <= DOP_ALU_MI) {
                            int psub = pr->sub;
                            if (pr->op == DOP_ALU_MR || pr->op == DOP_ALU_MI) {
                                /* CMP [mem], reg/imm */
                                dyn_emit_ea(&eb, pr, page_va, HR_R8);
                                if (pw == 8 && dyn_is_stack_ea(pr)) {
                                    if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, pr_va, (uint16_t)(idx - 1u), HR_RAX)) goto fail_emit;
                                } else {
                                    if (!dyn_emit_read(&eb, colds, &ncold, pw, pr_va, (uint16_t)(idx - 1u))) goto fail_emit;
                                }
                                if (pr->op == DOP_ALU_MR) em_get_gr(&eb, HR_R10, pr->src, pw, pshi);
                                else em_mov_ri64(&eb, HR_R10, (uint64_t)pr->imm);
                                em_alu_rr(&eb, pw, 7, HR_RAX, HR_R10);
                            } else {
                                /* CMP or ADD/OR/AND/SUB/XOR reg, reg/imm/mem */
                                int pdh = (!pdhi && (pw == 8 || pw == 4)) ? dyn_pin_hr(pr->dst) : -1;
                                if (pdh >= 0 && pr->op == DOP_ALU_RI && pr->imm >= -0x80000000LL && pr->imm <= 0x7FFFFFFFLL) {
                                    em_alu_ri(&eb, pw == 8, psub, pdh, (int32_t)pr->imm);
                                } else if (pdh >= 0 && pr->op == DOP_ALU_RR && !pshi && dyn_pin_hr(pr->src) >= 0) {
                                    em_alu_rr(&eb, pw, psub, pdh, dyn_pin_hr(pr->src));
                                } else {
                                    if (pr->op == DOP_ALU_RM) {
                                        dyn_emit_ea(&eb, pr, page_va, HR_R8);
                                        if (pw == 8 && dyn_is_stack_ea(pr)) {
                                            if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, pr_va, (uint16_t)(idx - 1u), HR_R10)) goto fail_emit;
                                        } else {
                                            if (!dyn_emit_read_to(&eb, colds, &ncold, pw, pr_va, (uint16_t)(idx - 1u), HR_R10)) goto fail_emit;
                                        }
                                    } else if (pr->op == DOP_ALU_RR) {
                                        em_get_gr(&eb, HR_R10, pr->src, pw, pshi);
                                    } else {
                                        em_mov_ri64(&eb, HR_R10, (uint64_t)pr->imm);
                                    }
                                    int lhs = (pdh >= 0) ? pdh : HR_RDX;
                                    if (pdh < 0) em_get_gr(&eb, HR_RDX, pr->dst, pw, pdhi);
                                    em_alu_rr(&eb, pw, psub, lhs, HR_R10);
                                    /* em_put_gr with is_hi8==0 emits ONLY mov instructions (preserves hardware flags!) */
                                    if (psub != 7 && pdh < 0) em_put_gr(&eb, pr->dst, HR_RDX, pw, 0);
                                }
                            }
                        } else if (pr->op == DOP_INCDEC_R) {
                            int pdh = (pw == 8 || pw == 4) ? dyn_pin_hr(pr->dst) : -1;
                            int reg = (pdh >= 0) ? pdh : HR_RDX;
                            if (pdh < 0) em_get_gr(&eb, HR_RDX, pr->dst, pw, 0);
                            if (pw == 2) eb_u8(&eb, 0x66);
                            em_rex(&eb, pw == 8, 0, 0, reg);
                            eb_u8(&eb, pw == 1 ? 0xFE : 0xFF);
                            eb_u8(&eb, (uint8_t)(0xC0 | ((pr->sub & 1u) << 3) | (reg & 7)));
                            if (pdh < 0) em_put_gr(&eb, pr->dst, HR_RDX, pw, 0);
                        } else {
                            /* TEST */
                            if (pr->op == DOP_TEST_MR || pr->op == DOP_TEST_MI) {
                                dyn_emit_ea(&eb, pr, page_va, HR_R8);
                                if (pw == 8 && dyn_is_stack_ea(pr)) {
                                    if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, pr_va, (uint16_t)(idx - 1u), HR_RAX)) goto fail_emit;
                                } else {
                                    if (!dyn_emit_read(&eb, colds, &ncold, pw, pr_va, (uint16_t)(idx - 1u))) goto fail_emit;
                                }
                                if (pr->op == DOP_TEST_MR) em_get_gr(&eb, HR_R10, pr->src, pw, pshi);
                                else em_mov_ri64(&eb, HR_R10, (uint64_t)pr->imm);
                                em_test_rr(&eb, pw, HR_RAX, HR_R10);
                            } else {
                                int pdh = (!pdhi && (pw == 8 || pw == 4)) ? dyn_pin_hr(pr->dst) : -1;
                                int lhs = (pdh >= 0) ? pdh : HR_RDX;
                                if (pdh < 0) em_get_gr(&eb, HR_RDX, pr->dst, pw, pdhi);
                                if (pr->op == DOP_TEST_RR) {
                                    int psh = (!pshi && (pw == 8 || pw == 4)) ? dyn_pin_hr(pr->src) : -1;
                                    if (psh >= 0) em_test_rr(&eb, pw, lhs, psh);
                                    else { em_get_gr(&eb, HR_R10, pr->src, pw, pshi); em_test_rr(&eb, pw, lhs, HR_R10); }
                                } else {
                                    em_mov_ri64(&eb, HR_R10, (uint64_t)pr->imm);
                                    em_test_rr(&eb, pw, lhs, HR_R10);
                                }
                            }
                        }
                        hcc = (int)di->sub; /* Native hardware host Jcc directly! */
                    } else {
                        hcc = em_test_cond_r15(&eb, di->sub);
                    }
                    uint32_t jnot = em_jcc_rel32(&eb, hcc ^ 1);
                    /* Taken path */
                    if (tbb >= 0) {
                        em_sub_rem(&eb, (int32_t)(idx + 1u));
                        if (tbb <= bi || rel_off <= (int64_t)bb_off[bi]) {
                            uint32_t jb = em_jcc_rel32(&eb, 14);
                            if (ncold >= DYN_MAX_COLD) goto fail_emit;
                            DynColdFixup *bf = &colds[ncold++];
                            __builtin_memset(bf, 0, sizeof(*bf));
                            bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = tgt_va;
                        }
                        if (tbb <= bi) {
                            uint32_t at = em_jmp_rel32(&eb);
                            eb_patch32(&eb, at, (int32_t)(bb_code_off[tbb] - (at + 4u)));
                        } else {
                            brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)tbb };
                        }
                    } else {
                        if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, tgt_va, (uint16_t)(idx + 1u))) goto fail_emit;
                    }
                    /* Fallthrough path */
                    eb_patch_rel_here(&eb, jnot);
                    if (fbb >= 0) {
                        em_sub_rem(&eb, (int32_t)(idx + 1u));
                        if (fbb <= bi) {
                            uint32_t jb = em_jcc_rel32(&eb, 14);
                            if (ncold >= DYN_MAX_COLD) goto fail_emit;
                            DynColdFixup *bf = &colds[ncold++];
                            __builtin_memset(bf, 0, sizeof(*bf));
                            bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = next_va;
                            uint32_t at = em_jmp_rel32(&eb);
                            eb_patch32(&eb, at, (int32_t)(bb_code_off[fbb] - (at + 4u)));
                        } else if (fbb != bi + 1) {
                            brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)fbb };
                        }
                    } else {
                        if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, next_va, (uint16_t)(idx + 1u))) goto fail_emit;
                    }
                    break;
                }
                case DOP_CALL_REL: {
                    uint64_t tgt_va = (uint64_t)((int64_t)next_va + di->imm);
                    em_mov_ri64(&eb, HR_R9, next_va);
                    em_lea64(&eb, HR_R8, HR_R13, -8);
                    if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 1, tgt_va, HR_R9)) goto fail_emit;
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);
                    /* Push {next_va, ret_code} to L1d 16-entry CET-safe software RSB */
                    int ret_bb = (di->end < 4096u) ? FIND_BB(di->end) : -1;
                    void *ret_code = (ret_bb < 0 && di->end < 4096u) ? dyn_tab_lookup(dv, next_va, frame, fg) : NULL;
                    if (next_va != 0ULL && (ret_bb >= 0 || ret_code != NULL)) {
                        em_ld64(&eb, HR_RAX, HR_RBX, AOT_OFF_RSB_IDX);
                        em_mov32_rr(&eb, HR_RCX, HR_RAX);
                        em_alu_ri(&eb, 1, 0, HR_RAX, 1);
                        em_alu_ri(&eb, 0, 4, HR_RCX, (int32_t)AOT_RSB_MASK);
                        em_st64(&eb, HR_RBX, AOT_OFF_RSB_IDX, HR_RAX);
                        em_shift_ri(&eb, 0, 4, HR_RCX, 4);
                        em_mov_ri64(&eb, HR_RDX, next_va);
                        em_rex(&eb, 1, HR_RDX, HR_RCX, HR_RBX); eb_u8(&eb, 0x89); em_mem_sib(&eb, HR_RDX, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE);
                        /* movabs rdx, ret_code (fixed 10B so rsbfix patches imm64 cleanly) */
                        eb_u8(&eb, 0x48); eb_u8(&eb, 0xBA);
                        uint32_t rc_off = eb.pos;
                        eb_u64(&eb, (uint64_t)(uintptr_t)ret_code);
                        if (ret_bb >= 0 && nrsbfix < DYN_MAX_BBS) {
                            rsbfix[nrsbfix++] = (DynRsbFixup){ rc_off, (uint16_t)ret_bb };
                        }
                        em_rex(&eb, 1, HR_RDX, HR_RCX, HR_RBX); eb_u8(&eb, 0x89); em_mem_sib(&eb, HR_RDX, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE + 8);
                    }
                    int64_t rel_off = (int64_t)di->end + di->imm;
                    int tbb = (rel_off >= 0 && rel_off < 4096) ? FIND_BB((uint16_t)rel_off) : -1;
                    if (tbb >= 0) {
                        em_sub_rem(&eb, (int32_t)(idx + 1u));
                        uint32_t jb = em_jcc_rel32(&eb, 14);
                        if (ncold >= DYN_MAX_COLD) goto fail_emit;
                        DynColdFixup *bf = &colds[ncold++];
                        __builtin_memset(bf, 0, sizeof(*bf));
                        bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = tgt_va;
                        if (tbb <= bi) {
                            uint32_t at = em_jmp_rel32(&eb);
                            eb_patch32(&eb, at, (int32_t)(bb_code_off[tbb] - (at + 4u)));
                        } else {
                            brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)tbb };
                        }
                    } else {
                        if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, tgt_va, (uint16_t)(idx + 1u))) goto fail_emit;
                    }
                    break;
                }
                case DOP_CALL_IND: {
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read_to(&eb, colds, &ncold, 8, ins_va, idx, HR_R10)) goto fail_emit;
                    } else {
                        em_get_gr(&eb, HR_R10, di->src, 8, 0);
                    }
                    em_st64(&eb, HR_RSP, 0x28, HR_R10); /* preserve call target across cold stk_write8_slow */
                    em_mov_ri64(&eb, HR_R9, next_va);
                    em_lea64(&eb, HR_R8, HR_R13, -8);
                    if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 3 /* sub_r13 + smc_rip_in_rsp28 */, 0, HR_R9)) goto fail_emit;
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);
                    int ret_bb = (di->end < 4096u) ? FIND_BB(di->end) : -1;
                    void *ret_code = (ret_bb < 0 && di->end < 4096u) ? dyn_tab_lookup(dv, next_va, frame, fg) : NULL;
                    if (next_va != 0ULL && (ret_bb >= 0 || ret_code != NULL)) {
                        em_ld64(&eb, HR_RAX, HR_RBX, AOT_OFF_RSB_IDX);
                        em_mov32_rr(&eb, HR_RCX, HR_RAX);
                        em_alu_ri(&eb, 1, 0, HR_RAX, 1);
                        em_alu_ri(&eb, 0, 4, HR_RCX, (int32_t)AOT_RSB_MASK);
                        em_st64(&eb, HR_RBX, AOT_OFF_RSB_IDX, HR_RAX);
                        em_shift_ri(&eb, 0, 4, HR_RCX, 4);
                        em_mov_ri64(&eb, HR_RDX, next_va);
                        em_rex(&eb, 1, HR_RDX, HR_RCX, HR_RBX); eb_u8(&eb, 0x89); em_mem_sib(&eb, HR_RDX, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE);
                        eb_u8(&eb, 0x48); eb_u8(&eb, 0xBA);
                        uint32_t rc_off = eb.pos;
                        eb_u64(&eb, (uint64_t)(uintptr_t)ret_code);
                        if (ret_bb >= 0 && nrsbfix < DYN_MAX_BBS) {
                            rsbfix[nrsbfix++] = (DynRsbFixup){ rc_off, (uint16_t)ret_bb };
                        }
                        em_rex(&eb, 1, HR_RDX, HR_RCX, HR_RBX); eb_u8(&eb, 0x89); em_mem_sib(&eb, HR_RDX, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE + 8);
                    }
                    em_ld64(&eb, HR_R10, HR_RSP, 0x28);
                    dyn_emit_dispatch_r10(&eb, (uint16_t)(idx + 1u));
                    break;
                }
                case DOP_JMP_IND: {
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, page_va, HR_R8);
                        if (!dyn_emit_read_to(&eb, colds, &ncold, 8, ins_va, idx, HR_R10)) goto fail_emit;
                    } else {
                        em_get_gr(&eb, HR_R10, di->src, 8, 0);
                    }
                    dyn_emit_dispatch_r10(&eb, (uint16_t)(idx + 1u));
                    break;
                }
                case DOP_RET: {
                    if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                    em_mov64_rr(&eb, HR_R8, HR_R13);
                    if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_R10)) goto fail_emit;
                    em_alu_ri(&eb, 1, 0, HR_R13, (int32_t)(8 + di->imm));
                    em_sub_rem(&eb, (int32_t)(idx + 1u));
                    uint32_t jbud = em_jcc_rel32(&eb, 14); /* jle -> dispatch_stub handles budget! */
                    /* 16-entry L1d software RSB check (100% CET-safe flat jump, zero pc_cache!) */
                    em_ld64(&eb, HR_RAX, HR_RBX, AOT_OFF_RSB_IDX);
                    em_alu_ri(&eb, 1, 5, HR_RAX, 1);
                    em_mov32_rr(&eb, HR_RCX, HR_RAX);
                    em_alu_ri(&eb, 0, 4, HR_RCX, (int32_t)AOT_RSB_MASK);
                    em_shift_ri(&eb, 0, 4, HR_RCX, 4);
                    /* cmp [rbx + rcx + AOT_OFF_RSB_BASE], r10 */
                    em_rex(&eb, 1, HR_R10, HR_RCX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_R10, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE);
                    uint32_t jmiss = em_jcc_rel32(&eb, 5); /* jne cold_rsb_miss */
                    em_st64(&eb, HR_RBX, AOT_OFF_RSB_IDX, HR_RAX);
                    /* jmp qword ptr [rbx + rcx + AOT_OFF_RSB_BASE + 8] */
                    em_rex(&eb, 0, 0, HR_RCX, HR_RBX); eb_u8(&eb, 0xFF); em_mem_sib(&eb, 4, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE + 8);
                    DynColdFixup *rf1 = &colds[ncold++]; __builtin_memset(rf1, 0, sizeof(*rf1));
                    rf1->kind = 12; rf1->jcc_off = jbud;
                    DynColdFixup *rf2 = &colds[ncold++]; __builtin_memset(rf2, 0, sizeof(*rf2));
                    rf2->kind = 12; rf2->jcc_off = jmiss;
                    break;
                }
                case DOP_SYSCALL:
                    em_mov_ri64(&eb, HR_RAX, next_va);
                    em_st64(&eb, HR_RBP, 1 * 8, HR_RAX);  /* RCX = next_va */
                    em_mov32_rr(&eb, HR_RAX, HR_R15);
                    em_st64(&eb, HR_RBP, 11 * 8, HR_RAX); /* R11 = rflags */
                    dyn_emit_exit_const(&eb, next_va, (uint16_t)(idx + 1u), AOT_EXIT_SYSCALL);
                    break;
                default:
                    dyn_emit_exit_const(&eb, ins_va, idx, AOT_EXIT_FALLBACK);
                    break;
            }
        }
        /* Fallthrough if last instruction in BB wasn't a terminator */
        if (len > 0 && !dyn_is_term(insns[s + len - 1u].op)) {
            uint16_t end_off = insns[s + len - 1u].end;
            int fbb = (end_off < 4096u) ? FIND_BB(end_off) : -1;
            if (fbb >= 0) {
                em_sub_rem(&eb, (int32_t)len);
                if (fbb <= bi) {
                    uint32_t jb = em_jcc_rel32(&eb, 14);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *bf = &colds[ncold++];
                    __builtin_memset(bf, 0, sizeof(*bf));
                    bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = page_va + end_off;
                    uint32_t at = em_jmp_rel32(&eb);
                    eb_patch32(&eb, at, (int32_t)(bb_code_off[fbb] - (at + 4u)));
                } else if (fbb != bi + 1) {
                    brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)fbb };
                }
            } else {
                if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, page_va + end_off, len)) goto fail_emit;
            }
        }
    }

    /* Patch forward intra-trace branches & RSB post-CALL return pointers */
    for (int i = 0; i < nbrfix; i++) {
        uint32_t tgt = bb_code_off[brfix[i].target_bb];
        eb_patch32(&eb, brfix[i].disp_off, (int32_t)(tgt - (brfix[i].disp_off + 4u)));
    }
    for (int i = 0; i < nrsbfix && !eb.oom; i++) {
        if (rsbfix[i].imm64_off + 8u <= eb.cap) {
            uint64_t rc_ptr = (uint64_t)(uintptr_t)(dv->base + code_start + bb_code_off[rsbfix[i].ret_bb]);
            __builtin_memcpy(eb.buf + rsbfix[i].imm64_off, &rc_ptr, 8);
        } else {
            eb.oom = 1;
        }
    }

    /* Phase 4: Shared per-trace exit tail + Cold Slow-Path Tail Stubs (keeps hot path 100% linear & L1i dense!) */
    uint32_t off_exit_fault = 0u, off_exit_smc = 0u, off_exit_budget = 0u;
    if (ncold > 0 && !eb.oom) {
        off_exit_fault = eb.pos;
        em_mov_ri32(&eb, HR_RAX, AOT_EXIT_FAULT);
        uint32_t j_ef = em_jmp_rel8(&eb);
        off_exit_smc = eb.pos;
        em_mov_ri32(&eb, HR_RAX, AOT_EXIT_SMC);
        uint32_t j_es = em_jmp_rel8(&eb);
        off_exit_budget = eb.pos;
        em_mov_ri32(&eb, HR_RAX, AOT_EXIT_BUDGET);
        eb_patch_rel8_here(&eb, j_ef);
        eb_patch_rel8_here(&eb, j_es);
        em_mov32_rr(&eb, HR_RCX, HR_R10);
        em_shift_ri(&eb, 0, 5, HR_RCX, 16);
        em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x29); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_REM);
        em_alu_ri(&eb, 0, 4, HR_R10, 0xFFFF);
        em_mov_ri64(&eb, HR_RCX, page_va);
        em_alu_rr(&eb, 8, 0, HR_R10, HR_RCX);
        em_jmp_mem(&eb, HR_RBX, AOT_OFF_EXIT_STUB);
    }
    uint32_t last_cross_stub = 0u;
    for (int i = 0; i < ncold && !eb.oom; i++) {
        const DynColdFixup *cf = &colds[i];
        if (cf->kind == 10) {
            eb_patch32(&eb, cf->jcc_off, (int32_t)(last_cross_stub - (cf->jcc_off + 4u)));
            continue;
        }
        eb_patch_rel_here(&eb, cf->jcc_off);
        if (cf->kind == 0) {
            /* Cold read1/2/4/8 or stk_read8: r8 = ea -> loads slow_val directly into cf->dst_reg */
            int hi = (cf->flags & 8u) ? DYN_H_STK_READ8_SLOW
                   : (cf->w == 1) ? DYN_H_READ1_SLOW
                   : (cf->w == 2) ? DYN_H_READ2_SLOW
                   : (cf->w == 4) ? DYN_H_READ4_SLOW : DYN_H_READ8_SLOW;
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_call_helper(&eb, hi);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t jflt = em_jcc_rel8(&eb, 4); /* jz fault */
            em_ld64(&eb, (int)cf->dst_reg, HR_RBX, AOT_OFF_SLOW_VAL);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
            eb_patch_rel8_here(&eb, jflt);
            dyn_emit_trace_exit(&eb, page_va, cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 1) {
            /* Cold write1/2/4/8 or stk_write8: r8 = ea, val in cf->dst_reg (move to r9 if needed) */
            if (cf->dst_reg != HR_R9) em_mov64_rr(&eb, HR_R9, (int)cf->dst_reg);
            int hi = (cf->flags & 8u) ? DYN_H_STK_WRITE8_SLOW
                   : (cf->w == 1) ? DYN_H_WRITE1_SLOW
                   : (cf->w == 2) ? DYN_H_WRITE2_SLOW
                   : (cf->w == 4) ? DYN_H_WRITE4_SLOW : DYN_H_WRITE8_SLOW;
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_call_helper(&eb, hi);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t jok = em_jcc_rel32(&eb, 4);
            eb_patch32(&eb, jok, (int32_t)(cf->resume_off - (jok + 4u)));
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
            uint32_t jsmc = em_jcc_rel8(&eb, 5);
            dyn_emit_trace_exit(&eb, page_va, cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
            eb_patch_rel8_here(&eb, jsmc);
            if (cf->flags & 1u) em_alu_ri(&eb, 1, 5, HR_R13, 8); /* commit PUSH/CALL RSP-=8 */
            if (cf->flags & 4u) em_alu_ri(&eb, 1, 0, HR_R13, 8); /* commit POP_MEM RSP+=8 */
            if (cf->flags & 2u) {
                if (cf->steps_post) em_sub_rem(&eb, (int32_t)cf->steps_post);
                em_ld64(&eb, HR_R10, HR_RSP, 0x28);
                em_mov_ri32(&eb, HR_RAX, AOT_EXIT_SMC);
                em_jmp_mem(&eb, HR_RBX, AOT_OFF_EXIT_STUB);
            } else {
                dyn_emit_trace_exit(&eb, page_va, cf->smc_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
            }
        } else if (cf->kind == 2) {
            /* Cold read16: r8 = ea -> read into [rsp+0x20] then load xmm0 */
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_lea64(&eb, HR_R9, HR_RSP, 0x20);
            em_call_helper(&eb, DYN_H_READ16_SLOW);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t jflt = em_jcc_rel8(&eb, 4);
            em_movdqu_ld(&eb, 0, HR_RSP, 0x20);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
            eb_patch_rel8_here(&eb, jflt);
            dyn_emit_trace_exit(&eb, page_va, cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 3) {
            /* Cold write16: r8 = ea, src = &st->xmm[dst_reg] */
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_lea64(&eb, HR_R9, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)cf->dst_reg * 16u));
            em_call_helper(&eb, DYN_H_WRITE16_SLOW);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t jok = em_jcc_rel32(&eb, 4);
            eb_patch32(&eb, jok, (int32_t)(cf->resume_off - (jok + 4u)));
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
            uint32_t jsmc = em_jcc_rel8(&eb, 5);
            dyn_emit_trace_exit(&eb, page_va, cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
            eb_patch_rel8_here(&eb, jsmc);
            dyn_emit_trace_exit(&eb, page_va, cf->smc_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 4) {
            /* Direct exit with code = cf->w */
            dyn_emit_trace_exit(&eb, page_va, cf->ins_va, cf->steps_pre, cf->w, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 5) {
            /* Alignment fault (#GP): st->fault_va = r8, fault_access = (flags&4)?1:0, misaligned = 1 */
            em_st64(&eb, HR_RBP, (int32_t)offsetof(AotState, fault_va), HR_R8);
            em_mov_ri32(&eb, HR_RAX, (cf->flags & 4u) ? 1u : 0u);
            em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, fault_access), HR_RAX);
            em_mov_ri32(&eb, HR_RAX, 1u);
            em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, misaligned), HR_RAX);
            dyn_emit_exit_const(&eb, cf->ins_va, cf->steps_pre, AOT_EXIT_ALIGN);
        } else if (cf->kind == 6) {
            /* Cold probe_write(st, ctx, [rsp+0x28], w) for RMW */
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_ld64(&eb, HR_R8, HR_RSP, 0x28);
            em_mov_ri32(&eb, HR_R9, cf->w);
            em_call_helper(&eb, DYN_H_PROBE_WRITE);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t jflt = em_jcc_rel8(&eb, 4);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
            eb_patch_rel8_here(&eb, jflt);
            dyn_emit_trace_exit(&eb, page_va, cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 7) {
            /* Atomic helper non-zero write return: eax == AOT_WR_FAULT or AOT_WR_SMC */
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
            uint32_t jsmc = em_jcc_rel8(&eb, 5);
            dyn_emit_trace_exit(&eb, page_va, cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
            eb_patch_rel8_here(&eb, jsmc);
            dyn_emit_trace_exit(&eb, page_va, cf->smc_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 8) {
            /* VEX helper non-zero exit: eax = FAULT/ALIGN/FALLBACK (ins_va, steps_pre) or SMC (smc_va, steps_post) */
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_EXIT_SMC);
            uint32_t jsmc = em_jcc_rel8(&eb, 4); /* je smc */
            if (cf->steps_pre) em_sub_rem(&eb, (int32_t)cf->steps_pre);
            em_mov_ri64(&eb, HR_R10, cf->ins_va);
            em_jmp_mem(&eb, HR_RBX, AOT_OFF_EXIT_STUB);
            eb_patch_rel8_here(&eb, jsmc);
            dyn_emit_trace_exit(&eb, page_va, cf->smc_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 9) {
            /* Cross-page exec_tlb miss slow verify: refills exec_tlb and resumes in DynJIT if mapping unchanged! */
            last_cross_stub = eb.pos;
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_mov_ri64(&eb, HR_R8, cf->next_va);
            em_mov_ri64(&eb, HR_R9, cf->smc_va);
            em_call_helper(&eb, DYN_H_CROSS_CHECK);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t jfail = em_jcc_rel8(&eb, 4); /* jz fallback */
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
            eb_patch_rel8_here(&eb, jfail);
            dyn_emit_exit_const(&eb, cf->ins_va, cf->steps_pre, AOT_EXIT_FALLBACK);
        } else if (cf->kind == 11) {
            /* Shared Slab-0 lazy RW-slot direct-chaining resolver (23 B vs 55 B -> dense L1i/L2i!) */
            em_mov_ri64(&eb, HR_R8, cf->smc_va);  /* DynLinkSlot* */
            em_mov_ri64(&eb, HR_R9, cf->ins_va);  /* target_pc */
            em_jmp_mem(&eb, HR_RBX, AOT_OFF_LINK_STUB);
        } else if (cf->kind == 12) {
            /* RSB miss or budget <= 0 on RET: r10 already holds return VA, ctx->rem already updated */
            em_jmp_mem(&eb, HR_RBX, AOT_OFF_DISPATCH_STUB);
        } else if (cf->kind == 13) {
            /* Cold read32: r8 = ea -> read into [rsp+0x20] then load ymm0 */
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_lea64(&eb, HR_R9, HR_RSP, 0x20);
            em_call_helper(&eb, DYN_H_READ32_SLOW);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t jflt = em_jcc_rel8(&eb, 4);
            em_vmovdqu_ld256(&eb, 0, HR_RSP, 0x20);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
            eb_patch_rel8_here(&eb, jflt);
            dyn_emit_trace_exit(&eb, page_va, cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 14) {
            /* Cold write32: r8 = ea, ymm0 holds value -> spill to [rsp+0x20], vzeroupper, call write32_slow */
            em_vmovdqu_st256(&eb, HR_RSP, 0x20, 0);
            em_vzeroupper(&eb);
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_lea64(&eb, HR_R9, HR_RSP, 0x20);
            em_call_helper(&eb, DYN_H_WRITE32_SLOW);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t jok = em_jcc_rel32(&eb, 4);
            eb_patch32(&eb, jok, (int32_t)(cf->resume_off - (jok + 4u)));
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
            uint32_t jsmc = em_jcc_rel8(&eb, 5);
            dyn_emit_trace_exit(&eb, page_va, cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
            eb_patch_rel8_here(&eb, jsmc);
            dyn_emit_trace_exit(&eb, page_va, cf->smc_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
        }
    }

    if (eb.oom) {
        if (emit_try == 0) {
            emit_try = 1;
            est_bytes = (uint32_t)n_ins * 220u + 4096u;
            goto retry_emit;
        }
        goto fail_emit;
    }
    dv->pos = code_start + eb.pos;
    if (!dyn_seal_range_rx(dv, code_start, dv->pos)) return NULL;
    dv->stat_compiles++;
    /* Register ALL decoded basic blocks in this trace into both dv->tab AND ctx->pc_cache! */
    for (int bi = n_bb - 1; bi >= 0; bi--) {
        if (bb_len[bi] > 0u) {
            uint64_t bpc = page_va + bb_off[bi];
            void *bptr = (void *)(dv->base + code_start + bb_code_off[bi]);
            dyn_tab_put(dv, bpc, frame, fg, bptr);
            uint32_t bh = (uint32_t)((bpc * 0x9e3779b1u) >> 16) & AOT_PC_CACHE_MK;
            ctx->pc_cache[bh].pc = bpc;
            ctx->pc_cache[bh].base_va = (uint64_t)(uintptr_t)bptr;
            ctx->pc_cache[bh].fn = aot_dynjit_run_trampoline;
            ctx->pc_cache[bh].gen = (uint32_t)ctx->exec_gen;
            ctx->pc_cache[bh].entry_id = AOT_DYNJIT_ENTRY_ID;
            dv->stat_blocks++;
        }
    }
    #undef FIND_BB
    return (void *)(dv->base + code_start);

fail_emit:
    dv->link_pos = saved_link_pos;
    (void)dyn_seal_slab_rx(dv);
    return NULL;
}

/* Standard AotFunc-compatible trampoline so Offline AOT & chrix_aot_run call DynJIT seamlessly! */
static int aot_dynjit_run_trampoline(AotState *st, AotCtx *ctx, uint64_t code_addr, uint32_t entry_id) {
    (void)entry_id;
    uint32_t vid = st->vcpu_id < AOT_MAX_VCPUS ? st->vcpu_id : 0u;
    DynVcpuState *dv = &g_dyn_vcpus[vid];
    if (__builtin_expect(!dv->inited || code_addr == 0, 0)) return AOT_EXIT_FALLBACK;
    uint64_t before = st->steps_done;
    int rc = dv->enter_fn(st, ctx, (void *)(uintptr_t)code_addr);
    dv->stat_steps += (st->steps_done - before);
    return rc;
}

/* Lookup or compile checked native trace for (pc, verified frame) on this vCPU */
static void *aot_dynjit_get_or_compile_ex(AotState *st, AotCtx *ctx, uint64_t pc, uint32_t frame, int allow_flush) {
    if (!g_dyn_enabled) return NULL;
    uint32_t vid = st->vcpu_id < AOT_MAX_VCPUS ? st->vcpu_id : 0u;
    DynVcpuState *dv = &g_dyn_vcpus[vid];
    if (__builtin_expect(!dv->inited, 0)) {
        if (!dyn_init_vcpu(dv, ctx)) return NULL;
    } else if (__builtin_expect(ctx->dyn_helpers[DYN_H_EXIT] == NULL, 0)) {
        dyn_init_helpers(ctx, dv);
    }
    uint32_t pg = frame >> 12;
    if (pg >= AOT_MAX_PAGES) return NULL;
    uint32_t fg = (__atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE) << 1) | (st->v3_active & 1u);

    void *hit = dyn_tab_lookup(dv, pc, frame, fg);
    if (hit != NULL) return hit;
    AOT_PROF_START(_ct);
    void *res = dynjit_compile_trace(st, ctx, dv, pc, frame, fg, allow_flush);
    AOT_PROF_END(_ct, 1, -1);
    return res;
}

static void *aot_dynjit_get_or_compile(AotState *st, AotCtx *ctx, uint64_t pc, uint32_t frame) {
    return aot_dynjit_get_or_compile_ex(st, ctx, pc, frame, 1);
}

/* Optional DLL exports for enabling & inspecting the strict-W^X DynJIT engine */
__declspec(dllexport) int chrix_aot_enable_dynjit(void *valloc, void *vprotect, void *vfree, uint32_t max_mib) {
    if (!valloc || !vprotect) return 0;
    g_dyn_valloc   = (DynVAllocFn)(uintptr_t)valloc;
    g_dyn_vprotect = (DynVProtectFn)(uintptr_t)vprotect;
    g_dyn_vfree    = (DynVFreeFn)(uintptr_t)vfree;
    if (max_mib >= 2u && max_mib <= 480u) g_dyn_max_used = max_mib * 1024u * 1024u;
    else g_dyn_max_used = DYN_MAX_USED_BYTES;
    g_dyn_enabled = 1u;
    return 1;
}

__declspec(dllexport) void chrix_aot_dynjit_stats(uint32_t vcpu_id, uint64_t *out_compiles, uint64_t *out_steps, uint64_t *out_bytes, uint64_t *out_flushes) {
    uint32_t vid = vcpu_id < AOT_MAX_VCPUS ? vcpu_id : 0u;
    const DynVcpuState *dv = &g_dyn_vcpus[vid];
    if (out_compiles) *out_compiles = dv->stat_compiles;
    if (out_steps)    *out_steps    = dv->stat_steps;
    if (out_bytes)    *out_bytes    = (uint64_t)dv->pos;
    if (out_flushes)  *out_flushes  = dv->stat_flushes;
}

#endif /* CHRIX_AOT_DEFINE_RUNTIME */
#endif /* CHRIX_AOT_DYNJIT_H */
