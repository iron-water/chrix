/* SPDX-License-Identifier: GPL-2.0-or-later
 * Chrix W1.3 Offline AOT Native Runtime (freestanding C17, Clang -O3 Win64 DLL).
 *
 * Security & architecture invariants:
 *  - Guest bytes NEVER execute on the host CPU.
 *  - Every guest memory read/write goes through checked Sv48 soft-MMU translation
 *    strictly bounded within [ram_first, ram_end) (+ read-only ram_zero page).
 *  - Every AOT-compiled 4 KiB code page is cryptographically verified by SHA-256
 *    against the physical frame before execution and tracked in is_code_frame[].
 *  - Write TLB NEVER caches a code page; any write to a code page exits cleanly
 *    at the exact next RIP (AOT_EXIT_SMC) so self-modifying code is 100% exact.
 *  - Zero callbacks into C#, zero CRT dependencies, single-process safe model.
 */
#ifndef CHRIX_AOT_RUNTIME_H
#define CHRIX_AOT_RUNTIME_H

#include <stdint.h>
#include <stddef.h>
#if defined(__SSE2__)
#include <immintrin.h>
#endif

#define AOT_ABI_VERSION 1u
#define AOT_MAX_VCPUS   16u
#define AOT_TLB_SIZE    4096u
#define AOT_TLB_MASK    (AOT_TLB_SIZE - 1u)
#define AOT_PC_CACHE_SZ 16384u
#define AOT_PC_CACHE_MK (AOT_PC_CACHE_SZ - 1u)
#define AOT_MAX_PAGES   (1536u * 256u) /* 1536 MiB / 4 KiB = 393216 pages */

/* Return codes from AOT functions and aot_run_slice() */
enum {
    AOT_CONT          = 0,  /* stay inside aot_run_slice loop (rip updated) */
    AOT_EXIT_BUDGET   = 1,  /* budget <= poll_at */
    AOT_EXIT_FALLBACK = 2,  /* uncompiled PC or instruction; run in C# */
    AOT_EXIT_FAULT    = 3,  /* guest page fault (fault_va, fault_access) */
    AOT_EXIT_SMC      = 4,  /* write hit a code page (rip = next_rip, fault_va = paddr) */
    AOT_EXIT_SYSCALL  = 5,  /* guest SYSCALL instruction */
    AOT_EXIT_DE       = 6,  /* divide error (#DE) */
    AOT_EXIT_ALIGN    = 7,  /* SIMD/stack alignment (#GP/#SS) */
    AOT_EXIT_MARKCODE = 8,  /* notify C# Mmu to mark new_code_frame */
};

/* Write result codes */
enum {
    AOT_WR_OK    = 0,
    AOT_WR_SMC   = 1,
    AOT_WR_FAULT = 2,
};

/* RFLAGS bits */
#define RFL_CF 1u
#define RFL_PF 4u
#define RFL_AF 16u
#define RFL_ZF 64u
#define RFL_SF 128u
#define RFL_DF 1024u
#define RFL_OF 2048u
#define RFL_ARITH (RFL_CF | RFL_PF | RFL_AF | RFL_ZF | RFL_SF | RFL_OF)

typedef struct AotState {
    uint64_t r[16];
    uint64_t rip;
    uint64_t fs;
    uint64_t gs;
    uint32_t rflags;
    uint32_t mxcsr;
    uint32_t trap_abi;
    uint32_t exit_code;
    uint64_t xmm[16][2];
    uint64_t ymmh[16][2];
    uint64_t budget;
    uint64_t poll_at;
    uint64_t steps_done;
    uint64_t fault_va;
    uint32_t fault_access;
    uint32_t misaligned;
    uint64_t pgd;
    uint64_t serial;
    uint64_t ram_origin;
    uint32_t ram_first;
    uint32_t ram_end;
    uint32_t ram_zero;
    uint32_t smc_count;
    uint32_t new_code_frame;
    uint32_t v3_active;
    uint32_t xmm_dirty;
    uint32_t vcpu_id;
    uint64_t aot_hits;
    uint64_t aot_entries;
    uint64_t aot_fallbacks;
    uint64_t tlb_walks;
} AotState;
_Static_assert(sizeof(AotState) == 808 && offsetof(AotState, xmm) == 168 && offsetof(AotState, budget) == 680 && offsetof(AotState, pgd) == 720 && offsetof(AotState, aot_hits) == 776 && offsetof(AotState, tlb_walks) == 800, "AotState ABI layout");

typedef struct AotCtx AotCtx;
typedef int (*AotFunc)(AotState * restrict st, AotCtx * restrict ctx, uint64_t base_va, uint32_t entry_id);

typedef struct AotPageDesc {
    uint8_t  sha256[32];
    uint32_t mod_id;
    uint32_t page_vaddr_off; /* page VA offset relative to module load base (4 KiB aligned) */
    uint32_t entry_start;    /* index into g_aot_entries[] */
    uint32_t entry_count;
} AotPageDesc;

typedef struct AotEntryDesc {
    uint32_t func_off;       /* byte offset within module from module load base */
    uint32_t page_span_lo;   /* first required page index in g_aot_pages[] */
    uint32_t page_span_hi;   /* last required page index in g_aot_pages[] (inclusive) */
    uint32_t entry_id;       /* internal label switch id inside fn */
    AotFunc  fn;
} AotEntryDesc;

/* Generated tables provided by the compiled AOT image */
extern const AotPageDesc  g_aot_pages[];
extern const uint32_t     g_aot_page_count;
extern const uint32_t     g_aot_page_hash_buckets[];
extern const uint32_t     g_aot_page_hash_mask;
extern const AotEntryDesc g_aot_entries[];
extern const uint32_t     g_aot_entry_count;
extern const uint32_t     g_aot_module_count;
extern const char         g_aot_build_id[];

typedef struct AotPcCache {
    uint64_t pc;
    uint64_t base_va;
    uint64_t gen;
    AotFunc  fn;
    uint32_t entry_id;
    uint32_t pad;
} AotPcCache;

typedef struct AotCtx {
    uint64_t pgd;
    uint64_t serial;
    uint32_t last_smc;
    uint32_t gen;
    uint32_t write_gen;
    uint64_t gen_shift;
    uint64_t write_gen_shift;
    uint64_t exec_gen;
    uint64_t read_tag[AOT_TLB_SIZE];
    uintptr_t read_delta[AOT_TLB_SIZE];
    uint32_t read_frame[AOT_TLB_SIZE];
    uint64_t write_tag[AOT_TLB_SIZE];
    uintptr_t write_delta[AOT_TLB_SIZE];
    uint32_t write_frame[AOT_TLB_SIZE];
    uint64_t exec_tag[AOT_TLB_SIZE];
    uint32_t exec_frame[AOT_TLB_SIZE];
    AotPcCache pc_cache[AOT_PC_CACHE_SZ];
} AotCtx;

/* Shared across vCPUs: physical frame code bitmap, verified AOT page cache & read-only zero page.
 * Defined once in aot_tables.c (CHRIX_AOT_DEFINE_RUNTIME), extern in shards. */
#ifdef CHRIX_AOT_DEFINE_RUNTIME
const uint8_t     g_aot_zero_page[4096];
volatile uint64_t g_is_code_frame[(AOT_MAX_PAGES >> 6) + 2];
volatile uint32_t g_frame_gen[AOT_MAX_PAGES + 1];
volatile int32_t  g_frame_page_id[AOT_MAX_PAGES + 1];
volatile uint32_t g_frame_page_gen[AOT_MAX_PAGES + 1];
volatile uint32_t g_global_smc_epoch;
AotCtx            g_ctxs[AOT_MAX_VCPUS];
#else
extern const uint8_t     g_aot_zero_page[4096];
extern volatile uint64_t g_is_code_frame[(AOT_MAX_PAGES >> 6) + 2];
extern volatile uint32_t g_frame_gen[AOT_MAX_PAGES + 1];
extern volatile int32_t  g_frame_page_id[AOT_MAX_PAGES + 1];
extern volatile uint32_t g_frame_page_gen[AOT_MAX_PAGES + 1];
extern volatile uint32_t g_global_smc_epoch;
extern AotCtx            g_ctxs[AOT_MAX_VCPUS];
#endif

static __forceinline AotCtx *aot_ctx(const AotState *st) {
    uint32_t id = st->vcpu_id < AOT_MAX_VCPUS ? st->vcpu_id : 0u;
    return &g_ctxs[id];
}

static __forceinline int aot_is_code_frame(uint32_t frame) {
    uint32_t pg = frame >> 12;
    if (pg >= AOT_MAX_PAGES) return 0;
    return (int)((__atomic_load_n(&g_is_code_frame[pg >> 6], __ATOMIC_ACQUIRE) >> (pg & 63u)) & 1ull);
}

static __forceinline void aot_set_code_frame(uint32_t frame) {
    uint32_t pg = frame >> 12;
    if (pg >= AOT_MAX_PAGES) return;
    __atomic_fetch_or(&g_is_code_frame[pg >> 6], 1ull << (pg & 63u), __ATOMIC_RELEASE);
}

static __forceinline int aot_clear_code_frame_on_write(uint32_t frame) {
    uint32_t pg = frame >> 12;
    if (pg >= AOT_MAX_PAGES) return 0;
    uint64_t bit = 1ull << (pg & 63u);
    uint64_t prev = __atomic_fetch_and(&g_is_code_frame[pg >> 6], ~bit, __ATOMIC_ACQ_REL);
    if (prev & bit) {
        __atomic_fetch_add(&g_frame_gen[pg], 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_frame_page_id[pg], 0, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_global_smc_epoch, 1u, __ATOMIC_RELEASE);
        return 1;
    }
    return 0;
}

static void aot_invalidate_write_tlb(AotCtx *ctx) {
    if (++ctx->write_gen >= 4095u) {
        __builtin_memset(ctx->write_tag, 0, sizeof(ctx->write_tag));
        ctx->write_gen = 1u;
    }
    ctx->write_gen_shift = (uint64_t)ctx->write_gen << 52;
}

static void aot_sync_context(AotState *st, AotCtx *ctx) {
    uint32_t gsmc = __atomic_load_n(&g_global_smc_epoch, __ATOMIC_ACQUIRE);
    uint32_t combined_smc = st->smc_count ^ gsmc;
    if (st->pgd != ctx->pgd || st->serial != ctx->serial || combined_smc != ctx->last_smc) {
        ctx->pgd = st->pgd;
        ctx->serial = st->serial;
        ctx->last_smc = combined_smc;
        if (++ctx->gen >= 4095u) {
            __builtin_memset(ctx->read_tag, 0, sizeof(ctx->read_tag));
            __builtin_memset(ctx->exec_tag, 0, sizeof(ctx->exec_tag));
            ctx->gen = 1u;
        }
        ctx->gen_shift = (uint64_t)ctx->gen << 52;
        aot_invalidate_write_tlb(ctx);
        ctx->exec_gen++;
        if (ctx->exec_gen == 0) {
            __builtin_memset(ctx->pc_cache, 0, sizeof(ctx->pc_cache));
            ctx->exec_gen = 1;
        }
    }
}

/* Slow-path soft-MMU helpers defined once in runtime TU (keeps shards compact & fast to compile) */
int aot_walk(AotState *st, uint64_t va, uint32_t access, uint32_t *out_frame);
int aot_read_slow(AotState *st, uint64_t va, int n, uint64_t *out);
int aot_write_slow(AotState *st, uint64_t va, int n, uint64_t v);
int aot_probe_write(AotState *st, uint64_t va, int n);
int aot_translate_write(AotState *st, AotCtx *ctx, uint64_t va, uint32_t *out_paddr);

#ifdef CHRIX_AOT_DEFINE_RUNTIME
int _fltused = 0;
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}
void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}
/* Checked Sv48 page table walk — exact match with native/g2/managed/Memory.cs Mmu.TryWalk */
int aot_walk(AotState *st, uint64_t va, uint32_t access, uint32_t *out_frame) {
    st->tlb_walks++;
    const uint8_t *ram = (const uint8_t *)(uintptr_t)st->ram_origin;
    uint32_t first = st->ram_first, end = st->ram_end, zero = st->ram_zero;
    uint64_t p = st->pgd;
    if ((va >> 48) == 0) {
        for (int shift = 39; shift >= 12; shift -= 9) {
            if (p < first || p + 4096u > end || (p & 4095u) != 0) break;
            uint64_t e;
            __builtin_memcpy(&e, ram + (uint32_t)(p + ((va >> shift) & 511u) * 8u), 8);
            p = ((e >> 10) & 0xfffffffffffULL) << 12;
            if ((e & 1u) == 0) break;
            if ((e & 14u) == 0) { if (shift == 12) break; continue; }
            uint64_t need = (access == 0u) ? 0x52ULL : (access == 1u) ? 0xd4ULL : 0x58ULL;
            int valid_page = (p >= first && p + 4096u <= end && (p & 4095u) == 0);
            if (shift != 12 || (e & need) != need || (e & 6u) == 4u ||
                (!valid_page && !(p == zero && access != 1u))) break;
            *out_frame = (uint32_t)p;
            return 1;
        }
    }
    st->fault_va = va;
    st->fault_access = access;
    *out_frame = 0;
    return 0;
}

static __attribute__((noinline)) int aot_translate_read_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t key, uint32_t idx, uint32_t *out_paddr) {
    uint32_t f;
    if (!aot_walk(st, va, 0u, &f)) return 0;
    const uint8_t *pg_ptr = (f == st->ram_zero) ? g_aot_zero_page : (((const uint8_t *)(uintptr_t)st->ram_origin) + f);
    ctx->read_tag[idx] = key;
    ctx->read_frame[idx] = f;
    ctx->read_delta[idx] = (uintptr_t)pg_ptr - (uintptr_t)(va & ~4095ULL);
    *out_paddr = f + (uint32_t)(va & 4095u);
    return 1;
}

static __attribute__((noinline)) int aot_translate_write_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t key, uint32_t idx, uint32_t *out_paddr) {
    uint32_t f;
    if (!aot_walk(st, va, 1u, &f)) return 0;
    if (!aot_is_code_frame(f)) {
        ctx->write_tag[idx] = key;
        ctx->write_frame[idx] = f;
        ctx->write_delta[idx] = (uintptr_t)(((uint8_t *)(uintptr_t)st->ram_origin) + f) - (uintptr_t)(va & ~4095ULL);
    }
    *out_paddr = f + (uint32_t)(va & 4095u);
    return 1;
}

static __attribute__((noinline)) int aot_translate_exec_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t key, uint32_t idx, uint32_t *out_frame) {
    uint32_t f;
    if (!aot_walk(st, va, 2u, &f)) return 0;
    ctx->exec_tag[idx] = key;
    ctx->exec_frame[idx] = f;
    *out_frame = f;
    return 1;
}

static __forceinline int aot_translate_read(AotState *st, AotCtx *ctx, uint64_t va, uint32_t *out_paddr) {
    uint64_t key = (va >> 12) | ctx->gen_shift;
    uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
    if (__builtin_expect(ctx->read_tag[idx] == key, 1)) {
        *out_paddr = ctx->read_frame[idx] + (uint32_t)(va & 4095u);
        return 1;
    }
    return aot_translate_read_slow(st, ctx, va, key, idx, out_paddr);
}

int aot_translate_write(AotState *st, AotCtx *ctx, uint64_t va, uint32_t *out_paddr) {
    uint64_t key = (va >> 12) | ctx->write_gen_shift;
    uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
    if (__builtin_expect(ctx->write_tag[idx] == key, 1)) {
        *out_paddr = ctx->write_frame[idx] + (uint32_t)(va & 4095u);
        return 1;
    }
    return aot_translate_write_slow(st, ctx, va, key, idx, out_paddr);
}

static __forceinline int aot_translate_exec(AotState *st, AotCtx *ctx, uint64_t va, uint32_t *out_frame) {
    uint64_t key = (va >> 12) | ctx->gen_shift;
    uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
    if (__builtin_expect(ctx->exec_tag[idx] == key, 1)) {
        *out_frame = ctx->exec_frame[idx];
        return 1;
    }
    return aot_translate_exec_slow(st, ctx, va, key, idx, out_frame);
}

int aot_read_slow(AotState *st, uint64_t va, int n, uint64_t *out) {
    AotCtx *ctx = aot_ctx(st);
    const uint8_t *ram = (const uint8_t *)(uintptr_t)st->ram_origin;
    uint32_t zero = st->ram_zero;
    if ((int)(va & 4095u) + n <= 4096) {
        uint32_t p;
        if (!aot_translate_read(st, ctx, va, &p)) return 0;
        if ((p & ~4095u) == zero) { *out = 0; return 1; }
        uint64_t v = 0;
        __builtin_memcpy(&v, ram + p, (size_t)n);
        *out = v;
        return 1;
    }
    uint64_t v = 0;
    for (int i = 0; i < n; i++) {
        uint32_t pi;
        if (!aot_translate_read(st, ctx, va + (uint64_t)i, &pi)) return 0;
        uint8_t b = ((pi & ~4095u) == zero) ? 0u : ram[pi];
        v |= (uint64_t)b << (i * 8);
    }
    *out = v;
    return 1;
}

int aot_write_slow(AotState *st, uint64_t va, int n, uint64_t v) {
    AotCtx *ctx = aot_ctx(st);
    uint8_t *ram = (uint8_t *)(uintptr_t)st->ram_origin;
    if ((int)(va & 4095u) + n <= 4096) {
        uint32_t p;
        if (!aot_translate_write(st, ctx, va, &p)) return AOT_WR_FAULT;
        __builtin_memcpy(ram + p, &v, (size_t)n);
        if (aot_clear_code_frame_on_write(p & ~4095u)) {
            st->smc_count++;
            st->fault_va = p & ~4095u;
            aot_invalidate_write_tlb(ctx);
            ctx->exec_gen++;
            return AOT_WR_SMC;
        }
        return AOT_WR_OK;
    }
    uint32_t p1, p2;
    if (!aot_translate_write(st, ctx, va, &p1) ||
        !aot_translate_write(st, ctx, (va | 4095ULL) + 1ULL, &p2))
        return AOT_WR_FAULT;
    for (int i = 0; i < n; i++) {
        uint32_t pi;
        aot_translate_write(st, ctx, va + (uint64_t)i, &pi);
        ram[pi] = (uint8_t)(v >> (i * 8));
    }
    int smc1 = aot_clear_code_frame_on_write(p1 & ~4095u);
    int smc2 = aot_clear_code_frame_on_write(p2 & ~4095u);
    if (smc1 || smc2) {
        st->smc_count++;
        st->fault_va = smc1 ? (p1 & ~4095u) : (p2 & ~4095u);
        aot_invalidate_write_tlb(ctx);
        ctx->exec_gen++;
        return AOT_WR_SMC;
    }
    return AOT_WR_OK;
}

int aot_probe_write(AotState *st, uint64_t va, int n) {
    AotCtx *ctx = aot_ctx(st);
    uint32_t p;
    if (!aot_translate_write(st, ctx, va, &p)) return 0;
    if ((int)(va & 4095u) + n > 4096 && !aot_translate_write(st, ctx, (va | 4095ULL) + 1ULL, &p)) return 0;
    return 1;
}
#endif /* CHRIX_AOT_DEFINE_RUNTIME (MMU slow paths) */
static __forceinline int aot_read1(AotState * restrict st, AotCtx * restrict ctx, uint64_t va, uint64_t *out) {
    uint64_t key = (va >> 12) | ctx->gen_shift;
    uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
    if (__builtin_expect(ctx->read_tag[idx] == key, 1)) {
        *out = *(const uint8_t *)(ctx->read_delta[idx] + (uintptr_t)va);
        return 1;
    }
    return aot_read_slow(st, va, 1, out);
}

static __forceinline int aot_read2(AotState * restrict st, AotCtx * restrict ctx, uint64_t va, uint64_t *out) {
    if (__builtin_expect((va & 4095u) <= 4094u, 1)) {
        uint64_t key = (va >> 12) | ctx->gen_shift;
        uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
        if (__builtin_expect(ctx->read_tag[idx] == key, 1)) {
            uint16_t v;
            __builtin_memcpy(&v, (const void *)(ctx->read_delta[idx] + (uintptr_t)va), 2);
            *out = v;
            return 1;
        }
    }
    return aot_read_slow(st, va, 2, out);
}

static __forceinline int aot_read4(AotState * restrict st, AotCtx * restrict ctx, uint64_t va, uint64_t *out) {
    if (__builtin_expect((va & 4095u) <= 4092u, 1)) {
        uint64_t key = (va >> 12) | ctx->gen_shift;
        uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
        if (__builtin_expect(ctx->read_tag[idx] == key, 1)) {
            uint32_t v;
            __builtin_memcpy(&v, (const void *)(ctx->read_delta[idx] + (uintptr_t)va), 4);
            *out = v;
            return 1;
        }
    }
    return aot_read_slow(st, va, 4, out);
}

static __forceinline int aot_read8(AotState * restrict st, AotCtx * restrict ctx, uint64_t va, uint64_t *out) {
    if (__builtin_expect((va & 4095u) <= 4088u, 1)) {
        uint64_t key = (va >> 12) | ctx->gen_shift;
        uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
        if (__builtin_expect(ctx->read_tag[idx] == key, 1)) {
            uint64_t v;
            __builtin_memcpy(&v, (const void *)(ctx->read_delta[idx] + (uintptr_t)va), 8);
            *out = v;
            return 1;
        }
    }
    return aot_read_slow(st, va, 8, out);
}

/* Hot inline checked writes (1/2/4/8 bytes) — WriteTag NEVER caches code pages */
static __forceinline int aot_write1(AotState * restrict st, AotCtx * restrict ctx, uint64_t va, uint64_t v) {
    uint64_t key = (va >> 12) | ctx->write_gen_shift;
    uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
    if (__builtin_expect(ctx->write_tag[idx] == key, 1)) {
        *(uint8_t *)(ctx->write_delta[idx] + (uintptr_t)va) = (uint8_t)v;
        return AOT_WR_OK;
    }
    return aot_write_slow(st, va, 1, v);
}

static __forceinline int aot_write2(AotState * restrict st, AotCtx * restrict ctx, uint64_t va, uint64_t v) {
    if (__builtin_expect((va & 4095u) <= 4094u, 1)) {
        uint64_t key = (va >> 12) | ctx->write_gen_shift;
        uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
        if (__builtin_expect(ctx->write_tag[idx] == key, 1)) {
            uint16_t u = (uint16_t)v;
            __builtin_memcpy((void *)(ctx->write_delta[idx] + (uintptr_t)va), &u, 2);
            return AOT_WR_OK;
        }
    }
    return aot_write_slow(st, va, 2, v);
}

static __forceinline int aot_write4(AotState * restrict st, AotCtx * restrict ctx, uint64_t va, uint64_t v) {
    if (__builtin_expect((va & 4095u) <= 4092u, 1)) {
        uint64_t key = (va >> 12) | ctx->write_gen_shift;
        uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
        if (__builtin_expect(ctx->write_tag[idx] == key, 1)) {
            uint32_t u = (uint32_t)v;
            __builtin_memcpy((void *)(ctx->write_delta[idx] + (uintptr_t)va), &u, 4);
            return AOT_WR_OK;
        }
    }
    return aot_write_slow(st, va, 4, v);
}

static __forceinline int aot_write8(AotState * restrict st, AotCtx * restrict ctx, uint64_t va, uint64_t v) {
    if (__builtin_expect((va & 4095u) <= 4088u, 1)) {
        uint64_t key = (va >> 12) | ctx->write_gen_shift;
        uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
        if (__builtin_expect(ctx->write_tag[idx] == key, 1)) {
            __builtin_memcpy((void *)(ctx->write_delta[idx] + (uintptr_t)va), &v, 8);
            return AOT_WR_OK;
        }
    }
    return aot_write_slow(st, va, 8, v);
}

static __forceinline int aot_read16(AotState * restrict st, AotCtx * restrict ctx, uint64_t va, uint64_t *lo, uint64_t *hi) {
    if (__builtin_expect((va & 4095u) <= 4080u, 1)) {
        uint64_t key = (va >> 12) | ctx->gen_shift;
        uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
        if (__builtin_expect(ctx->read_tag[idx] == key, 1)) {
            const uint8_t *ptr = (const uint8_t *)(ctx->read_delta[idx] + (uintptr_t)va);
            __builtin_memcpy(lo, ptr, 8);
            __builtin_memcpy(hi, ptr + 8, 8);
            return 1;
        }
    }
    uint64_t a = 0, b = 0;
    if (!aot_read_slow(st, va, 8, &a) || !aot_read_slow(st, va + 8, 8, &b)) return 0;
    *lo = a; *hi = b;
    return 1;
}

static __forceinline int aot_write16(AotState * restrict st, AotCtx * restrict ctx, uint64_t va, uint64_t lo, uint64_t hi) {
    if (__builtin_expect((va & 4095u) <= 4080u, 1)) {
        uint64_t key = (va >> 12) | ctx->write_gen_shift;
        uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
        if (__builtin_expect(ctx->write_tag[idx] == key, 1)) {
            uint8_t *ptr = (uint8_t *)(ctx->write_delta[idx] + (uintptr_t)va);
            __builtin_memcpy(ptr, &lo, 8);
            __builtin_memcpy(ptr + 8, &hi, 8);
            return AOT_WR_OK;
        }
    }
    uint32_t p1, p2;
    if (!aot_translate_write(st, ctx, va, &p1)) return AOT_WR_FAULT;
    if ((va & 4095u) > 4080u && !aot_translate_write(st, ctx, (va | 4095ULL) + 1ULL, &p2)) return AOT_WR_FAULT;
    int s1 = aot_write_slow(st, va, 8, lo);
    if (s1 == AOT_WR_FAULT) return AOT_WR_FAULT;
    int s2 = aot_write_slow(st, va + 8, 8, hi);
    return (s2 == AOT_WR_FAULT) ? AOT_WR_FAULT : (s1 | s2);
}

/* Exact RFLAGS helpers — compiled away by Clang -O3 whenever dead */
static __forceinline uint32_t aot_pf(uint8_t v) {
    return ((__builtin_popcount((unsigned)v) & 1) == 0) ? RFL_PF : 0u;
}
static __forceinline uint32_t aot_flags8(uint8_t v) {
    return (v == 0 ? RFL_ZF : 0u) | ((v & 0x80u) ? RFL_SF : 0u) | aot_pf(v);
}
static __forceinline uint32_t aot_flags16(uint16_t v) {
    return (v == 0 ? RFL_ZF : 0u) | ((v & 0x8000u) ? RFL_SF : 0u) | aot_pf((uint8_t)v);
}
static __forceinline uint32_t aot_flags32(uint32_t v) {
    return (v == 0 ? RFL_ZF : 0u) | ((v & 0x80000000u) ? RFL_SF : 0u) | aot_pf((uint8_t)v);
}
static __forceinline uint32_t aot_flags64(uint64_t v) {
    return (v == 0 ? RFL_ZF : 0u) | ((v >> 63) ? RFL_SF : 0u) | aot_pf((uint8_t)v);
}

static __forceinline uint64_t aot_add64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint64_t v = a + b;
    uint32_t f = aot_flags64(v) | (v < a ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) >> 63) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint32_t aot_add32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t v = a + b;
    uint32_t f = aot_flags32(v) | (v < a ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) >> 31) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint16_t aot_add16_f(uint16_t a, uint16_t b, uint32_t *fl) {
    uint32_t s = (uint32_t)a + b; uint16_t v = (uint16_t)s;
    uint32_t f = aot_flags16(v) | (s > 0xffffu ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) & 0x8000u) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint8_t aot_add8_f(uint8_t a, uint8_t b, uint32_t *fl) {
    uint32_t s = (uint32_t)a + b; uint8_t v = (uint8_t)s;
    uint32_t f = aot_flags8(v) | (s > 0xffu ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) & 0x80u) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint64_t aot_sub64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint64_t v = a - b;
    uint32_t f = aot_flags64(v) | (a < b ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) >> 63) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint32_t aot_sub32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t v = a - b;
    uint32_t f = aot_flags32(v) | (a < b ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) >> 31) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint16_t aot_sub16_f(uint16_t a, uint16_t b, uint32_t *fl) {
    uint16_t v = (uint16_t)(a - b);
    uint32_t f = aot_flags16(v) | (a < b ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) & 0x8000u) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint8_t aot_sub8_f(uint8_t a, uint8_t b, uint32_t *fl) {
    uint8_t v = (uint8_t)(a - b);
    uint32_t f = aot_flags8(v) | (a < b ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) & 0x80u) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint64_t aot_adc64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint64_t c = (*fl & RFL_CF); uint64_t v = a + b + c;
    uint32_t cf = (v < a || (c && v == a)) ? RFL_CF : 0u;
    uint32_t f = aot_flags64(v) | cf | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) >> 63) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint32_t aot_adc32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t c = (*fl & RFL_CF); uint32_t v = a + b + c;
    uint32_t cf = (v < a || (c && v == a)) ? RFL_CF : 0u;
    uint32_t f = aot_flags32(v) | cf | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) >> 31) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint64_t aot_sbb64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint64_t c = (*fl & RFL_CF); uint64_t v = a - b - c;
    uint32_t cf = (a < b || (c && a == b)) ? RFL_CF : 0u;
    uint32_t f = aot_flags64(v) | cf | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) >> 63) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint32_t aot_sbb32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t c = (*fl & RFL_CF); uint32_t v = a - b - c;
    uint32_t cf = (a < b || (c && a == b)) ? RFL_CF : 0u;
    uint32_t f = aot_flags32(v) | cf | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) >> 31) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint64_t aot_logic64_f(uint64_t v, uint32_t *fl) { *fl = (*fl & ~RFL_ARITH) | aot_flags64(v); return v; }
static __forceinline uint32_t aot_logic32_f(uint32_t v, uint32_t *fl) { *fl = (*fl & ~RFL_ARITH) | aot_flags32(v); return v; }
static __forceinline uint16_t aot_logic16_f(uint16_t v, uint32_t *fl) { *fl = (*fl & ~RFL_ARITH) | aot_flags16(v); return v; }
static __forceinline uint8_t  aot_logic8_f(uint8_t v, uint32_t *fl)   { *fl = (*fl & ~RFL_ARITH) | aot_flags8(v); return v; }

static __forceinline uint64_t aot_incdec_f(int is_dec, int w, uint64_t a, uint32_t *fl) {
    uint32_t mask = (RFL_PF | RFL_AF | RFL_ZF | RFL_SF | RFL_OF);
    if (w == 8) {
        uint64_t v = is_dec ? a - 1 : a + 1;
        uint32_t f = aot_flags64(v) | (((a ^ 1ULL ^ v) & 16u) ? RFL_AF : 0u) | (v == (is_dec ? 0x7fffffffffffffffULL : 0x8000000000000000ULL) ? RFL_OF : 0u);
        *fl = (*fl & ~mask) | f; return v;
    } else if (w == 4) {
        uint32_t x = (uint32_t)a, v = is_dec ? x - 1u : x + 1u;
        uint32_t f = aot_flags32(v) | (((x ^ 1u ^ v) & 16u) ? RFL_AF : 0u) | (v == (is_dec ? 0x7fffffffu : 0x80000000u) ? RFL_OF : 0u);
        *fl = (*fl & ~mask) | f; return v;
    } else if (w == 2) {
        uint16_t x = (uint16_t)a, v = (uint16_t)(is_dec ? x - 1u : x + 1u);
        uint32_t f = aot_flags16(v) | (((x ^ 1u ^ v) & 16u) ? RFL_AF : 0u) | (v == (is_dec ? 0x7fffu : 0x8000u) ? RFL_OF : 0u);
        *fl = (*fl & ~mask) | f; return v;
    } else {
        uint8_t x = (uint8_t)a, v = (uint8_t)(is_dec ? x - 1u : x + 1u);
        uint32_t f = aot_flags8(v) | (((x ^ 1u ^ v) & 16u) ? RFL_AF : 0u) | (v == (is_dec ? 0x7fu : 0x80u) ? RFL_OF : 0u);
        *fl = (*fl & ~mask) | f; return v;
    }
}

static __forceinline uint64_t aot_shift_f(int k, int w, uint64_t v, int n, uint32_t *fl) {
    int bits = w * 8;
    n &= (bits == 64 ? 63 : 31);
    uint64_t mask = (w == 8) ? ~0ULL : ((1ULL << bits) - 1ULL);
    v &= mask;
    if (n == 0) return v;
    uint64_t sign = 1ULL << (bits - 1);
    if (k <= 1) { /* ROL=0, ROR=1 */
        int c = n % bits;
        uint64_t z = (c == 0) ? v : ((k == 0) ? ((v << c) | (v >> (bits - c))) : ((v >> c) | (v << (bits - c)))) & mask;
        uint32_t cf = (z & (k == 0 ? 1ULL : sign)) ? 1u : 0u;
        *fl = (*fl & ~RFL_CF) | cf;
        if (n == 1) {
            uint32_t of = (((z & sign) != 0) ^ (k == 0 ? cf : ((z & (sign >> 1)) != 0))) ? RFL_OF : 0u;
            *fl = (*fl & ~RFL_OF) | of;
        }
        return z;
    }
    uint64_t sv = (v & sign) ? (v | ~mask) : v;
    uint64_t z = (k == 4 ? (v << n) : k == 5 ? (v >> n) : (uint64_t)((int64_t)sv >> n)) & mask;
    uint32_t f = (w == 8) ? aot_flags64(z) : (w == 4) ? aot_flags32((uint32_t)z) : (w == 2) ? aot_flags16((uint16_t)z) : aot_flags8((uint8_t)z);
    if (n <= bits && (((k == 4 ? (v >> (bits - n)) : (v >> (n - 1))) & 1ULL) != 0)) f |= RFL_CF;
    if (n == 1 && (k == 4 ? (((z & sign) != 0) != ((f & RFL_CF) != 0)) : (k == 5 && (v & sign) != 0))) f |= RFL_OF;
    uint32_t clr = RFL_CF | RFL_PF | RFL_ZF | RFL_SF | (n == 1 ? RFL_OF : 0u);
    *fl = (*fl & ~clr) | f;
    return z;
}

static __forceinline uint64_t aot_imul_f(int w, uint64_t a, uint64_t b, uint32_t *fl) {
    if (w == 8) {
        __int128 prod = (__int128)(int64_t)a * (__int128)(int64_t)b;
        int64_t lo = (int64_t)prod;
        uint32_t ov = ((__int128)lo != prod) ? (RFL_CF | RFL_OF) : 0u;
        *fl = (*fl & ~(RFL_CF | RFL_OF)) | ov;
        return (uint64_t)lo;
    } else if (w == 4) {
        int64_t prod = (int64_t)(int32_t)a * (int64_t)(int32_t)b;
        int32_t lo = (int32_t)prod;
        uint32_t ov = ((int64_t)lo != prod) ? (RFL_CF | RFL_OF) : 0u;
        *fl = (*fl & ~(RFL_CF | RFL_OF)) | ov;
        return (uint32_t)lo;
    } else {
        int32_t prod = (int32_t)(int16_t)a * (int32_t)(int16_t)b;
        int16_t lo = (int16_t)prod;
        uint32_t ov = ((int32_t)lo != prod) ? (RFL_CF | RFL_OF) : 0u;
        *fl = (*fl & ~(RFL_CF | RFL_OF)) | ov;
        return (uint16_t)lo;
    }
}

static __forceinline int aot_cond(uint32_t fl, int c) {
    int s = (fl & RFL_SF) != 0, o = (fl & RFL_OF) != 0, z = (fl & RFL_ZF) != 0, cf = (fl & RFL_CF) != 0;
    int yes;
    switch (c >> 1) {
        case 0: yes = o; break;
        case 1: yes = cf; break;
        case 2: yes = z; break;
        case 3: yes = cf | z; break;
        case 4: yes = s; break;
        case 5: yes = (fl & RFL_PF) != 0; break;
        case 6: yes = s != o; break;
        default: yes = (s != o) | z; break;
    }
    return (c & 1) ? !yes : yes;
}

/* Checked hardware-atomic RMW & mul/div/ucomi helpers (defined once in runtime TU, called from shards) */
int aot_cmpxchg_mem(AotState *st, uint64_t va, int w, uint64_t *rax_io, uint64_t src, uint32_t *fl);
int aot_xadd_mem(AotState *st, uint64_t va, int w, uint64_t *src_io, uint32_t *fl);
int aot_xchg_mem(AotState *st, uint64_t va, int w, uint64_t *reg_io);
int aot_muldiv(int sub, int w, uint64_t *rax, uint64_t *rdx, uint64_t op, uint32_t *fl);
void aot_ucomi_f64(double a, double b, int quiet, uint32_t *fl, uint32_t *mxcsr, int *unmasked_xm);
void aot_ucomi_f32(float a, float b, int quiet, uint32_t *fl, uint32_t *mxcsr, int *unmasked_xm);

#ifdef CHRIX_AOT_DEFINE_RUNTIME
/* Compact freestanding SHA-256 for 4 KiB code page cryptographic verification */
static const uint32_t g_sha256_k[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t aot_rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void aot_sha256_block(uint32_t h[8], const uint8_t b[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)b[i*4]<<24)|((uint32_t)b[i*4+1]<<16)|((uint32_t)b[i*4+2]<<8)|b[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = aot_rotr32(w[i-15],7)^aot_rotr32(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = aot_rotr32(w[i-2],17)^aot_rotr32(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0],bb=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = aot_rotr32(e,6)^aot_rotr32(e,11)^aot_rotr32(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + g_sha256_k[i] + w[i];
        uint32_t S0 = aot_rotr32(a,2)^aot_rotr32(a,13)^aot_rotr32(a,22);
        uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
        uint32_t t2 = S0 + maj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=bb; bb=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=bb; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static void aot_sha256_4k(const uint8_t *page, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    for (int off = 0; off < 4096; off += 64) aot_sha256_block(h, page + off);
    uint8_t pad[64];
    __builtin_memset(pad, 0, sizeof(pad));
    pad[0] = 0x80u;
    pad[62] = 0x80u; /* 4096 * 8 = 32768 = 0x8000 bits */
    aot_sha256_block(h, pad);
    for (int i = 0; i < 8; i++) {
        out[i*4+0]=(uint8_t)(h[i]>>24); out[i*4+1]=(uint8_t)(h[i]>>16);
        out[i*4+2]=(uint8_t)(h[i]>>8);  out[i*4+3]=(uint8_t)h[i];
    }
}

/* Lookup a 4 KiB page SHA-256 in the compiled hash table; returns page_idx or -1 */
static int32_t aot_lookup_page_sha(const uint8_t sha[32]) {
    if (g_aot_page_count == 0) return -1;
    uint32_t h;
    __builtin_memcpy(&h, sha, 4);
    uint32_t mask = g_aot_page_hash_mask;
    uint32_t slot = h & mask;
    for (;;) {
        uint32_t val = g_aot_page_hash_buckets[slot];
        if (val == 0) return -1;
        uint32_t idx = val - 1u;
        const uint8_t *cand = g_aot_pages[idx].sha256;
        uint64_t a0,a1,a2,a3,b0,b1,b2,b3;
        __builtin_memcpy(&a0, sha+0, 8);  __builtin_memcpy(&b0, cand+0, 8);
        __builtin_memcpy(&a1, sha+8, 8);  __builtin_memcpy(&b1, cand+8, 8);
        __builtin_memcpy(&a2, sha+16, 8); __builtin_memcpy(&b2, cand+16, 8);
        __builtin_memcpy(&a3, sha+24, 8); __builtin_memcpy(&b3, cand+24, 8);
        if (((a0^b0)|(a1^b1)|(a2^b2)|(a3^b3)) == 0) return (int32_t)idx;
        slot = (slot + 1u) & mask;
    }
}

/* Verify physical frame against compiled AOT pages; sets *needs_mark_code=1 if newly marked */
static int32_t aot_verify_frame(AotState *st, uint32_t frame, int *needs_mark_code) {
    uint32_t pg = frame >> 12;
    if (pg >= AOT_MAX_PAGES || frame == st->ram_zero) return -1;
    uint32_t fg = __atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE);
    int32_t cached = __atomic_load_n(&g_frame_page_id[pg], __ATOMIC_ACQUIRE);
    if (cached != 0 && __atomic_load_n(&g_frame_page_gen[pg], __ATOMIC_ACQUIRE) == fg) {
        if (cached > 0 && !aot_is_code_frame(frame)) {
            aot_set_code_frame(frame);
            *needs_mark_code = 1;
        }
        return (cached > 0) ? (cached - 1) : -1;
    }
    uint8_t sha[32];
    aot_sha256_4k(((const uint8_t *)(uintptr_t)st->ram_origin) + frame, sha);
    int32_t idx = aot_lookup_page_sha(sha);
    __atomic_store_n(&g_frame_page_gen[pg], fg, __ATOMIC_RELEASE);
    __atomic_store_n(&g_frame_page_id[pg], (idx >= 0) ? (idx + 1) : -1, __ATOMIC_RELEASE);
    if (idx >= 0) {
        if (!aot_is_code_frame(frame)) {
            aot_set_code_frame(frame);
            *needs_mark_code = 1;
        }
        return idx;
    }
    return -1;
}

static __attribute__((noinline)) int aot_dispatch_slow(AotState *st, AotCtx *ctx, uint64_t pc) {
    uint32_t frame;
    if (!aot_translate_exec(st, ctx, pc, &frame)) {
        st->exit_code = AOT_EXIT_FAULT;
        return AOT_EXIT_FAULT;
    }
    int need_mark = 0;
    int32_t pidx = aot_verify_frame(st, frame, &need_mark);
    if (need_mark) {
        aot_invalidate_write_tlb(ctx);
        st->new_code_frame = frame;
        st->exit_code = AOT_EXIT_MARKCODE;
        return AOT_EXIT_MARKCODE;
    }
    if (pidx < 0) {
        st->aot_fallbacks++;
        st->exit_code = AOT_EXIT_FALLBACK;
        return AOT_EXIT_FALLBACK;
    }
    const AotPageDesc *pd = &g_aot_pages[pidx];
    uint64_t base_va = (pc & ~4095ULL) - (uint64_t)pd->page_vaddr_off;
    uint32_t mod_off = (uint32_t)(pc - base_va);

    /* Binary search entry within this page's sorted entries */
    uint32_t lo = pd->entry_start, hi = pd->entry_start + pd->entry_count;
    const AotEntryDesc *found = NULL;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        uint32_t fo = g_aot_entries[mid].func_off;
        if (fo == mod_off) { found = &g_aot_entries[mid]; break; }
        if (fo < mod_off) lo = mid + 1u; else hi = mid;
    }
    if (!found) {
        st->aot_fallbacks++;
        st->exit_code = AOT_EXIT_FALLBACK;
        return AOT_EXIT_FALLBACK;
    }
    /* For multi-page functions, verify every spanned VA page maps to its matching AOT page SHA-256 */
    for (uint32_t sp = found->page_span_lo; sp <= found->page_span_hi; sp++) {
        if ((int32_t)sp == pidx) continue;
        uint64_t sp_va = base_va + (uint64_t)g_aot_pages[sp].page_vaddr_off;
        uint32_t sp_frame;
        if (!aot_translate_exec(st, ctx, sp_va, &sp_frame)) {
            st->aot_fallbacks++;
            st->exit_code = AOT_EXIT_FALLBACK;
            return AOT_EXIT_FALLBACK;
        }
        int sp_mark = 0;
        int32_t sp_idx = aot_verify_frame(st, sp_frame, &sp_mark);
        if (sp_mark) {
            aot_invalidate_write_tlb(ctx);
            st->new_code_frame = sp_frame;
            st->exit_code = AOT_EXIT_MARKCODE;
            return AOT_EXIT_MARKCODE;
        }
        if ((uint32_t)sp_idx != sp) {
            st->aot_fallbacks++;
            st->exit_code = AOT_EXIT_FALLBACK;
            return AOT_EXIT_FALLBACK;
        }
    }
    uint32_t h = (uint32_t)((pc * 0x9e3779b1u) >> 16) & AOT_PC_CACHE_MK;
    ctx->pc_cache[h].pc = pc;
    ctx->pc_cache[h].base_va = base_va;
    ctx->pc_cache[h].gen = ctx->exec_gen;
    ctx->pc_cache[h].fn = found->fn;
    ctx->pc_cache[h].entry_id = found->entry_id;
    st->aot_entries++;
    return found->fn(st, ctx, base_va, found->entry_id);
}

/* Checked hardware-atomic RMW helpers (SMP-safe with Linux kernel futexes) */
int aot_cmpxchg_mem(AotState *st, uint64_t va, int w, uint64_t *rax_io, uint64_t src, uint32_t *fl) {
    AotCtx *ctx = aot_ctx(st);
    if (!aot_probe_write(st, va, w)) return AOT_WR_FAULT;
    uint64_t old = 0;
    if ((va & 4095u) + (uint32_t)w <= 4096u) {
        uint32_t p;
        if (!aot_translate_write(st, ctx, va, &p)) return AOT_WR_FAULT;
        uint8_t *ptr = ((uint8_t *)(uintptr_t)st->ram_origin) + p;
        if (w == 8 && (p & 7u) == 0) {
            uint64_t exp = *rax_io;
            int eq = __atomic_compare_exchange_n((uint64_t *)ptr, &exp, src, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp;
            aot_sub64_f(*rax_io, old, fl);
            if (!eq) *rax_io = old;
        } else if (w == 4 && (p & 3u) == 0) {
            uint32_t exp = (uint32_t)*rax_io;
            int eq = __atomic_compare_exchange_n((uint32_t *)ptr, &exp, (uint32_t)src, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp;
            aot_sub32_f((uint32_t)*rax_io, (uint32_t)old, fl);
            if (!eq) *rax_io = (uint32_t)old;
        } else if (w == 2 && (p & 1u) == 0) {
            uint16_t exp = (uint16_t)*rax_io;
            int eq = __atomic_compare_exchange_n((uint16_t *)ptr, &exp, (uint16_t)src, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp;
            aot_sub16_f((uint16_t)*rax_io, (uint16_t)old, fl);
            if (!eq) *rax_io = (*rax_io & ~0xffffULL) | (uint16_t)old;
        } else if (w == 1) {
            uint8_t exp = (uint8_t)*rax_io;
            int eq = __atomic_compare_exchange_n((uint8_t *)ptr, &exp, (uint8_t)src, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp;
            aot_sub8_f((uint8_t)*rax_io, (uint8_t)old, fl);
            if (!eq) *rax_io = (*rax_io & ~0xffULL) | (uint8_t)old;
        } else {
            if (!aot_read_slow(st, va, w, &old)) return AOT_WR_FAULT;
            uint64_t mask = (w == 8) ? ~0ULL : ((1ULL << (w * 8)) - 1ULL);
            uint64_t a = *rax_io & mask;
            if (w == 8) aot_sub64_f(a, old, fl);
            else if (w == 4) aot_sub32_f((uint32_t)a, (uint32_t)old, fl);
            else if (w == 2) aot_sub16_f((uint16_t)a, (uint16_t)old, fl);
            else aot_sub8_f((uint8_t)a, (uint8_t)old, fl);
            if (a == old) return aot_write_slow(st, va, w, src);
            int stw = aot_write_slow(st, va, w, old);
            if (w == 4) *rax_io = (uint32_t)old;
            else if (w < 4) *rax_io = (*rax_io & ~mask) | old;
            else *rax_io = old;
            return stw;
        }
        if (aot_clear_code_frame_on_write(p & ~4095u)) {
            st->smc_count++; st->fault_va = p & ~4095u; aot_invalidate_write_tlb(ctx); ctx->exec_gen++;
            return AOT_WR_SMC;
        }
        return AOT_WR_OK;
    }
    if (!aot_read_slow(st, va, w, &old)) return AOT_WR_FAULT;
    uint64_t mask = (w == 8) ? ~0ULL : ((1ULL << (w * 8)) - 1ULL);
    uint64_t a = *rax_io & mask;
    if (w == 8) aot_sub64_f(a, old, fl);
    else if (w == 4) aot_sub32_f((uint32_t)a, (uint32_t)old, fl);
    else if (w == 2) aot_sub16_f((uint16_t)a, (uint16_t)old, fl);
    else aot_sub8_f((uint8_t)a, (uint8_t)old, fl);
    if (a == old) return aot_write_slow(st, va, w, src);
    int stw = aot_write_slow(st, va, w, old);
    if (w == 4) *rax_io = (uint32_t)old;
    else if (w < 4) *rax_io = (*rax_io & ~mask) | old;
    else *rax_io = old;
    return stw;
}

int aot_xadd_mem(AotState *st, uint64_t va, int w, uint64_t *src_io, uint32_t *fl) {
    AotCtx *ctx = aot_ctx(st);
    if (!aot_probe_write(st, va, w)) return AOT_WR_FAULT;
    uint64_t add = *src_io, old = 0;
    if ((va & 4095u) + (uint32_t)w <= 4096u) {
        uint32_t p;
        if (!aot_translate_write(st, ctx, va, &p)) return AOT_WR_FAULT;
        uint8_t *ptr = ((uint8_t *)(uintptr_t)st->ram_origin) + p;
        if (w == 8 && (p & 7u) == 0) { old = __atomic_fetch_add((uint64_t *)ptr, add, __ATOMIC_SEQ_CST); aot_add64_f(old, add, fl); *src_io = old; }
        else if (w == 4 && (p & 3u) == 0) { old = __atomic_fetch_add((uint32_t *)ptr, (uint32_t)add, __ATOMIC_SEQ_CST); aot_add32_f((uint32_t)old, (uint32_t)add, fl); *src_io = (uint32_t)old; }
        else if (w == 2 && (p & 1u) == 0) { old = __atomic_fetch_add((uint16_t *)ptr, (uint16_t)add, __ATOMIC_SEQ_CST); aot_add16_f((uint16_t)old, (uint16_t)add, fl); *src_io = (*src_io & ~0xffffULL) | (uint16_t)old; }
        else if (w == 1) { old = __atomic_fetch_add((uint8_t *)ptr, (uint8_t)add, __ATOMIC_SEQ_CST); aot_add8_f((uint8_t)old, (uint8_t)add, fl); *src_io = (*src_io & ~0xffULL) | (uint8_t)old; }
        else goto fallback_xadd;
        if (aot_clear_code_frame_on_write(p & ~4095u)) {
            st->smc_count++; st->fault_va = p & ~4095u; aot_invalidate_write_tlb(ctx); ctx->exec_gen++;
            return AOT_WR_SMC;
        }
        return AOT_WR_OK;
    }
fallback_xadd:
    if (!aot_read_slow(st, va, w, &old)) return AOT_WR_FAULT;
    uint64_t res = (w == 8) ? aot_add64_f(old, add, fl) : (w == 4) ? aot_add32_f((uint32_t)old, (uint32_t)add, fl) : (w == 2) ? aot_add16_f((uint16_t)old, (uint16_t)add, fl) : aot_add8_f((uint8_t)old, (uint8_t)add, fl);
    int stw = aot_write_slow(st, va, w, res);
    if (stw == AOT_WR_FAULT) return AOT_WR_FAULT;
    if (w == 8) *src_io = old;
    else if (w == 4) *src_io = (uint32_t)old;
    else if (w == 2) *src_io = (*src_io & ~0xffffULL) | (uint16_t)old;
    else *src_io = (*src_io & ~0xffULL) | (uint8_t)old;
    return stw;
}

int aot_xchg_mem(AotState *st, uint64_t va, int w, uint64_t *reg_io) {
    AotCtx *ctx = aot_ctx(st);
    if (!aot_probe_write(st, va, w)) return AOT_WR_FAULT;
    uint64_t val = *reg_io, old = 0;
    if ((va & 4095u) + (uint32_t)w <= 4096u) {
        uint32_t p;
        if (!aot_translate_write(st, ctx, va, &p)) return AOT_WR_FAULT;
        uint8_t *ptr = ((uint8_t *)(uintptr_t)st->ram_origin) + p;
        if (w == 8 && (p & 7u) == 0) { old = __atomic_exchange_n((uint64_t *)ptr, val, __ATOMIC_SEQ_CST); *reg_io = old; }
        else if (w == 4 && (p & 3u) == 0) { old = __atomic_exchange_n((uint32_t *)ptr, (uint32_t)val, __ATOMIC_SEQ_CST); *reg_io = (uint32_t)old; }
        else if (w == 2 && (p & 1u) == 0) { old = __atomic_exchange_n((uint16_t *)ptr, (uint16_t)val, __ATOMIC_SEQ_CST); *reg_io = (*reg_io & ~0xffffULL) | (uint16_t)old; }
        else if (w == 1) { old = __atomic_exchange_n((uint8_t *)ptr, (uint8_t)val, __ATOMIC_SEQ_CST); *reg_io = (*reg_io & ~0xffULL) | (uint8_t)old; }
        else goto fallback_xchg;
        if (aot_clear_code_frame_on_write(p & ~4095u)) {
            st->smc_count++; st->fault_va = p & ~4095u; aot_invalidate_write_tlb(ctx); ctx->exec_gen++;
            return AOT_WR_SMC;
        }
        return AOT_WR_OK;
    }
fallback_xchg:
    if (!aot_read_slow(st, va, w, &old)) return AOT_WR_FAULT;
    int stw = aot_write_slow(st, va, w, val);
    if (stw == AOT_WR_FAULT) return AOT_WR_FAULT;
    if (w == 8) *reg_io = old;
    else if (w == 4) *reg_io = (uint32_t)old;
    else if (w == 2) *reg_io = (*reg_io & ~0xffffULL) | (uint16_t)old;
    else *reg_io = (*reg_io & ~0xffULL) | (uint8_t)old;
    return stw;
}

/* Freestanding 128-by-64 unsigned division (zero __udivti3/__divti3 CRT dependency) */
static int aot_udiv128_64(uint64_t hi, uint64_t lo, uint64_t d, uint64_t *q_out, uint64_t *r_out) {
    if (d == 0 || hi >= d) return 1; /* div by 0 or quotient overflow */
    uint64_t q = 0, rem = hi;
    for (int i = 63; i >= 0; i--) {
        uint64_t carry = rem >> 63;
        rem = (rem << 1) | ((lo >> i) & 1ULL);
        if (carry || rem >= d) { rem -= d; q |= (1ULL << i); }
    }
    *q_out = q; *r_out = rem;
    return 0;
}

int aot_muldiv(int sub, int w, uint64_t *rax, uint64_t *rdx, uint64_t op, uint32_t *fl) {
    if (sub <= 5) { /* 4=MUL, 5=IMUL */
        int sg = (sub == 5);
        int bits = w * 8;
        uint64_t mask = (w == 8) ? ~0ULL : ((1ULL << bits) - 1ULL);
        uint64_t a = *rax & mask, b = op & mask;
        __uint128_t prod;
        int ov;
        if (sg) {
            int64_t sa = (w == 8) ? (int64_t)a : (w == 4) ? (int64_t)(int32_t)a : (w == 2) ? (int64_t)(int16_t)a : (int64_t)(int8_t)a;
            int64_t sb = (w == 8) ? (int64_t)b : (w == 4) ? (int64_t)(int32_t)b : (w == 2) ? (int64_t)(int16_t)b : (int64_t)(int8_t)b;
            __int128 sp = (__int128)sa * (__int128)sb;
            prod = (__uint128_t)sp;
            uint64_t lo = (uint64_t)prod & mask;
            int64_t slo = (w == 8) ? (int64_t)lo : (w == 4) ? (int64_t)(int32_t)lo : (w == 2) ? (int64_t)(int16_t)lo : (int64_t)(int8_t)lo;
            ov = (sp != (__int128)slo);
        } else {
            prod = (__uint128_t)a * (__uint128_t)b;
            ov = ((uint64_t)(prod >> bits) & mask) != 0;
        }
        uint64_t lo = (uint64_t)prod & mask, hi = (uint64_t)(prod >> bits) & mask;
        if (w == 1) *rax = (*rax & ~0xffffULL) | (uint16_t)prod;
        else if (w == 2) { *rax = (*rax & ~0xffffULL) | lo; *rdx = (*rdx & ~0xffffULL) | hi; }
        else if (w == 4) { *rax = (uint32_t)lo; *rdx = (uint32_t)hi; }
        else { *rax = lo; *rdx = hi; }
        *fl = (*fl & ~(RFL_CF | RFL_OF)) | (ov ? (RFL_CF | RFL_OF) : 0u);
        return 0;
    }
    /* 6=DIV, 7=IDIV */
    int sg = (sub == 7);
    int bits = w * 8;
    uint64_t mask = (w == 8) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t d = op & mask;
    if (d == 0) return 1;
    uint64_t q = 0, rem = 0;
    if (w < 8) {
        uint64_t raw = (w == 1) ? (uint16_t)*rax : (((*rdx & mask) << bits) | (*rax & mask));
        if (sg) {
            int sh = 64 - 2 * bits;
            int64_t a = ((int64_t)(raw << sh)) >> sh;
            int64_t b = (w == 4) ? (int64_t)(int32_t)d : (w == 2) ? (int64_t)(int16_t)d : (int64_t)(int8_t)d;
            if (a == (-9223372036854775807LL - 1LL) && b == -1) return 1;
            int64_t v = a / b;
            int64_t bound = 1LL << (bits - 1);
            if (v < -bound || v >= bound) return 1;
            q = (uint64_t)v & mask;
            rem = (uint64_t)(a % b) & mask;
        } else {
            uint64_t v = raw / d;
            if (v > mask) return 1;
            q = v;
            rem = raw % d;
        }
    } else if (!sg) {
        if (aot_udiv128_64(*rdx, *rax, d, &q, &rem)) return 1;
    } else {
        uint64_t hi = *rdx, lo = *rax;
        int neg_a = (int)(hi >> 63), neg_b = (int)(d >> 63);
        if (neg_a) { lo = ~lo + 1ULL; hi = ~hi + (lo == 0 ? 1ULL : 0ULL); }
        uint64_t ud = neg_b ? (0ULL - d) : d;
        uint64_t uq = 0, ur = 0;
        if (aot_udiv128_64(hi, lo, ud, &uq, &ur)) return 1;
        int neg_q = neg_a ^ neg_b;
        if (neg_q) { if (uq > 0x8000000000000000ULL) return 1; q = 0ULL - uq; }
        else { if (uq >= 0x8000000000000000ULL) return 1; q = uq; }
        rem = neg_a ? (0ULL - ur) : ur;
    }
    if (w == 1) *rax = (*rax & ~0xffffULL) | (rem << 8) | q;
    else if (w == 2) { *rax = (*rax & ~0xffffULL) | q; *rdx = (*rdx & ~0xffffULL) | rem; }
    else if (w == 4) { *rax = (uint32_t)q; *rdx = (uint32_t)rem; }
    else { *rax = q; *rdx = rem; }
    return 0;
}

void aot_ucomi_f64(double a, double b, int quiet, uint32_t *fl, uint32_t *mxcsr, int *unmasked_xm) {
    uint64_t ba, bb; __builtin_memcpy(&ba, &a, 8); __builtin_memcpy(&bb, &b, 8);
    int nan_a = ((ba & 0x7ff0000000000000ULL) == 0x7ff0000000000000ULL) && ((ba & 0x000fffffffffffffULL) != 0);
    int nan_b = ((bb & 0x7ff0000000000000ULL) == 0x7ff0000000000000ULL) && ((bb & 0x000fffffffffffffULL) != 0);
    int snan = (nan_a && !(ba & 0x0008000000000000ULL)) || (nan_b && !(bb & 0x0008000000000000ULL));
    uint32_t exc = 0;
    if (nan_a || nan_b) {
        if (!quiet || snan) exc |= 1u;
    } else {
        int den_a = ((ba & 0x7ff0000000000000ULL) == 0) && ((ba & 0x000fffffffffffffULL) != 0);
        int den_b = ((bb & 0x7ff0000000000000ULL) == 0) && ((bb & 0x000fffffffffffffULL) != 0);
        if (den_a || den_b) exc |= 2u;
    }
    if (exc) {
        *mxcsr |= exc;
        if (exc & ~((*mxcsr >> 7) & 63u)) { *unmasked_xm = 1; return; }
    }
    uint32_t f = (nan_a || nan_b) ? (RFL_ZF | RFL_PF | RFL_CF) : (a == b) ? RFL_ZF : (a < b) ? RFL_CF : 0u;
    *fl = (*fl & ~RFL_ARITH) | f;
}

void aot_ucomi_f32(float a, float b, int quiet, uint32_t *fl, uint32_t *mxcsr, int *unmasked_xm) {
    uint32_t ba, bb; __builtin_memcpy(&ba, &a, 4); __builtin_memcpy(&bb, &b, 4);
    int nan_a = ((ba & 0x7f800000u) == 0x7f800000u) && ((ba & 0x007fffffu) != 0);
    int nan_b = ((bb & 0x7f800000u) == 0x7f800000u) && ((bb & 0x007fffffu) != 0);
    int snan = (nan_a && !(ba & 0x00400000u)) || (nan_b && !(bb & 0x00400000u));
    uint32_t exc = 0;
    if (nan_a || nan_b) {
        if (!quiet || snan) exc |= 1u;
    } else {
        int den_a = ((ba & 0x7f800000u) == 0) && ((ba & 0x007fffffu) != 0);
        int den_b = ((bb & 0x7f800000u) == 0) && ((bb & 0x007fffffu) != 0);
        if (den_a || den_b) exc |= 2u;
    }
    if (exc) {
        *mxcsr |= exc;
        if (exc & ~((*mxcsr >> 7) & 63u)) { *unmasked_xm = 1; return; }
    }
    uint32_t f = (nan_a || nan_b) ? (RFL_ZF | RFL_PF | RFL_CF) : (a == b) ? RFL_ZF : (a < b) ? RFL_CF : 0u;
    *fl = (*fl & ~RFL_ARITH) | f;
}

/* Exported DLL entrypoints called via normal P/Invoke from native/x64/Engine.Aot.cs */
__declspec(dllexport) uint32_t chrix_aot_abi_version(void) { return AOT_ABI_VERSION; }
__declspec(dllexport) uint32_t chrix_aot_page_count(void)  { return g_aot_page_count; }
__declspec(dllexport) uint32_t chrix_aot_entry_count(void) { return g_aot_entry_count; }
__declspec(dllexport) void chrix_aot_mark_code_frame(uint32_t vcpu_id, uint32_t frame) {
    aot_set_code_frame(frame);
    if (vcpu_id < AOT_MAX_VCPUS) aot_invalidate_write_tlb(&g_ctxs[vcpu_id]);
}
__declspec(dllexport) void chrix_aot_invalidate_frame(uint32_t frame) {
    aot_clear_code_frame_on_write(frame);
}
__declspec(dllexport) int chrix_aot_run(AotState *st) {
    AotCtx *ctx = aot_ctx(st);
    aot_sync_context(st, ctx);
    st->steps_done = 0;
    st->exit_code = AOT_EXIT_BUDGET;
    while (st->budget > st->poll_at && st->budget >= 512ULL) {
        uint64_t pc = st->rip;
        uint32_t h = (uint32_t)((pc * 0x9e3779b1u) >> 16) & AOT_PC_CACHE_MK;
        AotPcCache *c = &ctx->pc_cache[h];
        int rc;
        if (__builtin_expect(c->pc == pc && c->gen == ctx->exec_gen, 1)) {
            st->aot_entries++;
            rc = c->fn(st, ctx, c->base_va, c->entry_id);
        } else {
            rc = aot_dispatch_slow(st, ctx, pc);
        }
        if (__builtin_expect(rc == AOT_CONT, 1)) continue;
        st->exit_code = (uint32_t)rc;
        return rc;
    }
    st->exit_code = AOT_EXIT_BUDGET;
    return AOT_EXIT_BUDGET;
}
#endif /* CHRIX_AOT_DEFINE_RUNTIME */

#endif /* CHRIX_AOT_RUNTIME_H */
