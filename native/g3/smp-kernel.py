#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""W3 Native SMP + XFP4 TLS kernel overlay for Chrix (applied in the disposable build tree).

Replaces Wasm-specific globals (`current`, `kw_irq_flags`, `kw_irq_word`) and Wasm
`memory.atomic.wait32`/`notify` intrinsics with fast per-thread Win32 TLS + WaitOnAddress
host leaves in chrix-device-shim.dll. Works identically for both UP and CONFIG_SMP=y.
"""
from pathlib import Path
import re, subprocess, sys

k = Path(sys.argv[1]).resolve()


def orig(rel: str) -> str:
    return subprocess.check_output(["git", "-C", str(k), "show", "HEAD:" + rel]).decode()


def put(rel: str, text: str) -> None:
    p = k / rel
    b = text.encode("utf-8")
    if not p.exists() or p.read_bytes() != b:
        p.write_bytes(b)


def patch_current(rel: str, *pairs: tuple[str, str]) -> None:
    p = k / rel
    s = p.read_text(encoding="utf-8")
    for a, b in pairs:
        if a not in s and b in s:
            continue
        assert a in s, f"missing anchor in {rel}: {a!r}"
        s = s.replace(a, b)
    put(rel, s)


# 1. Extend chrix_host.h with per-vCPU TLS struct + 6 native SMP/XFP4 host leaf ops
host_h = """/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CHRIX_G1_HOST_H
#define CHRIX_G1_HOST_H
#include <asm/chrix_tls.h>
#ifdef _MSC_VER
#define G1_WIN
#else
#define G1_WIN __attribute__((ms_abi))
#endif
struct g1_host_ops {
    unsigned long long (G1_WIN *clock)(unsigned);
    void (G1_WIN *write)(const void *, unsigned);
    unsigned (G1_WIN *read)(void *, unsigned);
    void (G1_WIN *idle)(long long);
    void (G1_WIN *entropy)(void *, unsigned);
    void (G1_WIN *halt)(int);
    void *(G1_WIN *switch_to_task)(void *, void *, int, int, void *);
    int (G1_WIN *block)(unsigned, unsigned, unsigned long long, void *, unsigned);
    unsigned long long disk_sizes[2];
    unsigned long long image_reserved;
    unsigned long long ram_size;
    const char *cmdline;
    const void *cpio;
    unsigned long long cpio_size;
    unsigned long long heap_origin;
    struct chrix_vcpu_tls *(G1_WIN *vcpu_tls)(void);
    unsigned int (G1_WIN *cpu_count)(void);
    int (G1_WIN *cpu_start)(unsigned int cpu, void *idle_task, void *entry_fn);
    void (G1_WIN *stack_drop)(void *task);
    int (G1_WIN *atomic_wait32)(volatile unsigned int *addr, unsigned int expected, long long timeout_ns);
    unsigned int (G1_WIN *atomic_notify)(volatile unsigned int *addr, unsigned int count);
};
#endif
"""
put("arch/wasm/kernel/chrix_host.h", host_h)

# 2. Replace chrix_platform.c with SMP + XFP4 TLS-backed implementation (UP & SMP clean)
platform_c = r"""// SPDX-License-Identifier: GPL-2.0-only
#include <linux/init.h>
#include <linux/initrd.h>
#include <linux/memblock.h>
#include <linux/sched/task.h>
#include <linux/random.h>
#include <linux/fs.h>
#include <linux/smp.h>
#include <crypto/sha2.h>
#include <linux/start_kernel.h>
#include <asm/entry.h>
#include <asm/irq.h>
#include <asm/smp.h>
#include <asm/time.h>
#include <asm/wasm.h>
#include "chrix_host.h"

extern char chrix_image_start[];
static struct chrix_vcpu_tls boot_fallback_tls;
static const struct g1_host_ops *host;
unsigned long chrix_ram_base, chrix_image_base;
unsigned long chrix_reserved;
s64 chrix_fallback_timer_expiry = -1;

struct chrix_vcpu_tls *chrix_vcpu_tls(void)
{
    return host && host->vcpu_tls ? host->vcpu_tls() : &boot_fallback_tls;
}
EXPORT_SYMBOL(chrix_vcpu_tls);

void chrix_bind_ymmh(u64 *xcr0, u64 *ymmh)
{
    struct chrix_vcpu_tls *t = chrix_vcpu_tls();
    t->xcr0_ptr = (unsigned long long *)xcr0;
    t->ymmh_ptr = (unsigned long long *)ymmh;
}

void chrix_bind_timer(s64 *timer_ptr)
{
    chrix_vcpu_tls()->timer_expiry_ptr = (long long *)timer_ptr;
}

int chrix_atomic_wait32(volatile unsigned int *addr, unsigned int expected, long long timeout_ns)
{
    return host && host->atomic_wait32 ? host->atomic_wait32(addr, expected, timeout_ns) : 0;
}
EXPORT_SYMBOL(chrix_atomic_wait32);

unsigned int chrix_atomic_notify(volatile unsigned int *addr, unsigned int count)
{
    return host && host->atomic_notify ? host->atomic_notify(addr, count) : 0;
}
EXPORT_SYMBOL(chrix_atomic_notify);

void free_initmem(void) { }

__init G1_WIN void chrix_start(const struct g1_host_ops *ops)
{
    struct chrix_vcpu_tls *t;
    host = ops;
    t = chrix_vcpu_tls();
    t->current_task = &init_task;
    t->last_task = NULL;
    t->irq_word = &wasm_host_irqs;
    t->irq_flags = 0;
    t->cpu_id = 0;
    t->xcr0_ptr = NULL;
    t->ymmh_ptr = NULL;
    t->timer_expiry_ptr = &chrix_fallback_timer_expiry;
    chrix_image_base = (unsigned long)chrix_image_start;
    chrix_ram_base = ops->heap_origin;
    memory_start = 0;
    memory_end = ops->ram_size;
    chrix_reserved = ops->image_reserved;
    start_kernel();
}

unsigned long wasm_memory_size(void) { return memory_end >> 16; }
unsigned long wasm_memory_grow(unsigned long pages) { return -1UL; }
u64 wasm_cpu_clock_get_monotonic(void) { return host->clock(1); }
u64 wasm_clock_get_realtime(void) { return host->clock(0); }
void __noreturn wasm_halt(int code) { host->halt(code); __builtin_unreachable(); }
void __noreturn wasm_panic(const char *msg) { host->write(msg, strlen(msg)); host->write("\n", 1); wasm_halt(253); }
ssize_t wasm_console_write(const u8 *buf, size_t count) { host->write(buf, count); return count; }
ssize_t wasm_console_read(u8 *buf, size_t count) { return host->read(buf, count); }
void wasm_idle(long long ns) { host->idle(ns); }
void wasm_yield(void) { host->idle(0); }
u32 wasm_driver_console_size(void) { return (24U << 16) | 80; }
void wasm_dump_stacktrace(char *buf, unsigned long size) { if (size) buf[0] = 0; }
int wasm_snapshot_point(int r, const char *p, const unsigned long *m, unsigned long n) { return -EOPNOTSUPP; }
void __init wasm_setup_cmdline(void) { strscpy(boot_command_line, host->cmdline, COMMAND_LINE_SIZE); }

void __init wasm_load_initrd(void)
{
    if (!host->cpio_size) return;
    void *p = memblock_alloc(host->cpio_size, PAGE_SIZE);
    if (!p) panic("chrix: initramfs too large");
    memcpy(p, host->cpio, host->cpio_size);
    initrd_start = (unsigned long)p;
    initrd_end = initrd_start + host->cpio_size;
    initrd_below_start_ok = 1;
}

void __init setup_boot_rng(void)
{
    u8 seed[32];
    host->entropy(seed, sizeof(seed));
    add_bootloader_randomness(seed, sizeof(seed));
    memzero_explicit(seed, sizeof(seed));
}

int chrix_reseed(void *p, unsigned int n) { host->entropy(p, n); return 0; }

static void G1_WIN chrix_new_task(void *unused)
{
    __ret_from_fork((struct task_struct *)chrix_vcpu_tls()->last_task);
    wasm_panic("chrix: ret_from_fork returned");
}

struct task_struct *wasm_arch_switch(struct task_struct *prev, struct task_struct *next, int fresh, int dead)
{
    struct chrix_vcpu_tls *t = chrix_vcpu_tls();
    t->last_task = prev;
    t->current_task = next;
    host->switch_to_task(prev, next, fresh, dead, chrix_new_task);
    return (struct task_struct *)chrix_vcpu_tls()->last_task;
}

#ifdef CONFIG_SMP
static void G1_WIN chrix_secondary_trampoline(void *idle_ptr)
{
    struct task_struct *idle = (struct task_struct *)idle_ptr;
    struct chrix_vcpu_tls *t = chrix_vcpu_tls();
    t->current_task = idle;
    t->last_task = NULL;
    t->irq_word = kw_irq_word_of(idle->thread_info.cpu);
    t->irq_flags = 0;
    t->cpu_id = idle->thread_info.cpu;
    t->xcr0_ptr = NULL;
    t->ymmh_ptr = NULL;
    t->timer_expiry_ptr = &chrix_fallback_timer_expiry;
    kw_secondary_start();
}

unsigned long wasm_init_flag(void) { return 0; }

int wasm_cpu_count(void)
{
    unsigned int n = host && host->cpu_count ? host->cpu_count() : 1U;
    return n < 1U ? 1 : (int)n;
}

int wasm_cpu_start(int cpu, struct task_struct *idle)
{
    if (!host || !host->cpu_start)
        return -EOPNOTSUPP;
    return host->cpu_start((unsigned int)cpu, idle, chrix_secondary_trampoline);
}

void wasm_stack_drop(struct task_struct *task)
{
    if (host && host->stack_drop)
        host->stack_drop(task);
}
#endif

static int __init g1_sentinel(void)
{
    u8 buf[64], hash[SHA256_DIGEST_SIZE];
    loff_t pos = 0;
    struct file *f;
    ssize_t n;
    wait_for_initramfs();
    f = filp_open("/chrix-sentinel", O_RDONLY, 0);
    if (IS_ERR(f)) return 0;
    n = kernel_read(f, buf, sizeof(buf), &pos);
    filp_close(f, NULL);
    if (n <= 0 || n >= sizeof(buf)) panic("chrix: invalid sentinel");
    sha256(buf, n, hash);
    pr_notice("chrix: initramfs sentinel bytes=%zd sha256=%*phN\n", n, (int)sizeof(hash), hash);
    return 0;
}
late_initcall_sync(g1_sentinel);

struct kwblk_info { u64 size; u32 flags, block_size; } __packed;
struct kwblk_req { u32 dev, op; u64 sector, bytes; u32 nr_segs; s32 status; struct { u64 addr, len; } segs[128]; } __packed;
int wasm_driver_block_info(u32 dev, struct kwblk_info *info) { return -ENODEV; }
int wasm_driver_block_submit(struct kwblk_req *req) { return -ENODEV; }
struct kwblk_req *wasm_driver_block_reap(void) { return NULL; }
"""
put("arch/wasm/kernel/chrix_platform.c", platform_c)

# 2b. Self-contained zero-include TLS header (avoids bitops -> irqflags -> current -> page cycle)
put(
    "arch/wasm/include/asm/chrix_tls.h",
    """/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_WASM_CHRIX_TLS_H
#define _ASM_WASM_CHRIX_TLS_H
#ifndef __ASSEMBLER__
struct task_struct;
struct chrix_vcpu_tls {
\tstruct task_struct *current_task;
\tvoid *last_task;
\tunsigned int *irq_word;
\tunsigned int irq_flags;
\tunsigned int cpu_id;
\tunsigned long long *xcr0_ptr;
\tunsigned long long *ymmh_ptr;
\tlong long *timer_expiry_ptr;
};
extern struct chrix_vcpu_tls *chrix_vcpu_tls(void);
#endif
#endif
""",
)

# 3. arch/wasm/include/asm/current.h: per-vCPU TLS current_task (offset 0)
current_h = orig("arch/wasm/include/asm/current.h")
lo = current_h.index("static __always_inline")
hi = current_h.index("#define current", lo)
put(
    "arch/wasm/include/asm/current.h",
    current_h[:lo]
    + """#include <asm/chrix_tls.h>
static __always_inline struct task_struct *get_current(void) { return chrix_vcpu_tls()->current_task; }

"""
    + current_h[hi:],
)

# 4. arch/wasm/include/asm/irqflags.h: TLS-backed irq_flags + irq_word under CONFIG_SMP
irqflags_h = orig("arch/wasm/include/asm/irqflags.h")
old_smp_block = """#include <asm/asm.h>

/*
 * SMP: the flag is a wasm global of the CPU's instance (entry.S), and so is
 * the address of the CPU's word of pending interrupts (asm/irq.h). Another
 * CPU waiting for an IPI to be handled (a TLB shootdown, a function call)
 * needs this CPU to poll, so enabling interrupts delivers what is pending,
 * as hardware would (kw_irq_enable_pending(), irq.c).
 */
__ASM_DECL(kw_irq_flags, "i32")
__ASM_DECL(kw_irq_word, iLONG)

#define arch_local_save_flags arch_local_save_flags
static __always_inline unsigned long arch_local_save_flags(void)
{
\tunsigned int flags;

\t__asm__ volatile("global.get kw_irq_flags\\n\\t"
\t\t\t "local.set %0" : "=r"(flags));
\treturn flags;
}

static __always_inline void kw_irq_flags_set(unsigned long flags)
{
\t__asm__ volatile("local.get %0\\n\\t"
\t\t\t "global.set kw_irq_flags" : : "r"((unsigned int)flags) : "memory");
}

/* This CPU's word of pending interrupts and IPIs (non-zero: something to take). */
static __always_inline unsigned int kw_irq_pending(void)
{
\tconst volatile unsigned int *word;

\t__asm__ volatile("global.get kw_irq_word\\n\\t"
\t\t\t "local.set %0" : "=r"(word));
\treturn *word;
}"""
new_smp_block = """#include <asm/chrix_tls.h>

#define arch_local_save_flags arch_local_save_flags
static __always_inline unsigned long arch_local_save_flags(void)
{
\treturn chrix_vcpu_tls()->irq_flags;
}

static __always_inline void kw_irq_flags_set(unsigned long flags)
{
\t*(volatile unsigned int *)&chrix_vcpu_tls()->irq_flags = (unsigned int)flags;
}

static __always_inline unsigned int kw_irq_pending(void)
{
\tconst volatile unsigned int *word = chrix_vcpu_tls()->irq_word;
\treturn word ? *word : 0U;
}"""
assert old_smp_block in irqflags_h, "irqflags.h SMP anchor mismatch"
put("arch/wasm/include/asm/irqflags.h", irqflags_h.replace(old_smp_block, new_smp_block))

# 5. arch/wasm/kernel/irq.c: TLS irq_word + host atomic wait/notify + CPU-0 device poll
patch_current(
    "arch/wasm/kernel/irq.c",
    (
        "#include <asm/wasm.h>",
        "#include <asm/wasm.h>\nextern int chrix_atomic_wait32(volatile unsigned int *, unsigned int, long long);\nextern unsigned int chrix_atomic_notify(volatile unsigned int *, unsigned int);",
    ),
    (
        "__builtin_wasm_memory_atomic_notify((int *)word, ~0U);",
        "chrix_atomic_notify((volatile unsigned int *)word, ~0U);",
    ),
    (
        """static u32 *kw_this_irq_word(void)
{
\tu32 *word;

\t__asm__ volatile("global.get kw_irq_word\\n\\t"
\t\t\t "local.set %0" : "=r"(word));
\treturn word;
}""",
        """static u32 *kw_this_irq_word(void)
{
\treturn (u32 *)chrix_vcpu_tls()->irq_word;
}""",
    ),
    (
        "\tchrix_device_poll();",
        "#ifdef CONFIG_SMP\n\tif (raw_smp_processor_id() == 0)\n#endif\n\t\tchrix_device_poll();",
    ),
)
irq_s = (k / "arch/wasm/kernel/irq.c").read_text(encoding="utf-8")
if "chrix_atomic_wait32((volatile unsigned int *)kw_this_irq_word()" not in irq_s:
    irq_s2, n_irq = re.subn(
        r"__builtin_wasm_memory_atomic_wait32\(\(int \*\)kw_this_irq_word\(\),\s*0,\s*timeout\);",
        "chrix_atomic_wait32((volatile unsigned int *)kw_this_irq_word(), 0U, timeout);",
        irq_s,
    )
    assert n_irq == 1, f"irq.c atomic_wait32 match={n_irq}"
    put("arch/wasm/kernel/irq.c", irq_s2)

# 6. arch/wasm/kernel/smp.c: TLS irq_word_set + atomic_wait32 + compact 4 KiB per-CPU adapter alloc
patch_current(
    "arch/wasm/kernel/smp.c",
    (
        "#include <asm/wasm.h>",
        "#include <asm/wasm.h>\nextern int chrix_atomic_wait32(volatile unsigned int *, unsigned int, long long);",
    ),
    (
        "kw_cpus[cpu] = memblock_alloc_raw(KW_CPU_SIZE, SMP_CACHE_BYTES);",
        "kw_cpus[cpu] = memblock_alloc_raw(4096, SMP_CACHE_BYTES);",
    ),
    (
        """static void kw_irq_word_set(u32 *word)
{
\t__asm__ volatile("local.get %0\\n\\t"
\t\t\t "global.set kw_irq_word" : : "r"(word) : "memory");
}""",
        """static void kw_irq_word_set(u32 *word)
{
\tchrix_vcpu_tls()->irq_word = word;
}""",
    ),
    (
        "__builtin_wasm_memory_atomic_wait32(&never, 0, -1);",
        "chrix_atomic_wait32((volatile unsigned int *)&never, 0U, -1LL);",
    ),
)

# 7. arch/wasm/kernel/wait.c: TLS kw_word + atomic_wait32
patch_current(
    "arch/wasm/kernel/wait.c",
    (
        "#include <asm/wasm.h>",
        "#include <asm/wasm.h>\nextern int chrix_atomic_wait32(volatile unsigned int *, unsigned int, long long);",
    ),
    (
        """static __always_inline u32 *kw_word(void)
{
\tu32 *word;

\t__asm__ volatile("global.get kw_irq_word\\n\\t"
\t\t\t "local.set %0" : "=r"(word));
\treturn word;
}""",
        """static __always_inline u32 *kw_word(void)
{
\treturn (u32 *)chrix_vcpu_tls()->irq_word;
}""",
    ),
)
wait_s = (k / "arch/wasm/kernel/wait.c").read_text(encoding="utf-8")
if "chrix_atomic_wait32((volatile unsigned int *)word, cur," not in wait_s:
    wait_s2, n_wait = re.subn(
        r"__builtin_wasm_memory_atomic_wait32\(\(int \*\)word,\s*\(int\)cur,\s*\(u64\)READ_ONCE\(kw_spin_sleep_us\)\s*\*\s*NSEC_PER_USEC\);",
        "chrix_atomic_wait32((volatile unsigned int *)word, cur, (long long)((u64)READ_ONCE(kw_spin_sleep_us) * NSEC_PER_USEC));",
        wait_s,
    )
    assert n_wait == 1, f"wait.c atomic_wait32 match={n_wait}"
    put("arch/wasm/kernel/wait.c", wait_s2)

# 8. arch/wasm/kernel/park.c: atomic_wait32
patch_current(
    "arch/wasm/kernel/park.c",
    (
        "#include <asm/wasm.h>",
        "#include <asm/wasm.h>\nextern int chrix_atomic_wait32(volatile unsigned int *, unsigned int, long long);",
    ),
    (
        "__builtin_wasm_memory_atomic_wait32((int *)word, (int)cur, wait);",
        "chrix_atomic_wait32((volatile unsigned int *)word, cur, wait);",
    ),
)

# 9. arch/wasm/kernel/traps.c: bind per-CPU timer pointer before every kw_run()
patch_current(
    "arch/wasm/kernel/traps.c",
    (
        "#include <asm/wasm.h>",
        "#include <asm/time.h>\n#include <asm/wasm.h>\nextern void chrix_bind_timer(s64 *);\nextern void chrix_bind_ymmh(u64 *, u64 *);",
    ),
    (
        "ev = kw_run(cpu, &regs->user);",
        "chrix_bind_timer(&wasm_timer_expiry);\n\t\tev = kw_run(cpu, &regs->user);",
    ),
)

print("[smp-kernel] applied native TLS + SMP + XFP4 overlay cleanly")
