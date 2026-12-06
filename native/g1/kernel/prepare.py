"""Materialize native-only overlays in an isolated checkout, never the reference tree."""
from pathlib import Path
import subprocess, sys

overlay=Path(__file__).resolve().parent
src=Path(sys.argv[1]).resolve()
def git(*args):
    return subprocess.check_output(['git','-C',src,*args],text=True)
if git('rev-parse','HEAD^{tree}').strip()!='d358427bea2270855259bd68ee02fd40c11fd702':
    raise SystemExit('need the exact G0.1 patched Linux tree')
if not (src.parent/'.chrix-g1-owned').is_file(): raise SystemExit('not the dedicated G1 build tree')
def original(name): return git('show','HEAD:'+name)
def write(name,data):
    p=src/name; text=data.encode();
    if not p.exists() or p.read_bytes()!=text: p.write_bytes(text)
def replace(name,changes):
    text=original(name)
    for old,new in changes:
        if old not in text: raise ValueError('upstream source mismatch: '+name+' '+old)
        text=text.replace(old,new)
    write(name,text)
a='arch/wasm/'; h=a+'include/asm/'; k=a+'kernel/'
write(a+'Makefile',(overlay/'Makefile').read_text());write(k+'chrix_platform.c',(overlay/'platform.c').read_text());write(k+'chrix_host.h',(overlay/'host.h').read_text())
replace('scripts/Makefile.clang',[(':= wasm-linux-musl',':= x86_64-linux-gnu')]);
# UAPI describes the guest, not the compiler's host. arm64 epoll_event is 16 bytes (data @8), not 12 (@4).
replace('include/uapi/linux/eventpoll.h',[('#ifdef __x86_64__','#if defined(__x86_64__) && !defined(CONFIG_WASM)')]);
replace(k+'Makefile',[(f'obj-y += {n}.o',('obj-y += chrix_platform.o' if n=='entry' else '# replaced by native platform')) for n in ('entry','head','random','wasi')]);
current=original(h+'current.h'); lo=current.index('static __always_inline'); hi=current.index('#define current',lo)
write(h+'current.h',current[:lo]+'''extern struct task_struct *chrix_current;
static __always_inline struct task_struct *get_current(void) { return chrix_current; }

'''+current[hi:])
replace(h+'asm.h',[('__ASM_DECL(__stack_pointer, iLONG)','/* Native host: no Wasm globals. */'),('__ASM_DECL(current, iLONG)','')]);
write(h+'string.h','/* SPDX-License-Identifier: GPL-2.0-only */\n/* Use generic lib/string.c for the native kernel. */\n');
replace(h+'wasm.h',[('__attribute__((import_module("unkernel"), import_name(#name)))','/* linked native interface */')]);
# Restore the original (including the park implementation used by upstream kwtest).
write(a+'Kconfig',original(a+'Kconfig'))
# The restore-only upstream RNG hook takes wasm32 offsets; the native build uses an ordinary pointer.
replace(k+'park.c',[('if (!wasi_random_get(wasi_ptr(kw_park_seed), sizeof(kw_park_seed)))','extern int chrix_reseed(void *, unsigned int);\n\tif (!chrix_reseed(kw_park_seed, sizeof(kw_park_seed)))')]);
replace(h+'page.h',[('#define PAGE_OFFSET\t\t(0UL)','#ifndef __ASSEMBLER__\nextern unsigned long chrix_ram_base;\n#endif\n#define PAGE_OFFSET (chrix_ram_base)'),('((void *)((unsigned long)(x)))','((void *)(chrix_ram_base + (unsigned long)(x)))'),('((unsigned long)(x))','((unsigned long)(x) - chrix_ram_base)'),('((unsigned long)(kaddr) >= memory_start && \\','(__pa(kaddr) >= memory_start && \\'),('(unsigned long)(kaddr) < memory_end','__pa(kaddr) < memory_end')]);
replace(a+'mm/tlb.c',[('cpu->phys_base = 0;', 'cpu->phys_base = chrix_ram_base;')]);
replace(a+'mm/fault.c',[('return (void *)((__page_val_to_pfn(v) << PAGE_SHIFT) |','return __va((__page_val_to_pfn(v) << PAGE_SHIFT) |')]);
setup=original(k+'setup.c');setup=setup[:setup.index('__visible unsigned long wasm_memory_size')]+setup[setup.index('void __init setup_arch'):];write(k+'setup.c',setup.replace('unsigned long kernel_end = PAGE_ALIGN(__pa(_end));','extern unsigned long chrix_reserved;\n\tunsigned long kernel_end = chrix_reserved;'));
replace(k+'vmlinux.lds.S',[('SECTIONS\n{','ENTRY(chrix_start)\nSECTIONS\n{'),('. = CONFIG_KERNEL_START;', '. = 0x18000000;\n chrix_image_start = .;'),('INIT_DATA_SECTION(16)', '. = ALIGN(PAGE_SIZE);\n INIT_DATA_SECTION(16)'),('__init_end = .;', '. = ALIGN(PAGE_SIZE);\n __init_end = .;'),('SCHED_TEXT','NOINSTR_TEXT\n SCHED_TEXT'),('_sdata = .;', '. = ALIGN(PAGE_SIZE);\n _sdata = .;')]);
