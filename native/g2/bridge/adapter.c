/* SPDX-License-Identifier: GPL-2.0-or-later
 * The only CPU object linked to the frozen G1 Linux objects. No instruction handler lives here.
 */
#include "kw_emu.h"
#include <stddef.h>
#define MS __attribute__((ms_abi))
typedef void (MS *yield_fn)(struct kw_cpu *, struct kw_regs *,uint64_t,uint64_t);
yield_fn g2_yield_hook;
static uint64_t serial=1,features=255,last_pc;
uint32_t kw_abi_version(void){return KW_ABI_VERSION;}
uint64_t kw_isa_supported(void){return 255;}
uint64_t kw_set_isa(struct kw_cpu *c,uint64_t want){(void)c;features=want&255;if(!(features&8))features&=~64ULL;return features;}
void kw_cpu_init(struct kw_cpu *c){__builtin_memset(c,0,sizeof(*c));serial++;}
void kw_clear_reservation(struct kw_cpu *c){(void)c;/* exactly at kernel exception returns; conveyed on next yield */serial+=0x100000000ULL;}
void kw_set_pgd(struct kw_cpu *c,uint64_t pgd){c->pgd=pgd;serial+=0x100000001ULL;}
void kw_flush_tlb_all(struct kw_cpu *c){(void)c;serial++;}
void kw_flush_tlb_range(struct kw_cpu *c,uint64_t start,uint64_t end){(void)c;(void)start;(void)end;serial++;}
void kw_host_reset(struct kw_cpu *c){(void)c;serial+=0x100000001ULL;}
uint32_t kw_run(struct kw_cpu *c,struct kw_regs *r){g2_yield_hook(c,r,serial,features);last_pc=r->pc;return c->ev.kind;}
uint32_t kw_debug_last_stop(struct kw_cpu *c,uint64_t *pc){(void)c;*pc=last_pc;return 2;}
_Static_assert(sizeof(struct kw_regs)==800 && offsetof(struct kw_cpu,ev)==40 && sizeof(struct kw_event)==24,"ABI 4");
