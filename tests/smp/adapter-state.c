/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Exact native adapter, two reserved CPU images, independent real host threads.
 * No guest vCPU or multicore Linux is implied by this scoped ownership check. */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kw_emu.h"
typedef void (__attribute__((ms_abi)) *yield_fn)(struct kw_cpu *,struct kw_regs *,uint64_t,uint64_t);
extern yield_fn g2_yield_hook;
extern uint32_t kw_debug_last_stop(struct kw_cpu *,uint64_t *);
struct task {struct kw_cpu *cpu;struct kw_regs regs;uint64_t serial,features,pc;int error;};
static struct task t[2];static pthread_barrier_t barrier;
static void __attribute__((ms_abi)) inspect(struct kw_cpu *cpu,struct kw_regs *regs,uint64_t seq,uint64_t flags){
    struct task *x=cpu==t[0].cpu?&t[0]:&t[1];if(cpu!=x->cpu||regs!=&x->regs||seq!=x->serial||flags!=x->features)x->error=1;regs->pc=x->pc;cpu->ev.kind=2;
}
static void *run(void *ptr){struct task *x=ptr;uint64_t generation=x->serial;
    for(unsigned i=0;i<4096;i++){
        if(x==t){kw_clear_reservation(x->cpu);generation+=UINT64_C(1)<<32;kw_flush_tlb_all(x->cpu);generation++;}
        else{kw_set_pgd(x->cpu,0x8000);kw_flush_tlb_range(x->cpu,3,9);generation+=UINT64_C(0x100000002);}
        x->serial=generation;x->pc+=4;if(i%64==0)pthread_barrier_wait(&barrier);
        if(kw_run(x->cpu,&x->regs)!=2)x->error=1;uint64_t actual;if(kw_debug_last_stop(x->cpu,&actual)!=2||actual!=x->pc)x->error=1;
    }return NULL;
}
int main(void){
    pthread_t threads[2];if(pthread_barrier_init(&barrier,NULL,2))return 1;g2_yield_hook=inspect;
    for(int i=0;i<2;i++){unsigned char *p=aligned_alloc(8,KW_CPU_SIZE+8);if(!p)return 2;memset(p,0,KW_CPU_SIZE+8);memset(p+KW_CPU_SIZE,0x5a,8);t[i].cpu=(void*)p;kw_cpu_init(t[i].cpu);t[i].features=i?255:1;t[i].serial=1;t[i].pc=i?0x8010:0x1010;if(kw_set_isa(t[i].cpu,i?255:65)!=t[i].features)return 3;}
    /* Establish independence serially before starting native threads. A shared-state
     * regression fails here, without needing to race on the old global variables. */
    for(int i=0;i<2;i++)if(kw_run(t[i].cpu,&t[i].regs)!=2||t[i].error)return 10;
    for(int i=0;i<2;i++)if(pthread_create(&threads[i],NULL,run,&t[i]))return 4;
    for(int i=0;i<2;i++){if(pthread_join(threads[i],NULL)||t[i].error)return 5;unsigned char *p=(void*)t[i].cpu;for(int k=0;k<8;k++)if(p[KW_CPU_SIZE+k]!=0x5a)return 6;}
    if(t[0].cpu->pgd!=0||t[1].cpu->pgd!=0x8000)return 7;kw_host_reset(t[0].cpu);t[0].serial+=UINT64_C(0x100000001);if(kw_run(t[0].cpu,&t[0].regs)!=2||kw_run(t[1].cpu,&t[1].regs)!=2)return 8;
    if(t[0].error||t[1].error)return 9;free(t[0].cpu);free(t[1].cpu);pthread_barrier_destroy(&barrier);puts("PASS two adapter CPU contexts: 8192 interleaved handoffs, separate PGD/features/epochs/last-PC, guards intact");return 0;
}
