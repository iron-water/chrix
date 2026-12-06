/* Diagnostic fixture on the real pinned kwemu native C ABI. No host syscall forwarding. */
#include "kw_emu.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static _Alignas(4096) unsigned char mem[7*4096];
static _Alignas(16) unsigned char state[KW_CPU_SIZE];
static struct kw_regs r;
static uint32_t pending;
extern uint32_t kw_debug_run_ref(struct kw_cpu *,struct kw_regs *);
static int wall;
static uint64_t quantum;
static const uint32_t words[]={0xd28000e0,0x91001400,0xd2801588,0xd4000001,0xd1009400,0xd2800ba8,0xd4000001};
static uint64_t now(uint64_t retired) {
    if(!wall) return 1000+quantum*retired;
    struct timespec t; if(clock_gettime(CLOCK_MONOTONIC,&t)) exit(1);
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}
static void pte(unsigned page,unsigned index,uint64_t value) { memcpy(mem+4096*page+8*index,&value,8); }
int main(int argc,char **argv) {
    if(argc!=2 || kw_abi_version()!=KW_ABI_VERSION) return 2;
    int fault=!strcmp(argv[1],"fault"),ref=!strcmp(argv[1],"ref"); wall=!strcmp(argv[1],"wall");
    if(!wall && !fault && !ref && strcmp(argv[1],"7") && strcmp(argv[1],"13")) return 2;
    quantum=!strcmp(argv[1],"13")?13:7;
    struct kw_cpu *c=(struct kw_cpu*)state; kw_cpu_init(c); c->phys_base=(uintptr_t)mem;
    for(unsigned i=1;i<=3;i++) pte(i,0,((uint64_t)(i+1)<<10)|1);
    pte(4,4,(5u<<10)|0x5b); /* page 0x4000: valid, user, accessed, RX; no W */
    memcpy(mem+5*4096,words,sizeof(words)); kw_set_pgd(c,4096); c->irq_pending=&pending;
    r.pc=fault?0x8000:0x4000; r.sp=0xb000; r.tpidr_el0=0x3450;
    setvbuf(stdout,NULL,_IOLBF,0);
    printf("{\"kind\":\"boot\",\"source\":\"%s\",\"abi\":%u,\"engine\":\"%s\",\"clock\":\"%s\",\"tick\":%u}\n",G0_SOURCE,kw_abi_version(),ref?"reference":"decoded",wall?"monotonic":"virtual",wall?0:(unsigned)quantum);
    int delivered=0;
    for(unsigned seq=1;seq<=10;seq++) {
        if(c->icount==2 && !delivered) pending=1;
        uint64_t pc=r.pc; unsigned word=0;
        if(pc>=0x4000 && pc<0x4000+sizeof(words)) word=words[(pc-0x4000)/4];
        c->budget=1; unsigned e=ref?kw_debug_run_ref(c,&r):kw_run(c,&r);
        const char *kind=e==KW_EV_INTERRUPT?"irq":e==KW_EV_BUDGET?"insn":e==KW_EV_SYSCALL?"syscall":e==KW_EV_FAULT?"fault":"unexpected";
        printf("{\"seq\":%u,\"kind\":\"%s\",\"t\":%"PRIu64",\"icount\":%"PRIu64",\"before\":%"PRIu64",\"pc\":%"PRIu64",\"word\":%u,\"x0\":%"PRIu64",\"x8\":%"PRIu64",\"sp\":%"PRIu64",\"tls\":%"PRIu64",\"faultVA\":%"PRIu64"}\n",
            seq,kind,now(c->icount),c->icount,pc,r.pc,word,r.x[0],r.x[8],r.sp,r.tpidr_el0,e==KW_EV_FAULT?c->ev.addr:0);
        if(e==KW_EV_INTERRUPT) { pending=0; delivered=1; }
        else if(e==KW_EV_SYSCALL && r.x[8]==172) r.x[0]=37; /* fixed guest PID */
        else if(e==KW_EV_SYSCALL && r.x[8]==93 && !r.x[0]) { puts("{\"kind\":\"exit\",\"reason\":\"guest-exit\",\"code\":0}"); return 0; }
        else if(e==KW_EV_FAULT && fault && r.pc==0x8000 && c->ev.access==KW_ACCESS_EXEC) { puts("{\"kind\":\"exit\",\"reason\":\"guest-exec-fault\",\"code\":23}"); return 23; }
        else if(e!=KW_EV_BUDGET) return 3;
    }
    return 4;
}
