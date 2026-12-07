/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
struct state {uint64_t g[6],flags,pad;unsigned char x[256],mem[32];} __attribute__((aligned(16)));
typedef void op(struct state *);
#define CASE(n,ignore,...) extern op n;extern unsigned char n##_begin[],n##_end[];
#include "loader-insns.inc"
#undef CASE
static const struct {op *run;unsigned char *begin,*end;unsigned ignore;} cases[]={
#define CASE(n,ignore,...) {n,n##_begin,n##_end,ignore},
#include "loader-insns.inc"
#undef CASE
};
static void hex(const void *p,size_t n){const unsigned char *b=p;for(size_t i=0;i<n;i++)printf("%02x",b[i]);}
typedef void memop(unsigned char*,const unsigned char*,unsigned char*);
extern memop aps_read,aps_write;
extern unsigned char aps_read_begin[],aps_read_end[],aps_write_begin[],aps_write_end[];
static unsigned char *pages,*start,*finish,initial[16];static volatile sig_atomic_t gp,store,seen;
static void fault(int sig,siginfo_t *info,void *context){
    ucontext_t *uc=context;greg_t *g=uc->uc_mcontext.gregs;
    if(sig!=SIGSEGV || seen || (uintptr_t)g[REG_RIP]!=(uintptr_t)start || !uc->uc_mcontext.fpregs)_exit(81);
    if(gp){if(g[REG_TRAPNO]!=13||info->si_addr!=NULL||info->si_code!=SI_KERNEL)_exit(82);}
    else if(g[REG_TRAPNO]!=14||info->si_addr!=pages+4096||info->si_code!=SEGV_ACCERR||!!(g[REG_ERR]&2)!=store)_exit(83);
    const unsigned char *x=(const unsigned char *)&uc->uc_mcontext.fpregs->_xmm[3];
    for(int i=0;i<16;i++)if(x[i]!=initial[i])_exit(84);
    seen=1;g[REG_RIP]=(uintptr_t)finish; /* reference-only recovery; guest faults never use this */
}
static int alignment(void){
    struct sigaction sa={.sa_sigaction=fault,.sa_flags=SA_SIGINFO};unsigned char saved[16],out[16];
    if(sysconf(_SC_PAGESIZE)!=4096||sigemptyset(&sa.sa_mask)||sigaction(SIGSEGV,&sa,NULL))return 1;
    pages=mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(pages==MAP_FAILED)return 1;
    for(int i=0;i<16;i++){initial[i]=0xd0+i;saved[i]=0x80-i;}
    for(store=0;store<=1;store++)for(int kind=0;kind<3;kind++){
        gp=kind!=2;seen=0;unsigned char *addr=pages+4096-(gp?8:0);
        start=store?aps_write_begin:aps_read_begin;finish=store?aps_write_end:aps_read_end;
        memcpy(addr,saved,16);if(mprotect(pages+4096,4096,kind==0?PROT_READ|PROT_WRITE:store?PROT_READ:PROT_NONE))return 1;
        (store?aps_write:aps_read)(addr,initial,out);
        if(mprotect(pages+4096,4096,PROT_READ|PROT_WRITE)||!seen||memcmp(saved,addr,16)||memcmp(out,initial,16))return 1;
        if(!gp){(store?aps_write:aps_read)(addr,initial,out);if(memcmp(store?addr:out,store?initial:saved,16))return 1;}
    }
    return munmap(pages,8192)!=0;
}
int main(void){
    if(alignment())return 1;
    uint32_t seed=0x9a26beef;
    for(unsigned n=0;n<sizeof cases/sizeof *cases;n++)for(int i=0;i<4;i++){
        struct state before,after;unsigned char *p=(void*)&before;
        for(unsigned j=0;j<sizeof before;j++){seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;p[j]=seed;}
        before.flags=i&1?0xed7:0x202;
        if(i==0){before.g[0]=0;before.g[1]=1;before.g[3]=2;}
        if(i==1){before.g[0]=INT64_MIN;before.g[1]=UINT64_MAX;before.g[3]=UINT64_MAX;}
        if(cases[n].run==udivq||cases[n].run==udivw){before.g[2]=i;before.g[1]=0x1237;}
        if(cases[n].run==sdivq){before.g[2]=(int64_t)before.g[0]<0?UINT64_MAX:0;before.g[1]=i&1?-7:13;}
        if(cases[n].run==sdivb){before.g[0]=(before.g[0]&~65535ULL)|(i&1?0xff03:0x0210);before.g[1]=i&1?-11:13;}
        if(cases[n].run==lockcmp&&i&1)memcpy(before.mem,&before.g[0],8);
        if(cases[n].run==cx8&&(i&1)){uint64_t v=((uint64_t)(uint32_t)before.g[2]<<32)|(uint32_t)before.g[0];memcpy(before.mem,&v,8);}
        /* Force both matching and nonmatching lanes for comparisons. */
        for(int j=0;j<16;j+=4)memcpy(before.x+7*16+j,before.x+16+j,2);
        after=before;cases[n].run(&after);after.flags&=~(uint64_t)cases[n].ignore;
        hex(cases[n].begin,(uintptr_t)cases[n].end-(uintptr_t)cases[n].begin);printf(" %x ",cases[n].ignore);
        hex(&before,sizeof before);putchar(' ');hex(&after,sizeof after);putchar('\n');
    }
    return ferror(stdout)!=0;
}
