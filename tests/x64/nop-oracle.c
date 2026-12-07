/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#define CASES(X) X(n11) X(n1) X(n2) X(n3) X(n4) X(n5) X(n6) X(n7) X(n8) X(n9) \
                 X(n10) X(n12) X(n13) X(n14) X(n15) X(nreg) X(nrip) X(nrex)
#define DECL(n) extern void n(unsigned long); extern const unsigned char n##_begin[],n##_end[];
CASES(DECL)
extern void nop_recover(void);
struct test { void (*call)(unsigned long); const unsigned char *begin,*end; };
#define ROW(n) {n,n##_begin,n##_end},
static const struct test cases[]={CASES(ROW)};
static const struct test *active;
static volatile sig_atomic_t stage;
static volatile greg_t before[NGREG],after_ip,after_flags;
enum { TF=0x100, RF=0x10000 };
enum { START, STEPPING, RETIRED, FETCH_FAULT };

static void observe(int sig,siginfo_t *info,void *context){
    greg_t *g=((ucontext_t *)context)->uc_mcontext.gregs;
    const unsigned char *ip=(void *)(uintptr_t)g[REG_RIP];
    int step=sig==SIGTRAP && info->si_code==TRAP_TRACE;
    if(stage==START && step && ip==active->begin){
        for(int i=REG_R8;i<=REG_EFL;i++)before[i]=g[i];
        stage=STEPPING;return;
    }
    if(stage!=STEPPING)_exit(81);
    for(int i=REG_R8;i<=REG_RSP;i++)if(g[i]!=before[i])_exit(82);
    if((g[REG_EFL]^before[REG_EFL]) & ~((greg_t)RF))_exit(83);
    if(step && ip==active->end){
        after_ip=g[REG_RIP];after_flags=g[REG_EFL];stage=RETIRED;
    }else if(sig==SIGSEGV && info->si_code==SEGV_ACCERR && active->call==n11 && ip==active->begin &&
             info->si_addr==n11_begin+10 && (g[REG_ERR]&16)){
        g[REG_RIP]=(greg_t)(uintptr_t)nop_recover;stage=FETCH_FAULT;
    }else _exit(84);
    g[REG_EFL]&=~((greg_t)(TF|RF));
}

int main(void){
    struct sigaction action={.sa_sigaction=observe,.sa_flags=SA_SIGINFO};
    if(sigemptyset(&action.sa_mask)||sigaction(SIGTRAP,&action,0)||sigaction(SIGSEGV,&action,0))return 1;
    unsigned char *page=(unsigned char *)n11_begin+10;
    if(sysconf(_SC_PAGESIZE)!=4096 || ((uintptr_t)page&4095))return 2;
    for(unsigned i=0;i<sizeof cases/sizeof *cases;i++)for(unsigned j=0;j<2;j++){
        active=cases+i;unsigned long flags=j?0xed7:0x202;int cut=active->call==n11?10:0;
        if(cut){
            if(mprotect(page,4096,PROT_READ))return 3;
            stage=START;active->call(flags|TF);
            if(stage!=FETCH_FAULT || mprotect(page,4096,PROT_READ|PROT_EXEC))return 4;
        }
        stage=START;active->call(flags|TF);
        if(stage!=RETIRED || (unsigned long)before[REG_EFL]!=(flags|TF))return 5;
        size_t len=(uintptr_t)after_ip-(uintptr_t)before[REG_RIP];
        if(len<1 || len>15)return 6;
        for(size_t k=0;k<len;k++)printf("%02x",active->begin[k]);
        printf(" %zu %lx %lx %d\n",len,flags,(unsigned long)after_flags & ~((unsigned long)TF),cut);
    }
    return ferror(stdout)!=0;
}
