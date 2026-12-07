/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

struct bank { unsigned char xmm[16][16]; uint64_t flags; };
typedef void operation(struct bank *,void *,uint64_t);
struct test { operation *run; const unsigned char *begin,*end; };
#define ALL(X) X(self) X(different) X(reverse) X(highsrc) X(highdst) X(bothhigh) X(frommem) X(displaced) X(loadu) X(storeu) X(regload) X(regstore)
#define DECL(n) extern operation n;extern const unsigned char n##_begin[],n##_end[];
#define ENTRY(n) {n,n##_begin,n##_end},
#define INDEX(n) case_##n,
ALL(DECL)
static const struct test cases[]={ALL(ENTRY)};
enum { ALL(INDEX) };
enum fault { OK, GP, PF_READ, PF_WRITE };
static volatile sig_atomic_t expected,seen;
static struct bank initial;
static const struct test *active;
static unsigned char *area;

static void observe(int sig,siginfo_t *info,void *context){
    ucontext_t *uc=context;greg_t *g=uc->uc_mcontext.gregs;
    if(sig!=SIGSEGV || expected==OK || seen || (uintptr_t)g[REG_RIP]!=(uintptr_t)active->begin ||
       ((uint64_t)g[REG_EFL]&~UINT64_C(0x10000))!=initial.flags || !uc->uc_mcontext.fpregs)_exit(81);
    if(expected==GP){
        if(g[REG_TRAPNO]!=13 || info->si_code!=SI_KERNEL || info->si_addr!=NULL)_exit(82);
    }else if(g[REG_TRAPNO]!=14 || info->si_code!=SEGV_ACCERR || info->si_addr!=area+4096 ||
             !!(g[REG_ERR]&2)!=(expected==PF_WRITE))_exit(83);
    const unsigned char *saved=(const unsigned char *)uc->uc_mcontext.fpregs->_xmm;
    for(size_t i=0;i<sizeof initial.xmm;i++)if(saved[i]!=((unsigned char *)initial.xmm)[i])_exit(84);
    seen=1;
    /* Only the reference handler: return to its epilogue to inspect uncommitted state. */
    g[REG_RIP]=(greg_t)(uintptr_t)active->end;
}
static void hex(const void *p,size_t n){const unsigned char *b=p;for(size_t i=0;i<n;i++)printf("%02x",b[i]);}
static unsigned random32=0x6789abcd;
static unsigned byte(void){random32^=random32<<13;random32^=random32>>17;random32^=random32<<5;return random32&255;}

static int row(const struct test *t,int offset,int prot,enum fault fault,int i){
    struct bank out;unsigned char data[16];
    active=t;expected=fault;seen=0;
    for(size_t n=0;n<sizeof initial.xmm;n++)((unsigned char *)initial.xmm)[n]=byte();
    for(unsigned n=0;n<16;n++)data[n]=byte();
    initial.flags=i&1?0xed7:0x202;out=initial;memcpy(area+offset,data,16);
    if(mprotect(area+4096,4096,prot))return 2;
    unsigned mxcsr,after;__asm__ volatile("stmxcsr %0":"=m"(mxcsr));
    t->run(&out,area+offset,initial.flags);
    if(mprotect(area+4096,4096,PROT_READ|PROT_WRITE))return 3;
    if(fault!=OK){
        if(!seen || memcmp(&initial,&out,sizeof out) || memcmp(area+offset,data,16))return 4;
        if(fault!=GP){expected=OK;t->run(&out,area+offset,initial.flags);} /* real retry */
    }
    __asm__ volatile("stmxcsr %0":"=m"(after));if(mxcsr!=after || out.flags!=initial.flags)return 5;
    hex(t->begin,(uintptr_t)t->end-(uintptr_t)t->begin);
    printf(" %d %d %s %" PRIx64 " %" PRIx64 " ",offset,prot,((const char*[]){"ok","gp","read","write"})[fault],initial.flags,out.flags);
    hex(initial.xmm,sizeof initial.xmm);putchar(' ');hex(out.xmm,sizeof out.xmm);putchar(' ');
    hex(data,16);putchar(' ');hex(area+offset,16);putchar('\n');return 0;
}
int main(void){
    struct sigaction a={.sa_sigaction=observe,.sa_flags=SA_SIGINFO};
    if(sysconf(_SC_PAGESIZE)!=4096||sigemptyset(&a.sa_mask)||sigaction(SIGSEGV,&a,NULL))return 1;
    area=mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(area==MAP_FAILED)return 1;
    for(size_t n=0;n<sizeof cases/sizeof *cases;n++)for(int i=0;i<4;i++){
        int unaligned=cases[n].run==loadu || cases[n].run==storeu;
        if(row(cases+n,unaligned?4095-7*(i%3):i&1?4080:128,PROT_READ|PROT_WRITE,OK,i))return 6;
    }
    for(int i=0;i<2;i++){
        if(row(&cases[case_frommem],4096,PROT_NONE,PF_READ,i) || row(&cases[case_frommem],4088,PROT_NONE,GP,i) ||
           row(&cases[case_frommem],4088,PROT_READ|PROT_WRITE,GP,i) || row(&cases[case_loadu],4088,PROT_NONE,PF_READ,i) ||
           row(&cases[case_storeu],4088,PROT_READ,PF_WRITE,i))return 7;
    }
    return ferror(stdout)!=0;
}
