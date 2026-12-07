/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <asm/prctl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

struct fx { unsigned char bytes[512]; } __attribute__((aligned(64)));
struct args { unsigned char *address; uint64_t gpr,flags; };
typedef void op(struct fx*,struct fx*,struct args*,struct fx*);
#define EXT(n) XONE(n##_xr) XONE(n##_xm)
#define BINARY(n) ONE(n##_r) ONE(n##_m) EXT(n)
#define SHIFT(n) BINARY(n) ONE(n##_i0) ONE(n##_i1) ONE(n##_i15) ONE(n##_i32) ONE(n##_i63) ONE(n##_i255) XONE(n##_xi)
#define ONE(n,...) extern op n; extern const unsigned char n##_begin[],n##_end[];
#define XONE(n,...) ONE(n)
#define X87(n,...) ONE(n)
#include "mmx-ops.inc"
#undef ONE
#undef XONE
#undef X87
struct instruction { const char *name;op *run;const unsigned char *start,*end;int bank; };
#define ONE(n,...) {#n,n,n##_begin,n##_end,0},
#define XONE(n,...) {#n,n,n##_begin,n##_end,1},
#define X87(n,...) {#n,n,n##_begin,n##_end,2},
static const struct instruction insns[]={
#include "mmx-ops.inc"
};
#undef ONE
#undef XONE
#undef X87
enum { OK, READ, WRITE, MF, AC, GP, SS };
static struct fx before,after,caller;
static volatile unsigned char stopped[416];
static const struct instruction *active;
static unsigned char *area;
static unsigned char *pfaddr;
static uintptr_t fsbase,gsbase;
static volatile sig_atomic_t fault,sicode;
extern void mmx_signal_entry(int,siginfo_t*,void*);
void mmx_observe(int sig,siginfo_t *info,void *ctx){
    ucontext_t *uc=ctx;greg_t *g=uc->uc_mcontext.gregs;
    if(fault!=OK||(uintptr_t)g[REG_RIP]!=(uintptr_t)active->start)_exit(81);
    if(sig==SIGFPE && g[REG_TRAPNO]==16 && info->si_addr==active->start)fault=MF;
    else if(sig==SIGSEGV && g[REG_TRAPNO]==14 && info->si_code==SEGV_ACCERR && info->si_addr==pfaddr)
        fault=g[REG_ERR]&2?WRITE:READ;
    else if(sig==SIGBUS && g[REG_TRAPNO]==17 && info->si_code==BUS_ADRALN && !info->si_addr)fault=AC;
    else if(sig==SIGSEGV && g[REG_TRAPNO]==13 && info->si_code==SI_KERNEL && !info->si_addr)fault=GP;
    else if(sig==SIGBUS && g[REG_TRAPNO]==12 && info->si_code==SI_KERNEL && !info->si_addr)fault=SS;
    else _exit(82);
    if(!uc->uc_mcontext.fpregs)_exit(87);
    const unsigned char *fp=(const unsigned char *)uc->uc_mcontext.fpregs;
    for(unsigned i=0;i<sizeof stopped;i++)stopped[i]=fp[i];
    sicode=info->si_code;g[REG_RIP]=(uintptr_t)active->end; /* native observer only */
}
static void hex(const void *p,size_t n){const unsigned char *s=p;for(size_t i=0;i<n;i++)printf("%02x",s[i]);}
static void put16(unsigned char *p,uint16_t x){memcpy(p,&x,2);}
static void put64(unsigned char *p,uint64_t x){memcpy(p,&x,8);}
static void physical_order(struct fx *p){
    /* On a faulting MMX store this host has produced both the incoming TOP and
       TOP=0 at the faulting RIP. Compare ALL physical 80-bit registers, FTW and
       other status bits, not the implementation-dependent logical stack rotation. */
    unsigned top=(p->bytes[3]>>3)&7;unsigned char st[128];memcpy(st,p->bytes+32,128);
    for(unsigned i=0;i<8;i++)memcpy(p->bytes+32+16*i,st+16*((i-top)&7),16);
    p->bytes[3]&=0xc7;
}
static unsigned rng=0xa1947c02;
static unsigned sample(void){rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng;}

static void emit(const struct instruction *t,unsigned seed,unsigned offset,int prot,unsigned pending,int wanted){
    unsigned char mem[32],*cell=area+offset;unsigned top=seed&7;
    struct args a={cell,UINT64_C(0xced432a08373ab01)+seed,(seed&1?0xed7:0x202)|(seed&8?0x40000:0)},original=a;
    uintptr_t target=wanted==GP||wanted==SS?UINT64_C(1)<<60:(uintptr_t)cell;
    a.address=(void*)(target-(t->run==using_fs?fsbase:t->run==using_gsbp?gsbase:0));
    active=t;fault=OK;sicode=0;pfaddr=offset<4096?area+4096:cell;memset(&before,0,sizeof before);memset(&after,0,sizeof after);
    put16(before.bytes,0x37f&~pending);
    put16(before.bytes+2,(top<<11)|(seed&1?0x4500:0)|(pending?0x8080|pending:0));before.bytes[4]=seed&1?0x53:0;
    uint32_t mx=seed&1?0x5f80:0x1f80;memcpy(before.bytes+24,&mx,4);
    for(int i=0;i<8;i++){
        unsigned char *st=before.bytes+32+i*16;for(int j=0;j<8;j++)st[j]=sample();
        put16(st+8,0x4000+i); /* identify physical slots even when the significand is identical */
    }
    for(int j=160;j<416;j++)before.bytes[j]=sample();
    for(int j=0;j<32;j++)mem[j]=sample();
    /* Physical mm5 is a variable shift count. Test a small count, the sign boundary,
       a high-bit-only count (must NOT be truncated to a byte), and arithmetic edges. */
    uint64_t v[]={1,15,32,63,64,UINT64_C(1)<<32,UINT64_C(0x8000800080008000),UINT64_MAX};
    put64(before.bytes+32+16*((5-top)&7),v[seed&7]);
    put64(before.bytes+160+16*13,v[seed&7]);put64(mem,v[seed&7]);
    if(!strncmp(t->name,"pcmpeq",6)||!strncmp(t->name,"pcmpgt",6)){
        /* Deliberate true AND false lanes even for 32-bit compares (random equality is vanishingly rare). */
        for(int half=0;half<2;half++){
            uint32_t x=0x8000ff00U+seed+half,y=0x7fffffffU-seed;
            unsigned char *src=before.bytes+160+16*13+8*half,*dst=before.bytes+160+16*9+8*half;
            memcpy(src,&x,4);memcpy(src+4,&y,4);memcpy(dst,&x,4);memcpy(dst+4,&x,4);
            memcpy(mem+8*half,src,8);
            if(!half){memcpy(before.bytes+32+16*((5-top)&7),src,8);memcpy(before.bytes+32+16*((2-top)&7),dst,8);}
        }
    }
    if((seed&7)==6){put64(before.bytes+32+16*((2-top)&7),v[6]);put64(before.bytes+160+16*9,v[6]);}
    if(t->run==loadcw){put16(mem,((uint16_t[]){0x37f,0x77f,0,0xffff,0x127e,0x83ff,0x345,0x67d})[top]);if(!pending)before.bytes[2]|=5;}
    memcpy(cell,mem,32);
    if(mprotect(area+4096,4096,prot))_exit(83);
    t->run(&before,&after,&a,&caller);
    if(mprotect(area+4096,4096,PROT_READ|PROT_WRITE)||fault!=wanted){fprintf(stderr,"%s: expected %d got %d at %u\n",t->name,wanted,fault,offset);_exit(84);}
    /* On a fault use the signal-frame state at the actual faulting RIP, rather than
       attributing any OS sigreturn/epilogue normalization to the faulting instruction. */
    if(fault!=OK)for(unsigned i=0;i<sizeof stopped;i++)after.bytes[i]=stopped[i];
    /* The FXSAVE hardware mask is a host property, not modified by any tested operation. */
    memset(after.bytes+28,0,4);
    if(fault!=OK && (t->run==store32||t->run==store64)){
        if((after.bytes[3]&0x38) && ((before.bytes[3]^after.bytes[3])&0x38))_exit(88);
        physical_order(&after);struct fx original_fx=before;physical_order(&original_fx);
        if(memcmp(&after,&original_fx,416))_exit(89);
    }
    if(a.flags!=original.flags)_exit(85);
    printf("%s ",t->name);hex(t->start,(uintptr_t)t->end-(uintptr_t)t->start);
    printf(" %u %d %d %d %" PRIx64 " %016" PRIx64 " %016" PRIx64 " ",offset,prot,fault,sicode,a.flags,original.gpr,a.gpr);
    hex(before.bytes,416);putchar(' ');hex(after.bytes,416);putchar(' ');hex(mem,32);putchar(' ');hex(cell,32);putchar('\n');
}
static const struct instruction *find(op *f){for(size_t n=0;n<sizeof insns/sizeof *insns;n++)if(insns[n].run==f)return insns+n;_exit(86);}
int main(int argc,char **argv){
    if(argc!=2)return 2;
    int bank=!strcmp(argv[1],"mmx")?0:!strcmp(argv[1],"sse2i")?1:!strcmp(argv[1],"x87env")?2:-1;if(bank<0)return 2;
    struct sigaction a={.sa_sigaction=mmx_signal_entry,.sa_flags=SA_SIGINFO};
    if(sysconf(_SC_PAGESIZE)!=4096||sigemptyset(&a.sa_mask)||sigaction(SIGFPE,&a,0)||sigaction(SIGSEGV,&a,0)||sigaction(SIGBUS,&a,0) ||
       syscall(SYS_arch_prctl,ARCH_GET_FS,&fsbase)||syscall(SYS_arch_prctl,ARCH_GET_GS,&gsbase))return 1;
    /* MAP_32BIT ensures the separately tested 67-prefix fixture addresses our own mapping. */
    area=mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_32BIT,-1,0);if(area==MAP_FAILED)return 1;
    for(size_t n=0;n<sizeof insns/sizeof *insns;n++)if(bank==insns[n].bank)for(unsigned i=0;i<8;i++)
        emit(insns+n,i,128,PROT_READ|PROT_WRITE,0,OK);
    if(bank==1)return ferror(stdout)!=0;
    if(bank==2){
        for(unsigned i=0;i<6;i++){
            emit(find(waitfp),3,128,3,1U<<i,MF);emit(find(loadcw),5,4095,0,1U<<i,MF);
            emit(find(clearfp),3,128,3,1U<<i,OK);emit(find(storecw),5,128,3,1U<<i,OK);
            emit(find(initfp),3,128,3,1U<<i,OK);emit(find(sw_ax),5,128,3,1U<<i,OK);
        }
        emit(find(loadcw),3,4095,0,0,READ);emit(find(storesw),3,4095,1,0,WRITE);
        emit(find(storecw),3,4095,1,0,WRITE);return ferror(stdout)!=0;
    }
    for(unsigned i=0;i<2;i++){
        emit(find(load64),3+i,4092,PROT_NONE,0,READ);emit(find(store64),3+i,4092,PROT_READ,0,WRITE);
        emit(find(load32),3+i,4092,PROT_NONE,0,OK);emit(find(store32),3+i,4092,PROT_READ,0,OK);
        emit(find(load32),3+i,4094,PROT_NONE,0,READ);emit(find(store32),3+i,4094,PROT_READ,0,WRITE);
        emit(find(punpcklbw_m),3+i,4092,PROT_NONE,0,OK);
        emit(find(punpckhbw_m),3+i,4092,PROT_NONE,0,READ);
        emit(find(paddw_m),3+i,4092,PROT_READ|PROT_WRITE,0,OK);
    }
    for(unsigned i=0;i<6;i++){
        emit(find(paddw_m),3,4092,PROT_NONE,1U<<i,MF);emit(find(clear_mmx),5,128,PROT_READ,1U<<i,MF);
    }
    emit(find(load64),11,129,3,0,AC);emit(find(store64),11,129,3,0,AC);emit(find(load32),11,129,3,0,AC);
    emit(find(load64),11,4092,0,0,AC);emit(find(store64),11,4092,1,0,AC);
    emit(find(load64),11,4100,0,0,AC);emit(find(store64),11,4100,1,0,AC);
    emit(find(punpcklbw_m),11,4092,0,0,OK);emit(find(load64),11,129,3,5,MF);
    emit(find(load64),3,128,3,0,GP);emit(find(store64),3,128,3,0,GP);emit(find(base13),3,128,3,0,GP);
    emit(find(basebp),3,128,3,0,SS);emit(find(ignored_ds),3,128,3,0,SS);emit(find(using_gsbp),3,128,3,0,GP);
    return ferror(stdout)!=0;
}
