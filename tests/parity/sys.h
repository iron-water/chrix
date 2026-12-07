/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Linux LP64 ABIs; no host ISA probing, libc, target-specific workload or vDSO. */
#if defined(__x86_64__)
enum { RD=0, WR=1, CLOSE=3, PID=39, CLONE=56, EXEC=59, EXIT=60, WAIT=61, REBOOT=169, PIPE=293, PACKET=040000 };
static inline long sc(long n,long a,long b,long c,long d,long e){
    register long r10 __asm__("r10")=d,r8 __asm__("r8")=e;
    __asm__ volatile("syscall" : "+a"(n) : "D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8) : "rcx","r11","memory","cc");return n;
}
#elif defined(__aarch64__)
enum { RD=63, WR=64, CLOSE=57, PID=172, CLONE=220, EXEC=221, EXIT=93, WAIT=260, REBOOT=142, PIPE=59, PACKET=0200000 };
static inline long sc(long n,long a,long b,long c,long d,long e){
    register long x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x4 __asm__("x4")=e,x8 __asm__("x8")=n;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x8) : "memory","cc");return x0;
}
#else
#error This fixture requires the x86-64 or AArch64 Linux ABI.
#endif
#define call3(n,a,b,c) sc(n,(long)(a),(long)(b),(long)(c),0,0)
#define emit(literal) (call3(WR,1,literal,sizeof(literal)-1)==(long)(sizeof(literal)-1))
