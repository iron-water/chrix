/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include "test-oracle.h"
static uint64_t seed=0x4348524958;
static uint64_t sample(void){seed=seed*UINT64_C(6364136223846793005)+1;return seed;}
#define OP(code,name) case code: if(w==8)__asm__ volatile(name "q %%rcx,%%rax; pushfq; popq %1":"+a"(val),"=&r"(flags):"c"(b):"cc","memory");else __asm__ volatile(name "l %%ecx,%%eax; pushfq; popq %1":"+a"(val),"=&r"(flags):"c"(b):"cc","memory");break
int main(int argc,char **argv){uint8_t ops[]={1,9,33,41,49,57};uint64_t edges[]={0,1,15,16,UINT32_MAX,INT32_MAX,UINT64_MAX,INT64_MAX,UINT64_C(1)<<63};for(unsigned n=0;n<512;n++){
 int w=n&1?8:4,op=ops[n/2%6];uint64_t a=n<216?edges[n/12%9]:sample(),b=n<216?edges[(n/12+1+n/108)%9]:sample(),val=a,flags=0;
 switch(op){OP(1,"add");OP(9,"or");OP(33,"and");OP(41,"sub");OP(49,"xor");OP(57,"cmp");}
 unsigned mask=op==9||op==33||op==49?0x8c5:0x8d5;printf("%d %02x %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %03x %03x\n",w,op,a,b,val,(unsigned)flags&mask,mask);
}return argc!=1 || test_oracle(argv[0]);}
