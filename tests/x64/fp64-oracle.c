/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Raw scalar results and exception flags from the builder's real x86-64 CPU. */
#include <stdint.h>
#include <stdio.h>
#include <inttypes.h>
int main(void){const uint64_t cases[][2]={{0,0},{UINT64_C(1)<<63,0},{0x3ff0000000000000,0x4024000000000000},
    {0xbff0000000000000,0x4008000000000000},{0x7ff0000000000000,0},{0x7ff0000000000000,0x7ff0000000000000},
    {0x7fefffffffffffff,0x4000000000000000},{0x0010000000000000,0x3fe0000000000000},{1,0x3fe0000000000000},
    {0x7ff00000000000a3,0x3ff0000000000000},{0x7ff8000000000111,0xfff8000000020222},{0x3ff0000000000000,0x3ca0000000000000}};
    uint32_t saved;__asm__ volatile("stmxcsr %0":"=m"(saved));for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++)for(unsigned rc=0;rc<4;rc++)for(unsigned k=0;k<6;k++){
        uint32_t mx=0x1f80|(rc<<13),flags;uint64_t z;unsigned op=0;
#define STEP(h,mn) do{op=h;__asm__ volatile("ldmxcsr %[mx];movq %[a],%%xmm0;movq %[b],%%xmm1;" mn " %%xmm1,%%xmm0;movq %%xmm0,%[z];stmxcsr %[flags];ldmxcsr %[saved]" :[z]"=r"(z),[flags]"=m"(flags):[a]"r"(cases[i][0]),[b]"r"(cases[i][1]),[mx]"m"(mx),[saved]"m"(saved):"xmm0","xmm1","memory");}while(0)
        switch(k){case 0:STEP(0x58,"addsd");break;case 1:STEP(0x59,"mulsd");break;case 2:STEP(0x5c,"subsd");break;case 3:STEP(0x5e,"divsd");break;case 4:STEP(0x5d,"minsd");break;default:STEP(0x5f,"maxsd");break;}
        printf("%02x %08x %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %08x\n",op,mx,cases[i][0],cases[i][1],z,flags);
    }return 0;}
