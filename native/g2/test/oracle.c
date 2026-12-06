// SPDX-License-Identifier: GPL-2.0-or-later
// Fixed, non-networked UP differential fixture. Write before/after ABI bytes and expected memory digest.
#include "kw_emu.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static _Alignas(4096) unsigned char ram[10*4096];static _Alignas(16) unsigned char state[KW_CPU_SIZE];
extern uint32_t kw_debug_run_ref(struct kw_cpu *,struct kw_regs *);
static uint64_t rng=0x34629e7d37f10b51ULL;
static uint32_t random_word(void){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;return (uint32_t)rng;}
static void writebuf(const void *p,size_t n){if(fwrite(p,1,n,stdout)!=n)exit(2);}
static void u32(uint32_t v){writebuf(&v,4);}static void u64(uint64_t v){writebuf(&v,8);}
static void pte(unsigned p,unsigned n,uint64_t x){memcpy(ram+4096*p+8*n,&x,8);}
static uint64_t digest(void){uint64_t h=14695981039346656037ULL;for(int i=0;i<8192;i++){h^=ram[6*4096+i];h*=1099511628211ULL;}return h;}
int main(void){
    const uint32_t codes[]={0x91000000,0x71000000,0x8b000000,0x2a000000,0xea000000,0xcb000000,0x9a800000,0x9b000000,0x1ac00800,0x93c00000,0x93400000,0x92000000,0x52800000,0xb2400000,0x34000000,0x36000000,0x54000000,0xd503201f,0xd4000001,0xd4200020,0xd53bd040,0x4e201c00,0x4e208400,0x1e602800,0xce608000,0xf9400080,0xf9000080,0xa9400480,0xa9000480,0x3dc00080,0x3d800080,0xb8e00080,0x885ffc80,0xffffffff,0x17fffffd};
    const uint32_t masks[]={0x003fffff,0x003fffff,0x001f7fff,0x001f7fff,0x001f7fff,0x001f7fff,0x001ff3ff,0x001f7fff,0x001f03ff,0x001fffff,0x003fffff,0x003fffff,0x001fffff,0x003fffff,0x00ffffff,0x01ffffff,0x00ffffef,0,0,0,31,0x001f03ff,0x001f03ff,0x001f03ff,0x001f03ff,0,0,0,0,0,0,0,0,0,0};
    _Static_assert(sizeof(codes)==sizeof(masks),"families"); struct kw_cpu *c=(void*)state;struct kw_regs r,before;
    writebuf("G2V1",4);u32(840);kw_cpu_init(c);c->phys_base=(uintptr_t)ram;
    for(unsigned i=1;i<=3;i++)pte(i,0,((uint64_t)(i+1)<<10)|1);pte(4,4,(5ULL<<10)|0x5b);
    for(unsigned i=0;i<840;i++){
        unsigned j=i%(sizeof(codes)/sizeof(*codes));uint32_t word=codes[j]|(random_word()&masks[j]);
        for(unsigned k=0;k<sizeof(r);k++)((unsigned char*)&r)[k]=random_word()>>24;
        r.pc=0x4000;r.fpcr&=0x03c00000;r.fpsr&=0x0800009f;r.nzcv&=0xf0000000;r.x[4]=0x6000+(i%4==0?4093:(i%4)*8);
        for(unsigned k=0;k<8192;k++)ram[6*4096+k]=(unsigned char)(k*73+i*11);
        uint64_t flags=(i&1)?0xd7:0x53;pte(4,6,(6ULL<<10)|0xd7);pte(4,7,(7ULL<<10)|flags);memcpy(ram+5*4096,&word,4);
        kw_set_pgd(c,4096);kw_clear_reservation(c);c->budget=1;c->icount=17;before=r;
        uint32_t ev=kw_debug_run_ref(c,&r);u32(word);u32((uint32_t)flags);writebuf(&before,sizeof(before));writebuf(&r,sizeof(r));u32(ev);u32(c->ev.access);u64(c->ev.addr);u64(c->ev.insn);u64(c->budget);u64(c->icount);u64(digest());
    }
    return ferror(stdout)!=0;
}
