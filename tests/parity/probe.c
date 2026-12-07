/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "sys.h"
static volatile unsigned char page[4096] __attribute__((aligned(4096)));
static volatile unsigned char input[4096];

static int pipe_modes(void){
    int fd[2]={-1,-1};char c=0;
    if(call3(PIPE,fd,0x40000000,0)!=-22 || fd[0]!=-1 || fd[1]!=-1)return 0;
#if defined(__x86_64__)
    if(call3(PIPE,fd,1<<16,0)!=-22 || fd[0]!=-1 || fd[1]!=-1)return 0; /* not the x86 packet flag */
    if(call3(22,fd,0,0) || call3(WR,fd[1],"p",1)!=1 || call3(RD,fd[0],&c,1)!=1 || c!='p')return 0;
    call3(CLOSE,fd[0],0,0);call3(CLOSE,fd[1],0,0);
#endif
    if(call3(PIPE,fd,PACKET|04000|02000000,0) || call3(RD,fd[0],&c,1)!=-11)return 0;
    /* A short packet read discards its remainder; it must not become a byte stream. */
    if(call3(WR,fd[1],"abc",3)!=3 || call3(WR,fd[1],"de",2)!=2 || call3(RD,fd[0],&c,1)!=1 || c!='a' ||
       call3(RD,fd[0],&c,1)!=1 || c!='d' || call3(RD,fd[0],&c,1)!=-11)return 0;
    return !call3(CLOSE,fd[0],0,0) && !call3(CLOSE,fd[1],0,0);
}
int run(void) {
    /* This ELF is always an ordinary process, including on WSL2. No reboot or host I/O. */
    if(call3(PID,0,0,0)<=1 || !pipe_modes() || !emit("PAIR-READY\n"))return 70;
    for(unsigned i=0;i<4096;i++)page[i]=0x31;
    for(unsigned i=0;i<128;i++){
        int fd[2],status=-1;unsigned char got=0;unsigned at=(i*31)&4095;
        if(call3(PIPE,fd,0,0))return 71;
        long child=call3(CLONE,17,0,0); /* SIGCHLD; no shared address space */
        if(child<0)return 72;
        if(!child){
            call3(CLOSE,fd[0],0,0);
            if(page[at]!=0x31)return 73;
            page[at]=(unsigned char)(i^0xab);unsigned char byte=page[at];
            return call3(WR,fd[1],&byte,1)==1?37:74;
        }
        call3(CLOSE,fd[1],0,0);
        if(call3(RD,fd[0],&got,1)!=1 || call3(CLOSE,fd[0],0,0))return 75;
        if(call3(WAIT,child,&status,0)!=child || status!=(37<<8) || got!=(unsigned char)(i^0xab) || page[at]!=0x31)return 76;
    }
    if(!emit("PAIR-PROCESS=128:COW:PIPE:37\n"))return 77;
    for(unsigned i=0;i<4096;i++)input[i]=(unsigned char)(i*37+11);
    unsigned crc=~0u;
    for(unsigned i=0;i<262144;i++){
        crc^=input[i&4095];
        for(unsigned b=0;b<8;b++)crc=(crc>>1)^(0xedb88320u & (0u-(crc&1u)));
    }
    if((~crc)!=0xc133e990u || !emit("PAIR-CRC32=262144:c133e990\n"))return 78;
    return 37;
}
