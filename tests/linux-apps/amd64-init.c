/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Supervisor only. All file-manipulation programs and their ELF interpreter are the
 * original amd64 Ubuntu klibc package files; do not link these tests into them. */
#include "../parity/sys.h"
static void text(const char *p){long n=0;while(p[n])n++;call3(WR,1,p,n);}
static int one(const char *label,const char *const argv[],int want){
    static const char *const env[]={"PATH=/bin","HOME=/tmp","LC_ALL=C",0};int status=-1;long id=call3(CLONE,17,0,0);
    if(id==0){call3(EXEC,argv[0],argv,env);call3(EXIT,126,0,0);}
    if(id<0||call3(WAIT,id,&status,0)!=id)return 0;
    text("KLIBC ");text(label);if(status==(want<<8)){text(" ok\n");return 1;}
    static const char hex[]="0123456789abcdef";char digits[6]={0};for(int i=0;i<4;i++)digits[i]=hex[((unsigned)status>>(12-i*4))&15];text(" wait=0x");text(digits);text("\n");return 0;
}
int run(void){
    if(call3(PID,0,0,0)!=1)return 95;
    int ok=one("true",(const char*[]){"/bin/true",0},0);
    ok&=one("false",(const char*[]){"/bin/false",0},1);
    ok&=one("cat",(const char*[]){"/bin/cat","/fixture.txt",0},0);
    ok&=one("mkdir",(const char*[]){"/bin/mkdir","/tmp/ordinary",0},0);
    ok&=one("shell",(const char*[]){"/bin/sh","-c","echo shell-saved > /tmp/ordinary/a && /bin/mv /tmp/ordinary/a /tmp/ordinary/b && /bin/cat /tmp/ordinary/b",0},0);
    ok&=one("ls",(const char*[]){"/bin/ls","/tmp/ordinary",0},0);
    ok&=one("missing",(const char*[]){"/bin/cat","/missing-file",0},1);
    if(ok)text("KLIBC SUITE PASS\n");
    sc(REBOOT,0xfee1dead,0x28121969,0x4321fedc,0,0);return 96;
}
