/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Linux binfmt_misc P supplies [interpreter, resolved executable, original
 * argv[0], argv[1]...]. Multi-call tools require the *original* argv[0]. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc,char **argv){
    if(argc<3||argc>4096){fputs("chrix binfmt: invalid argument vector\n",stderr);return 126;}
    char **a=calloc((size_t)argc+4,sizeof(*a));if(!a)return 125;
    const char *prefix="/",*emulator="/usr/lib/chrix/linux-user";
    if(access(emulator,X_OK)!=0){
        /* Transparent exec from the outer ARM64 guest. The kernel already
         * checked the ELF/mode; explicitly select the target library prefix. */
        unsigned char h[20];FILE *f=fopen(argv[1],"rb");if(!f)return 126;size_t n=fread(h,1,sizeof(h),f);fclose(f);
        if(n!=sizeof(h)||memcmp(h,"\177ELF",4)||h[5]!=1||h[19])return 126;
        if(h[4]==2&&h[18]==62){prefix="/opt/chrix/abi/amd64";emulator="/opt/chrix/abi/amd64/usr/lib/chrix/linux-user";}
        else if(h[4]==1&&h[18]==3){prefix="/opt/chrix/abi/i386";emulator="/opt/chrix/abi/i386/usr/lib/chrix/linux-user";}else return 126;
    }
    a[0]=(char*)emulator;a[1]="-0";a[2]=argv[2];a[3]="-L";a[4]=(char*)prefix;a[5]=argv[1];
    for(int i=3;i<argc;i++)a[i+3]=argv[i];execv(a[0],a);int e=errno;fprintf(stderr,"chrix binfmt: %s\n",strerror(e));return e==ENOENT?127:126;
}
