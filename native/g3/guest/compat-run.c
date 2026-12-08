/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Optional, in-guest Linux-user runner. Never invokes a Windows/WSL process.
 * This is a software compatibility mode, not the independent Chrix x64 CPU. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <unistd.h>

static int fail(const char *what){fprintf(stderr,"chrix compat: %s: %s\n",what,strerror(errno));return 125;}
static int regular_elf(const char *p,int cls,int machine){
    unsigned char h[20];struct stat st;int fd=open(p,O_RDONLY|O_CLOEXEC|O_NONBLOCK);if(fd<0)return -1;
    int ok=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&read(fd,h,sizeof(h))==(ssize_t)sizeof(h)&&!memcmp(h,"\177ELF",4)&&h[4]==cls&&h[5]==1&&h[6]==1&&(h[16]==2||h[16]==3)&&h[17]==0&&h[18]==machine&&h[19]==0;
    close(fd);if(!ok){errno=ENOEXEC;return -1;}return 0;
}
static int fmt(const char *arch,const char *emulator){
    const char *root="/proc/sys/fs/binfmt_misc";if(access("/proc/sys/fs/binfmt_misc/register",W_OK)){
        if(mount("binfmt_misc",root,"binfmt_misc",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL)<0&&errno!=EBUSY)return -1;
    }
    char name[100],rule[640];snprintf(name,sizeof(name),"%s/chrix-%s",root,arch);
    const char *cls=!strcmp(arch,"amd64")?"02":"01",*mach=!strcmp(arch,"amd64")?"3e":"03";
    int n=snprintf(rule,sizeof(rule),":chrix-%s:M::\\x7fELF\\x%s\\x01\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x%s\\x00:"
        "\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\xfe\\xff\\xff\\xff:%s:PF",arch,cls,mach,emulator);
    if(n<0||n>=(int)sizeof(rule)){errno=EINVAL;return -1;}
    if(access(name,F_OK)){int fd=open("/proc/sys/fs/binfmt_misc/register",O_WRONLY|O_CLOEXEC);if(fd<0)return -1;
        ssize_t written=write(fd,rule,(size_t)n);int e=errno;close(fd);if(written!=n&&!(written<0&&e==EEXIST)){errno=written<0?e:EIO;return -1;}}
    int fd=open(name,O_RDONLY|O_CLOEXEC);if(fd<0)return -1;char found[1024]={0},wanted[180];ssize_t bytes=read(fd,found,sizeof(found)-1);close(fd);
    snprintf(wanted,sizeof(wanted),"\ninterpreter %s\n",emulator);if(bytes<=0||strncmp(found,"enabled\n",8)||!strstr(found,wanted)||(!strstr(found,"\nflags: PF\n")&&!strstr(found,"\nflags: FP\n"))){errno=EINVAL;return -1;}return 0;
}
int main(int argc,char **argv){
    struct utsname u;if(uname(&u)||!strstr(u.release,"-chrix-g3")||strcmp(u.machine,"aarch64")){fputs("chrix compat requires the Chrix ARM64 guest\n",stderr);return 126;}
    if(argc==2&&!strcmp(argv[1],"--register")){
        const char *arches[]={"amd64","i386"};for(unsigned k=0;k<2;k++){char p[128];snprintf(p,sizeof(p),"/opt/chrix/abi/%s/usr/lib/chrix/binfmt",arches[k]);if(regular_elf(p,2,183)||fmt(arches[k],p))return fail("guest binfmt registration");}return 0;
    }
    if(argc<4||(strcmp(argv[1],"amd64")&&strcmp(argv[1],"i386"))||argv[2][0]!='/'||argv[3][0]!='/'){fputs("usage: compat-run amd64|i386 /GUEST-CWD /GUEST-ELF [ARGS...]\n",stderr);return 126;}
    const int x64=!strcmp(argv[1],"amd64");char root[96],emu[128],interp[128];
    snprintf(root,sizeof(root),"/opt/chrix/abi/%s",argv[1]);snprintf(emu,sizeof(emu),"%s/usr/lib/chrix/linux-user",root);
    if(regular_elf(emu,2,183))return fail("missing or incompatible optional guest emulator");
    /* Mounts are per invocation. The shared guest never gets a host mount, network
     * grant or any new USB/GPU/device access. No host binfmt registry is touched. */
    if(unshare(CLONE_NEWNS)||mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL))return fail("private guest mount namespace");
    snprintf(interp,sizeof(interp),"%s/usr/lib/chrix/binfmt",root);if(regular_elf(interp,2,183)||fmt(argv[1],interp))return fail("guest binfmt registration");
    if(chdir(root)||chroot(".")||chdir("/"))return fail("guest ABI root");
    if(mount("tmpfs","/dev","tmpfs",MS_NOSUID|MS_NOEXEC,"size=64k,mode=0755")||
       mknod("/dev/null",S_IFCHR|0666,makedev(1,3))||mknod("/dev/zero",S_IFCHR|0666,makedev(1,5))||mknod("/dev/urandom",S_IFCHR|0666,makedev(1,9)))return fail("guest virtual character devices");
    if(regular_elf(argv[3],x64?2:1,x64?62:3)||access(argv[3],X_OK)){int e=errno;fprintf(stderr,"chrix compat: executable: %s\n",strerror(e));return e==ENOENT?127:126;}
    if(chdir(argv[2]))return fail("guest working directory");
    if(mount("proc","/proc","proc",MS_NOSUID|MS_NOEXEC|MS_NODEV,NULL))return fail("guest procfs");
    setenv("PATH","/usr/bin:/bin",1);setenv("HOME","/root",1);setenv("LC_ALL","C",1);
    /* Both parent and exec'ed descendants use the target distribution's REAL ld.so,
     * not the builder's loader. The emulator is a static ARM64 ELF within this root. */
    char **args=calloc((size_t)argc+4,sizeof(*args));if(!args)return 125;
    args[0]="/usr/lib/chrix/linux-user";args[1]="-0";args[2]=argv[3];args[3]="-L";args[4]="/";for(int i=3;i<argc;i++)args[i+2]=argv[i];execv(args[0],args);return fail("guest emulator exec");
}
