// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/epoll.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile sig_atomic_t caught;
static void handler(int sig){caught+=sig==SIGUSR1;}
static void stop(int good){printf("G1 PID1 %s\n",good?"PASS":"FAIL");fflush(NULL);sync();reboot(good?RB_POWER_OFF:RB_HALT_SYSTEM);_exit(99);}
static void ck(int ok,const char *s){if(!ok){perror(s);stop(0);}}
int main(int argc,char **argv){
    (void)argc;
    if(strstr(argv[0],"hello")){static const char msg[]="G1-ELF-A64:0123456789\n";if(write(1,msg,sizeof(msg)-1)!=(ssize_t)(sizeof(msg)-1))return 63;return 37;}
    ck(getpid()==1,"not pid1");setvbuf(stdout,NULL,_IONBF,0);
    ck(!mount("devtmpfs","/dev","devtmpfs",0,"mode=0755"),"devtmpfs");
    int fd=open("/dev/hvc0",O_RDWR);ck(fd>=0,"hvc0");for(int i=0;i<3;i++)ck(dup2(fd,i)==i,"dup");if(fd>2)close(fd);
    ck(!mount("proc","/proc","proc",0,NULL),"proc");
    int console=strstr(argv[0],"console")!=NULL, checks=strstr(argv[0],"checks")!=NULL;
    volatile unsigned *private=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);ck(private!=MAP_FAILED,"mmap");*private=41;
    struct sigaction sa={0};sa.sa_handler=handler;sigemptyset(&sa.sa_mask);ck(!sigaction(SIGUSR1,&sa,NULL),"sigaction");
    if(console)puts("G1-CONSOLE-READY"); pid_t pid=fork();ck(pid>=0,"fork");
    if(!pid){
        if(console){execl("/bin/busybox","sh",(char*)0);_exit(80);}
        if(checks){*private=73; if(raise(SIGUSR1)||caught!=1||*private!=73)_exit(81);
            int pp[2],ep=epoll_create1(0);struct epoll_event ev={.events=EPOLLIN},got={0};ev.data.u64=0xc001d00d12345678ULL;
            if(sizeof(ev)!=16||pipe(pp)||ep<0||epoll_ctl(ep,EPOLL_CTL_ADD,pp[0],&ev)||write(pp[1],"x",1)!=1||epoll_wait(ep,&got,1,1000)!=1||got.data.u64!=ev.data.u64)_exit(84);
            close(pp[0]);close(pp[1]);close(ep);puts("G1-EPOLL arm64 size=16 cookie=c001d00d12345678");
            char *const bad[]={"missing",NULL}; if(execv("/absent-g1",bad)!=-1||errno!=ENOENT)_exit(82);
            puts("G1-CHILD private=73 signal=returned exec-missing=ENOENT");}
        execl("/g1-hello","/g1-hello",(char*)0);_exit(83);
    }
    int status;ck(waitpid(pid,&status,0)==pid && WIFEXITED(status),"wait");int code=WEXITSTATUS(status);
    printf("G1-PARENT child-exit=%d private=%u signal=%d\n",code,*private,(int)caught);
    stop(code==(console?17:37)&&*private==41&&!caught);
}
