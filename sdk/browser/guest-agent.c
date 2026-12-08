/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Local AF_VSOCK RPC. Only a host process inside the same browser worker can
 * listen on CID 2 here. No TCP interface, shell parsing or host pathname access. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define LIMIT 65536
static unsigned char req[LIMIT+8192],reply[LIMIT+8192],result[LIMIT+2];
static int bytes(int f,void *b,size_t n,int wr){char *p=b;while(n){ssize_t k=wr?write(f,p,n):read(f,p,n);if(k<0&&errno==EINTR)continue;if(k<=0)return -1;p+=k;n-=(size_t)k;}return 0;}
static int frame(int f,void *b,uint32_t n){uint32_t len;if(bytes(f,&n,4,1)||bytes(f,b,n,1)||bytes(f,&len,4,0)||len>sizeof(reply)||!len||bytes(f,reply,len,0))return -1;return (int)len;}
static long long clockms(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000LL+t.tv_nsec/1000000;}
#include "../../native/g3/guest/exec-argv.h"
#include "../../native/g3/guest/file-stream.h"
int main(void){signal(SIGPIPE,SIG_IGN);for(;;){int f=socket(AF_VSOCK,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(f<0)return 2;struct sockaddr_vm addr={.svm_family=AF_VSOCK,.svm_cid=VMADDR_CID_HOST,.svm_port=4041};
    if(connect(f,(struct sockaddr*)&addr,sizeof(addr))){close(f);sleep(1);continue;}
    for(;;){xfer_expire();req[0]=1;int n=frame(f,req,1);if(n<1)break;if(n==1&&!reply[0]){usleep(50000);continue;}if(n<13)break;
        unsigned op=reply[0],sec=reply[5];uint32_t id,len;uint16_t plen;memcpy(&id,reply+1,4);memcpy(&plen,reply+6,2);memcpy(&len,reply+8,4);
        if(len>LIMIT||!plen||plen>4095||n!=12+(int)plen+(int)len||memchr(reply+12,0,plen)||(op>=11&&op<=13?plen!=32:reply[12]!='/'))break;
        char path[4096];memcpy(path,reply+12,plen);path[plen]=0;int used=0,rc=EINVAL;
        if(op==8)rc=arg_run(path,reply+12+plen,len,sec,&used,f,id);
        else if(op>=9&&op<=13)rc=xfer(op,path,reply+12+plen,len,&used);
        else if(op==3&&!len){int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);if(fd<0)rc=errno;else{struct stat st;
            if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0||st.st_size>LIMIT)rc=EFBIG;
            else{rc=bytes(fd,result,(size_t)st.st_size,0)?EIO:0;if(!rc)used=(int)st.st_size;}close(fd);}}
        else if(op==4){int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);if(fd<0)rc=errno;else{rc=bytes(fd,reply+12+plen,len,1)||fsync(fd)?EIO:0;close(fd);if(rc)unlink(path);}}
        req[0]=5;memcpy(req+1,&id,4);memcpy(req+5,&rc,4);memcpy(req+9,result,(size_t)used);if(frame(f,req,(uint32_t)(9+used))!=1||reply[0])break;
    }for(int i=0;i<XFER_SLOTS;i++)if(slots[i].active)xfer_close(&slots[i]);close(f);}}
