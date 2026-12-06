// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
static void stop(int ok){printf("G3-GUEST %s\n",ok?"PASS":"FAIL");fflush(NULL);sync();reboot(ok?RB_POWER_OFF:RB_HALT_SYSTEM);_exit(99);}
static void ck(int b,const char *s){if(!b){perror(s);stop(0);}}
static int dial(unsigned port){int fd=socket(AF_VSOCK,SOCK_STREAM,0);if(fd<0)return -1;struct sockaddr_vm sa={.svm_family=AF_VSOCK,.svm_cid=VMADDR_CID_HOST,.svm_port=port};if(connect(fd,(void*)&sa,sizeof(sa))<0){int e=errno;close(fd);errno=e;return -1;}return fd;}
static void exact(int fd,void *p,size_t size,int wr){char *b=p;while(size){ssize_t n=wr?write(fd,b,size):read(fd,b,size);ck(n>0,"vsock stream");b+=n;size-=n;}}
static void burst(int boot){/* Buffered writeback plus one aligned direct read; check every byte on both boots. */
    size_t n=8UL<<20;unsigned char *b=NULL;ck(posix_memalign((void**)&b,4096,n)==0,"aligned burst");int f;
    if(boot==1){for(size_t i=0;i<n;i++)b[i]=(unsigned char)(i*17+(i>>12));f=open("/persist/g3-burst",O_CREAT|O_EXCL|O_WRONLY,0600);ck(f>=0,"burst create");exact(f,b,n,1);ck(!fsync(f),"burst flush");close(f);}memset(b,0,n);f=open("/persist/g3-burst",O_RDONLY|O_DIRECT);ck(f>=0,"burst direct open");exact(f,b,n,0);for(size_t i=0;i<n;i++)ck(b[i]==(unsigned char)(i*17+(i>>12)),"burst mismatch");close(f);free(b);printf("G3-LARGE bytes=%zu flush=ok direct-read=ok boot=%d\n",n,boot);}
static volatile sig_atomic_t got_int;
static void interrupted(int sig){got_int=(sig==SIGINT);}
static void ctrlc(void){pid_t p=fork();ck(p>=0,"fork tty");if(!p){if(setsid()<0)_exit(31);int t=open("/dev/hvc0",O_RDWR|O_NOCTTY);if(t<0||ioctl(t,TIOCSCTTY,1)<0||tcsetpgrp(t,getpgrp())<0)_exit(32);struct termios term;if(tcgetattr(t,&term))_exit(33);term.c_lflag|=ISIG;term.c_cc[VINTR]=3;if(tcsetattr(t,TCSANOW,&term))_exit(34);signal(SIGINT,interrupted);sigset_t mask,old;sigemptyset(&mask);sigaddset(&mask,SIGINT);sigprocmask(SIG_BLOCK,&mask,&old);puts("G3-INT-READY");alarm(8);while(!got_int)sigsuspend(&old);dprintf(t,"\nG3-INT foreground=SIGINT\n");_exit(0);}int st=0;pid_t waited=waitpid(p,&st,0);/* Session-leader exit hangs up old descriptors: reacquire the console before reporting. */int t=open("/dev/hvc0",O_RDWR|O_NOCTTY);if(t>=0){for(int i=0;i<3;i++)dup2(t,i);clearerr(stdout);clearerr(stderr);}ck(waited==p&&WIFEXITED(st)&&WEXITSTATUS(st)==0,"tty foreground SIGINT");}
int main(void){setvbuf(stdout,NULL,_IONBF,0);ck(getpid()==1,"pid1");ck(!mount("devtmpfs","/dev","devtmpfs",0,"mode=0755"),"devtmpfs");int tty=open("/dev/hvc0",O_RDWR);ck(tty>=0,"virtio tty");for(int i=0;i<3;i++)ck(dup2(tty,i)==i,"dup");
    ck(!mount("proc","/proc","proc",0,0)&&!mount("sysfs","/sys","sysfs",0,0),"proc/sys");char link[256]={0};ck(readlink("/sys/class/virtio-ports/vport0p0/device/driver",link,sizeof(link)-1)>0||readlink("/sys/bus/virtio/devices/virtio0/driver",link,sizeof(link)-1)>0,"virtio driver");printf("G3-CONSOLE driver=%s\n",link);
    struct winsize ws={0};ck(!ioctl(0,TIOCGWINSZ,&ws)&&ws.ws_col==80&&ws.ws_row==24,"console size");printf("G3-SIZE %ux%u\n",ws.ws_col,ws.ws_row);
    int fd=dial(4040);ck(fd>=0,"vsock connect");char msg[]="G3-CONTROL-PING";unsigned len=sizeof(msg)-1,n=0;exact(fd,&len,4,1);exact(fd,msg,len,1);exact(fd,&n,4,0);ck(n==len,"vsock length");char reply[128]={0};exact(fd,reply,n,0);ck(memcmp(msg,reply,n)==0,"vsock echo");shutdown(fd,SHUT_WR);close(fd);ck(dial(4041)<0,"unknown vsock port accepted");printf("G3-VSOCK cid=2 port=4040 echo=%s denied=4041\n",reply);
    ck(!mount("/dev/vda","/lower","squashfs",MS_RDONLY,NULL),"virtio-blk lower");ck(!mount("/dev/vdb","/persist","ext4",0,NULL),"virtio-blk upper");int file=open("/persist/g3-boots",O_CREAT|O_RDWR,0644);ck(file>=0,"upper open");char buf[16]={0};ck(read(file,buf,15)>=0,"upper read");int boots=atoi(buf)+1;ck(boots<=2&&lseek(file,0,SEEK_SET)==0,"counter");int count=snprintf(buf,sizeof(buf),"%d\n",boots);ck(write(file,buf,count)==count&&!fsync(file),"upper flush");close(file);file=open("/lower/usr/lib/os-release",O_RDONLY);ck(file>=0,"lower VFS");close(file);ck(open("/dev/vda",O_WRONLY)<0||access("/lower/",W_OK)<0,"RO disk");printf("G3-BLOCK lower=virtio-blk-ro upper=ext4 boots=%d\n",boots);
    char cmd[512]={0};file=open("/proc/cmdline",O_RDONLY);ck(file>=0&&read(file,cmd,sizeof(cmd)-1)>0,"cmdline");close(file);if(strstr(cmd,"g3burst=1"))burst(boots);
    if(strstr(cmd,"g3share=")){int ro=strstr(cmd,"g3share=ro")!=NULL;ck(!mount("host","/newroot","9p",0,"trans=virtio,version=9p2000.L,cache=none"),"mount 9p");
        file=open("/newroot/hello.txt",O_RDONLY);ck(file>=0,"9p open");char line[64]={0};ck(read(file,line,32)==14&&!memcmp(line,"host-to-guest\n",14),"9p read");close(file);
        file=open("/newroot/result.txt",O_CREAT|O_EXCL|O_WRONLY,0644);if(ro)ck(file<0&&(errno==EROFS||errno==EACCES),"9p readonly");else{ck(file>=0&&write(file,"guest-to-host\n",14)==14&&!fsync(file),"9p write");close(file);}printf("G3-9P read=ok write=%s\n",ro?"denied":"ok");ck(!umount("/newroot"),"9p umount");}
    ck(!umount("/persist")&&!umount("/lower"),"clean unmount");puts("G3-CONSOLE-READY");char input[64];ck(fgets(input,sizeof(input),stdin)!=NULL&&!strcmp(input,"console-roundtrip\n"),"console input");puts("G3-CONSOLE-RX ok");ctrlc();stop(1);}
