/* SPDX-License-Identifier: GPL-2.0-or-later */
/* A bounded bridge to the *guest's* own loopback only. No DNS, shell, host
 * socket, forwarding listener, redirection or network device is involved. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
static int sendall(int fd,const unsigned char *p,size_t n){while(n){ssize_t k=write(fd,p,n);if(k<0&&errno==EINTR)continue;if(k<=0)return -1;p+=k;n-=k;}return 0;}
int main(int argc,char **argv){char *end=NULL;long port=argc==2?strtol(argv[1],&end,10):0;if(!end||!*argv[1]||*end||port<1||port>65535)return 2;
    signal(SIGPIPE,SIG_IGN);int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons((uint16_t)port),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    struct timeval timeout={.tv_sec=8};if(fd<0||setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))||setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))||connect(fd,(void*)&a,sizeof(a))){perror("guest loopback connect");return 3;}
    unsigned char buf[4096];size_t n=0;ssize_t got;
    while((got=read(STDIN_FILENO,buf,sizeof(buf)))>0){n+=(size_t)got;if(n>49152||sendall(fd,buf,(size_t)got))return 4;}if(got<0||shutdown(fd,SHUT_WR))return 4;
    n=0;while((got=read(fd,buf,sizeof(buf)))>0){n+=(size_t)got;if(n>61440){fputs("guest response exceeds 60 KiB\n",stderr);return 5;}if(sendall(STDOUT_FILENO,buf,(size_t)got))return 5;}
    if(got<0){perror("guest loopback read");return 6;}return close(fd)!=0;}
