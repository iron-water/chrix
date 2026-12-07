/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Trusted Docker fixture: two fixed private endpoints and a bounded four-byte exchange. */
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int exchange(int fd, int server) {
    unsigned char buf[4], reply[4];
    if(!server && send(fd,"PAIR",4,MSG_NOSIGNAL)!=4)return 0;
    if(recv(fd,buf,4,MSG_WAITALL)!=4)return 0;
    if(!server)return !memcmp(buf,"pair",4);
    for(int i=0;i<4;i++)reply[i]=buf[i]^0x20;
    return send(fd,reply,4,MSG_NOSIGNAL)==4;
}
int main(int argc,char **argv) {
    if(argc!=2||getpid()!=1)return 60;
    int server=!strcmp(argv[1],"listen"),peer=!strcmp(argv[1],"peer"),outer=!strcmp(argv[1],"outer");
    if(!server&&!peer&&!outer)return 61;
    struct sockaddr_in sa={.sin_family=AF_INET,.sin_port=htons(outer?19091:19090)};
    if(inet_pton(AF_INET,server?"0.0.0.0":peer?"172.28.77.3":"172.28.77.1",&sa.sin_addr)!=1)return 62;
    int fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0)return 63;
    alarm(server?300:12);
    if(server){
        if(bind(fd,(struct sockaddr *)&sa,sizeof(sa))||listen(fd,4))return 64;
        puts("DKR3 LISTENING");fflush(stdout);
        for(int i=0;i<8;i++){int c=accept(fd,NULL,NULL);if(c<0)return 65;int ok=exchange(c,1);close(c);if(!ok)return 66;}
    }else{
        if(connect(fd,(struct sockaddr *)&sa,sizeof(sa))||!exchange(fd,0))return 67;
        puts(peer?"DKR3 PEER-OK":"DKR3 OUTBOUND-OK");
    }
    return 37;
}
