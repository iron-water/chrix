// SPDX-License-Identifier: GPL-2.0-or-later
// Offline, deterministic IPv4 tests. No public service, DNS resolver, or firewall exemption required.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
static void end(int ok){printf("G3-NET %s\n",ok?"PASS":"FAIL");fflush(NULL);sync();reboot(ok?RB_POWER_OFF:RB_HALT_SYSTEM);_exit(99);}
static void ck(int ok,const char *s){if(!ok){perror(s);end(0);}}
static int bb(char *const a[]){pid_t p=fork();if(!p){execv("/bin/busybox",a);_exit(127);}int st=0;return p>0&&waitpid(p,&st,0)==p&&WIFEXITED(st)&&WEXITSTATUS(st)==0;}
static struct sockaddr_in addr(const char *ip,int port){struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port)};inet_pton(AF_INET,ip,&a.sin_addr);return a;}
static int sock(int type){int s=socket(AF_INET,type,0);ck(s>=0,"socket");struct timeval tv={10,0};setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));return s;}
static int value(char *line,const char *key){char *p=strstr(line,key);ck(p!=NULL,"network fixture args");int v=atoi(p+strlen(key));ck(v>0&&v<65536,"port");return v;}
static void send_echo(int type,const char *ip,int port){struct sockaddr_in a=addr(ip,port);int s=sock(type);ck(!connect(s,(void*)&a,sizeof(a)),"outbound connect");char t[]="g3-echo",r[16]={0};ck(write(s,t,7)==7&&read(s,r,16)==7&&!memcmp(t,r,7),"outbound echo");close(s);}
int main(void){setvbuf(stdout,NULL,_IONBF,0);ck(!mount("devtmpfs","/dev","devtmpfs",0,NULL),"/dev");int fd=open("/dev/hvc0",O_RDWR);ck(fd>=0,"tty");for(int i=0;i<3;i++)dup2(fd,i);ck(!mount("proc","/proc","proc",0,NULL),"proc");char cmd[512]={0};fd=open("/proc/cmdline",O_RDONLY);ck(fd>=0&&read(fd,cmd,sizeof(cmd)-1)>0,"cmdline");close(fd);
    if(strstr(cmd,"netcase=offline")){ck(if_nametoindex("eth0")==0,"unexpected eth0");puts("G3-NET offline=no-adapter");end(1);}ck(if_nametoindex("eth0")>0,"virtio eth0");
    ck(bb((char*[]){"ip","link","set","eth0","up",NULL})&&bb((char*[]){"ip","addr","add","192.168.127.2/24","dev","eth0",NULL})&&bb((char*[]){"ip","route","add","default","via","192.168.127.1",NULL}),"guest link setup");
    struct sockaddr_in dns=addr("192.168.127.1",53);int s=sock(SOCK_DGRAM);unsigned char q[]={0x23,0x54,1,0,0,1,0,0,0,0,0,0,4,'h','o','s','t',5,'c','h','r','i','x',8,'i','n','t','e','r','n','a','l',0,0,1,0,1},a[1024];ck(sendto(s,q,sizeof(q),0,(void*)&dns,sizeof(dns))==sizeof(q),"dns send");ssize_t n=recv(s,a,sizeof(a),0);unsigned char want[]={192,168,127,254};ck(n>=16&&a[0]==q[0]&&a[1]==q[1]&&(a[2]&0x80)&&a[7]>0&&memmem(a,n,want,4)!=NULL,"dns A");close(s);printf("G3-NET dns=host.chrix.internal:192.168.127.254\n");
    send_echo(SOCK_STREAM,"192.168.127.254",value(cmd,"tcpport="));send_echo(SOCK_DGRAM,"192.168.127.254",value(cmd,"udpport="));puts("G3-NET outbound=tcp,udp host-loopback=ok");
    s=sock(SOCK_STREAM);struct sockaddr_in srv=addr("0.0.0.0",19090);ck(!bind(s,(void*)&srv,sizeof(srv))&&!listen(s,2),"guest listen");puts("G3-NET-INBOUND-READY");int c=accept(s,NULL,NULL);ck(c>=0,"accept");char m[8]={0};ck(read(c,m,4)==4&&!memcmp(m,"PING",4)&&write(c,"PONG",4)==4,"inbound echo");close(c);close(s);puts("G3-NET inbound=tcp host-published=ok");end(1);}
