/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Small Linux-guest supervisor. Names, persistent definitions, peer credentials,
 * pipes and child objects all belong to the guest. No host process or port is used. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { TOTAL=32, MSG=12288, ARGS=68, LOG=8192 };
static const char config[]="/var/lib/chrix/services",runtime[]="/run/chrix-services",endpoint[]="/run/chrix-services/control";
static int conf=-1;static volatile sig_atomic_t quitting;
struct definition{unsigned char blob[MSG];size_t len;char *args[ARGS+1];int argc,first,enabled;char *cwd;};
struct unit{int used;char name[41];struct definition d;pid_t pid;int output,last,ran,stopped;unsigned generation;char tail[LOG];size_t bytes;};
static struct unit jobs[TOTAL];
static long long ms(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000LL+t.tv_nsec/1000000;}
static void cancel(int s){(void)s;quitting=1;}
static int label(const char *s){size_t n=strlen(s);if(!n||n>40||s[0]<'a'||s[0]>'z')return 0;for(size_t i=1;i<n;i++)if(!((s[i]>='a'&&s[i]<='z')||(s[i]>='0'&&s[i]<='9')||s[i]=='-'))return 0;return 1;}
static int parse(struct definition *d){
    if(d->len<6||memcmp(d->blob,"CSV1",4))return EINVAL;unsigned cnt=d->blob[4];size_t at=5;if(!cnt||cnt>ARGS)return EINVAL;
    for(unsigned i=0;i<cnt;i++){if(at>=d->len)return EINVAL;unsigned char *p=d->blob+at,*z=memchr(p,0,d->len-at);if(!z||z-p>4095)return EINVAL;d->args[i]=(char*)p;at+=(size_t)(z-p)+1;}
    d->args[cnt]=NULL;d->argc=(int)cnt;return at==d->len?0:EINVAL;
}
static int specification(struct definition *d){
    if(parse(d)||d->argc<4||strcmp(d->args[0],"define")||!label(d->args[1]))return EINVAL;d->enabled=0;d->cwd="/";int i=2;
    while(i<d->argc && strcmp(d->args[i],"--")){
        if(!strcmp(d->args[i],"--autostart")){d->enabled=1;i++;}
        else if(!strcmp(d->args[i],"--cwd")&&i+1<d->argc&&d->args[i+1][0]=='/'){d->cwd=d->args[i+1];i+=2;}else return EINVAL;}
    d->first=i+1;return i+1<d->argc&&d->args[i+1][0]=='/'?0:EINVAL;
}
static int sockname(struct sockaddr_un *a){memset(a,0,sizeof(*a));a->sun_family=AF_UNIX;memcpy(a->sun_path,endpoint,sizeof(endpoint));return (int)(offsetof(struct sockaddr_un,sun_path)+sizeof(endpoint));}
static void timeout(int fd){struct timeval t={.tv_sec=1};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t));}
static int recvmsg1(int fd,void *buf,size_t n){ssize_t k=recv(fd,buf,n,MSG_TRUNC);return k<0?-1:k>(ssize_t)n?-1:(int)k;}
static int response(int fd,int code,const void *p,size_t n){unsigned char b[MSG];if(n>sizeof(b)-1)return -1;b[0]=(unsigned char)code;if(n)memcpy(b+1,p,n);return send(fd,b,n+1,MSG_NOSIGNAL)==(ssize_t)n+1?0:-1;}
static void error(int fd,int code){const char *why=strerror(code);response(fd,code<=125?code:1,why,strlen(why));}
static int make_dir(const char *path,mode_t mode){if(mkdir(path,mode)&&errno!=EEXIST)return -1;struct stat st;return lstat(path,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=0||(st.st_mode&0022)?-1:0;}
static struct unit *find(const char *name){for(int i=0;i<TOTAL;i++)if(jobs[i].used&&!strcmp(jobs[i].name,name))return &jobs[i];return NULL;}
static struct unit *slot(void){for(int i=0;i<TOTAL;i++)if(!jobs[i].used)return &jobs[i];return NULL;}
static int write_all(int fd,const void *p,size_t n){const char *b=p;while(n){ssize_t k=write(fd,b,n);if(k<0&&errno==EINTR)continue;if(k<=0)return -1;b+=k;n-=(size_t)k;}return 0;}
static void tail(struct unit *u){if(u->output<0)return;char buf[4096];for(int i=0;i<8;i++){ssize_t n=read(u->output,buf,sizeof(buf));if(n<0&&errno==EINTR)continue;if(n<=0){if(!n){close(u->output);u->output=-1;}break;}
    size_t k=(size_t)n,keep=u->bytes<LOG-k?u->bytes:LOG-k;if(keep<u->bytes)memmove(u->tail,u->tail+u->bytes-keep,keep);memcpy(u->tail+keep,buf,k);u->bytes=k+keep;}}
static void reap(struct unit *u){if(u->pid<=0)return;tail(u);siginfo_t si={0};if(waitid(P_PID,(id_t)u->pid,&si,WEXITED|WNOWAIT|WNOHANG)||si.si_pid!=u->pid)return;
    /* The unreaped leader pins its PID while the foreground process group is retired. */
    kill(-u->pid,SIGKILL);int code;pid_t p;do{p=waitpid(u->pid,&code,0);}while(p<0&&errno==EINTR);u->last=p<0?125:WIFEXITED(code)?WEXITSTATUS(code):128+WTERMSIG(code);u->pid=0;tail(u);if(u->output>=0){close(u->output);u->output=-1;}}
static void stop(struct unit *u){reap(u);if(!u->pid)return;u->stopped=1;kill(-u->pid,SIGTERM);long long end=ms()+3000;
    while(u->pid&&ms()<end){reap(u);if(u->pid)usleep(15000);}if(u->pid){kill(-u->pid,SIGKILL);kill(u->pid,SIGKILL);while(u->pid){reap(u);if(u->pid)usleep(5000);}}}
static int start(struct unit *u){reap(u);if(u->pid)return EALREADY;int out[2],ack[2];if(pipe2(out,O_CLOEXEC))return errno;if(pipe2(ack,O_CLOEXEC)){int e=errno;close(out[0]);close(out[1]);return e;}
    pid_t owner=getpid(),p=fork();if(!p){close(ack[0]);close(out[0]);if(prctl(PR_SET_PDEATHSIG,SIGKILL)<0||getppid()!=owner)_exit(125);int in=open("/dev/null",O_RDONLY|O_CLOEXEC);if(in<0||setpgid(0,0)||dup2(in,0)<0||dup2(out[1],1)<0||dup2(out[1],2)<0||chdir(u->d.cwd))goto child_error;
        signal(SIGPIPE,SIG_DFL);signal(SIGTERM,SIG_DFL);signal(SIGINT,SIG_DFL);execv(u->d.args[u->d.first],&u->d.args[u->d.first]);
child_error:{int e=errno;(void)write(ack[1],&e,sizeof(e));_exit(e==ENOENT?127:126);}}
    int e=errno;close(ack[1]);close(out[1]);if(p<0){close(ack[0]);close(out[0]);return e;}
    setpgid(p,p);u->pid=p;u->output=out[0];u->ran=1;u->stopped=0;u->bytes=0;u->generation++;
    if(fcntl(out[0],F_SETFL,O_NONBLOCK)<0){e=errno;close(ack[0]);stop(u);return e;}
    struct pollfd wait={ack[0],POLLIN,0};int r;do{r=poll(&wait,1,5000);}while(r<0&&errno==EINTR&&!quitting);e=ETIMEDOUT;
    if(r>0){int n=(int)read(ack[0],&e,sizeof(e));if(n==0)e=0;else if(n!=(int)sizeof(e))e=EIO;}close(ack[0]);if(e)stop(u);return e;
}
static int describe(struct unit *u,char *p,size_t n){reap(u);return snprintf(p,n,"{\"name\":\"%s\",\"state\":\"%s\",\"generation\":%u,\"exit\":%d,\"autostart\":%s}",u->name,u->pid?"running":u->stopped||!u->ran?"stopped":"exited",u->generation,u->pid||!u->ran?-1:u->last,u->d.enabled?"true":"false");}
static int load(struct unit *u,const unsigned char *p,size_t n){memset(u,0,sizeof(*u));u->output=-1;memcpy(u->d.blob,p,n);u->d.len=n;if(specification(&u->d))return EINVAL;strcpy(u->name,u->d.args[1]);u->used=1;return 0;}
static int save(struct unit *u){
    int fd=openat(conf,".",O_TMPFILE|O_CLOEXEC|O_RDWR,0600);if(fd<0)return errno;int e=0;
    if(write_all(fd,u->d.blob,u->d.len)||fsync(fd)||linkat(fd,"",conf,u->name,AT_EMPTY_PATH))e=errno;
    close(fd);return e;
}
static void serve(int fd){struct ucred cred;socklen_t l=sizeof(cred);if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&cred,&l)||cred.uid!=0){error(fd,EACCES);return;}
    struct definition in;int n=recvmsg1(fd,in.blob,sizeof(in.blob));if(n<1){error(fd,EINVAL);return;}in.len=(size_t)n;if(parse(&in)){error(fd,EINVAL);return;}
    char *op=in.args[0];if(!strcmp(op,"list")&&in.argc==1){char list[MSG]="[";size_t pos=1;for(int i=0;i<TOTAL;i++)if(jobs[i].used){if(pos>1)list[pos++]=',';pos+=(size_t)describe(&jobs[i],list+pos,sizeof(list)-pos);}list[pos++]=']';response(fd,0,list,pos);return;}
    if(in.argc<2||!label(in.args[1])){error(fd,EINVAL);return;}struct unit *u=find(in.args[1]);int e=0;
    if(!strcmp(op,"define")){if(u)e=EEXIST;else if(!(u=slot()))e=ENOSPC;else if(!(e=load(u,in.blob,in.len))&&(e=save(u)))u->used=0;}
    else if(!u)e=ENOENT;else if(in.argc!=2)e=EINVAL;else if(!strcmp(op,"start"))e=start(u);else if(!strcmp(op,"stop"))stop(u);
    else if(!strcmp(op,"restart")){stop(u);e=start(u);}else if(!strcmp(op,"logs")){reap(u);response(fd,0,u->tail,u->bytes);return;}
    else if(!strcmp(op,"remove")){reap(u);if(u->pid)e=EBUSY;else if(unlinkat(conf,u->name,0))e=errno;else{u->used=0;(void)fsync(conf);response(fd,0,NULL,0);return;}}
    else if(strcmp(op,"status"))e=EINVAL;
    if(e){error(fd,e);return;}char status[240];n=describe(u,status,sizeof(status));response(fd,0,status,(size_t)n);
}
static int daemon_main(void){umask(077);signal(SIGPIPE,SIG_IGN);signal(SIGTERM,cancel);signal(SIGINT,cancel);
    if(make_dir("/var/lib/chrix",0700)||make_dir(config,0700)||make_dir(runtime,0700))return 125;
    int lock=open("/run/chrix-services/owner",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);if(lock<0||flock(lock,LOCK_EX|LOCK_NB))return 125;
    conf=open(config,O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_RDONLY);if(conf<0)return 125;int s=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);if(s<0)return 125;
    struct stat ss;if(!lstat(endpoint,&ss)){if(!S_ISSOCK(ss.st_mode)||ss.st_uid||unlink(endpoint))return 125;}else if(errno!=ENOENT)return 125;
    struct sockaddr_un a;int len=sockname(&a);if(bind(s,(struct sockaddr*)&a,(socklen_t)len)||listen(s,8))return 125;
    DIR *dir=fdopendir(dup(conf));if(!dir)return 125;struct dirent *de;
    while((de=readdir(dir))){struct unit *u=slot();if(!u||!label(de->d_name))continue;int f=openat(conf,de->d_name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);if(f<0)continue;struct stat st;unsigned char b[MSG];
        if(!fstat(f,&st)&&S_ISREG(st.st_mode)&&st.st_uid==0&&!(st.st_mode&0077)&&st.st_nlink==1&&st.st_size>0&&st.st_size<=MSG&&read(f,b,(size_t)st.st_size)==st.st_size&&!load(u,b,(size_t)st.st_size)){if(strcmp(de->d_name,u->name))u->used=0;}close(f);}closedir(dir);
    for(int i=0;i<TOTAL;i++)if(jobs[i].used&&jobs[i].d.enabled)(void)start(&jobs[i]);
    while(!quitting){for(int i=0;i<TOTAL;i++)if(jobs[i].used)reap(&jobs[i]);struct pollfd p={s,POLLIN,0};if(poll(&p,1,75)>0&&p.revents&POLLIN){int c=accept4(s,NULL,NULL,SOCK_CLOEXEC);if(c>=0){timeout(c);serve(c);close(c);}}}
    for(int i=0;i<TOTAL;i++)if(jobs[i].used)stop(&jobs[i]);unlink(endpoint);close(s);close(conf);close(lock);return 0;
}
int main(int argc,char **argv){struct utsname sys;if(uname(&sys)||!(strstr(sys.release,"-chrix-g3")||(!strcmp(sys.machine,"x86_64")&&strstr(sys.release,"-chrix-g5")))){fputs("Chrix guest required\n",stderr);return 126;}if(argc==2&&!strcmp(argv[1],"--daemon"))return daemon_main();
    if(argc<2||argc-1>ARGS){fputs("service list|define|start|status|logs|restart|stop|remove\n",stderr);return 2;}unsigned char b[MSG];memcpy(b,"CSV1",4);b[4]=(unsigned char)(argc-1);size_t n=5;
    for(int i=1;i<argc;i++){size_t k=strlen(argv[i])+1;if(k>4096||n+k>sizeof(b))return 2;memcpy(b+n,argv[i],k);n+=k;}
    int s=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);if(s<0)return 125;struct sockaddr_un a;int len=sockname(&a);
    if(connect(s,(struct sockaddr*)&a,(socklen_t)len)||send(s,b,n,MSG_NOSIGNAL)!=(ssize_t)n){perror("chrix service endpoint");return 125;}
    int got=recvmsg1(s,b,sizeof(b));close(s);if(got<1)return 125;int rc=b[0];FILE *stream=rc?stderr:stdout;fwrite(b+1,1,(size_t)got-1,stream);if(rc||strcmp(argv[1],"logs"))fputc('\n',stream);return rc;
}
