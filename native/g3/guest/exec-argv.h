/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Guest side of ARG1. No shell, PATH search, host file paths, or temporary stdin files. */
#include <stdio.h>

static unsigned arg_u16(const unsigned char *p){return (unsigned)p[0]|((unsigned)p[1]<<8);}
struct arg_program {char strings[12288];char *cwd,*argv[66];unsigned char input[49152];size_t size;};

static int arg_string(const unsigned char *src,size_t size,size_t *offset,struct arg_program *p,size_t *used,char **out){
    if(*offset+2>size)return -1;
    unsigned n=arg_u16(src+*offset);*offset+=2;
    if(n>4095||*offset+n>size||*offset+n>12288||*used+n+1>sizeof(p->strings)||memchr(src+*offset,0,n))return -1;
    *out=p->strings+*used;memcpy(*out,src+*offset,n);(*out)[n]=0;*used+=n+1;*offset+=n;return 0;
}
static int arg_unpack(struct arg_program *p,char *path,const unsigned char *src,size_t size){
    if(path[0]!='/'||size<10||memcmp(src,"ARG1",4))return -1;
    unsigned count=arg_u16(src+4),in=arg_u16(src+6);size_t offset=8,used=0;
    if(count>64||in>sizeof(p->input)||arg_string(src,size,&offset,p,&used,&p->cwd)||p->cwd[0]!='/')return -1;
    p->argv[0]=path;for(unsigned i=0;i<count;i++)if(arg_string(src,size,&offset,p,&used,&p->argv[i+1]))return -1;
    if(offset+in!=size)return -1;
    p->argv[count+1]=NULL;p->size=in;memcpy(p->input,src+offset,in);return 0;
}
static void arg_close(int *fd){if(*fd>=0){close(*fd);*fd=-1;}}
static int arg_nonblock(int fd){int flags=fcntl(fd,F_GETFL);return flags<0?-1:fcntl(fd,F_SETFL,flags|O_NONBLOCK);}
static int arg_run(char *path,const unsigned char *data,size_t len,int seconds,int *n,int sock,uint32_t id){
    struct arg_program p;static unsigned char errbuf[LIMIT];unsigned used[2]={0,0};size_t sent=0;
    memset(result,0,4);*n=4;
    if(seconds<1||seconds>120||arg_unpack(&p,path,data,len))return EINVAL;
    int fds[3][2]={{-1,-1},{-1,-1},{-1,-1}},reason=125,ret=125,done=0,status=0;pid_t child=-1;
    for(int i=0;i<3;i++)if(pipe2(fds[i],O_CLOEXEC)<0)goto cleanup;
    child=fork();if(child<0)goto cleanup;
    if(child==0){
        if(setpgid(0,0)<0||dup2(fds[0][0],0)<0||dup2(fds[1][1],1)<0||dup2(fds[2][1],2)<0)_exit(125);
        for(int i=0;i<3;i++)for(int j=0;j<2;j++)close(fds[i][j]);
        if(sock>2)close(sock);
        signal(SIGPIPE,SIG_DFL);
        if(chdir(p.cwd)<0){int e=errno;dprintf(2,"chrix run: cwd: %s\n",strerror(e));_exit(126);}
        execv(path,p.argv);int e=errno;dprintf(2,"chrix run: exec: %s\n",strerror(e));_exit(e==ENOENT?127:126);
    }
    setpgid(child,child);arg_close(&fds[0][0]);arg_close(&fds[1][1]);arg_close(&fds[2][1]);
    if(arg_nonblock(fds[0][1])||arg_nonblock(fds[1][0])||arg_nonblock(fds[2][0]))goto reap;
    if(!p.size)arg_close(&fds[0][1]);
    long long end=clockms()+seconds*1000,next=clockms()+200;reason=0;
    while(!done||fds[1][0]>=0||fds[2][0]>=0){
        struct pollfd watch[3]={{fds[0][1],POLLOUT,0},{fds[1][0],POLLIN,0},{fds[2][0],POLLIN,0}};
        if(poll(watch,3,25)<0&&errno!=EINTR){reason=125;break;}
        if(watch[0].revents){ssize_t k=write(fds[0][1],p.input+sent,p.size-sent);if(k>0)sent+=(size_t)k;
            if(sent==p.size||(k<0&&errno==EPIPE))arg_close(&fds[0][1]);else if(k<0&&errno!=EAGAIN&&errno!=EINTR){reason=125;break;}}
        for(int i=0;i<2;i++)if(watch[i+1].revents){unsigned char buf[4096];ssize_t k=read(fds[i+1][0],buf,sizeof(buf));
            if(k==0)arg_close(&fds[i+1][0]);else if(k<0){if(errno!=EAGAIN&&errno!=EINTR)reason=125;}
            else if(used[0]+used[1]+(unsigned)k>LIMIT-4)reason=75;
            else{memcpy((i?errbuf:result+4)+used[i],buf,(size_t)k);used[i]+=(unsigned)k;}}
        if(reason)break;
        /* Retain the child PID until teardown; a reused PID is never a cancellation target. */
        if(!done){siginfo_t info={0};if(waitid(P_PID,(id_t)child,&info,WEXITED|WNOHANG|WNOWAIT)==0)done=info.si_pid==child;
            else if(errno!=EINTR){reason=125;break;}}
        if(clockms()>=end){reason=124;break;}if(clockms()>=next){unsigned char q[5]={6};memcpy(q+1,&id,4);
            if(frame(sock,q,5)!=1||reply[0]){reason=130;break;}next=clockms()+200;}
    }
reap:
    if(reason){kill(-child,SIGKILL);kill(child,SIGKILL);}
    while(waitpid(child,&status,0)<0){if(errno!=EINTR){reason=125;break;}}
    ret=reason?reason:WIFEXITED(status)?WEXITSTATUS(status):128+WTERMSIG(status);
cleanup:
    for(int i=0;i<3;i++)for(int j=0;j<2;j++)arg_close(&fds[i][j]);
    memcpy(result,&used[0],4);memcpy(result+4+used[0],errbuf,used[1]);*n=4+(int)(used[0]+used[1]);return ret;
}
