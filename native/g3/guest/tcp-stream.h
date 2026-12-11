/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Controlled guest-loopback TCP bidirectional stream over the private vsock control channel.
 * Connects ONLY to 127.0.0.1:<port> inside the guest network namespace (works in --offline and
 * restricted profiles with zero host listening sockets). Each slot has a random 128-bit handle
 * owned by the opening agent session and expires after inactivity or disconnect. */
#include <netinet/tcp.h>
enum { STREAM_SLOTS=4, STREAM_READ=49152, STREAM_WRITE=32768, STREAM_LEASE_MS=120000 };
struct tcp_stream {
    int active,fd,rd_eof,wr_closed;
    unsigned char id[16];
    long long expiry;
};
static struct tcp_stream tcp_streams[STREAM_SLOTS];

static void stream_end(struct tcp_stream *s){
    if(!s->active)return;
    if(s->fd>=0)close(s->fd);
    s->active=0;s->fd=-1;s->rd_eof=0;s->wr_closed=0;
}

static void stream_expire(int all){
    for(int i=0;i<STREAM_SLOTS;i++)
        if(tcp_streams[i].active&&(all||tcp_streams[i].expiry<clockms()))
            stream_end(&tcp_streams[i]);
}

static int stream_open_session(const char *port_str,size_t len,int deadline_sec,int *used){
    if(len!=0||!port_str[0]||port_str[0]=='0')return EINVAL;
    for(const char *p=port_str;*p;p++)if(*p<'0'||*p>'9')return EINVAL;
    char *endp=NULL;long port=strtol(port_str,&endp,10);
    if(!endp||*endp||port<1||port>65535)return EINVAL;
    struct tcp_stream *s=NULL;
    for(int i=0;i<STREAM_SLOTS;i++)if(!tcp_streams[i].active){s=&tcp_streams[i];break;}
    if(!s)return EBUSY;
    if(getrandom(s->id,16,0)!=16)return EIO;
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<0)return errno;
    struct sockaddr_in sa={0};
    sa.sin_family=AF_INET;
    sa.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    sa.sin_port=htons((uint16_t)port);
    int secs=(deadline_sec>0&&deadline_sec<=15)?deadline_sec:10;
    long long end=clockms()+(long long)secs*1000LL;
    int cr=connect(fd,(struct sockaddr *)&sa,sizeof(sa));
    if(cr<0&&errno!=EINPROGRESS){int e=errno;close(fd);return e;}
    if(cr<0){
        for(;;){
            long long left=end-clockms();
            if(left<=0){close(fd);return ETIMEDOUT;}
            struct pollfd pf={fd,POLLOUT,0};
            int pr=poll(&pf,1,(int)left);
            if(pr<0&&errno==EINTR)continue;
            if(pr<=0){int e=pr==0?ETIMEDOUT:errno;close(fd);return e;}
            break;
        }
        int soerr=0;socklen_t sl=sizeof(soerr);
        if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&soerr,&sl)||soerr){close(fd);return soerr?soerr:ECONNREFUSED;}
    }
    int one=1;
    (void)setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));
    s->fd=fd;s->rd_eof=0;s->wr_closed=0;s->expiry=clockms()+STREAM_LEASE_MS;s->active=1;
    memcpy(result,s->id,16);memset(result+16,0,8);*used=24;
    return 0;
}

static int stream_drain_read(struct tcp_stream *s,int *have,int32_t *err_code){
    while(*have<STREAM_READ){
        ssize_t k=read(s->fd,result+12+*have,(size_t)(STREAM_READ-*have));
        if(k>0){*have+=(int)k;continue;}
        if(k==0){s->rd_eof=1;break;}
        if(errno==EINTR)continue;
        if(errno==EAGAIN||errno==EWOULDBLOCK)break;
        s->rd_eof=1;if(!*err_code)*err_code=errno;break;
    }
    return 0;
}

static int stream_op(unsigned op,const char *path,const unsigned char *data,size_t len,int *used,int deadline_sec){
    if(op==19)return stream_open_session(path,len,deadline_sec,used);
    unsigned char id[16];
    if(!xfer_token(path,id))return EINVAL;
    struct tcp_stream *s=NULL;
    for(int i=0;i<STREAM_SLOTS;i++)if(tcp_streams[i].active&&!memcmp(id,tcp_streams[i].id,16)){s=&tcp_streams[i];break;}
    if(!s)return ENOENT;
    s->expiry=clockms()+STREAM_LEASE_MS;
    if(op==21){if(len!=0)return EINVAL;stream_end(s);return 0;}
    if(op!=20||len<4||len>4+STREAM_WRITE)return EINVAL;
    uint32_t in_flags=0;memcpy(&in_flags,data,4);
    if((in_flags&~1u)!=0)return EINVAL;
    const unsigned char *payload=data+4;
    size_t plen=len-4;
    uint32_t accepted=0,out_flags=0;int32_t err_code=0;
    if(plen>0&&!s->wr_closed){
        while(accepted<plen){
            ssize_t k=send(s->fd,payload+accepted,plen-accepted,MSG_NOSIGNAL);
            if(k>0){accepted+=(uint32_t)k;continue;}
            if(k<0&&errno==EINTR)continue;
            if(k<0&&(errno==EAGAIN||errno==EWOULDBLOCK))break;
            s->wr_closed=1;err_code=k<0?errno:EPIPE;break;
        }
    }
    if((in_flags&1u)&&accepted==plen&&!s->wr_closed){
        (void)shutdown(s->fd,SHUT_WR);
        s->wr_closed=1;
    }
    int have=0;
    if(!s->rd_eof){
        stream_drain_read(s,&have,&err_code);
        if(have==0&&!s->rd_eof){
            /* Keep bulk writes snappy (1 ms wait) while avoiding CPU spin when idle (15 ms). */
            int wait_ms=plen>0?1:15;
            struct pollfd pf={s->fd,POLLIN,0};
            if(poll(&pf,1,wait_ms)>0)stream_drain_read(s,&have,&err_code);
        }
    }
    if(s->rd_eof)out_flags|=1u;
    if(s->wr_closed)out_flags|=2u;
    memcpy(result,&accepted,4);
    memcpy(result+4,&out_flags,4);
    memcpy(result+8,&err_code,4);
    *used=12+have;
    return 0;
}
