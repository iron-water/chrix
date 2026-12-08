/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Each trusted guest-agent session owns its own fds; the broker routes by session. No host fds.
 * O_TMPFILE + no-replace link publishes only a complete upload. No disk staging names. */
#include <sys/file.h>
#include <sys/random.h>
#include <limits.h>
enum { XFER_BLOCK=49152,XFER_SLOTS=4 };
#define XFER_MAX ((uint64_t)1<<30)
struct transfer { int active,write,fd,dir;uint64_t size,offset;long long expiry;unsigned char id[16];char leaf[NAME_MAX+1];struct stat original; };
static struct transfer slots[XFER_SLOTS];
static void xfer_close(struct transfer *t){if(t->fd>=0)close(t->fd);if(t->dir>=0)close(t->dir);t->active=0;t->fd=t->dir=-1;}
static void xfer_expire(void){for(int i=0;i<XFER_SLOTS;i++)if(slots[i].active&&slots[i].expiry<clockms())xfer_close(&slots[i]);}
static int xfer_token(const char *s,unsigned char id[16]){if(strlen(s)!=32)return 0;for(int i=0;i<16;i++){unsigned v=0;for(int j=0;j<2;j++){char c=*s++;if(c>='0'&&c<='9')v=v*16+(unsigned)(c-'0');else if(c>='a'&&c<='f')v=v*16+(unsigned)(c-'a'+10);else return 0;}id[i]=(unsigned char)v;}return 1;}
static uint64_t xfer_size(const unsigned char *p){uint64_t v;memcpy(&v,p,8);return v;}
static int xfer_start(unsigned op,char *path,const unsigned char *data,size_t len,int *used){
    if(path[0]!='/'||(op==9?len!=0:len!=8))return EINVAL;
    struct transfer *t=NULL;for(int i=0;i<XFER_SLOTS;i++)if(!slots[i].active){t=&slots[i];break;}if(!t)return EBUSY;
    memset(t,0,sizeof(*t));t->fd=t->dir=-1;t->write=op==10;int err=0;
    if(getrandom(t->id,sizeof(t->id),0)!=(ssize_t)sizeof(t->id))return EIO;
    if(t->write){
        t->size=xfer_size(data);if(t->size>XFER_MAX)return EFBIG;
        char *leaf=strrchr(path,'/')+1;size_t n=strlen(leaf);if(!n||n>NAME_MAX||!strcmp(leaf,".")||!strcmp(leaf,".."))return EINVAL;
        memcpy(t->leaf,leaf,n+1);leaf[-1]=0;t->dir=open(path[0]?path:"/",O_DIRECTORY|O_CLOEXEC|O_RDONLY);if(t->dir<0)return errno;
        struct stat st;if(fstatat(t->dir,t->leaf,&st,AT_SYMLINK_NOFOLLOW)==0){err=EEXIST;goto failed;}if(errno!=ENOENT){err=errno;goto failed;}
        t->fd=openat(t->dir,".",O_TMPFILE|O_RDWR|O_CLOEXEC,0600);if(t->fd<0){err=errno;goto failed;}
    }else{
        t->fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);if(t->fd<0)return errno;
        if(fstat(t->fd,&t->original)){err=errno;goto failed;}if(!S_ISREG(t->original.st_mode)){err=EINVAL;goto failed;}
        if(t->original.st_size<0||(uint64_t)t->original.st_size>XFER_MAX){err=EFBIG;goto failed;}t->size=(uint64_t)t->original.st_size;
    }
    t->active=1;t->expiry=clockms()+60000;memcpy(result,t->id,16);memcpy(result+16,&t->size,8);*used=24;return 0;
failed:xfer_close(t);return err;
}
static int xfer(unsigned op,char *path,const unsigned char *data,size_t len,int *used){
    xfer_expire();if(op==9||op==10)return xfer_start(op,path,data,len,used);
    unsigned char id[16];if(!xfer_token(path,id))return EINVAL;struct transfer *t=NULL;for(int i=0;i<XFER_SLOTS;i++)if(slots[i].active&&!memcmp(id,slots[i].id,16)){t=&slots[i];break;}if(!t)return ENOENT;
    int err=0;if(op==13){if(len)return EINVAL;xfer_close(t);return 0;}
    if(op==12){
        if(len||t->offset!=t->size){err=EINVAL;goto quit;}
        if(t->write){if(fsync(t->fd)||linkat(t->fd,"",t->dir,t->leaf,AT_EMPTY_PATH))err=errno;}
        else{struct stat st;if(fstat(t->fd,&st))err=errno;else if(st.st_size!=t->original.st_size||st.st_ctim.tv_sec!=t->original.st_ctim.tv_sec||st.st_ctim.tv_nsec!=t->original.st_ctim.tv_nsec)err=ESTALE;}
        goto quit;
    }
    if(op!=11||len<8||xfer_size(data)!=t->offset){err=EINVAL;goto quit;}
    size_t n=t->size-t->offset<XFER_BLOCK?(size_t)(t->size-t->offset):XFER_BLOCK;
    if(!n||len!=(t->write?8+n:8)){err=EINVAL;goto quit;}
    for(size_t done=0;done<n;){ssize_t k=t->write?pwrite(t->fd,data+8+done,n-done,(off_t)(t->offset+done)):pread(t->fd,result+done,n-done,(off_t)(t->offset+done));
        if(k<0&&errno==EINTR)continue;if(k<=0){err=k?errno:EIO;goto quit;}done+=(size_t)k;}
    t->offset+=n;t->expiry=clockms()+60000;if(!t->write)*used=(int)n;return 0;
quit:xfer_close(t);return err;
}
