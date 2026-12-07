/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int value(const char *path, const char *want, int write_it) {
    int fd=open(path,write_it?(O_WRONLY|O_CREAT|O_TRUNC):O_RDONLY,0600);char b[32];size_t n=strlen(want);if(fd<0||n>=sizeof(b))return 0;
    int ok=write_it?(write(fd,want,n)==(ssize_t)n && fsync(fd)==0):
        (read(fd,b,sizeof(b))==(ssize_t)n && !memcmp(b,want,n));
    return !close(fd)&&ok;
}

/* Only accept counters for the actual container's cgroup. A host cgroup namespace may
 * expose a hierarchy, while a private namespace may mount the leaf at /sys/fs/cgroup. */
static FILE *controller(const char *name) {
    char row[4096], file[4352];FILE *f=fopen("/proc/self/cgroup","r");if(!f)return NULL;
    while(fgets(row,sizeof(row),f))if(!strncmp(row,"0::/",4)){
        row[strcspn(row,"\n")]=0;fclose(f);
        if(snprintf(file,sizeof(file),"/sys/fs/cgroup%s/%s",row+3,name)>=(int)sizeof(file))return NULL;
        return fopen(file,"r");
    }
    fclose(f);return NULL;
}
static long long stat_value(const char *key) {
    char field[80];long long x;FILE *f=controller("cpu.stat");if(!f)return -1;
    while(fscanf(f,"%79s %lld",field,&x)==2)if(!strcmp(field,key)){fclose(f);return x;}
    fclose(f);return -1;
}
static int cpu_quota(void) {
    FILE *f=controller("cpu.max");int quota=0,period=0;
    if(!f)return 0;int ok=fscanf(f,"%d %d",&quota,&period)==2;fclose(f);
    if(!ok||quota!=10000||period!=100000)return 0;
    long long count=stat_value("nr_throttled"),us=stat_value("throttled_usec");
    if(count<0||us<0)return 0;
    struct timespec start,now;if(clock_gettime(CLOCK_MONOTONIC,&start))return 0;
    do {volatile unsigned n=1;for(int i=0;i<16384;i++)n=n*33u+1u;(void)n;
        if(clock_gettime(CLOCK_MONOTONIC,&now))return 0;
    }while(now.tv_sec-start.tv_sec<3);
    return stat_value("nr_throttled")>count && stat_value("throttled_usec")>us;
}
static int limited_memory(void) {
    long long limit=0;FILE *f=controller("memory.max");if(!f)return 92;
    int ok=fscanf(f,"%lld",&limit)==1;fclose(f);if(!ok||limit!=(24<<20))return 93;
    /* The outer driver requires the kernel's OOMKilled flag and exit 137, not just SIGKILL.
     * Even a broken controller cannot make this probe allocate more than 32 MiB. */
    size_t n=32u<<20;volatile char *mem=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(mem==MAP_FAILED)return 94;
    for(size_t k=0;k<n;k+=4096)mem[k]=1;
    return 95;
}
int main(int argc,char **argv){
    if(getpid()!=1)return 81;
    if(argc==2&&!strcmp(argv[1],"write")){
        if(!value("/lower.txt","base",0)||!value("/lower.txt","changed",1)||!value("/lower.txt","changed",0)||
           unlink("/erase.txt")||access("/erase.txt",F_OK)==0||errno!=ENOENT||!value("/volume/data","persistent",1))return 82;
        if(write(1,"LAYER-WROTE\n",12)!=12)return 83;
    }else if(argc==2&&!strcmp(argv[1],"read")){
        if(!value("/lower.txt","base",0)||!value("/erase.txt","original",0)||!value("/volume/data","persistent",0))return 84;
        if(write(1,"BASE-AND-VOLUME-OK\n",19)!=19)return 85;
    }else if(argc==2&&!strcmp(argv[1],"pids")){
        /* With pids.max=2 only PID 1 and our first child fit. No unbounded process creation. */
        int pipefd[2],status;char b=0;if(pipe(pipefd))return 86;pid_t first=fork();if(first==0){close(pipefd[1]);_exit(read(pipefd[0],&b,1)==1?0:1);}if(first<0)return 87;
        pid_t second=fork();if(second==0)_exit(1);int ok=second<0&&errno==EAGAIN;if(second>0)waitpid(second,&status,0);
        if(write(pipefd[1],"x",1)!=1||waitpid(first,&status,0)!=first||!WIFEXITED(status)||WEXITSTATUS(status)!=0||!ok)return 88;
        if(write(1,"PIDS-LIMIT-ENFORCED\n",20)!=20)return 89;
    }else if(argc==2&&!strcmp(argv[1],"memory"))return limited_memory();
    else if(argc==2&&!strcmp(argv[1],"cpu")){
        if(!cpu_quota())return 96;
        if(puts("CPU-QUOTA-ENFORCED")==EOF||fflush(stdout))return 97;
    }else if(argc!=1)return 90;
    static const char msg[]="DKR2 CONTAINER pid=1\n";if(write(1,msg,sizeof(msg)-1)!=(ssize_t)sizeof(msg)-1)return 91;return 37;
}
