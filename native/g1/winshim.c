/* SPDX-License-Identifier: GPL-2.0-or-later
 * Trusted, one-shot reference worker. No host callbacks into managed code, no host mounts or sockets.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "kernel/host.h"

struct image_desc { char magic[8]; uintptr_t entry,linux_start,kw_run,base,end; unsigned char elf_hash[32]; };
typedef void (*entry_fn)(const struct g1_host_ops *);
typedef struct fiber { void *task,*handle; struct fiber *next; } fiber;
static fiber *tasks,*retire;
static void *caller;
static entry_fn entry;
static int reason;
static struct g1_host_ops ops;
static DWORD tid;
static unsigned long long switches;
static LARGE_INTEGER frequency;
static char cmdline[512];
static HANDLE disks[2]; static uintptr_t ram_lo,ram_hi;
static int host_block(unsigned i,unsigned op,unsigned long long off,void *p,unsigned n){
    if(i>=2||!disks[i]||disks[i]==INVALID_HANDLE_VALUE)return -19;
    if(op==2)return i==0||FlushFileBuffers(disks[i])?0:-5;
    if(op>1||(op==1&&i==0))return -30;
    uintptr_t va=(uintptr_t)p;if(va<ram_lo||va>ram_hi||n>ram_hi-va||off>ops.disk_sizes[i]||n>ops.disk_sizes[i]-off){
        fprintf(stderr,"[chrix] block range rejected dev=%u op=%u len=%u offset=%llu RAM=%d\n",i,op,n,off,va>=ram_lo&&va<=ram_hi);return -22;}
    LARGE_INTEGER pos;pos.QuadPart=off;DWORD used=0;if(!SetFilePointerEx(disks[i],pos,NULL,FILE_BEGIN))return -5;
    BOOL ok=op?WriteFile(disks[i],p,n,&used,NULL):ReadFile(disks[i],p,n,&used,NULL);return ok&&used==n?0:-5;
}

static void host_halt(int code) {reason=code;SwitchToFiber(caller);TerminateProcess(GetCurrentProcess(),255);}
static void fatal(const char *msg) {fprintf(stderr,"[chrix] %s (%lu)\n",msg,GetLastError());fflush(stderr);host_halt(254);}
static void reap(void){if(retire){fiber *f=retire;retire=NULL;DeleteFiber(f->handle);HeapFree(GetProcessHeap(),0,f);}}
static void host_write(const void *p,unsigned n) {
    const char *s=p;while(n){DWORD m=0;if(!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),s,n,&m,NULL)||!m)fatal("console write");s+=m;n-=m;}
}
static unsigned host_read(void *p,unsigned n) {
    HANDLE h=GetStdHandle(STD_INPUT_HANDLE);DWORD ready=0,got=0;
    if(!n||GetFileType(h)!=FILE_TYPE_PIPE||!PeekNamedPipe(h,NULL,0,NULL,&ready,NULL)||!ready)return 0;
    if(n>ready)n=ready;return ReadFile(h,p,n,&got,NULL)?got:0;
}
static unsigned long long host_clock(unsigned mono){
    if(mono){LARGE_INTEGER q;QueryPerformanceCounter(&q);return q.QuadPart/frequency.QuadPart*1000000000ULL+(q.QuadPart%frequency.QuadPart)*1000000000ULL/frequency.QuadPart;}
    FILETIME ft;ULARGE_INTEGER v;GetSystemTimePreciseAsFileTime(&ft);v.LowPart=ft.dwLowDateTime;v.HighPart=ft.dwHighDateTime;
    return (v.QuadPart-116444736000000000ULL)*100;
}
static void host_idle(long long ns){Sleep(ns<0?5:ns==0?0:(DWORD)(ns>=5000000?5:(ns+999999)/1000000));}
static void host_entropy(void *p,unsigned n){if(BCryptGenRandom(NULL,p,n,BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)fatal("entropy");}
static void *host_switch(void *prev,void *next,int fresh,int dead,void *fn){
    if(tid!=GetCurrentThreadId()||prev==next)fatal("invalid task switch"); reap();
    fiber **link=&tasks;while(*link&&(*link)->task!=prev)link=&(*link)->next;
    if(!*link){if(switches)fatal("unknown previous task");*link=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(fiber));if(!*link)fatal("task allocation");(*link)->task=prev;(*link)->handle=GetCurrentFiber();}
    if(dead){retire=*link;*link=retire->next;}
    fiber *f=tasks;while(f&&f->task!=next)f=f->next;
    if(fresh){if(f){/* A parked task restarts at its explicit kernel resume point, on a fresh native stack. */DeleteFiber(f->handle);}
        else{f=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(fiber));if(!f)fatal("fiber allocation");f->task=next;f->next=tasks;tasks=f;}
        f->handle=CreateFiberEx(64*1024,1024*1024,FIBER_FLAG_FLOAT_SWITCH,(LPFIBER_START_ROUTINE)fn,NULL);
        if(!f->handle)fatal("CreateFiberEx");}
    if(!f)fatal("unknown next task");switches++;SwitchToFiber(f->handle);reap();return NULL;
}
static VOID WINAPI boot(void *unused){(void)unused;entry(&ops);fatal("kernel returned");}
static int load_error(const char *s){fprintf(stderr,"[chrix] %s: %lu\n",s,GetLastError());return 252;}
static BOOL kernel_rx(uintptr_t p,HMODULE image){MEMORY_BASIC_INFORMATION m;return VirtualQuery((void*)p,&m,sizeof(m))&&m.AllocationBase==image&&m.Protect==PAGE_EXECUTE_READ;}

__declspec(dllexport) int chrix_boot(const unsigned char *archive,unsigned length,const char *args,unsigned mib,HANDLE ro,HANDLE rw){
    wchar_t path[32768];DWORD n=GetModuleFileNameW(NULL,path,32700);if(!n||n>=32700)return 252;
    wchar_t *slash=wcsrchr(path,L'\\');if(!slash)return 252;wcscpy_s(slash+1,32768-(slash+1-path),L"chrix-kernel.dll");
    if(!archive||!length||!args||!mib||mib>1536||strlen(args)>=sizeof(cmdline))return 252;
    HMODULE img=LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);if(!img)return load_error("loading statically linked kernel image");
    const struct image_desc *d=(void*)((uintptr_t)img+4096);MEMORY_BASIC_INFORMATION m;
    if((uintptr_t)img!=0x17ff0000||memcmp(d->magic,"CHRXG1\0",8)||d->base!=0x18000000||d->end<=d->base||
       !kernel_rx(d->entry,img)||!kernel_rx(d->linux_start,img)||!kernel_rx(d->kw_run,img)||!VirtualQuery(d,&m,sizeof(m))||m.Protect!=PAGE_READONLY)return load_error("invalid kernel descriptor/protection");
    uintptr_t start=(d->end+65535)&~(uintptr_t)65535, end=d->base+(uintptr_t)mib*1024*1024;
    if(start>=end||VirtualAlloc((void*)start,end-start,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE)!=(void*)start)return load_error("guest RAM unavailable");
    memcpy(cmdline,args,strlen(args)+1);entry=(entry_fn)d->entry;tid=GetCurrentThreadId(); QueryPerformanceFrequency(&frequency);
    disks[0]=ro;disks[1]=rw;ram_lo=start;ram_hi=end;
    ops=(struct g1_host_ops){host_clock,host_write,host_read,host_idle,host_entropy,host_halt,host_switch,host_block,{0,0},start-d->base,end-d->base,cmdline,archive,length};
    for(unsigned i=0;i<2;i++){LARGE_INTEGER size;if(disks[i]){if(GetFileType(disks[i])!=FILE_TYPE_DISK||!GetFileSizeEx(disks[i],&size)||size.QuadPart<=0||size.QuadPart%512)return 252;ops.disk_sizes[i]=size.QuadPart;}}
    /* A writable attachment must be the dedicated test ext4 volume, never an arbitrary host file. */
    if(rw){unsigned char sb[136];DWORD got;LARGE_INTEGER pos;pos.QuadPart=1024;
        if(!SetFilePointerEx(rw,pos,NULL,FILE_BEGIN)||!ReadFile(rw,sb,sizeof(sb),&got,NULL)||got!=sizeof(sb)||sb[56]!=0x53||sb[57]!=0xef||memcmp(sb+120,"chrix-g1-rw\0",12))return load_error("unrecognised writable G1 volume");}
    caller=ConvertThreadToFiberEx(NULL,FIBER_FLAG_FLOAT_SWITCH);if(!caller)return load_error("ConvertThreadToFiberEx");
    void *first=CreateFiberEx(64*1024,1024*1024,FIBER_FLAG_FLOAT_SWITCH,boot,NULL);if(!first)return load_error("boot fiber");
    fprintf(stderr,"[chrix] PE/AMD64; calling native entry; vcpu=1 guest=arm64 ram=%u MiB\n",mib);fflush(stderr);
    reason=255;SwitchToFiber(first);if(tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller)return 255;
    fprintf(stderr,"[chrix] returned to original stack; reason=%d switches=%llu\n",reason,switches);fflush(stderr);
    if(!ConvertFiberToThread())return 255;
    /* One kernel per process. The caller exits immediately; do not reuse freed task stacks or module state. */
    return reason;
}
