/* All frames on the alternate stack are native. Only documented Fiber/SEH/DbgHelp APIs. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <dbghelp.h>
#include <sddl.h>
#include <stdio.h>

typedef struct { DWORD trips,bad,handshakes,caught,depth,shadow,strict,dynamic,peer_trips; } result;
typedef struct { void *caller,*peer; HANDLE ready,done; ULONG_PTR lo,hi,alo,ahi; DWORD tid,error; result *r; int fault; } context;
#define SAMPLE_EXCEPTION ((DWORD)0xe1470003)
#define FATAL_FIXTURE ((DWORD)0xe1470004)

__declspec(noinline) static LONG own_dump(EXCEPTION_POINTERS *ep) {
    PSECURITY_DESCRIPTOR sd=NULL;
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)(A;;FA;;;SY)",SDDL_REVISION_1,&sd,NULL)) ExitProcess(87);
    SECURITY_ATTRIBUTES sa={sizeof(sa),sd,FALSE};
    HANDLE f=CreateFileW(L"controlled.dmp",GENERIC_WRITE,0,&sa,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL); LocalFree(sd);
    MINIDUMP_EXCEPTION_INFORMATION ex={GetCurrentThreadId(),ep,FALSE};
    if(f==INVALID_HANDLE_VALUE) ExitProcess(87);
    BOOL ok=MiniDumpWriteDump(GetCurrentProcess(),GetCurrentProcessId(),f,
        (MINIDUMP_TYPE)(MiniDumpNormal|MiniDumpWithThreadInfo),&ex,NULL,NULL);
    CloseHandle(f); if(!ok) ExitProcess(87);
    return EXCEPTION_EXECUTE_HANDLER;
}
__declspec(noinline) static void g0_fault_leaf(void) {
    RaiseException(FATAL_FIXTURE,0,0,NULL);
}
__declspec(noinline) static void g0_frame_mid(context *c) {
    void *frames[24]; c->r->depth=CaptureStackBackTrace(0,24,frames,NULL);
    __try { RaiseException(SAMPLE_EXCEPTION,0,0,NULL); }
    __except(GetExceptionCode()==SAMPLE_EXCEPTION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { c->r->caught++; }
    if(c->fault) g0_fault_leaf();
    if(!c->r->caught) c->error=ERROR_INVALID_DATA;
}
__declspec(noinline) static VOID WINAPI g0_fiber_body(void *arg) {
    context *c=arg;
    __try { for(;;) {
        ULONG_PTR low,high,marker=(ULONG_PTR)&low; GetCurrentThreadStackLimits(&low,&high);
        c->alo=low;c->ahi=high;
        if(GetCurrentThreadId()!=c->tid || marker<low || marker>=high || (marker>=c->lo && marker<c->hi)) c->r->bad++;
        if(c->r->trips<4) {
            if(!SetEvent(c->ready) || WaitForSingleObject(c->done,10000)!=WAIT_OBJECT_0) c->error=ERROR_TIMEOUT;
            else c->r->handshakes++;
            if(!c->r->trips) g0_frame_mid(c);
        }
        c->r->trips++;
        SwitchToFiber(c->peer);
    } } __except(own_dump(GetExceptionInformation())) {
        fputs("G0 controlled native fault: captured own process dump; exit=86\n",stderr); fflush(stderr); ExitProcess(86);
    }
}
static VOID WINAPI peer_body(void *arg) {
    context *c=arg;
    for(;;) {
        ULONG_PTR low,high,marker=(ULONG_PTR)&low; GetCurrentThreadStackLimits(&low,&high);
        if(GetCurrentThreadId()!=c->tid || marker<low || marker>=high || (marker>=c->lo && marker<c->hi) || (marker>=c->alo && marker<c->ahi)) c->r->bad++;
        c->r->peer_trips++; SwitchToFiber(c->caller);
    }
}
__declspec(dllexport) DWORD g0_fibers(HANDLE ready,HANDLE done,int strict,int fault,result *r) {
    PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY cet={0}; PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dyn={0};
    ZeroMemory(r,sizeof(*r));
    if(!GetProcessMitigationPolicy(GetCurrentProcess(),ProcessUserShadowStackPolicy,&cet,sizeof(cet))) return GetLastError();
    if(strict && !cet.EnableUserShadowStackStrictMode) {
        /* Only opt IN on this disposable child; never disable a mitigation. */
        cet.EnableUserShadowStack=1; cet.EnableUserShadowStackStrictMode=1;
        if(!SetProcessMitigationPolicy(ProcessUserShadowStackPolicy,&cet,sizeof(cet))) return GetLastError();
    }
    if(!GetProcessMitigationPolicy(GetCurrentProcess(),ProcessUserShadowStackPolicy,&cet,sizeof(cet)) ||
       !GetProcessMitigationPolicy(GetCurrentProcess(),ProcessDynamicCodePolicy,&dyn,sizeof(dyn))) return GetLastError();
    r->shadow=cet.EnableUserShadowStack; r->strict=cet.EnableUserShadowStackStrictMode; r->dynamic=dyn.ProhibitDynamicCode;
    if(strict && !r->strict) return ERROR_NOT_SUPPORTED;
    if(IsThreadAFiber()) return ERROR_ALREADY_FIBER;
    context c={0}; c.tid=GetCurrentThreadId(); c.ready=ready; c.done=done; c.r=r; c.fault=fault;
    GetCurrentThreadStackLimits(&c.lo,&c.hi);
    c.caller=ConvertThreadToFiberEx(NULL,FIBER_FLAG_FLOAT_SWITCH); if(!c.caller) return GetLastError();
    void *f=CreateFiberEx(0,0,FIBER_FLAG_FLOAT_SWITCH,g0_fiber_body,&c);
    if(!f) c.error=GetLastError();
    else {
        c.peer=CreateFiberEx(0,0,FIBER_FLAG_FLOAT_SWITCH,peer_body,&c); if(!c.peer)c.error=GetLastError();
        for(unsigned i=0;i<4096 && !c.error;i++) {
            ULONG_PTR lo,hi; SwitchToFiber(f); GetCurrentThreadStackLimits(&lo,&hi);
            if(lo!=c.lo || hi!=c.hi || GetCurrentThreadId()!=c.tid) r->bad++;
        }
        if(c.peer)DeleteFiber(c.peer); DeleteFiber(f);
    }
    if(!ConvertFiberToThread()) return GetLastError();
    return c.error;
}
