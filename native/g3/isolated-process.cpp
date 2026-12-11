// SPDX-License-Identifier: GPL-2.0-or-later
// Compiled after a small, frozen prefix of the G0 Windows handle/ACL helpers.
// Tier 0: non-elevated broker per temporary zero-capability AppContainer worker.
// Tier 1A/1B opt-in: supports Broker-created SEC_LARGE_PAGES section inheritance,
// bounded SMP affinity/priority/CPU-rate-cap scheduling, and explicit elevated-broker
// launch that STILL drops the worker into a non-elevated zero-capability AppContainer.
struct ChrixLaunchOpts {
    unsigned size;
    unsigned flags;            // bit 0: allowElevatedBroker (explicit Tier 1B opt-in)
    HANDLE ramSection;         // optional Broker-created SEC_LARGE_PAGES section handle
    unsigned long long affinityMask; // 0 = inherit
    unsigned priorityClass;    // 0 = normal, ABOVE_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS
    unsigned cpuRateCapPct;    // 0 = uncapped, 1..95 = Job hard CPU rate cap (%)
    unsigned ioPriority;       // 0 = default, 2 = normal, 3 = high
    unsigned memPriority;      // 0 = default, 1..5 (MEMORY_PRIORITY_*)
};
struct Session {
    PSID sid=nullptr;H job,child;HDESK desk=nullptr;
    unsigned long long appliedAffinity=0;
    unsigned appliedPriority=0,workerElevated=0,workerPid=0;
    ~Session(){job.close();if(child.v)WaitForSingleObject(child.v,10000);if(desk)CloseDesktop(desk);if(sid)FreeSid(sid);}
};
typedef LONG (NTAPI *NtSetInfoProcFn)(HANDLE,ULONG,PVOID,ULONG);
static void apply_worker_scheduling(HANDLE job,HANDLE child,bool elevated,const ChrixLaunchOpts *opts,Session *s){
    if(!opts)return;
    // Hard anti-starvation Job CPU rate cap (keeps Windows desktop UI responsive under high priority).
    if(opts->cpuRateCapPct>=1u&&opts->cpuRateCapPct<=95u){
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION rc{};
        rc.ControlFlags=JOB_OBJECT_CPU_RATE_CONTROL_ENABLE|JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        rc.CpuRate=opts->cpuRateCapPct*100u;
        SetInformationJobObject(job,JobObjectCpuRateControlInformation,&rc,sizeof(rc));
    }
    if(opts->affinityMask!=0){
        DWORD_PTR procMask=0,sysMask=0;
        if(GetProcessAffinityMask(GetCurrentProcess(),&procMask,&sysMask)){
            DWORD_PTR safe=(DWORD_PTR)(opts->affinityMask & (unsigned long long)procMask);
            if(safe!=0&&SetProcessAffinityMask(child,safe))s->appliedAffinity=(unsigned long long)safe;
        }
    }
    if(opts->priorityClass!=0){
        DWORD want=NORMAL_PRIORITY_CLASS;
        if(opts->priorityClass==ABOVE_NORMAL_PRIORITY_CLASS)want=ABOVE_NORMAL_PRIORITY_CLASS;
        else if(opts->priorityClass==HIGH_PRIORITY_CLASS&&elevated&&(opts->flags&1u)&&opts->cpuRateCapPct>=1u&&opts->cpuRateCapPct<=95u)want=HIGH_PRIORITY_CLASS;
        else if(opts->priorityClass==HIGH_PRIORITY_CLASS)want=ABOVE_NORMAL_PRIORITY_CLASS; // graceful cap if not elevated or uncapped
        SetPriorityClass(child,want);
    }
    s->appliedPriority=GetPriorityClass(child);
    if(s->appliedAffinity==0){
        DWORD_PTR pm=0,sm=0;if(GetProcessAffinityMask(child,&pm,&sm))s->appliedAffinity=(unsigned long long)pm;
    }
    if(opts->memPriority>=1u&&opts->memPriority<=5u){
        MEMORY_PRIORITY_INFORMATION mpi{};mpi.MemoryPriority=opts->memPriority;
        SetProcessInformation(child,ProcessMemoryPriority,&mpi,sizeof(mpi));
    }
    if(opts->ioPriority>=1u&&opts->ioPriority<=3u&&elevated&&(opts->flags&1u)){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt){
            auto fn=(NtSetInfoProcFn)GetProcAddress(nt,"NtSetInformationProcess");
            if(fn){ULONG iop=opts->ioPriority;fn(child,0x21u /* ProcessIoPriority */,&iop,sizeof(iop));}
        }
    }
}
extern "C" __declspec(dllexport) void *chrix_launch_owned_ex(const GUID *id,HANDLE guardian,uintptr_t ownerJob,const wchar_t *arguments,unsigned ram,unsigned machine,HANDLE in,HANDLE out,HANDLE req,HANDLE rsp,const ChrixLaunchOpts *opts){
    auto s=std::make_unique<Session>();try{
        if(!id||!arguments||wcslen(arguments)>1500||wcschr(arguments,L'\n')||ram<48||ram>1536||(machine!=62&&machine!=183))return nullptr;
        if(opts&&opts->size!=sizeof(ChrixLaunchOpts))return nullptr;
        const bool allowElevated=opts&&(opts->flags&1u)!=0;
        H token;check(!!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.v),"broker token");
        auto elevation=info(token.v,TokenElevation);
        const bool brokerElevated=((TOKEN_ELEVATION*)elevation.data())->TokenIsElevated!=0;
        if(!allowElevated)check(!brokerElevated,"start broker as ordinary user");
        const auto app=stage_path(*id);check(SUCCEEDED(DeriveAppContainerSidFromAppContainerName(profile_name(*id).c_str(),&s->sid)),"worker SID");
        auto user=info(token.v,TokenUser);std::wstring dspec=L"D:P(A;;GA;;;SY)(A;;GA;;;"+sidtext(((TOKEN_USER*)user.data())->User.Sid)+L")(A;;0x00020083;;;"+sidtext(s->sid)+L")";
        PSECURITY_DESCRIPTOR dsd=nullptr;check(!!ConvertStringSecurityDescriptorToSecurityDescriptorW(dspec.c_str(),SDDL_REVISION_1,&dsd,nullptr),"worker desktop SDDL");
        SECURITY_ATTRIBUTES dsa={sizeof(dsa),dsd,FALSE};std::wstring dname=profile_name(*id);
        s->desk=CreateDesktopW(dname.c_str(),nullptr,nullptr,0,GENERIC_ALL,&dsa);DWORD derr=GetLastError();LocalFree(dsd);SetLastError(derr);check(s->desk!=nullptr,"worker desktop");
        H outer;check(!!DuplicateHandle(guardian,(HANDLE)ownerJob,GetCurrentProcess(),&outer.v,JOB_OBJECT_QUERY|JOB_OBJECT_ASSIGN_PROCESS,FALSE,0),"lifetime job");
        s->job.v=CreateJobObjectW(nullptr,nullptr);check(s->job.v!=nullptr,"job");JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim={};lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_PROCESS_MEMORY;lim.BasicLimitInformation.ActiveProcessLimit=1;lim.ProcessMemoryLimit=((SIZE_T)ram+768)<<20;check(!!SetInformationJobObject(s->job.v,JobObjectExtendedLimitInformation,&lim,sizeof(lim)),"job limits");
        STARTUPINFOEXW si={};si.StartupInfo.cb=sizeof(si);si.StartupInfo.lpDesktop=dname.data();si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;si.StartupInfo.hStdInput=in;si.StartupInfo.hStdOutput=out;si.StartupInfo.hStdError=out;
        HANDLE handles[5]={in,out,req,rsp,nullptr};DWORD handleCount=4;
        HANDLE ramSec=(opts&&opts->ramSection&&opts->ramSection!=INVALID_HANDLE_VALUE)?opts->ramSection:nullptr;
        if(ramSec){handles[4]=ramSec;handleCount=5;}
        SIZE_T size=0;InitializeProcThreadAttributeList(nullptr,3,0,&size);Attr attr;attr.v=(LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(),0,size);check(attr.v&&InitializeProcThreadAttributeList(attr.v,3,0,&size),"startup attributes");si.lpAttributeList=attr.v;
        HANDLE jobs[]={outer.v,s->job.v};SECURITY_CAPABILITIES caps={};caps.AppContainerSid=s->sid;
        check(!!UpdateProcThreadAttribute(attr.v,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),nullptr,nullptr),"capabilities");
        check(!!UpdateProcThreadAttribute(attr.v,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,handles,handleCount*sizeof(HANDLE),nullptr,nullptr),"pipe allowlist");
        check(!!UpdateProcThreadAttribute(attr.v,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,jobs,sizeof(jobs),nullptr,nullptr),"jobs at creation");
        std::wstring env;auto add=[&](const std::wstring &x){env+=x;env.push_back(0);};for(const wchar_t *key:{L"ALLUSERSPROFILE",L"APPDATA",L"DOTNET_EnableDiagnostics",L"LOCALAPPDATA",L"PATH",L"ProgramData",L"ProgramFiles",L"ProgramFiles(x86)",L"ProgramW6432",L"SystemDrive",L"SystemRoot",L"TEMP",L"TMP",L"USERPROFILE",L"windir"}){if(wcscmp(key,L"DOTNET_EnableDiagnostics")==0){add(L"DOTNET_EnableDiagnostics=0");continue;}wchar_t v[2048];DWORD n=GetEnvironmentVariableW(wcscmp(key,L"PATH")?key:L"SystemRoot",v,2048);if(n&&n<2048)add(std::wstring(key)+L"="+v+(wcscmp(key,L"PATH")?L"":L"\\System32"));}env.push_back(0);
        auto exe=app/L"Chrix.Worker.exe";
        auto cmd=quoted(exe)+L" --broker "+arguments+L" "+std::to_wstring((uintptr_t)rsp)+L" "+std::to_wstring((uintptr_t)req);
        if(ramSec)cmd+=L" "+std::to_wstring((uintptr_t)ramSec);
        PROCESS_INFORMATION pi={};
        const DWORD cflags=EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|CREATE_SUSPENDED;
        if(brokerElevated){
            // Hard security invariant: even when the broker holds admin rights (Tier 1B opt-in),
            // drop elevation into a restricted non-elevated token before spawning the zero-cap AppContainer worker.
            H dupTok,restricted;
            check(!!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY,&dupTok.v),"broker primary token");
            check(!!CreateRestrictedToken(dupTok.v,DISABLE_MAX_PRIVILEGE|LUA_TOKEN,0,nullptr,0,nullptr,0,nullptr,&restricted.v),"drop elevation for worker");
            check(!!CreateProcessAsUserW(restricted.v,exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,cflags,env.data(),app.c_str(),&si.StartupInfo,&pi),"start worker non-elevated");
        }else{
            check(!!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,cflags,env.data(),app.c_str(),&si.StartupInfo,&pi),"start worker");
        }
        s->child.v=pi.hProcess;s->workerPid=pi.dwProcessId;H th;th.v=pi.hThread;
        H tok;check(!!OpenProcessToken(s->child.v,TOKEN_QUERY,&tok.v),"check worker token");
        auto ac=info(tok.v,TokenIsAppContainer),cp=info(tok.v,TokenCapabilities),sid=info(tok.v,TokenAppContainerSid),we=info(tok.v,TokenElevation);
        BOOL member=FALSE;
        s->workerElevated=*(DWORD*)we.data();
        check(*(DWORD*)ac.data()==1&&((TOKEN_GROUPS*)cp.data())->GroupCount==0&&s->workerElevated==0&&EqualSid(((TOKEN_APPCONTAINER_INFORMATION*)sid.data())->TokenAppContainer,s->sid)&&IsProcessInJob(s->child.v,s->job.v,&member)&&member&&IsProcessInJob(s->child.v,outer.v,&member)&&member,"unexpected worker privileges/jobs");
        apply_worker_scheduling(s->job.v,s->child.v,brokerElevated,opts,s.get());
        check(ResumeThread(th.v)!=DWORD(-1),"resume");return s.release();
    }catch(const std::exception &e){fprintf(stderr,"[broker] launch: %s\n",e.what());return nullptr;}
}
extern "C" __declspec(dllexport) void *chrix_launch_owned(const GUID *id,HANDLE guardian,uintptr_t ownerJob,const wchar_t *arguments,unsigned ram,unsigned machine,HANDLE in,HANDLE out,HANDLE req,HANDLE rsp){
    return chrix_launch_owned_ex(id,guardian,ownerJob,arguments,ram,machine,in,out,req,rsp,nullptr);
}
extern "C" __declspec(dllexport) int chrix_query_worker_metrics(void *handle,unsigned long long *affinityOut,unsigned *priorityOut,unsigned *elevatedOut,unsigned *pidOut){
    auto s=(Session*)handle;if(!s)return 0;
    if(affinityOut)*affinityOut=s->appliedAffinity;
    if(priorityOut)*priorityOut=s->appliedPriority;
    if(elevatedOut)*elevatedOut=s->workerElevated;
    if(pidOut)*pidOut=s->workerPid;
    return 1;
}
extern "C" __declspec(dllexport) unsigned chrix_wait(void *handle,unsigned ms,unsigned *code){auto s=(Session*)handle;if(!s||!code)return WAIT_FAILED;auto r=WaitForSingleObject(s->child.v,ms);if(r==WAIT_OBJECT_0){DWORD c;if(!GetExitCodeProcess(s->child.v,&c))return WAIT_FAILED;*code=c;}return r;}
extern "C" __declspec(dllexport) void chrix_close(void *handle){delete static_cast<Session*>(handle);}
