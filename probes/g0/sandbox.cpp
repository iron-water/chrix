// Disposable G0 broker, not a general launcher. Only starts the sibling, locally built GateProbe apphost.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <userenv.h>
#include <sddl.h>
#include <aclapi.h>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include <cstdio>
#include <stdexcept>
namespace fs=std::filesystem;
static void check(bool ok,const char *what){if(!ok)throw std::runtime_error(std::string(what)+" ["+std::to_string(GetLastError())+"]");}
struct H{HANDLE v=nullptr; H()=default; H(const H&)=delete; ~H(){close();} void close(){if(v){CloseHandle(v);v=nullptr;}}};
struct Attr{LPPROC_THREAD_ATTRIBUTE_LIST v=nullptr; ~Attr(){if(v){DeleteProcThreadAttributeList(v);HeapFree(GetProcessHeap(),0,v);}}};
struct Sock{SOCKET v=INVALID_SOCKET; ~Sock(){if(v!=INVALID_SOCKET)closesocket(v);}};
struct Profile{std::wstring name;PSID sid=nullptr;bool owned=false;
    void create(const std::wstring &n){name=n;auto hr=CreateAppContainerProfile(name.c_str(),L"Chrix G0 probe",L"Ephemeral fixture",nullptr,0,&sid);
        if(FAILED(hr))throw std::runtime_error("new AppContainer profile HRESULT="+std::to_string((unsigned)hr));owned=true;}
    void close(){if(owned){auto hr=DeleteAppContainerProfile(name.c_str());if(FAILED(hr))throw std::runtime_error("profile cleanup");owned=false;}}
    ~Profile(){if(owned)DeleteAppContainerProfile(name.c_str());if(sid)FreeSid(sid);}};
static std::vector<BYTE> info(HANDLE t,TOKEN_INFORMATION_CLASS c){DWORD n=0; GetTokenInformation(t,c,nullptr,0,&n);check(n!=0,"token size");std::vector<BYTE>b(n);check(!!GetTokenInformation(t,c,b.data(),n,&n),"token info");return b;}
static std::wstring sidtext(PSID sid){LPWSTR text=nullptr;check(!!ConvertSidToStringSidW(sid,&text),"sid text");std::wstring s=text;LocalFree(text);return s;}
static void acl(const fs::path &p,const std::wstring &owner,const std::wstring &reader) {
    std::wstring spec=L"D:P(A;;FA;;;SY)(A;;FA;;;"+owner+L")";
    if(!reader.empty()) spec+=L"(A;;FRFX;;;"+reader+L")";
    PSECURITY_DESCRIPTOR sd=nullptr;check(!!ConvertStringSecurityDescriptorToSecurityDescriptorW(spec.c_str(),SDDL_REVISION_1,&sd,nullptr),"fixture SDDL");
    BOOL present,def;PACL dacl=nullptr;check(!!GetSecurityDescriptorDacl(sd,&present,&dacl,&def)&&present,"fixture DACL");
    std::wstring s=p.wstring();DWORD e=SetNamedSecurityInfoW(s.data(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,nullptr,nullptr,dacl,nullptr);
    LocalFree(sd);SetLastError(e);check(e==ERROR_SUCCESS,"fixture ACL");
}
static void sendline(HANDLE h,std::string s){s+='\n';DWORD n=0;check(!!WriteFile(h,s.data(),(DWORD)s.size(),&n,nullptr)&&n==s.size(),"broker reply");}
static std::string readln(HANDLE h){std::string s;auto end=GetTickCount64()+12000;
    while(GetTickCount64()<end){DWORD n=0;check(!!PeekNamedPipe(h,nullptr,0,nullptr,&n,nullptr),"worker pipe");if(!n){Sleep(5);continue;}
        char c;check(!!ReadFile(h,&c,1,&n,nullptr)&&n==1,"worker read");if(c=='\n')return s;if(c!='\r')s+=c;check(s.size()<=512,"request too large");}
    throw std::runtime_error("worker pipe timeout");}
static void pipe_pair(H &r,H &w){SECURITY_ATTRIBUTES sa={sizeof(sa),nullptr,TRUE};check(!!CreatePipe(&r.v,&w.v,&sa,2048),"create pipe");}
static std::wstring quoted(const fs::path &p){return L"\""+p.wstring()+L"\"";}
static int probe(){
    H self;check(!!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&self.v),"broker token");
    auto elev=info(self.v,TokenElevation);check(!((TOKEN_ELEVATION*)elev.data())->TokenIsElevated,"requires a non-elevated broker");
    auto user=info(self.v,TokenUser);std::wstring owner=sidtext(((TOKEN_USER*)user.data())->User.Sid);
    const std::string session="g0-"+std::to_string(GetCurrentProcessId())+"-"+std::to_string(GetTickCount64());
    const std::wstring sessionw(session.begin(),session.end());std::wstring name=L"Chrix.Probe."+sessionw;
    Profile profile;profile.create(name);PSID sid=profile.sid;
    const auto reader=sidtext(sid);const auto root=fs::current_path()/L"isolation"/sessionw, app=root/L"worker";
    check(fs::create_directories(app),"new private fixture");acl(root,owner,reader);acl(app,owner,reader);
    for(auto file:{L"GateProbe.exe",L"GateProbe.dll",L"GateProbe.runtimeconfig.json",L"GateProbe.deps.json"}) {
        fs::copy_file(fs::current_path()/file,app/file);acl(app/file,owner,reader);
    }
    const auto pub=app/L"granted.txt",priv=root/L"private.txt",exe=app/L"GateProbe.exe";
    {std::ofstream(pub)<<"public-control";std::ofstream(priv)<<"owner-control";}
    acl(pub,owner,reader);acl(priv,owner,L"");{std::ifstream f(priv);std::string s;f>>s;check(s=="owner-control","broker read control");}
    WSADATA wd;check(WSAStartup(MAKEWORD(2,2),&wd)==0,"WSAStartup");Sock ls;ls.v=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    sockaddr_in addr={};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    check(ls.v!=INVALID_SOCKET&&bind(ls.v,(sockaddr*)&addr,sizeof(addr))==0&&listen(ls.v,2)==0,"loopback listener");int size=sizeof(addr);
    check(getsockname(ls.v,(sockaddr*)&addr,&size)==0,"listen port");
    auto positiveNetwork=[&](){Sock c,a;c.v=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);check(connect(c.v,(sockaddr*)&addr,sizeof(addr))==0,"broker connect control");a.v=accept(ls.v,nullptr,nullptr);check(a.v!=INVALID_SOCKET,"broker accept control");};positiveNetwork();
    H job;job.v=CreateJobObjectW(nullptr,nullptr);check(job.v!=nullptr,"create job");JOBOBJECT_EXTENDED_LIMIT_INFORMATION li={};
    li.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_PROCESS_MEMORY|JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    li.BasicLimitInformation.ActiveProcessLimit=1;li.ProcessMemoryLimit=512ull<<20;
    check(!!SetInformationJobObject(job.v,JobObjectExtendedLimitInformation,&li,sizeof(li)),"set Job limits");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION actual={};check(!!QueryInformationJobObject(job.v,JobObjectExtendedLimitInformation,&actual,sizeof(actual),nullptr)&&
        (actual.BasicLimitInformation.LimitFlags&li.BasicLimitInformation.LimitFlags)==li.BasicLimitInformation.LimitFlags&&actual.BasicLimitInformation.ActiveProcessLimit==1&&actual.ProcessMemoryLimit==li.ProcessMemoryLimit,"Job limit readback");
    H inR,inW,outR,outW;pipe_pair(inR,inW);pipe_pair(outR,outW);
    check(!!SetHandleInformation(inW.v,HANDLE_FLAG_INHERIT,0)&&!!SetHandleInformation(outR.v,HANDLE_FLAG_INHERIT,0),"broker-only pipe ends");
    STARTUPINFOEXW si={};si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput=inR.v;si.StartupInfo.hStdOutput=outW.v;si.StartupInfo.hStdError=outW.v;
    SIZE_T bytes=0;InitializeProcThreadAttributeList(nullptr,3,0,&bytes);Attr at;
    at.v=(LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(),0,bytes);check(at.v&&InitializeProcThreadAttributeList(at.v,3,0,&bytes),"attr list");si.lpAttributeList=at.v;
    SECURITY_CAPABILITIES caps={};caps.AppContainerSid=sid;HANDLE inherited[]={inR.v,outW.v};
    check(!!UpdateProcThreadAttribute(at.v,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),nullptr,nullptr),"zero capabilities");
    check(!!UpdateProcThreadAttribute(at.v,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job.v,sizeof(HANDLE),nullptr,nullptr),"job at creation");
    check(!!UpdateProcThreadAttribute(at.v,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited,sizeof(inherited),nullptr,nullptr),"pipe allowlist");
    const auto command=quoted(exe)+L" worker "+quoted(pub)+L" "+quoted(priv)+L" "+std::to_wstring(ntohs(addr.sin_port))+L" "+sessionw;
    wchar_t win[MAX_PATH];check(GetWindowsDirectoryW(win,MAX_PATH)>0,"Windows directory");
    check(!!SetEnvironmentVariableW(L"G0_PARENT_ONLY",L"not-for-worker"),"environment canary");
    std::wstring env;auto add=[&](const std::wstring &item){env+=item;env.push_back(0);};
    // Only named standard OS directories. AppContainer creation needs profile paths; never forward the parent environment.
    for(const wchar_t *key:{L"ALLUSERSPROFILE",L"APPDATA",L"DOTNET_EnableDiagnostics",L"LOCALAPPDATA",L"PATH",L"ProgramData",L"ProgramFiles",L"ProgramFiles(x86)",L"ProgramW6432",L"SystemDrive",L"SystemRoot",L"TEMP",L"TMP",L"USERPROFILE",L"windir"}){
        if(wcscmp(key,L"PATH")==0){add(L"PATH="+std::wstring(win)+L"\\System32");continue;}
        if(wcscmp(key,L"DOTNET_EnableDiagnostics")==0){add(L"DOTNET_EnableDiagnostics=0");continue;}
        wchar_t value[2048];auto n=GetEnvironmentVariableW(key,value,2048);if(n>0 && n<2048)add(std::wstring(key)+L"="+value);
    }env.push_back(0);
    auto launch=[&](PROCESS_INFORMATION& pi){auto cmd=command;return CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.data(),app.c_str(),&si.StartupInfo,&pi);};
    PROCESS_INFORMATION pi={};check(!!launch(pi),"launch AppContainer");H child,thread;child.v=pi.hProcess;thread.v=pi.hThread;H token;
    check(!!OpenProcessToken(child.v,TOKEN_QUERY,&token.v),"worker token");auto is=info(token.v,TokenIsAppContainer),capsInfo=info(token.v,TokenCapabilities),sidInfo=info(token.v,TokenAppContainerSid);
    BOOL inJob=FALSE;check(*(DWORD*)is.data()==1&&((TOKEN_GROUPS*)capsInfo.data())->GroupCount==0&&EqualSid(sid,((TOKEN_APPCONTAINER_INFORMATION*)sidInfo.data())->TokenAppContainer),"AppContainer identity or capabilities");
    check(!!IsProcessInJob(child.v,job.v,&inJob)&&inJob,"not in expected job");
    auto first=readln(outR.v);printf("%s\n",first.c_str());bool deadline=first=="RESULT read=5 write=5 socket=deadline";
    check(deadline || first=="RESULT read=5 write=5 socket=WSAEACCES","worker access checks");
    unsigned denies=0;
    for(unsigned i=0;i<4;i++){auto request=readln(outR.v);bool permit=request==session+" PING";sendline(inW.v,permit?"PONG":"DENY");if(!permit)denies++;}
    check(denies==3&&readln(outR.v)=="READY","broker allow/deny matrix");
    PROCESS_INFORMATION second={};BOOL ok=launch(second);DWORD secondError=GetLastError();
    if(ok){CloseHandle(second.hThread);CloseHandle(second.hProcess);}check(!ok&&(secondError==ERROR_ACCESS_DENIED||secondError==ERROR_NOT_ENOUGH_QUOTA),"second process not rejected by live job quota");
    check(WaitForSingleObject(child.v,0)==WAIT_TIMEOUT,"child should still be live");job.close();check(WaitForSingleObject(child.v,5000)==WAIT_OBJECT_0,"kill-on-close");
    DWORD exitcode=STILL_ACTIVE;check(!!GetExitCodeProcess(child.v,&exitcode)&&exitcode!=STILL_ACTIVE&&exitcode!=91,"job did not reclaim child");
    fd_set rd;FD_ZERO(&rd);FD_SET(ls.v,&rd);timeval tv={0,0};check(select(0,&rd,nullptr,nullptr,&tv)==0,"unexpected accepted connection");positiveNetwork();
    printf("{\"gate\":\"sandbox\",\"managedWorker\":true,\"elevated\":false,\"tokenCapabilities\":0,\"sidMatched\":true,\"inJob\":true,\"activeLimit\":1,\"memoryLimitMiB\":512,\"secondDenied\":%lu,\"killOnClose\":true,\"privateReadDenied\":5,\"readOnlyWriteDenied\":5,\"loopback\":\"%s\",\"acceptedFromWorker\":0,\"parentConnectControls\":2,\"environmentFiltered\":true,\"brokerDenied\":3,\"ping\":true}\n",secondError,deadline?"deadline":"WSAEACCES");
    token.close();thread.close();child.close();profile.close();return 0;
}
int wmain(){try{return probe();}catch(const std::exception& e){fprintf(stderr,"G0 sandbox failed: %s\n",e.what());return 1;}}
