"""Optional, explicit WinHTTP HTTP(S) proxy/PAC resolution for ONE URL in ONE running Chrix env.
Reads the current user's proxy configuration; never changes it, carries host credentials, runs WPAD
discovery implicitly, or falls back to a direct connection if a configured policy cannot resolve.
"""
import argparse,ctypes as C,ctypes.wintypes as W,ipaddress,shlex,subprocess,sys,urllib.parse
from pathlib import Path
R=Path(__file__).resolve().parents[1]
class IE(C.Structure):_fields_=[('detect',W.BOOL),('pac',C.c_void_p),('proxy',C.c_void_p),('bypass',C.c_void_p)]
class Auto(C.Structure):_fields_=[('flags',W.DWORD),('detect',W.DWORD),('url',W.LPCWSTR),('reserved',C.c_void_p),('dwReserved',W.DWORD),('autoLogon',W.BOOL)]
class Info(C.Structure):_fields_=[('type',W.DWORD),('proxy',C.c_void_p),('bypass',C.c_void_p)]
def lib():
    h=C.WinDLL('winhttp',use_last_error=True);k=C.WinDLL('kernel32',use_last_error=True)
    def define(module,name,args,ret):f=getattr(module,name);f.argtypes=args;f.restype=ret
    define(h,'WinHttpGetIEProxyConfigForCurrentUser',[C.POINTER(IE)],W.BOOL);define(h,'WinHttpOpen',[W.LPCWSTR,W.DWORD,W.LPCWSTR,W.LPCWSTR,W.DWORD],W.HANDLE);define(h,'WinHttpGetProxyForUrl',[W.HANDLE,W.LPCWSTR,C.POINTER(Auto),C.POINTER(Info)],W.BOOL);define(h,'WinHttpCloseHandle',[W.HANDLE],W.BOOL);define(h,'WinHttpSetTimeouts',[W.HANDLE,C.c_int,C.c_int,C.c_int,C.c_int],W.BOOL);define(k,'GlobalFree',[C.c_void_p],C.c_void_p);return h,k
def consume(k,p):
    if not p:return ''
    try:return C.wstring_at(p)
    finally:k.GlobalFree(p)
def url(s):
    u=urllib.parse.urlsplit(s)
    if len(s)>2048 or u.scheme not in ('http','https') or not u.hostname or u.username is not None or u.password is not None or any(ord(c)<33 or c=='\\' for c in s):raise ValueError('require a credential-free HTTP(S) URL')
    return u
def endpoint(spec,scheme):
    chosen=None;default=None
    for item in spec.split(';'):
        if '=' in item:
            proto,addr=item.strip().split('=',1)
            if proto.lower()==scheme:chosen=addr;break
        else:default=default or item.strip()
    addr=chosen or default
    if not addr or any(c.isspace() for c in addr):raise ValueError('unsupported proxy list; direct fallback refused')
    p=url(addr if '://' in addr else 'http://'+addr)
    if p.path not in ('','/') or p.query or p.fragment or p.scheme!='http':raise ValueError('only an ordinary HTTP CONNECT-capable proxy endpoint is supported')
    name=p.hostname
    try:local=ipaddress.ip_address(name).is_loopback
    except ValueError:local=name.lower()=='localhost'
    if local:name='host.chrix.internal'
    elif ':' in name:raise ValueError('IPv6 proxy is not supported by this guest network')
    return f'http://{name}:{p.port or 80}'
def resolve(target,explicit=None):
    targetUrl=url(target);h,k=lib();pac=explicit
    if pac is None:
        conf=IE()
        if not h.WinHttpGetIEProxyConfigForCurrentUser(C.byref(conf)):raise OSError(C.get_last_error(),'cannot read user proxy policy')
        pac,proxy,bypass=[consume(k,x) for x in (conf.pac,conf.proxy,conf.bypass)]
        if not pac:
            if conf.detect:raise ValueError('WPAD discovery not enabled by this adapter; provide a permitted PAC URL')
            if proxy and bypass:raise ValueError('static bypass rules require per-domain policy support; no direct fallback')
            return endpoint(proxy,targetUrl.scheme) if proxy else 'DIRECT'
    url(pac);session=h.WinHttpOpen('Chrix explicit proxy/1',1,None,None,0)
    if not session:raise OSError(C.get_last_error(),'WinHTTP session')
    try:
        if not h.WinHttpSetTimeouts(session,4000,4000,4000,4000):raise OSError(C.get_last_error(),'WinHTTP timeouts')
        opt=Auto(2,0,pac,None,0,False);result=Info();ok=h.WinHttpGetProxyForUrl(session,target,C.byref(opt),C.byref(result));err=C.get_last_error();proxy,bypass=consume(k,result.proxy),consume(k,result.bypass)
        if not ok:raise OSError(err,'PAC unavailable: no direct fallback')
        if result.type==1 and not proxy:return 'DIRECT'
        if result.type!=3 or not proxy or bypass:raise ValueError('ambiguous PAC result: no direct fallback')
        return endpoint(proxy,targetUrl.scheme)
    finally:h.WinHttpCloseHandle(session)
GUEST="""import http.client,sys,urllib.parse
target,proxy=sys.argv[1:];u=urllib.parse.urlsplit(target)
assert u.scheme=='http';p=u if proxy=='DIRECT' else urllib.parse.urlsplit(proxy);conn=http.client.HTTPConnection(p.hostname,p.port or 80,timeout=10);path=urllib.parse.urlunsplit(('', '',u.path or '/',u.query,'')) if proxy=='DIRECT' else target;conn.request('GET',path,headers={'Host':u.netloc});res=conn.getresponse();data=res.read(65537);assert len(data)<=65536 and 200<=res.status<300,res.status;res.close();conn.close();sys.stdout.buffer.write(data)
"""
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('action',choices=['resolve','get']);a.add_argument('url');a.add_argument('--pac');a.add_argument('--environment');a.add_argument('--bin',type=Path,default=R/'.work/chrix-v1-dev');p=a.parse_args();proxy=resolve(p.url,p.pac)
    if p.action=='resolve':print(proxy);return 0
    if not p.environment:a.error('get requires --environment NAME')
    # Resolve redirects separately: a URL-specific grant must not silently authorize another host.
    if url(p.url).scheme!='http':raise ValueError('guest get currently supports plain HTTP only; use resolve for an HTTPS policy decision')
    cmd='exec python3 -I -S -c '+shlex.quote(GUEST)+' '+shlex.quote(p.url)+' '+shlex.quote(proxy);return subprocess.run([p.bin.resolve()/'chrix.exe','exec',p.environment,cmd,'--timeout','120']).returncode
if __name__=='__main__':
    try:sys.exit(main())
    except (ValueError,OSError) as e:sys.exit('chrix proxy: '+str(e))
