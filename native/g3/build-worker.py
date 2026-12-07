"""Reuse the immutable G2 vCPU and G1 Fiber shim. Extend only the UP rendezvous for devices."""
from pathlib import Path
import subprocess,sys
root,out=map(Path,sys.argv[1:]);subprocess.run([sys.executable,root/'native/g2/bridge/prepare-shim.py',root,out],check=True)
s=(out/'g2shim.c').read_text();token='static int bind_cpu(';assert s.count(token)==1;s=s.replace(token,(root/'native/g3/shim-device.c').read_text()+'\n'+token)
s=s.replace('if(!bind_cpu(img,d))','if(!bind_cpu(img,d)||!bind_devices(img,d))').replace('if(parked)return 256;\n    completed','if(parked)return 256;if(io_fiber)return 257;\n    completed')
s=s.replace('if(parked && tid==GetCurrentThreadId() && GetCurrentFiber()==caller)return 256;', 'if(tid==GetCurrentThreadId() && GetCurrentFiber()==caller){if(parked)return 256;if(io_fiber)return 257;}')
assert 'if(!bind_cpu(img,d)||!bind_devices(img,d))' in s and s.count('if(io_fiber)return 257;')==3
def once(a,b):
    global s
    if s.count(a)!=1:raise ValueError('pinned G2 shim changed: '+a)
    s=s.replace(a,b)
once('(uintptr_t)img!=0x17ff0000||','');once('d->base!=0x18000000','d->base!=(uintptr_t)img+65536')
once('if(start>=end||VirtualAlloc((void*)start,end-start,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE)!=(void*)start)return load_error("guest RAM unavailable");','uintptr_t prefix=start-d->base, bytes=(uintptr_t)mib<<20; if(prefix>=bytes)return 252; void *heap=VirtualAlloc(NULL,bytes-prefix,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!heap)return load_error("guest RAM unavailable"); start=(uintptr_t)heap;end=start+bytes-prefix;')
once('start-d->base,end-d->base,cmdline,archive,length','prefix,bytes,cmdline,archive,length,start-prefix')
once('guest=arm64 ram=%u MiB\\n",mib','guest=%s ram=%u MiB\\n",machine==62?"amd64":"arm64",mib')
h=out/'host.h';h.write_text(h.read_text().replace('unsigned long long cpio_size;','unsigned long long cpio_size; unsigned long long heap_origin;'))
(out/'g3shim.c').write_text(s)
p=(root/'probes/g0/sandbox.cpp').read_text();assert p.count('static void sendline(')==1 and p.count('static std::wstring quoted(')==1
prefix=p.split('static void sendline(')[0];quote=next(line for line in p.splitlines() if line.startswith('static std::wstring quoted('))
(out/'chrix-launch.cpp').write_text(prefix+'\n#include <objbase.h>\n#include <memory>\n'+quote+'\n'+(root/'native/g3/runtime-owner.cpp').read_text()+'\n'+(root/'native/g3/isolated-process.cpp').read_text())
