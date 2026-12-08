from pathlib import Path
import sys
root,out=map(Path,sys.argv[1:]);original=(root/'native/g1/winshim.c').read_text();s=original
def sub(a,b):
    global s
    if s.count(a)!=1:raise ValueError('G1 source changed: '+a)
    s=s.replace(a,b)
sub('#include "kernel/host.h"','#include "host.h"');sub('int chrix_boot(','int g2_boot(')
# G1 remains the historical UP control. In the shipping shim the ownership of
# the caller and the scheduler's task Fibers follows the native vCPU thread.
for declaration in ('fiber *tasks,*retire;', 'void *caller;', 'int reason;', 'DWORD tid;', 'unsigned long long switches;'):
    sub('static '+declaration,'static __declspec(thread) '+declaration)
at='__declspec(dllexport) int g2_boot('
sub(at,(root/'native/g2/bridge/shim-extra.c').read_text()+'\n'+at)
sub('memcpy(cmdline,args,strlen(args)+1);','if(!bind_cpu(img,d))return load_error("bad managed CPU manifest");\n    memcpy(cmdline,args,strlen(args)+1);')
sub('reason=255;SwitchToFiber(first);','reason=255;SwitchToFiber(first);if(parked && tid==GetCurrentThreadId() && GetCurrentFiber()==caller)return 256;')
(out/'g2shim.c').write_text(s);(out/'host.h').write_bytes((root/'native/g1/kernel/host.h').read_bytes())
