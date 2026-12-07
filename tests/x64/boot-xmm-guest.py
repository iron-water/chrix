"""Boot a disposable offline guest. A known missing signal ABI or loader instruction is a failure, not a pass."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

ROOT=Path(__file__).resolve().parents[2]
EXPECTED={'context':['XMM-CONTEXT PASS shared-mm clone/wait child=37'],
          'signal':['XMM-SIGNAL PASS fpstate and XMM15 restored'],
          'alignment':['XMM-ALIGN PASS SIGSEGV/SI_KERNEL'],
          'abi':['G5-ABI PASS openat/stat/pread64/writev FXSR #DE sigreturn'],
          'mmx-task':['MMX-TASK PASS shared-mm clone/wait child=37 and edited sigframe'],
          'mmx-mf':['MMX-MF PASS cpuid, seven SIGFPE cases and same-RIP retry'],
          'mmx-address':['MMX-ADDRESS PASS #GP/#SS/#AC, siginfo, trapno and retry'],
          'x87-env':['X87-ENV PASS control/status, FWAIT, FNCLEX and FNINIT'],
          'mmx-old':['MMX-OLD PASS MMX bit withheld without XFP2'],
          'dynamic':['G5-DYNAMIC libc write','G5-DYNAMIC child_exit=37']}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=EXPECTED);p.add_argument('fixtures',type=Path)
    p.add_argument('--runtime',type=Path,required=True,help='this worktree\'s built worker directory')
    p.add_argument('--cli',type=Path,default=ROOT/'.work/product/chrix.exe')
    a=p.parse_args();image=a.fixtures/(a.case+'.cpio');sha=hashlib.sha256(image.read_bytes()).hexdigest()
    if sha!=json.loads((a.fixtures/'fixtures.json').read_bytes())['sha256'][image.name]:
        sys.exit('FAIL: guest fixture hash mismatch')
    out=ROOT/'.work'/('xmm-'+a.case+'-'+uuid.uuid4().hex[:10]);out.mkdir()
    run=subprocess.run([a.cli,'boot',image.resolve(),sha,'console=hvc0 rdinit=/init','256','interp','--arch','amd64',
                        '--offline','--timeout','30'],env={**os.environ,'CHRIX_RUNTIME':str(a.runtime.resolve()),'CHRIX_HOME':str(out/'home')},
                       stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=45)
    raw=run.stdout.replace(b'\r',b'');(out/'boot.log').write_bytes(raw);lines=raw.decode(errors='replace').splitlines()
    print('\n'.join(lines));print(f'worker exit={run.returncode}; evidence: {out}')
    devices=re.search(rb'^\[devices\] (.+)$',raw,re.M)
    if not devices or not re.search(rb'^\[broker\] appContainer=true capabilities=0 jobLimit=1 .* exit=0$',raw,re.M):return 1
    d=json.loads(devices[1]);return int(not(run.returncode==d['rc']==0 and d['machine']==62 and d['mode']=='interp'
                                            and all(line in lines for line in EXPECTED[a.case])))


if __name__=='__main__':
    sys.exit(main())
