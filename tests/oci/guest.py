# SPDX-License-Identifier: GPL-2.0-or-later
"""Runs only inside a disposable offline Chrix Linux VM. Not a host-side OCI runtime."""
from pathlib import Path
import json,os,re,subprocess,tempfile

if not __debug__ or '-chrix-g3' not in os.uname().release:raise SystemExit('requires unoptimized Python inside the disposable Chrix ARM64 guest')
if os.uname().machine!='aarch64' or Path('/sys/class/net/eth0').exists() or ' 9p ' in Path('/proc/mounts').read_text():raise SystemExit('requires the offline unshared guest')

base=Path(tempfile.mkdtemp(prefix='dkr1-',dir='/run'))
bundle=base/'bundle';root=bundle/'rootfs';state=base/'runc-state'
for p in (root,root/'proc',root/'proof',root/'dev',state):p.mkdir(parents=True,exist_ok=True)
(root/'witness').write_bytes(Path('/usr/local/lib/chrix-oci/witness').read_bytes());(root/'witness').chmod(0o755)
assert os.getpid()!=1 and not Path('/sys/class/net/eth0').exists() and ' 9p ' not in Path('/proc/mounts').read_text()
names=['CAP_SYS_ADMIN'];caps=dict.fromkeys(['bounding','effective','inheritable','permitted','ambient'],names)
# SYS_ADMIN only inside this explicitly trusted test guest, to exercise a private tmpfs mount.
# No custom device allow-all rules, global host policy changes, or reused host/container resources.
cfg={'ociVersion':'1.0.2','process':{'terminal':False,'user':{'uid':0,'gid':0},'args':['/witness'],'env':['PATH=/bin'],
     'cwd':'/','noNewPrivileges':True,'capabilities':caps},'root':{'path':'rootfs','readonly':True},'hostname':'chrix-test',
     'mounts':[{'destination':'/proc','type':'proc','source':'proc','options':['nosuid','nodev','noexec']},
               {'destination':'/dev','type':'tmpfs','source':'tmpfs','options':['nosuid','mode=755','size=64k']}],
     'linux':{'rootfsPropagation':'private','namespaces':[{'type':n} for n in ('pid','mount','uts','ipc','network')]}}
(bundle/'config.json').write_text(json.dumps(cfg));cmd=['/usr/bin/runc','--root',str(state)];name='chrix-witness'
def outer():return [l for l in Path('/proc/self/mountinfo').read_text().splitlines() if str(base) in l or 'chrix-oci-witness' in l]
before=outer();pidns=os.readlink('/proc/self/ns/pid');mntns=os.readlink('/proc/self/ns/mnt');assert not before
v=subprocess.run([*cmd,'--version'],capture_output=True,text=True,timeout=120);print('RUNTIME',v.returncode,(v.stdout+v.stderr)[:800],flush=True)
r=subprocess.run([*cmd,'run','--bundle',str(bundle),name],capture_output=True,text=True,timeout=200)
print('RUNTIME-EXIT',r.returncode,'OUTPUT',(r.stdout+r.stderr)[-2800:],flush=True)
subprocess.run([*cmd,'delete','--force',name],capture_output=True,timeout=30)
unchanged=not outer() and not (root/'proof/only-in-child').exists() and not (state/name).exists();print('DKR1 CLEANUP',int(unchanged),flush=True)
m=re.search(r'^DKR1 CHILD pid=1 pidns=(\S+) mntns=(\S+) marker=37$',r.stdout,re.M)
if not (v.returncode==0 and r.returncode==37 and m and m[1]!=pidns and m[2]!=mntns and unchanged):raise SystemExit(1)
print('DKR1 PASS nested PID1; private mount; exit=37; no residual state')
