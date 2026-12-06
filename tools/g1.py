"""Reboot the actual prelinked Windows-native G1 worker, or verify its archived acceptance evidence."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid

sys.dont_write_bytecode=True
import verify as common
ROOT=common.ROOT; HERE=ROOT/'native/g1'; DEFAULT=ROOT/'.work/g1'; ARCHIVE=ROOT/'docs/evidence/g1'
PIN=common.LOCK['upstream']['commit']; NEED=common.require
UP={'alpine':'2826402c876e22d1ac0fa07d9324eb66273234aaaf8e81b8b8521db517e3c395','debian':'3287d779063081d036e1e616ef0b41c601736ad46ad778ad048644a26eaa7450'}
BASE='acea4f4067b44e17450032a06254b815cfb973627ac8b3a473084e88cb229212'
SENT=hashlib.sha256(b'Chrix G1: native Linux VFS sentinel, schema 1\n').hexdigest()
CMDS={'hello':'/g1-init','shell':'/g1-console','tasks':'/g1-checks','kwtest':'/usr/bin/kwtest','abitest':'/usr/bin/abitest','alpine':'/init','debian':'/init','ubuntu1':'/init','ubuntu2':'/init'}
def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def recipe():
    h=hashlib.sha256()
    for p in sorted([ROOT/'tools/g1.py',ROOT/'tools/g1-prepare.sh',*[p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts]]):
        h.update(p.relative_to(ROOT).as_posix().encode()+b'\0'+p.read_bytes().replace(b'\r\n',b'\n')+b'\0')
    return h.hexdigest()
def txt(b):
    # Drop terminal control sequences and CR from the extracted acceptance lines, not from local raw logs.
    s=b.decode('utf-8','replace').replace('\r','');return re.sub(r'\x1b\][^\x07\n]*?(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[M=>]','',s)
def lines(name,s,build):
    def find(pattern):
        m=re.search(pattern,s,re.M);NEED(m,'missing '+name+': '+pattern);return m.group().strip()
    log=[find(r'^\[chrix\] PE/AMD64; calling native entry; vcpu=1 guest=arm64 ram=\d+ MiB$'),
         find(r'^\[\s*[\d.]+\] Linux version 7\.3\.4-chrix-g1 .* #'+build+r' [^\n]+'),
         find(r'^\[\s*[\d.]+\] kwemu: features [^\n]+'),find(r'^\[\s*[\d.]+\] Run '+re.escape(CMDS[name])+r' as init process$')]
    pats=[]
    if name in ('hello','shell','tasks','ubuntu1','ubuntu2'):
        pats.append(r'^\[\s*[\d.]+\] chrix: initramfs sentinel bytes=46 sha256='+SENT+r'$')
    if name in ('hello','tasks'):pats+=['^G1-ELF-A64:0123456789$','^G1-PARENT child-exit=37 private=41 signal=0$','^G1 PID1 PASS$']
    if name=='tasks':pats+=['^G1-EPOLL arm64 size=16 cookie=c001d00d12345678$','^G1-CHILD private=73 signal=returned exec-missing=ENOENT$']
    if name=='shell':pats+=['^G1-CONSOLE-READY$','^G1-shell-result=42$','^G1-PARENT child-exit=17 private=41 signal=0$','^G1 PID1 PASS$']
    if name in ('kwtest','abitest'):pats.append('^'+name+r': 0 failure\(s\)$');NEED(not re.search('^FAIL ',s,re.M),name+' failed case')
    if name in UP:pats+=[r'G1-DISTRO id='+name+r' arch=aarch64$',r'^apk-tools .*aarch64\.$' if name=='alpine' else r'^apt .*\(arm64\)$']
    if name.startswith('ubuntu'):
        pats+=['^G1-UBUNTU-ROOT overlay lower=ro upper=ext4$',r'systemd 259\.[\w.+-]+ running in system mode',r'Welcome to Ubuntu 26\.04\.1 LTS!',
               'Reached target multi-user.target - Multi-User System.',r'^G1-UBUNTU id=ubuntu version=26\.04 arch=arm64 pid1=/usr/lib/systemd/systemd cgroup=v2 multi-user=active journald=active dbus=active$',
               f'^G1-UBUNTU PASS boots={name[-1]} failed=0 root=overlay$','All filesystems unmounted.']
    # An interactive shell can leave a prompt in front of the kernel's final printk.
    pats += [r'\[\s*[\d.]+\] reboot: Power down$',r'^\[chrix\] returned to original stack; reason=0 switches=[1-9]\d*$']
    for p in pats: log.append(find(p))
    # Present the ordered selection as it appeared on the console.
    return sorted(set(log),key=s.index)

def offline(work,e):
    common.source(); rep=json.loads((e/'report.json').read_text(encoding='utf-8'))
    NEED(rep['schema']==1 and rep['source']==PIN and rep['recipeSha256']==recipe(),'changed G1 source or validation recipe')
    checkfiles(work,rep['inputs']);NEED(set(rep['runs'])==set(CMDS),'incomplete run matrix')
    for n in CMDS:
        s=(e/(n+'.log')).read_text(encoding='utf-8'); row=rep['runs'][n]
        NEED(row['exit']==0 and sha(e/(n+'.log'))==row['evidenceSha256'],n+' exit or evidence digest');lines(n,s,rep['buildId'])
    NEED(rep['wrongInitramfsExit']==3 and rep['sameUpperAfterRestart'] and rep['overlayChanged'] and rep['lowerUnchanged'],'negative or persistence gate')
    print('PASS G1.1–G1.6: PE native Linux, initramfs, arm64 ELF, shell, fork/exec/COW, upstream CI and Ubuntu systemd cold boots',flush=True)

def checkfiles(w,inputs):
    expected={'worker/'+x for x in ('Chrix.G1.exe','Chrix.G1.dll','Chrix.G1.deps.json','Chrix.G1.runtimeconfig.json','chrix-g1-shim.dll','chrix-kernel.dll','native-inputs.txt','.config')}
    expected.update({'g1.cpio','base.cpio','images/ubuntu.squashfs','images/blank-overlay.ext4','images/alpine.erofs','images/debian.erofs'})
    NEED(expected==set(inputs),'incomplete/unknown input list');
    for name,h in inputs.items():common.digest(w/name,h)
    NEED(inputs['base.cpio']==BASE and all(inputs['images/'+n+'.erofs']==h for n,h in UP.items()),'wrong upstream fixture')
    cfg=(w/'worker/.config').read_text();NEED('# CONFIG_SMP is not set' in cfg and 'CONFIG_BLK_DEV_KWBLK=y' in cfg,'wrong kernel config')
    return expected

def run(w):
    NEED(sys.platform=='win32','requires Windows');common.source();common.g01(ROOT/'.work/g01/artifacts');rh=recipe()
    d=w/('run-'+uuid.uuid4().hex[:12]);e=d/'evidence';d.mkdir();e.mkdir();print('RUN',d,flush=True)
    inputs={p:sha(w/p) for p in ['g1.cpio','base.cpio',*['worker/'+x for x in ('Chrix.G1.exe','Chrix.G1.dll','Chrix.G1.deps.json','Chrix.G1.runtimeconfig.json','chrix-g1-shim.dll','chrix-kernel.dll','native-inputs.txt','.config')],*['images/'+x for x in ('ubuntu.squashfs','blank-overlay.ext4','alpine.erofs','debian.erofs')]]};checkfiles(w,inputs)
    build=re.search(r'^build_id=([0-9a-f]{12})$',(w/'worker/native-inputs.txt').read_text(),re.M)[1]
    exe=w/'worker/Chrix.G1.exe';neg=subprocess.run([exe,w/'g1.cpio','0'*64,'console=hvc0', '256'],capture_output=True,timeout=20)
    NEED(neg.returncode==3 and b'kernel not entered' in neg.stderr and not neg.stdout,'wrong archive not rejected')
    runs={};ov0=ov1=None
    for n,init in CMDS.items():
        img=w/'g1.cpio' if n not in ('kwtest','abitest','alpine','debian') else ROOT/'.work/g01/artifacts/base-test.cpio' if n in ('kwtest','abitest') else w/'base.cpio'
        cmd='console=hvc0 rdinit='+init;disks=[];marker=None;payload=None;timeout=75
        if n=='shell':marker=b'G1-CONSOLE-READY';payload=b"printf 'G1-shell-result=%d\\n' $((6*7))\nexit 17\n"
        if n in UP or n.startswith('ubuntu'):
            group=n if n in UP else 'ubuntu';directory=d/group;directory.mkdir(exist_ok=n=='ubuntu2');ov=directory/'overlay.ext4'
            if n!='ubuntu2':shutil.copyfile(w/'images/blank-overlay.ext4',ov)
            if n=='ubuntu1':ov0=sha(ov)
            if n=='ubuntu2':NEED(ov1!=ov0 and sha(ov)==ov1,'overlay not reused')
            raw=w/'images'/(n+'.erofs' if n in UP else 'ubuntu.squashfs'); disks=[raw,inputs['images/'+raw.name],ov]
            if n in UP:
                cmd+=' kw.user=root kw.aslr=1';marker=b'Welcome to Alpine' if n=='alpine' else b'Welcome to Debian'
                tool='apk --version' if n=='alpine' else 'getconf GNU_LIBC_VERSION; apt --version';payload=(". /etc/os-release; printf 'G1-DISTRO id=%s arch=%s\\n' \"$ID\" \"$(uname -m)\"; "+tool+"; sync; poweroff\n").encode()
            else:cmd+=' systemd.unit=chrix-g1-accept.target systemd.show_status=1 systemd.log_target=console systemd.getty_auto=no';timeout=240
        cmdargs=[exe,img,sha(img),cmd,'512' if disks else '256',*disks];print('  '+n,flush=True)
        # Live console input only after the guest marker; bounded child lifetime. No host mounts or network backend.
        import threading
        rawlog=d/(n+'.raw');err=[]
        with rawlog.open('wb') as out,subprocess.Popen(cmdargs,cwd=w/'worker',stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW) as child:
            def pump():
                seen=b'';sent=False
                try:
                    while chunk:=child.stdout.read1(65536):
                        out.write(chunk);out.flush();seen=(seen+chunk)[-131072:]
                        if marker and not sent and marker in seen:child.stdin.write(payload);child.stdin.flush();sent=True
                except OSError as ex:err.append(str(ex))
            thread=threading.Thread(target=pump);thread.start()
            try:rc=child.wait(timeout)
            except subprocess.TimeoutExpired:child.kill();child.wait();raise
            finally:thread.join()
        s=txt(rawlog.read_bytes());NEED(rc==0 and not err,f'{n} exit={rc}; see {rawlog}');evidence=lines(n,s,build)
        file=e/(n+'.log');file.write_bytes(('\n'.join(evidence)+'\n').encode());runs[n]={'exit':rc,'evidenceSha256':sha(file),'rawSha256':sha(rawlog)}
        if n=='ubuntu1':ov1=sha(ov)
    NEED(rh==recipe(),'sources changed during run');checkfiles(w,inputs)
    report=dict(schema=1,observedUtc=datetime.datetime.now(datetime.timezone.utc).isoformat(),osBuild=sys.getwindowsversion().build,source=PIN,recipeSha256=rh,inputs=inputs,buildId=build,runs=runs,wrongInitramfsExit=3,overlayChanged=ov0!=ov1,sameUpperAfterRestart=True,lowerUnchanged=True)
    (e/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');offline(w,e);print('Evidence:',e)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('task',choices=('run','verify'));p.add_argument('--work',type=Path,default=DEFAULT);p.add_argument('--evidence',type=Path,default=ARCHIVE);args=p.parse_args()
    try:
        if args.task=='run':run(args.work.resolve())
        else:offline(args.work.resolve(),args.evidence)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as ex:sys.exit('FAIL: '+str(ex))
