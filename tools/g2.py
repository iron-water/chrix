"""G2 acceptance: same G1 workloads, distinct managed interpreter and IL-JIT processes."""
import argparse, concurrent.futures, datetime, hashlib, json, re, shutil, subprocess, sys, threading, uuid
from pathlib import Path

sys.dont_write_bytecode=True
import g1
ROOT=g1.ROOT; G1=g1.DEFAULT; BASE=ROOT/'.work/g2'; WORK=BASE/'worker'; OR=BASE/'oracles'; ARCHIVE=ROOT/'docs/evidence/g2'
MODES=('interp','jit'); DIFF=('inttest','cryptotest','simdmovetest','simdtest','lsetest','fptest','simdfptest','atomictest')
RUNS=('hello','shell','tasks','abitest','kwtest','diff','ltp','alpine','debian','ubuntu1','ubuntu2')
need=g1.NEED;sha=g1.sha
INPUTS=('Chrix.G2.exe','Chrix.G2.dll','Chrix.G2.deps.json','Chrix.G2.runtimeconfig.json','chrix-g2-shim.dll','chrix-kernel.dll','link-inputs.txt')
STATS=r'^\[g2\] mode=(interp|jit) retired=(\d+) handoffs=(\d+) ilMethods=(\d+) ilRetired=(\d+) nativeCpu=0$'

def recipe():
    h=hashlib.sha256();names=[*ROOT.glob('tools/g2*.sh'),ROOT/'tools/g2.py',*[p for p in (ROOT/'native/g2').rglob('*') if p.is_file() and not {'__pycache__','bin','obj'}.intersection(p.parts)]]
    for p in sorted(names):h.update(p.relative_to(ROOT).as_posix().encode()+b'\0'+p.read_bytes().replace(b'\r\n',b'\n')+b'\0')
    return h.hexdigest()

def pins():
    g1.offline(G1,g1.ARCHIVE); ref=json.loads((g1.ARCHIVE/'report.json').read_text(encoding='utf8')); lt=json.loads((g1.ARCHIVE/'ltp.json').read_text(encoding='utf8'))
    need(sha(G1/'ltp.cpio')==lt['cpioSha256'],'wrong LTP test initramfs');need('534f0d17e40a6bd0818bd4111b3150236e15784659145c268b5c3597ad8a8eb9  /work/g2/link/control-g1' in (WORK/'link-inputs.txt').read_text(),'G1 objects control relink missing')
    for n in DIFF:need((OR/(n+'.ref')).read_bytes()==(OR/(n+'.qemu')).read_bytes(),n+' QEMU != native reference')
    return ref,lt,dict(worker={n:sha(WORK/n) for n in INPUTS},qemu=(OR/'qemu-version.txt').read_text().strip(),isa={n:sha(OR/(n+'.qemu')) for n in DIFF},corpus=sha(OR/'corpus.bin'),diffCpio=sha(OR/'diff.cpio'),g1Manifest=sha(g1.ARCHIVE/'report.json'),ltp=lt['cpioSha256'],generated=sha(ROOT/'native/g2/generated/Semantics.g.cs'))

def stat(s,mode):
    m=re.findall(STATS,s,re.M); need(len(m)==1 and m[0][0]==mode,'wrong/missing selected CPU mode');ret,handoffs,methods,il=map(int,m[0][1:]);need(ret>0 and handoffs>0 and ((methods>0 and 0<il<=ret) if mode=='jit' else methods==il==0),'no proof of intended execution tier');return m[0]

def verdict(n,s,mode,build,lt):
    stat(s,mode)
    if n in g1.CMDS:return g1.lines(n,s,build)
    need('[chrix] returned to original stack; reason=0' in s and 'reboot: Power down' in s and f'#{build} ' in s,'incomplete native boot')
    if n=='ltp':
        cases=re.findall(r'^G1-LTP-PASS=(\w+)$',s,re.M);need(cases==lt['cases'] and not re.search(r'^G1-LTP-FAIL|\b(TFAIL|TBROK|TCONF):',s,re.M),'LTP did not pass');return cases
    need(n=='diff','unknown guest');lines=[]
    for name in DIFF:
        start='G2-DIFF-BEGIN='+name+'\n';end='G2-DIFF-END='+name+'\n';need(s.count(start)==s.count(end)==1,'missing diff block '+name)
        data=s.split(start,1)[1].split(end,1)[0].encode();need(data==(OR/(name+'.qemu')).read_bytes(),'QEMU/managed first mismatch: '+name);lines.append(name+' '+hashlib.sha256(data).hexdigest())
    return lines

def launch(exe,args,log,timeout,marker=None,payload=None):
    errors=[]
    with log.open('wb') as out, subprocess.Popen([exe,*args],cwd=WORK,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW) as child:
        def pump():
            tail=b'';sent=False
            try:
                while chunk:=child.stdout.read1(65536):
                    out.write(chunk);out.flush()
                    if marker and not sent:
                        tail=(tail+chunk)[-131072:]
                        if marker in tail:child.stdin.write(payload);child.stdin.flush();sent=True
            except OSError as ex:errors.append(str(ex))
        thread=threading.Thread(target=pump);thread.start()
        try:rc=child.wait(timeout)
        except subprocess.TimeoutExpired:child.kill();child.wait();raise ValueError(f'timeout; last console events at {log}')
        finally:thread.join()
    need(not errors and rc==0,f'guest exit={rc}; see {log}');return g1.txt(log.read_bytes())

def run_mode(mode,d,ref,lt):
    run=d/mode;run.mkdir();e=d/'evidence'/mode;e.mkdir();rows={};upper1=None;exe=WORK/'Chrix.G2.exe'
    for n in RUNS:
        img=G1/'g1.cpio';init=g1.CMDS.get(n);ram='256';disks=[];timeout=240;marker=payload=None
        if n in ('abitest','kwtest'):img=ROOT/'.work/g01/artifacts/base-test.cpio'
        elif n=='shell':marker=b'G1-CONSOLE-READY';payload=b"printf 'G1-shell-result=%d\\n' $((6*7))\nexit 17\n"
        elif n=='diff':img=OR/'diff.cpio';init='/diff-init'
        elif n=='ltp':img=G1/'ltp.cpio';init='/ltp-init';ram='384'
        cmd='console=hvc0 rdinit='+init
        if n in g1.UP or n.startswith('ubuntu'):
            group=n if n in g1.UP else 'ubuntu';store=run/group;store.mkdir(exist_ok=n=='ubuntu2');ov=store/'overlay.ext4';blank=G1/'images/blank-overlay.ext4';ram='512'
            if n=='ubuntu2':need(upper1!=sha(blank) and sha(ov)==upper1,'not the same previously modified upper')
            else:shutil.copyfile(blank,ov)
            disk=G1/'images'/(n+'.erofs' if n in g1.UP else 'ubuntu.squashfs');disks=[disk,ref['inputs']['images/'+disk.name],ov]
            if n in g1.UP:
                img=G1/'base.cpio';cmd+=' kw.user=root kw.aslr=1';marker=b'Welcome to Alpine' if n=='alpine' else b'Welcome to Debian';tool='apk --version' if n=='alpine' else 'getconf GNU_LIBC_VERSION; apt --version';payload=(". /etc/os-release; printf 'G1-DISTRO id=%s arch=%s\\n' \"$ID\" \"$(uname -m)\"; "+tool+"; sync; poweroff\n").encode()
            else:cmd+=' systemd.unit=chrix-g1-accept.target systemd.show_status=1 systemd.log_target=console systemd.getty_auto=no';timeout=1800
        print('  '+mode+' '+n,flush=True);raw=run/(n+'.raw');s=launch(exe,[img,sha(img),cmd,ram,mode,*disks],raw,timeout,marker,payload);events=verdict(n,s,mode,ref['buildId'],lt)
        if n=='ubuntu1':upper1=sha(ov)
        need(n!='ubuntu2' or upper1!=sha(ov),'upper did not change on reboot');stats=re.search(STATS,s,re.M)[0];f=e/(n+'.log')
        # Full semantic outputs for CI/oracles; only non-sensitive milestones for complete distro boots.
        content=s if n in ('diff','ltp','kwtest','abitest') else '\n'.join([*events,stats])+'\n';f.write_bytes(content.encode());rows[n]=dict(exit=0,log=sha(f),raw=sha(raw))
    return rows

def fixtures(e):
    exe=WORK/'Chrix.G2.exe';path=ROOT/'docs/evidence/g0/trace.jsonl'
    for name,args in [('units',['check',path]),('corpus',['corpus',OR/'corpus.bin'])]:
        p=subprocess.run([exe,*args],cwd=WORK,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=90);need(not p.returncode,p.stdout.decode(errors='replace'));(e/(name+'.log')).write_bytes(p.stdout.replace(b'\r\n',b'\n'))
    p=subprocess.run([exe,G1/'g1.cpio','0'*64,'console=hvc0','256','interp'],cwd=WORK,capture_output=True,timeout=15);need(p.returncode==3 and b'kernel not entered' in p.stderr and not p.stdout,'negative archive test')

def verify(e):
    ref,lt,inputs=pins();rep=json.loads((e/'report.json').read_text(encoding='utf8'));need(rep['schema']==1 and rep['recipe']==recipe() and rep['inputs']==inputs and rep['wrongArchiveExit']==3,'wrong input/recipe/negative gate')
    need(rep['fixtures']=={n:sha(e/(n+'.log')) for n in ('units','corpus')},'fixture digest mismatch')
    units=[json.loads(x) for x in (e/'units.log').read_text().splitlines()];need([u['mode'] for u in units]==list(MODES) and all(all(u[k] for k in ('alias','precise','inBlockRewrite','pgdSwitch','retry','deadline')) and u['oracle']==8 for u in units),'incomplete event vectors')
    corpus=(e/'corpus.log').read_text();need(all(f'PASS corpus mode={m} cases=840 regs=800 memory=8192' in corpus for m in MODES),'missing native CPU state differential')
    need(set(rep['modes'])==set(MODES),'two genuine modes required')
    for mode in MODES:
        rows=rep['modes'][mode];need(set(rows)==set(RUNS),'incomplete '+mode+' matrix')
        for n in RUNS:
            p=e/mode/(n+'.log');row=rows[n];need(row['exit']==0 and row['log']==sha(p),'bad '+mode+'/'+n);verdict(n,p.read_text(encoding='utf8'),mode,ref['buildId'],lt)
    print('PASS G2: interpreter / IL JIT, 22 Windows boots, both Ubuntu reboot pairs, LTP, kwemu and QEMU differential',flush=True)

def run(parallel):
    need(sys.platform=='win32','needs Windows x64');ref,lt,inputs=pins();digest=recipe();d=BASE/('run-'+uuid.uuid4().hex[:12]);e=d/'evidence';e.mkdir(parents=True);print('RUN',d,flush=True);fixtures(e)
    with concurrent.futures.ThreadPoolExecutor(2 if parallel else 1) as ex: results=dict(zip(MODES,ex.map(lambda m:run_mode(m,d,ref,lt),MODES)))
    need(recipe()==digest and inputs==pins()[2],'source or inputs changed during acceptance')
    rep=dict(schema=1,observedUtc=datetime.datetime.now(datetime.timezone.utc).isoformat(),recipe=digest,inputs=inputs,wrongArchiveExit=3,fixtures={n:sha(e/(n+'.log')) for n in ('units','corpus')},modes=results)
    (e/'report.json').write_text(json.dumps(rep,indent=2)+'\n',encoding='utf8');verify(e);print('Evidence:',e)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('task',choices=['run','verify']);p.add_argument('--parallel',action='store_true',help='two separate one-vCPU workers (correctness only)');p.add_argument('--evidence',type=Path,default=ARCHIVE);a=p.parse_args()
    try:run(a.parallel) if a.task=='run' else verify(a.evidence)
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as ex:sys.exit('FAIL: '+str(ex))
