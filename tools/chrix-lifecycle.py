"""Local product acceptance. Uses only a new owned directory, a guest-owned test path, and loopback.
Run with --bundle DIR to test a relocated, self-contained package instead of the SDK build.
"""
import argparse,base64,datetime,hashlib,json,os,re,shutil,subprocess,sys,time,uuid,zipfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]; B=R/'.work/product'; IM=R/'.work/g1/images'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def need(v,msg):
    if not v:raise ValueError(msg)
def manifest(dest):
    paths=[B/'virtio.cpio',IM/'ubuntu.squashfs',IM/'blank-overlay.ext4'];a={'Version':1}
    for key,p in zip(['Initrd','Root','Blank'],paths):a[key]=str(p);a[key+'Sha']=sha(p)
    dest.write_text(json.dumps(a));return a
def inputs(bin):return {p:sha(bin/p) for p in ['chrix.exe','chrix-job.dll','worker/Chrix.Worker.exe','worker/chrix-kernel.dll','worker/chrix-device-shim.dll','worker/chrix-net.exe','chrix.dll','worker/Chrix.Worker.dll'] if (bin/p).is_file()}
def run(bundle):
    d=B/('ubuntu-'+uuid.uuid4().hex[:12]);e=d/'evidence';e.mkdir(parents=True);print('RUN',d,flush=True);bin=bundle or B;pins=inputs(bin);env={**os.environ,'CHRIX_HOME':str(d/'envs'),'CHRIX_ASSETS':str(d/'assets.json'),'CHRIX_RUNTIME':str(bin/'worker')};checks=[]
    if bundle:env.pop('CHRIX_ASSETS');env.pop('CHRIX_RUNTIME');env['DOTNET_ROOT']=str(d/'no-runtime');env['DOTNET_MULTILEVEL_LOOKUP']='0'
    a=json.loads((bundle/'assets/manifest.json').read_text(encoding='utf-8-sig')) if bundle else manifest(d/'assets.json');exe=bin/'chrix.exe';share=d/'share';share.mkdir();(share/'witness').write_text('owner-granted\n');(share/'second').write_text('not-after-revoke\n');slot=share.drive[0].lower();payload=b'chrix\0binary\xff\n';(d/'input').write_bytes(payload)
    def mark(n):checks.append(n);print('PASS',n,flush=True)
    def cli(*args,code=0,stdin=None,timeout=160):
        p=subprocess.run([exe,*args],cwd=bin,env=env,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,creationflags=subprocess.CREATE_NO_WINDOW)
        if code is not None:need(p.returncode==code,f'{args[:2]}: exit={p.returncode}, wanted={code}, out={p.stdout[-300:]!r} err={p.stderr[-300:]!r}')
        return p
    def jsoncli(*args):return json.loads(cli(*args).stdout)
    def cmd(n,s,code=0):return cli('exec',n,s,code=code).stdout.rstrip(b'\r\n')
    p=None;log=None
    def start(n,*options):
        nonlocal p,log
        log=(d/(n+'.raw')).open('wb');p=subprocess.Popen([exe,'start',n,*options],cwd=bin,env=env,stdin=subprocess.PIPE,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
        deadline=time.monotonic()+330
        while time.monotonic()<deadline:
            need(p.poll() is None,f'{n} stopped early: see {d}/{n}.raw');r=cli('exec',n,'printf CHRIX-READY','--timeout','4',code=None,timeout=18)
            if r.returncode==0 and r.stdout==b'CHRIX-READY':return
            time.sleep(.5)
        raise ValueError('agent readiness deadline')
    def stop(n):
        nonlocal p,log
        r=cli('stop',n,timeout=230);rc=p.wait(20);p.stdin.close();p=None;log.close();log=None;need(rc==0,f'{n}: worker shutdown {rc}, stop={r.returncode}');text=(d/(n+'.raw')).read_bytes().decode('utf8','replace').replace('\r','');need('G1-UBUNTU-ROOT' in text and re.search(r'\[broker\] appContainer=true capabilities=0 jobLimit=1 calls=\d+ denied=[1-9]\d* exit=0',text),'missing real boot/shutdown');safe=[l[l.index(prefix):] for l in text.splitlines() for prefix in ('G1-UBUNTU-ROOT','[devices]','[broker]') if prefix in l];(e/(n+'.log')).write_text('\n'.join(safe)+'\n');mark(n+'-shutdown')
    def mcp(scope,calls):
        data=b''.join((json.dumps({'jsonrpc':'2.0','id':i,'method':method,'params':params})+'\n').encode() for i,(method,params) in enumerate(calls));rows=[json.loads(l) for l in cli('mcp',*[scope] if scope else [],stdin=data).stdout.splitlines()];return [r for r in sorted(rows,key=lambda r:r['id'])]
    try:
        need(jsoncli('create','primary','trusted','--share-ro',share)['profile']=='trusted','create');need(cli('create','primary','restricted',code=None).returncode!=0,'duplicate create');desc=jsoncli('desktop','primary');need(Path(desc['explorer'])==share and desc['terminalProfile']['commandline'].endswith(' start primary'),'desktop profile');mark('create-no-overwrite-desktop-descriptor')
        start('primary','interp','--observe');need(cmd('primary','readlink /proc/1/exe; systemctl is-active dbus')==b'/usr/lib/systemd/systemd\nactive','real init or dbus');mark('ubuntu-systemd-dbus')
        need(cli('snapshot','primary','live',code=None).returncode!=0 and cli('fork','primary','busy',code=None).returncode!=0,'live disk lease');mark('live-checkpoint-fork-denied')
        need(cmd('primary',f'cat /mnt/{slot}/witness')==b'owner-granted','mounted share');need(cmd('primary','getent ahostsv4 host.chrix.internal | head -1').startswith(b'192.168.127.254'),'distro resolver');mark('automatic-9p-and-ubuntu-dns')
        cli('resize','primary','103x39');time.sleep(1);need(cmd('primary','stty size </dev/hvc0')==b'39 103','virtio resize');mark('tty-resize-real')
        stats=jsoncli('observe','primary');need(stats['syscalls']>0 and stats['kernelSha256']==pins['worker/chrix-kernel.dll'],'observation binding');cli('revoke','primary','observe');cli('observe','primary',code=13);mark('observation-bound-and-revoked')
        cli('put','primary',d/'input','/root/chrix-bytes');cli('put','primary',d/'input','/root/chrix-bytes',code=17);cli('get','primary','/root/chrix-bytes',d/'output');need((d/'output').read_bytes()==payload,'binary mismatch');mark('binary-copy-exclusive')
        calls=[('initialize',{'protocolVersion':'2025-06-18'}),('tools/list',{}),('tools/call',{'name':'guest_read','arguments':{'environment':'primary','path':'/root/chrix-bytes'}}),('tools/call',{'name':'guest_exec','arguments':{'environment':'primary','command':'printf mcp; exit 7'}}),('tools/call',{'name':'guest_exec','arguments':{'environment':'other','command':'true'}})];rr=mcp('primary',calls);need(rr[0]['result']['protocolVersion']=='2025-06-18' and len(rr[1]['result']['tools'])>=4 and base64.b64decode(json.loads(rr[2]['result']['content'][0]['text'])['Base64'])==payload and rr[3]['result']['isError'] and json.loads(rr[3]['result']['content'][0]['text'])=={'exit':7,'output':'mcp'} and 'error' in rr[4],'MCP results');need(len(mcp(None,[('tools/list',{})])[0]['result']['tools'])==1,'unbound MCP grant');mark('mcp-read-exit-and-scope')
        records=[{'jsonrpc':'2.0','id':'cancel-me','method':'tools/call','params':{'name':'guest_exec','arguments':{'environment':'primary','command':'sleep 11'}}},{'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':'cancel-me'}}];cancelled=json.loads(cli('mcp','primary',stdin=b''.join((json.dumps(o)+'\n').encode() for o in records),timeout=10).stdout);need(cancelled['id']=='cancel-me' and cancelled['error']['code']==-32800,'MCP cancellation');mark('mcp-notification-cancels-request')
        cli('exec','primary','sleep 12','--timeout','1',code=124,timeout=20);mark('guest-process-group-timeout')
        long=subprocess.Popen([exe,'exec','primary','echo start >/run/chrix-cancel; sleep 9; touch /run/chrix-should-not-exist'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
        try:need(cmd('primary','for i in 1 2 3 4; do test -f /run/chrix-cancel && exit 0; sleep 1; done; exit 1')==b'','concurrent request');need(long.poll() is None,'not concurrent');long.terminate();long.wait(10);time.sleep(10);cmd('primary','test ! -e /run/chrix-should-not-exist')
        finally:
            if long.poll() is None:long.terminate();long.wait(10)
        mark('concurrent-sessions-client-disconnect-cancels')
        cli('revoke','primary','share');need(cli('exec','primary',f'cat /mnt/{slot}/second',code=None).returncode!=0,'share survived revocation');cli('revoke','primary','network');mark('session-revoke')
        workloads=subprocess.run([sys.executable,R/'tools/chrix-workloads.py','primary','--bin',bin,'--out',e/'workloads.json'],env=env,timeout=930);need(workloads.returncode in (0,1) and (e/'workloads.json').exists(),'workload runner did not finish');print('Toolchain matrix (independent gate):',[(x['language'],x['status']) for x in json.loads((e/'workloads.json').read_text())['checks']],flush=True)
        stop('primary');cli('stop','primary');initial=sha(d/'envs/primary/overlay.ext4');need(jsoncli('snapshot','primary','baseline')['kind']=='cold-disk','snapshot');jsoncli('export','primary','baseline',d/'disk.zip');jsoncli('restore','primary','baseline','restored');jsoncli('import',d/'disk.zip','imported');jsoncli('fork','primary','branch');
        for n in ['restored','imported','branch']:
            meta=json.loads((d/f'envs/{n}/environment.json').read_bytes());need(meta['Profile']=='restricted' and not meta['Network'] and meta['Share'] is None and not meta['Forwards'] and sha(d/f'envs/{n}/overlay.ext4')==initial,'copied grants/disk mismatch')
        mark('cold-fork-restore-import-new-identities-no-grants')
        need(not jsoncli('configure','restored','trusted','--offline','--share-ro',share)['Network'],'cannot rebind profile');need(cli('configure','restored','restricted','--forward','127.0.0.1:12345=22',code=None).returncode!=0,'contradictory restricted grant');mark('explicit-cold-regrant')
        with zipfile.ZipFile(d/'disk.zip') as z:
            h=json.loads(z.read('snapshot.json'))
            for name,key,value in [('bad-version','Version',99),('bad-digest','UpperSha','0'*64)]:
                with zipfile.ZipFile(d/(name+'.zip'),'w',compression=zipfile.ZIP_DEFLATED,compresslevel=1) as bad:
                    bad.writestr('snapshot.json',json.dumps({**h,key:value}));
                    with z.open('overlay.ext4') as src,bad.open('overlay.ext4','w') as dest:shutil.copyfileobj(src,dest)
                need(cli('import',d/(name+'.zip'),name,code=None).returncode!=0 and not (d/'envs'/name).exists(),'invalid snapshot accepted')
        mark('import-version-integrity-and-staging-refusal');start('imported');cli('observe','imported',code=13);cli('get','imported','/root/chrix-bytes',d/'after');need((d/'after').read_bytes()==payload,'lost file');cmd('imported',f'test ! -e /sys/class/net/eth0 && ! grep -q " /mnt/{slot} " /proc/mounts && echo child-only > /root/chrix-bytes');stop('imported');need(sha(d/'envs/primary/overlay.ext4')==initial and sha(d/'envs/branch/overlay.ext4')==initial and sha(d/'envs/imported/overlay.ext4')!=initial,'fork modified original');mark('imported-cold-boot-isolated-writes-and-offline')
    finally:
        if p and p.poll() is None:p.terminate();p.wait(15)
        if log:log.close()
    need(inputs(bin)==pins,'binaries changed');rep={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'schema':1,'bundle':bool(bundle),'inputs':pins,'assets':{k:a[k] for k in ['InitrdSha','RootSha','BlankSha']},'checks':checks,'logs':{p.name:sha(p) for p in e.glob('*.log')},'raw':{p.name:sha(p) for p in d.glob('*.raw')},'recipe':sha(Path(__file__))};(e/'report.json').write_text(json.dumps(rep,indent=2)+'\n');print('Evidence:',e)
def verify(e,bundle):
    j=json.loads((e/'report.json').read_text());need(j['schema']==1 and j['inputs']==inputs(bundle or B) and j['recipe']==sha(Path(__file__)) and len(set(j['checks']))>=15 and 'imported-cold-boot-isolated-writes-and-offline' in j['checks'],'lifecycle evidence mismatch');need(all(sha(e/n)==h for n,h in j['logs'].items()) and set(j['logs'])=={'primary.log','imported.log'},'lifecycle logs');print('PASS lifecycle: two real Ubuntu boots, CLI/MCP/restore/revocation, paired with these binaries')
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('task',choices=['run','verify']);ap.add_argument('--bundle',type=Path);ap.add_argument('--evidence',type=Path,default=R/'docs/evidence/product-dev/lifecycle');a=ap.parse_args();
    try:run(a.bundle.resolve() if a.bundle else None) if a.task=='run' else verify(a.evidence,a.bundle)
    except (OSError,ValueError,subprocess.SubprocessError) as ex:sys.exit('FAIL: '+str(ex))
