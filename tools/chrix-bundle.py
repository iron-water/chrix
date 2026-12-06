"""Assemble/verify a LOCAL development layout (not release authorization or source compliance)."""
from pathlib import Path
import hashlib,json,re,shutil,subprocess,sys
R=Path(__file__).resolve().parents[1];B=R/'.work/product';IM=R/'.work/g1/images'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def save(p,v):p.write_text(json.dumps(v,indent=2,ensure_ascii=False)+'\n',encoding='utf8')
def inventory(p):return {f.relative_to(p).as_posix():sha(f) for f in sorted(p.rglob('*')) if f.is_file() and f!=p/'inventory.json'}
def assemble(p,version):
    if set(x.name for x in p.iterdir())!={'chrix.exe','worker'} or set(x.name for x in (p/'worker').iterdir())!={'Chrix.Worker.exe'}:raise ValueError('not a fresh single-file publish')
    def cp(src,t):t.parent.mkdir(exist_ok=True,parents=True);shutil.copyfile(src,t)
    for f in ('chrix-job.dll','worker/chrix-device-shim.dll','worker/chrix-kernel.dll','worker/chrix-net.exe','x64/chrix-kernel.dll'):cp(B/f,p/f)
    (p/'worker/self-contained-v1').write_text('1\n');assets={'Version':1}
    for k,f in [('Initrd',B/'virtio.cpio'),('Root',IM/'ubuntu.squashfs'),('Blank',IM/'blank-overlay.ext4')]:cp(f,p/'assets'/f.name);assets[k]=f.name;assets[k+'Sha']=sha(p/'assets'/f.name)
    save(p/'assets/manifest.json',assets);cp(R/'native/g2/NOTICE.md',p/'notices/managed-arm64.txt');cp(R/'docs/engineering/distribution.md',p/'notices/release-gates.txt');cp(R/'native/g3/net/go.sum',p/'notices/go.sum');cp(R/'unkernel/THIRD-PARTY.md',p/'notices/upstream.txt');
    for sub in ['worker','x64']:cp(B/sub/'build-inputs.txt',p/'notices'/sub/'build-inputs.txt');cp(B/sub/'kernel.config',p/'notices'/sub/'kernel.config')
    # Actual modules embedded in the helper, not every module in the developer's global cache.
    go=subprocess.check_output(['go','version','-m',p/'worker/chrix-net.exe'],text=True);(p/'notices/network-build.txt').write_text(go);deps=[]
    for name,ver,digest in re.findall(r'^\s*dep\s+(\S+)\s+(\S+)\s+(h1:\S+)',go,re.M):
        info=json.loads(subprocess.check_output(['go','list','-mod=readonly','-m','-json',name],cwd=R/'native/g3/net'));assert info['Version']==ver and info['Sum']==digest
        records=[];src=Path(info['Dir']);key=name.replace('/','_');
        for f in sorted(src.iterdir()):
            if f.is_file() and f.name.upper().startswith(('LICENSE','LICENCE','COPYING','NOTICE')):
                target=p/'notices/go'/key/f.name;cp(f,target);records.append(target.relative_to(p).as_posix())
        deps.append({'module':name,'version':ver,'goSum':digest,'rootNotices':records})
    packages=Path(subprocess.check_output(['dotnet','nuget','locals','global-packages','--list'],text=True,encoding='utf-8',errors='replace').strip().split(': ',1)[-1].strip());runtime=packages/'microsoft.netcore.app.runtime.win-x64'/version
    for f in runtime.iterdir():
        if f.is_file() and f.name.lower() in ('license.txt','thirdpartynotices.txt'):cp(f,p/'notices/dotnet'/f.name)
    save(p/'notices/components.json',{'classification':'internal-only','dotnetRuntime':version,'runtimePackSha512':next(runtime.glob('*.sha512')).read_text().strip(),'networkModules':deps,'open':['license/source review including per-file notices, Ubuntu redistribution','clean Windows runner','independent boundary review']});save(p/'inventory.json',inventory(p));verify(p)
def verify(p):
    j=json.loads((p/'inventory.json').read_text());assert j==inventory(p),'package hash/file mismatch';assert all(n in j for n in ('chrix.exe','worker/Chrix.Worker.exe','assets/manifest.json','worker/self-contained-v1','notices/components.json'));print('PASS internal self-contained package:',len(j),'verified files;',p)
if __name__=='__main__':
    mode,path,*rest=sys.argv[1:];p=Path(path).resolve();assemble(p,*rest) if mode=='assemble' else verify(p) if mode=='verify' else sys.exit(2)
