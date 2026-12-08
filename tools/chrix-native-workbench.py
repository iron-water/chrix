# SPDX-License-Identifier: GPL-2.0-or-later
"""Build a private native-amd64 workbench overlay and boot job. No host package scripts are run."""
import argparse,base64,hashlib,json,runpy,shutil,subprocess,tarfile,tempfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1];PROJECT=ROOT/'tests/npm-install';REG=runpy.run_path(str(ROOT/'tools/chrix-registry.py'));append=runpy.run_path(str(ROOT/'tools/chrix-initramfs.py'))['append']
def sha(p,alg='sha256'):
    with p.open('rb') as f:return hashlib.file_digest(f,alg).hexdigest()
def need(v,m):
    if not v:raise ValueError(m)
def build(a):
    m=json.loads((a.assets/'manifest.json').read_bytes());need(sha(a.assets/'manifest.json')==a.pin and m['Architecture']=='amd64','wrong base manifest');npm='ovmNRRe76Jvcp1E6iOePQ6H9Zr4XMOrqgfaeGNhtRvP3XSl2Lo/a9C1N5/jRlLLrsqCem/omgGdZHpZ5a6yn1Q=='
    need(sha(a.npm,'sha512')==base64.b64decode(npm).hex() and sha(PROJECT/'package-lock.json')=='0a03f43c7a0864fe60346fe435038dd729ba84295462531678bdbfb842354d28','frozen tool or project changed');out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='chrix-locked-') as t:
        w=Path(t);q=w/'upper/opt/chrix-qualification';(w/'work').mkdir();(q/'tarballs').mkdir(parents=True);(q/'project').mkdir();(q/'npm').mkdir();routes={}
        for path,(_,digest) in REG['entries']().items():
            f=a.cache/digest;need(sha(f,'sha512')==digest,'tarball '+path);shutil.copyfile(f,q/'tarballs'/digest);routes[path]=digest
        (q/'tarballs/ready').write_bytes(b'ready\n');(q/'registry.json').write_text(json.dumps(routes));shutil.copyfile(PROJECT/'guest-registry.py',q/'server.py');
        for key in ('package.json','package-lock.json','verify.mjs'):shutil.copyfile(PROJECT/key,q/'project'/key)
        # Only trusted regular files from the frozen npm distribution, no archive-provided host links.
        with tarfile.open(a.npm,'r|gz') as tar:
            for mem in tar:
                p=PurePosixPath(mem.name);need(not p.is_absolute() and p.parts[0]=='package' and '..' not in p.parts,'bad npm path')
                if not mem.isfile():continue
                target=q/'npm'/Path(*p.parts[1:]);target.parent.mkdir(parents=True,exist_ok=True)
                with tar.extractfile(mem) as src,target.open('xb') as dst:shutil.copyfileobj(src,dst)
                target.chmod(0o755 if mem.mode&0o111 else 0o644)
        blank=out/'workbench.ext4'
        with blank.open('xb') as f:f.truncate(768<<20)
        subprocess.run(['fakeroot','bash','-euc','chown -Rh 0:0 "$1";mke2fs -q -F -t ext4 -L chrix-g1-rw -m0 -E lazy_itable_init=0,nodiscard -d "$1" "$2"','bash',w,blank],check=True)
    for k in ('Initrd','Root'):
        src=a.assets/m[k];need(sha(src)==m[k+'Sha'],'base asset changed');shutil.copyfile(src,out/m[k])
    m.update(Blank=blank.name,BlankSha=sha(blank));(out/'manifest.json').write_text(json.dumps(m,indent=2)+'\n');(out/'job.cpio').write_bytes(append((out/m['Initrd']).read_bytes(),[('job',0o100644,(PROJECT/'guest-native.sh').read_bytes())]));print('workbench sha256',sha(out/'manifest.json'),'job',sha(out/'job.cpio'),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('out','assets','cache','npm'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--pin',required=True);build(p.parse_args())
