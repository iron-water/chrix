"""Build a new LOCAL self-contained package with the separately verified devkit root instead of minimal.
Does not modify either source package, the old environment, the machine's package manager or policy.
"""
import argparse,hashlib,json,os,shutil,uuid
from pathlib import Path
R=Path(__file__).resolve().parents[1];B=R/'.work/product'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('bundle',type=Path);ap.add_argument('destination',type=Path);ap.add_argument('--devkit',type=Path,default=B/'devkit');ap.add_argument('--rebind-initrd',action='store_true',help='explicitly pair the unchanged devkit root with the verified NEW package initramfs');a=ap.parse_args();src=a.bundle.resolve();dest=a.destination.resolve();kit=a.devkit.resolve();assert not dest.exists() and not dest.is_relative_to(src) and src!=dest and not dest.is_relative_to(kit),'choose a new separate package directory';m=json.loads((src/'inventory.json').read_bytes());assert m=={f.relative_to(src).as_posix():sha(f) for f in src.rglob('*') if f.is_file() and f!=src/'inventory.json'};assets=json.loads((kit/'manifest.json').read_bytes());ex=json.loads((src/'assets/manifest.json').read_bytes());assert assets['Version']==1 and (assets['InitrdSha']==ex['InitrdSha'] or a.rebind_initrd) and sha(src/'assets'/ex['Initrd'])==ex['InitrdSha'];assets['InitrdSha']=ex['InitrdSha'];root=kit/assets['Root'];blank=kit/assets['Blank'];assert sha(root)==assets['RootSha'] and sha(blank)==assets['BlankSha'];stage=dest.parent/('.chrix-package-'+uuid.uuid4().hex);stage.mkdir();
    def cp(source,name):p=stage/name;p.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,p)
    for n in m:
        if not n.startswith('assets/'):cp(src/n,n)
    cp(src/'assets'/ex['Initrd'],'assets/virtio.cpio');cp(root,'assets/toolchains.squashfs');cp(blank,'assets/blank.ext4');assets.update(Initrd='virtio.cpio',Root='toolchains.squashfs',Blank='blank.ext4');(stage/'assets/manifest.json').write_text(json.dumps(assets,indent=2)+'\n');
    for n in ['release-hashes.txt','packages.tsv']:cp(kit/n,'notices/devkit/'+n)
    cp(R/'tools/chrix-devkit.sh','notices/devkit/recipe.sh');(stage/'notices/devkit/scope.txt').write_text('INTERNAL ONLY. Offline unpacked compiler payloads. This is not a redistributable Ubuntu developer image, an apt-installed upgrade path, or an authorization to republish these packages.\n');files={f.relative_to(stage).as_posix():sha(f) for f in sorted(stage.rglob('*')) if f.is_file()};(stage/'inventory.json').write_text(json.dumps(files,indent=2)+'\n');os.rename(stage,dest);print('Local developer tools package:',dest,';',len(files),'verified source entries. See devkit compatibility report, not a release.')
if __name__=='__main__':main()
