"""Build (do not execute) the Chrix MMX signal and scheduling guest fixtures."""
import hashlib,json,runpy,subprocess,sys
from pathlib import Path
root=Path(__file__).resolve().parents[2];out=Path(sys.argv[1]).resolve()
if not out.is_relative_to(root/'.work'):sys.exit('choose a new .work/ directory')
out.mkdir(parents=True);append=runpy.run_path(str(root/'tools/chrix-initramfs.py'))['append'];pins={}
for name in ('mmx-task','mmx-mf','mmx-address','x87-env','mmx-old'):
    elf=out/name
    subprocess.run(['cc','-nostdlib','-static','-Wl,--build-id=none','-D'+name.upper().replace('-','_'),
                    root/'tests/x64/mmx-guest.S','-o',elf],check=True)
    blob=append(b'',[('dev',0o40755,b''),('init',0o100755,elf.read_bytes())]);filename=name+'.cpio'
    (out/filename).write_bytes(blob);pins[filename]=hashlib.sha256(blob).hexdigest()
(out/'fixtures.json').write_text(json.dumps({'sha256':pins},indent=2)+'\n')
