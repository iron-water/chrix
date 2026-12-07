"""Assemble a private x64 ABI fixture on Linux, without executing it."""
import hashlib,json,runpy,subprocess,sys
from pathlib import Path
root=Path(__file__).resolve().parents[2];out=Path(sys.argv[1]).resolve()
if not out.is_relative_to(root/'.work'):sys.exit('choose a new .work/ directory')
out.mkdir(parents=True);elf=out/'abi'
subprocess.run(['cc','-nostdlib','-static','-Wl,--build-id=none',root/'tests/x64/dynamic-abi.S','-o',elf],check=True)
make=runpy.run_path(str(root/'tools/chrix-initramfs.py'))['append']
b=make(b'',[('dev',0o40755,b''),('init',0o100755,elf.read_bytes()),('payload',0o100444,b'0123456789abcd'),('alias',0o120777,b'payload')])
(out/'abi.cpio').write_bytes(b);(out/'fixtures.json').write_text(json.dumps({'sha256':{'abi.cpio':hashlib.sha256(b).hexdigest()}},indent=2)+'\n')
