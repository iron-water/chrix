"""Inside the private overlay: rebuild the AMD64 delta without retouching shared kernel headers."""
import hashlib,os,subprocess
from pathlib import Path

os.chdir('/work/g5')
config=Path('kout/.config')
digest=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
if digest(config)!='77f2a17700780355a1d67ca93da4bcbe5415153fda542da834f60d75a2b4caa2':
    raise SystemExit('wrong G5 kernel configuration')
tree=subprocess.check_output(['git','-C','kenv','rev-parse','HEAD^{tree}'],text=True).strip()
if tree!='d358427bea2270855259bd68ee02fd40c11fd702':raise SystemExit('wrong pinned patched Linux source')
subprocess.run(['python3','g3/abi.py','kenv'],check=True)
# Use the original adapter compiler, build ID computation, Kbuild, relinker and PE packer.
# Only the already verified prepare/config phases are omitted (they rewrite broad headers).
t=Path('g3/build-linux.sh').read_text()
a,b,c=(t.index(x) for x in ('clang --target=x86_64-linux-gnu','cp /work/g1/kout/.config','"${m[@]}" -j'))
subprocess.run(['bash','-eu','-o','pipefail','-c','src=$PWD/kenv;out=$PWD/kout;machine=62;extra=(g3/abi.py g3/signal.inc)\n'+t[a:b]+t[c:]],check=True)
if digest(config)!='77f2a17700780355a1d67ca93da4bcbe5415153fda542da834f60d75a2b4caa2':raise SystemExit('config changed')
