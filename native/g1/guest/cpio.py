"""A small newc boot image; include only local trusted executables, no host filesystem exposure."""
import hashlib, stat, sys
from pathlib import Path

def make(out,program,busybox):
    data=bytearray(); ino=0
    def entry(name, mode, content=b'',rdev=(0,0)):
        nonlocal ino
        ino+=1; n=name.encode()+b'\0'
        data.extend(b'070701'+b''.join(f'{v:08x}'.encode() for v in (ino,mode,0,0,1,0,len(content),0,0,*rdev,len(n),0))+n);data.extend(b'\0'*(-len(data)%4));data.extend(content);data.extend(b'\0'*(-len(data)%4))
    for name in ['bin','dev','proc','sys','lower','persist','newroot']:entry(name,stat.S_IFDIR|0o755)
    entry('dev/console',stat.S_IFCHR|0o600,rdev=(5,1));entry('dev/null',stat.S_IFCHR|0o666,rdev=(1,3))
    entry('bin/busybox',stat.S_IFREG|0o755,busybox.read_bytes());entry('g1-init',stat.S_IFREG|0o755,program.read_bytes())
    for name in ['g1-console','g1-checks','g1-hello']:entry(name,stat.S_IFLNK|0o777,b'g1-init')
    entry('init',stat.S_IFREG|0o755,Path(__file__).with_name('ubuntu-init').read_bytes());sent=b'Chrix G1: native Linux VFS sentinel, schema 1\n';entry('chrix-sentinel',stat.S_IFREG|0o444,sent)
    entry('TRAILER!!!',0);data.extend(b'\0'*(-len(data)%512));out.write_bytes(data)
    print('sentinel',hashlib.sha256(sent).hexdigest(),'cpio',hashlib.sha256(data).hexdigest())
if __name__=='__main__':make(*(Path(a) for a in sys.argv[1:]))
