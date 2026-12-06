"""Build a deterministic cpio containing fixed upstream A64 binaries, not an emulator or host filesystem."""
import sys,struct
from pathlib import Path
names='inttest cryptotest simdmovetest simdtest lsetest fptest simdfptest atomictest'.split()
src,out,base=map(Path,sys.argv[1:]);data=bytearray();ino=0
def entry(n,mode,content=b''):
    global ino
    ino+=1;n=n.encode()+b'\0';fields=(ino,mode,0,0,1,0,len(content),0,0,0,0,len(n),0);data.extend(b'070701'+b''.join(f'{v:08x}'.encode() for v in fields)+n);data.extend(b'\0'*(-len(data)%4));data.extend(content);data.extend(b'\0'*(-len(data)%4))
entry('cpu-diff',0o40755)
for n in names:
    b=(src/(n+'.elf')).read_bytes();assert b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',b,18)[0]==183;entry('cpu-diff/'+n,0o100755,b)
script='''#!/bin/busybox sh
set -eu
/bin/busybox mount -t devtmpfs devtmpfs /dev
exec </dev/hvc0 >/dev/hvc0 2>&1
for n in NAMES; do
    echo "G2-DIFF-BEGIN=$n"
    /cpu-diff/$n || { echo "G2-DIFF-FAIL=$n"; /bin/busybox halt -f; }
    echo "G2-DIFF-END=$n"
done
/bin/busybox poweroff -f
'''.replace('NAMES',' '.join(names)).encode()
entry('diff-init',0o100755,script);entry('TRAILER!!!',0);data.extend(b'\0'*(-len(data)%512));out.write_bytes(base.read_bytes()+data)
