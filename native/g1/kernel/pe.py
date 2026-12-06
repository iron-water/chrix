"""Package the already statically linked G1 execution image and one-way shim ABI descriptor.

Only Kbuild's pinned, fully resolved little-endian x86-64 vmlinux is accepted. No runtime ELF
parser, symbol resolver, executable heap or relocatable guest module is installed on Windows.
"""
from pathlib import Path
import hashlib, struct, subprocess, sys

BASE=0x18000000; PAGE=4096; RAW=512
def align(x,a): return (x+a-1)//a*a
def need(x,msg):
    if not x: raise ValueError(msg)

def pack(kernel,out):
    image=kernel.read_bytes(); need(image[:7]==b'\x7fELF\x02\x01\x01','ELF64 LE')
    typ,machine=struct.unpack_from('<HH',image,16); need((typ,machine)==(2,62),'fixed x64 ET_EXEC only')
    shoff=struct.unpack_from('<Q',image,40)[0]; ents,n,names=struct.unpack_from('<HHH',image,58)
    need(ents==64 and 0<names<n<256 and shoff+n*ents<=len(image),'ELF table')
    sections=[struct.unpack_from('<IIQQQQIIQQ',image,shoff+i*64) for i in range(n)]; s=sections[names]; strings=image[s[4]:s[4]+s[5]]
    pages={}; prev=BASE; sizes=[]
    for s in sorted(sections,key=lambda s:s[3]):
        name=strings[s[0]:].split(b'\0')[0].decode('ascii'); _,t,flags,va,pos,size,*_=s
        if not (flags&2 and size):continue
        need(t not in (4,6,9,11,19) and not flags&0x400,'dynamic relocations or TLS not supported: '+name)
        need(BASE<=va and prev<=va and va+size<BASE+96*1024*1024,'bad alloc range: '+name);prev=va+size
        need(t==8 or pos+size<=len(image),'ELF bounds');sizes.append((name,va,size))
        end=va+size
        while va<end:
            p=va//PAGE*PAGE; off=va-p; count=min(end-va,PAGE-off)
            b,old=pages.setdefault(p,(bytearray(PAGE),0)); perm=old|4|(2 if flags&1 else 0)|(1 if flags&4 else 0)
            need(perm!=7,'shared writable/executable page: '+name)
            if t!=8:b[off:off+count]=image[pos:pos+count]
            pages[p]=(b,perm);va+=count;pos+=count
    nm=subprocess.check_output(['llvm-nm','--defined-only','-P',str(kernel)],text=True)
    sym={x[0]:int(x[2],16) for line in nm.splitlines() if len(x:=line.split())>=3}
    need(sym['chrix_image_start']==BASE and 'start_kernel' in sym and 'kw_run' in sym,'not G1 kernel')
    end=align(max(prev,sym['_end']),PAGE); need(end-BASE<96<<20,'image too large')
    for name in ['chrix_start','start_kernel','kw_run']:need(pages[sym[name]//PAGE*PAGE][1]==5,'entry not RX: '+name)
    desc=struct.pack('<8sQQQQQ',b'CHRXG1\0\0',sym['chrix_start'],sym['start_kernel'],sym['kw_run'],BASE,end)+hashlib.sha256(image).digest()
    pbase=BASE-0x10000; ordered=[(pbase+PAGE,bytearray(desc.ljust(PAGE,b'\0')),4)]+[(k,*pages[k]) for k in sorted(pages)]
    runs=[]
    for va,data,perm in ordered:
        if runs and va>runs[-1][0]+len(runs[-1][1]):
            runs[-1][1].extend(bytes(va-runs[-1][0]-len(runs[-1][1])))
        if runs and va==runs[-1][0]+len(runs[-1][1]) and perm==runs[-1][2]:runs[-1][1].extend(data)
        else:runs.append([va,bytearray(data),perm])
    need(len(runs)<90,'section count'); hsize=align(0x80+24+240+40*len(runs),RAW);need(hsize<=PAGE,'PE headers')
    h=bytearray(hsize);h[:2]=b'MZ';struct.pack_into('<I',h,0x3c,0x80); h[0x80:0x84]=b'PE\0\0';struct.pack_into('<HHIIIHH',h,0x84,0x8664,len(runs),0,0,0,240,0x2023)
    o=0x98;struct.pack_into('<H',h,o,0x20b);struct.pack_into('<QII',h,o+24,pbase,PAGE,RAW);struct.pack_into('<HH',h,o+40,6,0);struct.pack_into('<HH',h,o+48,6,0)
    size_image=ordered[-1][0]+PAGE-pbase;struct.pack_into('<II',h,o+56,size_image,hsize);struct.pack_into('<HH',h,o+68,3,0x100);struct.pack_into('<QQQQII',h,o+72,1<<20,4096,1<<20,4096,0,16)
    payload=bytearray();ex=ro=0
    for i,(va,data,perm) in enumerate(runs):
        name=b'.chrix' if not i else (f'.g1{i:02d}').encode(); raw=bytes(data).rstrip(b'\0');sz=align(len(raw),RAW);where=hsize+len(payload) if sz else 0
        flag=0x40000000|(0x80000000 if perm&2 else 0)|(0x20000020 if perm&1 else 0x40 if sz else 0x80)
        struct.pack_into('<8sIIIIIIHHI',h,o+240+40*i,name,len(data),va-pbase,sz,where,0,0,0,0,flag);payload.extend(raw.ljust(sz,b'\0'))
        if perm&1:ex+=sz
        else:ro+=sz
    h[o+2]=14;struct.pack_into('<I',h,o+20,next(va-pbase for va,_,perm in runs if perm&1));struct.pack_into('<II',h,o+4,ex,ro);out.write_bytes(h+payload)
    print(f'G1 PE32+ x64: {len(runs)} mapped sections, W+X=0, relocations=0, entry {sym["chrix_start"]:#x}, end {end:#x}, {len(h)+len(payload)} bytes')

if __name__=='__main__':pack(Path(sys.argv[1]), Path(sys.argv[2]))
