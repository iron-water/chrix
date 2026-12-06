"""Inspect only the fixed build fixtures, before the ordinary Windows loader runs."""
from pathlib import Path
import hashlib, json, struct, sys


def need(ok, why):
    if not ok:
        raise ValueError(why)


def elf_text(data):
    need(len(data) >= 64 and data[:7] == b'\x7fELF\x02\x01\x01', 'ELF64 little-endian required')
    typ, machine = struct.unpack_from('<HH', data, 16)
    need((typ, machine) == (1, 62), 'only ELF64 x86-64 ET_REL fixture')
    off, = struct.unpack_from('<Q', data, 40)
    stride, n, names = struct.unpack_from('<HHH', data, 58)
    need(stride == 64 and 0 < names < n <= 128 and off+n*stride <= len(data), 'section table')
    sec = [struct.unpack_from('<IIQQQQIIQQ', data, off+i*64) for i in range(n)]
    def content(s):
        pos, size = s[4:6]; need(pos+size <= len(data), 'section bounds'); return data[pos:pos+size]
    strs = content(sec[names]); ids = [i for i,s in enumerate(sec) if strs[s[0]:].split(b'\0',1)[0] == b'.text']
    need(len(ids)==1, 'one text section required'); i=ids[0]
    need(sec[i][1]==1 and sec[i][2]==6, 'text must be allocated, executable, not writable')
    need(not any(s[1] in (4,9) and s[7]==i and s[5] for s in sec), 'text relocation not admitted')
    return content(sec[i])


def pe_sections(data, image):
    h=0
    if image:
        need(data[:2]==b'MZ', 'not PE'); p=struct.unpack_from('<I',data,60)[0]
        need(data[p:p+4]==b'PE\0\0','PE signature'); h=p+4
    machine,n,_,_,_,opt,_=struct.unpack_from('<HHIIIHH',data,h)
    need(machine==0x8664 and 0<n<128, 'not x64 COFF'); table=h+20+opt
    sections={}
    for i in range(n):
        name,_,_,size,pos,_,_,_,_,flags=struct.unpack_from('<8sIIIIIIHHI',data,table+i*40)
        name=name.split(b'\0')[0]; need(pos+size<=len(data),'COFF bounds')
        need(flags & 0xa0000000 != 0xa0000000,'writable executable section')
        sections[name]=(data[pos:pos+size],flags)
    return sections


if __name__=='__main__':
    p=Path(sys.argv[1]); text=elf_text((p/'leaf.elf.o').read_bytes())
    twin=pe_sections((p/'leaf.obj').read_bytes(),False)[b'.text'][0]
    need(text and twin==text, 'ELF and Win64 fixture text differ')
    # Also exercise an unknown numerical type, not just the compiler's unresolved PLT relocation.
    rejected=(p/'rejected.elf.o').read_bytes(); unknown=bytearray(rejected)
    off=struct.unpack_from('<Q',unknown,40)[0]; stride,n=struct.unpack_from('<HH',unknown,58)
    entries=[struct.unpack_from('<IIQQQQIIQQ',unknown,off+i*stride) for i in range(n)]
    rela=next(s for s in entries if s[1]==4 and s[5]>=24); struct.pack_into('<I',unknown,rela[4]+8,0x7ffffffe)
    for item in (rejected,unknown):
        try: elf_text(item)
        except ValueError as e:
            if str(e)!='text relocation not admitted': raise
        else: raise ValueError('negative relocation fixture was accepted')
    if len(sys.argv)==3 and sys.argv[2]=='prelink':
        print('PASS prelink: identical leaf text; unresolved text relocation refused'); sys.exit(0)
    sections=pe_sections((p/'g0_boundary.dll').read_bytes(),True)
    rx,flags=sections[b'.text']; need(flags & 0x60000000 == 0x60000000 and rx.count(text)==1, 'linked RX leaf mismatch')
    need(b'.pdata' in sections and len(sections[b'.pdata'][0])>=12, 'no x64 unwind directory')
    print(json.dumps(dict(event='image',elf='ET_REL/x86_64',textBytes=len(text),textSha256=hashlib.sha256(text).hexdigest(),
                          linkedRxMatch=True,wxSections=0,relocation='rejected before linking',rejectedRelocations=2,pdata=True)))
