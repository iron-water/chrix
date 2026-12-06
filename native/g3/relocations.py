"""Emit ordinary Windows DIR64 base relocations for the statically linked PIC kernel, at build time.
Reject unrepresentable absolute references rather than patching executable code at runtime.
"""
from pathlib import Path
import struct,sys,collections
def main(elf,pe):
    e=elf.read_bytes();b=bytearray(pe.read_bytes()); so=struct.unpack_from('<Q',e,40)[0];stride,n,si=struct.unpack_from('<HHH',e,58)
    sec=[struct.unpack_from('<IIQQQQIIQQ',e,so+i*stride) for i in range(n)]; names=e[sec[si][4]:sec[si][4]+sec[si][5]]
    u16=lambda p:struct.unpack_from('<H',b,p)[0];u32=lambda p:struct.unpack_from('<I',b,p)[0];u64=lambda p:struct.unpack_from('<Q',b,p)[0]
    opt=0x98; count=u16(0x86);tab=opt+240;base=u64(opt+24);end=base+u32(opt+56);rel={0x1000+x for x in [8,16,24,32,40,88,104,120]};
    def filepos(va):
        for i in range(count):
            a=tab+40*i; v=base+u32(a+12);off=va-v
            if 0<=off and off+8<=u32(a+16):return u32(a+20)+off
        raise ValueError(f'unbacked relocation {va:x}')
    for s in sec:
        if s[1]!=4 or not sec[s[7]][2]&2:continue
        sym=sec[s[6]]
        for off in range(s[4],s[4]+s[5],s[9]):
            va,info,add=struct.unpack_from('<QQq',e,off);kind=info&0xffffffff;target=struct.unpack_from('<Q',e,sym[4]+(info>>32)*sym[9]+8)[0]
            if kind in (2,4,9,24,41,42,44):continue # statically resolved PC-relative references
            if kind in (1,10,11) and not base<=target+add<end:continue # absolute constants, not image addresses
            if kind!=1:raise ValueError(f'unsupported non-PIC relocation {kind} at {va:x} -> {target:x} + {add}')
            if u64(filepos(va))!=target+add:raise ValueError('unexpected linked absolute pointer')
            rel.add(va-base)
    for s in sec: # LLD may synthesize GOT slots without emitting their relocation record.
        if names[s[0]:].split(b'\0',1)[0] in (b'.got',b'.got.plt'):
            for va in range(s[3],s[3]+s[5],8):
                if base<=u64(filepos(va))<end:rel.add(va-base)
    for r in rel:
        if not base<=u64(filepos(base+r))<=end:raise ValueError('invalid DIR64 target')
    pages=collections.defaultdict(list)
    for r in sorted(rel):pages[r&~4095].append(0xa000|(r&4095))
    table=bytearray()
    for pg,items in pages.items():
        if len(items)%2:items.append(0)
        table+=struct.pack('<II',pg,8+len(items)*2)+struct.pack('<'+'H'*len(items),*items)
    a=tab+count*40;assert a+40<=u32(opt+60);rva=end-base;raw=(len(table)+511)&~511
    struct.pack_into('<8sIIIIIIHHI',b,a,b'.reloc',len(table),rva,raw,len(b),0,0,0,0,0x42000040);struct.pack_into('<H',b,0x86,count+1);struct.pack_into('<H',b,0x96,u16(0x96)&~1)
    struct.pack_into('<H',b,opt+70,u16(opt+70)|0x60);struct.pack_into('<I',b,opt+56,rva+((len(table)+4095)&~4095));struct.pack_into('<II',b,opt+112+8*5,rva,len(table));b.extend(table.ljust(raw,b'\0'));pe.write_bytes(b)
    print(f'PE ASLR: {len(rel)} DIR64 references, {len(pages)} pages; no runtime ELF parsing')
if __name__=='__main__':main(*map(Path,sys.argv[1:]))
