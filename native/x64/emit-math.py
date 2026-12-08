# SPDX-License-Identifier: GPL-2.0-or-later
"""Assemble-time only. Fixed immutable 16-byte leaves, never guest text or a guest address.
Each leaf is one vetted register operation (or [RDI] on private operand storage), RET, padding.
The managed resource and the native table must agree byte-for-byte on their version cookie.
"""
from pathlib import Path
import hashlib
import sys

root=Path(__file__).resolve().parent
def build(dest):
    data=(root/'math-forms.tsv').read_bytes().replace(b'\r\n',b'\n');cookie=int.from_bytes(hashlib.sha256(b'CHRXMAT1\n'+data).digest()[:4],'little');sections={'s':{},'x':{}}
    for row in data.decode('ascii').splitlines():
        if not row or row.startswith('#'):continue
        kind,key,name,enc,*fields=row.split();imm=kind=='s' and fields[0]=='1';b=bytes.fromhex(enc)
        if kind=='s':
            if not (len(b)<=7 and b[-1]>>6 in (0,3) and b[-1]&7 in (2,7) and 15 in b[:-1]):raise ValueError(name)
        elif not(len(b)==2 and 0xd8<=b[0]<=0xdf and (b[1]>=192 or b[1]&0xc7==7)):raise ValueError(name)
        sections[kind].setdefault((enc,imm),name)
    text=['; generated only from the source catalog; never at runtime','option casemap:none','.code']
    for kind,forms in sections.items():
        text+=['align 16',f'tab_{kind} LABEL BYTE'];count=0
        for (enc,imm),name in forms.items():
            text+=['; '+name]
            for i in range(256 if imm else 1):
                b=bytes.fromhex(enc)+(bytes([i]) if imm else b'')+b'\xc3';b=b.ljust(16,b'\xcc');text.append(' DB '+','.join('0%02Xh'%x for x in b));count+=1
        text.append(f'count_{kind} EQU {count}')
    text+=['g5_math_version PROC',' mov eax,0%08Xh'%cookie,' ret','g5_math_version ENDP',(root/'host-math.asm').read_text(encoding='ascii'),'END']
    dest.write_text('\n'.join(text)+'\n',encoding='ascii')
if __name__=='__main__':build(Path(sys.argv[1]))
