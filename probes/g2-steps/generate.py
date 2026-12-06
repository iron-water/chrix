"""Fixed single-instruction differential: emit one architectural observation after each test word.

Observer code does not change the tested X0..7, V0..3, NZCV/FPSR or the target memory. Output
is ASCII hex only so the native hvc0 console and QEMU user-mode stdout can be compared exactly.
"""
import sys
from pathlib import Path

N=256;SIZE=176; SEED=0x875de023b79c611d

def asm():
    state=SEED
    def pick(n):
        nonlocal state
        state^=(state<<13)&((1<<64)-1);state^=state>>7;state^=(state<<17)&((1<<64)-1);return state%n
    def address(reg,sym):return f'adrp {reg},{sym}\n add {reg},{reg},:lo12:{sym}\n'
    body=['.arch armv8-a+crypto+crc+lse\n.text\n.global _start\n_start:\n mov x28,#2112\n.Lround:\n',address('x24','_start'),address('x25','scratch'),address('x27','records'),address('x19','initial'),'ldr q31,[x19]\nstr q31,[x25]\n']
    for i in range(8):
        v=pick(1<<64);body.append(f'movz x{i},#{v&65535}\n')
        for n in (16,32,48):body.append(f'movk x{i},#{(v>>n)&65535},lsl #{n}\n')
    body+=['movi v0.16b,#3\nmovi v1.16b,#7\nmovi v2.16b,#11\nmovi v3.16b,#13\nmsr fpsr,xzr\nmsr nzcv,xzr\n']
    for i in range(N):
        a,b,c=pick(8),pick(8),pick(8);v,n,m=a%4,b%4,c%4;s=pick(24);j=i%32
        ops=[f'adds x{a},x{b},x{c},lsl #{s}',f'subs w{a},w{b},w{c},lsr #{s}',f'eor x{a},x{b},x{c},ror #{s}',f'orr w{a},w{b},#0xff00ff00',
             f'csel x{a},x{b},x{c},hi',f'ccmp w{b},w{c},#7,ge',f'madd x{a},x{b},x{c},x{a}',f'umulh x{a},x{b},x{c}',
             f'udiv w{a},w{b},w{c}',f'sdiv x{a},x{b},x{c}',f'ubfx x{a},x{b},#{s},#13',f'bfi w{a},w{b},#{s},#7',
             f'str x{a},[x25,#{(i//32%2)*8}]',f'ldrsw x{b},[x25,#4]',f'strh w{c},[x25,#6]',f'ldrb w{a},[x25,#7]',
             f'crc32cx w{a},w{b},x{c}',f'clz x{a},x{b}',f'rbit w{c},w{b}',f'rev x{a},x{b}',
             f'add v{v}.4s,v{n}.4s,v{m}.4s',f'zip1 v{v}.16b,v{n}.16b,v{m}.16b',f'ext v{v}.16b,v{n}.16b,v{m}.16b,#{s%16}',f'umov x{a},v{n}.d[{s%2}]',
             f'ins v{v}.d[{s%2}],x{b}',f'aese v{v}.16b,v{n}.16b',f'sha1h s{v},s{n}',f'pmull v{v}.1q,v{n}.1d,v{m}.1d',
             f'ldadd x{a},x{b},[x25]',f'st1 {{v{v}.16b}},[x25]',f'ld1 {{v{n}.2d}},[x25]',f'csneg w{a},w{b},w{c},ne']
        body.append(f'.Lword{i}:\n {ops[j]}\n adr x19,.Lword{i}\n mov w18,#{i}\n bl capture\n')
    body+=['sub x28,x28,#1\ncbnz x28,.Lround\nb dump\ncapture:\nldr w20,[x19]\nstp w18,w20,[x27]\nsub x19,x19,x24\nstr x19,[x27,#8]\n',
           'stp x0,x1,[x27,#16]\nstp x2,x3,[x27,#32]\nstp x4,x5,[x27,#48]\nstp x6,x7,[x27,#64]\nmrs x19,nzcv\nmrs x20,fpsr\nstp x19,x20,[x27,#80]\n',
           'stp q0,q1,[x27,#96]\nstp q2,q3,[x27,#128]\nldp x19,x20,[x25]\nstp x19,x20,[x27,#160]\nadd x27,x27,#176\nret\ndump:\n',
           address('x19','records'),address('x21','alphabet'),address('x22','output'),'mov x23,x22\nmov x24,#256\n1: mov x25,#176\n2: ldrb w0,[x19],#1\nlsr w1,w0,#4\nand w0,w0,#15\nldrb w1,[x21,x1]\nldrb w0,[x21,x0]\nstrb w1,[x22],#1\nstrb w0,[x22],#1\nsubs x25,x25,#1\nb.ne 2b\nmov w0,#10\nstrb w0,[x22],#1\nsubs x24,x24,#1\nb.ne 1b\n',
           '3: sub x2,x22,x23\nmov x1,x23\nmov x0,#1\nmov x8,#64\nsvc #0\ncmp x0,#0\nb.le 4f\nadd x23,x23,x0\ncmp x23,x22\nb.ne 3b\nmov x0,#0\nb 5f\n4: mov x0,#3\n5: mov x8,#93\nsvc #0\n',
           '.section .rodata\nalphabet: .ascii "0123456789abcdef"\n.balign 16\ninitial: .quad 0x1122334455667788,0x54537265a12090c3\n.bss\n.balign 16\nscratch: .skip 16\nrecords: .skip 45056\noutput: .skip 90368\n']
    return ''.join(body)

def cpio(elf,out,base):
    data=bytearray()
    for ino,(name,mode,bs) in enumerate([('g2-steps',0o100755,elf.read_bytes()),('step-init',0o100755,b'#!/bin/busybox sh\nset -eu\n/bin/busybox mount -t devtmpfs devtmpfs /dev\nexec </dev/hvc0 >/dev/hvc0 2>&1\necho G2-STEPS-BEGIN\n/g2-steps\necho G2-STEPS-END\n/bin/busybox poweroff -f\n'),('TRAILER!!!',0,b'')],1):
        n=name.encode()+b'\0';fields=(ino,mode,0,0,1,0,len(bs),0,0,0,0,len(n),0);data+=b'070701'+b''.join(f'{v:08x}'.encode() for v in fields)+n;data+=bytes(-len(data)%4);data+=bs;data+=bytes(-len(data)%4)
    data+=bytes(-len(data)%512);out.write_bytes(base.read_bytes()+data)

if __name__=='__main__':
    if sys.argv[1]=='asm':Path(sys.argv[2]).write_text(asm(),encoding='ascii')
    else:cpio(*map(Path,sys.argv[2:]))
