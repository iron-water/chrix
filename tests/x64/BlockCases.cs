// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using Chrix.G2;
using Chrix.X64;

internal static class BlockCases{
    static void Need(bool ok,string msg){if(!ok)throw new InvalidDataException("x64 decoded tier: "+msg);}
    static void Pte(byte[] ram,int frame,int index,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*4096+index*8),value);
    // Pages: VA 0x4000 -> frame 5 (RX), VA 0x6000 -> frame 5 (RW alias of code),
    //        VA 0x7000 -> frame 6 (RW data/stack), VA 0x8000 -> frame 7 (RO data).
    static (Cpu,byte[]) Machine(bool enabled){
        var ram=new byte[9*4096];
        for(int n=1;n<=3;n++)Pte(ram,n,0,(ulong)((n+1)<<10)|1);
        Pte(ram,4,4,(5UL<<10)|0x5b); // 0x4000 RX
        Pte(ram,4,6,(5UL<<10)|0xd7); // 0x6000 RW alias of frame 5
        Pte(ram,4,7,(6UL<<10)|0xd7); // 0x7000 RW data/stack
        Pte(ram,4,8,(7UL<<10)|0x53); // 0x8000 RO data
        Pte(ram,4,10,(5UL<<10)|0x5b); // 0xa000 RX second ASLR VA alias of frame 5
        var c=new Cpu(new Physical(ram)){EnableBlocks=enabled,BlockThreshold=1};
        c.M.Context(4096,1);return(c,ram);
    }
    static void Set(Cpu c,int offset,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(c.Packet.AsSpan(offset),v);
    static void SetReg(Cpu c,int reg,ulong v)=>Set(c,reg switch{0=>0,4=>248,_=>(9+reg)*8},v);
    static ulong GetReg(Cpu c,int reg)=>BinaryPrimitives.ReadUInt64LittleEndian(c.Packet.AsSpan(reg switch{0=>0,4=>248,_=>(9+reg)*8}));
    static void Seed(Cpu c,byte[] values,ulong pc){values.CopyTo(c.Packet,0);Set(c,256,pc);Set(c,264,0x8d7);}
    static void CheckSame(Cpu plain,byte[] ram,Cpu hot,byte[] ram2,ulong budget,string msg,Kind expect=Kind.Budget){
        var x=plain.Run(budget,0,false,ulong.MaxValue);var y=hot.Run(budget,0,false,ulong.MaxValue);
        Need(x==expect&&x==y&&plain.Count==hot.Count&&plain.Address==hot.Address&&plain.Direction==hot.Direction&&plain.Packet.SequenceEqual(hot.Packet)&&ram.AsSpan(5*4096,3*4096).SequenceEqual(ram2.AsSpan(5*4096,3*4096)),
            $"{msg}: x={x}/{plain.Count}/0x{plain.Address:x} y={y}/{hot.Count}/0x{hot.Address:x} rip={GetReg(plain,0):x}/{BinaryPrimitives.ReadUInt64LittleEndian(plain.Packet.AsSpan(256)):x} vs {BinaryPrimitives.ReadUInt64LittleEndian(hot.Packet.AsSpan(256)):x}");
    }
    internal static void Run(bool il=false){
        var (plain,ram)=Machine(false);var (hot,ram2)=Machine(true);hot.EnableIl=il;hot.IlPromotion=1;var rand=new Random(271828);var src=new byte[800];int vectors=0;
        List<byte[]> words=[[0x89,0xca],[0x4d,0x8b,0xd1],[0xb8,7,0,0,0],[0x49,0xb8,1,2,3,4,5,6,7,8],[0xf7,0xd8],[0xf7,0xd0],[0x49,0xff,0xc1],[0x41,0xff,0xca],
            [0x85,0xd8],[0x48,0x85,0xc9],[0x84,0xc2],[0xa8,0x5a],[0xa9,0x11,0x22,0x33,0x44],[0x48,0xa9,0x11,0x22,0x33,0x84],
            [0xf6,0xc0,0x3c],[0xf7,0xc1,0x10,0x20,0x30,0x80],[0x48,0xf7,0xc2,0x10,0x20,0x30,0x80],
            [0x0f,0xaf,0xc1],[0x48,0x0f,0xaf,0xc2],[0x6b,0xc1,0xf3],[0x48,0x69,0xc2,0x11,0x22,0x33,0x84],
            [0x63,0xc2],[0x48,0x63,0xc2],[0x0f,0xb6,0xc1],[0x48,0x0f,0xb7,0xc2],[0x0f,0xbe,0xc1],[0x48,0x0f,0xbf,0xc2],
            [0xd3,0xe0],[0x48,0xd3,0xe8],[0x48,0xd3,0xf8],[0xd3,0xc0],[0x48,0xd3,0xc8],
            [0x88,0xc2],[0x8a,0xc2],[0xb0,0xab],[0x41,0xb0,0xcd],[0xc6,0xc1,0x7e],[0xc7,0xc2,0xfe,0xff,0xff,0xff],[0x48,0xc7,0xc2,0xfe,0xff,0xff,0xff],
            [0x38,0xc2],[0x3a,0xc2],[0x3c,0x7f],[0x80,0xf9,0x80],
            [0x00,0xc2],[0x02,0xc2],[0x04,0x7f],[0x24,0x0f],[0x34,0xaa],[0x80,0xc2,0x13],[0x80,0xe2,0x7f],[0x80,0xf2,0x55],
            [0x66,0x89,0xc2],[0x66,0x8b,0xc2],[0x66,0xc7,0xc2,0x34,0x12],
            [0x0f,0x44,0xc1],[0x48,0x0f,0x45,0xc2],[0x0f,0x94,0xc0],[0x41,0x0f,0x9f,0xc0],
            [0x90],[0x66,0x90],[0x0f,0x1f,0x44,0x00,0x00],[0x66,0x0f,0x1f,0x44,0x00,0x00],[0xf3,0x0f,0x1e,0xfa]];
        foreach(int group in Enumerable.Range(0,8)){words.Add([(byte)(1+8*group),0xd8]);words.Add([0x4d,(byte)(3+8*group),0xc8]);words.Add([0x83,(byte)(0xc2+group*8),0xff]);words.Add([0x48,0x81,(byte)(0xc1+group*8),0xf3,0xff,0xff,0xff]);words.Add([(byte)(5+8*group),0x21,3,4,0x80]);}
        foreach(int group in new[]{0,1,4,5,7})foreach(byte count in new byte[]{0,1,7,31,63})words.Add([0x49,0xc1,(byte)(0xc0+8*group),count]);
        foreach(var bytes in words)foreach(int cond in Enumerable.Range(0,16)){
            rand.NextBytes(src);byte[] seq=[..bytes,0x89,0xff,(byte)(0x70+cond),2];seq.CopyTo(ram,5*4096);seq.CopyTo(ram2,5*4096);Seed(plain,src,0x4000);Seed(hot,src,0x4000);
            ulong before=hot.BlockSteps;var x=plain.Run(3,0,false,ulong.MaxValue);var y=hot.Run(3,0,false,ulong.MaxValue);Need(x==Kind.Budget&&x==y&&plain.Packet.SequenceEqual(hot.Packet)&&hot.Count==3&&hot.BlockSteps-before==3,"register result/flags/branch");vectors++;}
        // Rewrite code through a non-executable alias then retry a cached block.
        foreach(var (c,buf) in new[]{(plain,ram),(hot,ram2)}){new byte[]{0x83,0xc0,1,0xeb,0xfb}.CopyTo(buf,5*4096);Set(c,0,0);Set(c,256,0x4000);c.Run(2,0,false,ulong.MaxValue);c.M.Write(0x6002,1,7);c.M.EndSlice();}
        Need(hot.Run(2,2,false,ulong.MaxValue)==plain.Run(2,2,false,ulong.MaxValue)&&hot.Packet.SequenceEqual(plain.Packet)&&BinaryPrimitives.ReadUInt64LittleEndian(hot.Packet)==8,"stale aliased block");
        // Valid bytes followed by a missing executable page are not speculatively fetched.
        foreach(var (c,buf) in new[]{(plain,ram),(hot,ram2)}){buf[6*4096-2]=0x31;buf[6*4096-1]=0xc0;Set(c,256,0x4ffe);}
        Need(hot.Run(2,0,false,ulong.MaxValue)==Kind.Fault&&hot.Address==0x5000&&hot.Count==1&&plain.Run(2,0,false,ulong.MaxValue)==Kind.Fault&&hot.Packet.SequenceEqual(plain.Packet),"page-end retirement");
        ulong retired=hot.Steps;Need(hot.Run(10,8,true,ulong.MaxValue)==Kind.Interrupt&&hot.Count==8&&hot.Steps==retired,"pending IRQ");Need(vectors>1000&&(!il||hot.IlSteps>2000),"vector count/IL retirement");

        // Memory loads/stores, LEA, SIB, RIP-relative, FS TLS, stack, call/ret, leave, indirect call/jmp, straight-line fallback.
        {
            (plain,ram)=Machine(false);(hot,ram2)=Machine(true);hot.EnableIl=il;hot.IlPromotion=1;
            byte[] memProg=[
                0xf3,0x0f,0x1e,0xfa,                         // endbr64
                0x55,                                         // push rbp
                0x48,0x89,0xe5,                               // mov rbp, rsp
                0x54,                                         // push rsp (pushes old rsp!)
                0x6a,0xfe,                                    // push -2
                0x68,0x78,0x56,0x34,0x12,                     // push 0x12345678
                0x48,0x8d,0x44,0x8b,0x10,                     // lea rax, [rbx + rcx*4 + 0x10]
                0x48,0x89,0x45,0xf8,                          // mov [rbp-8], rax
                0x48,0xc7,0x45,0xf0,0xef,0xbe,0xad,0xde,      // mov qword [rbp-16], signext(0xdeadbeef)
                0xc6,0x45,0xef,0xa5,                          // mov byte [rbp-17], 0xa5
                0x64,0x48,0x8b,0x14,0x25,0x28,0x00,0x00,0x00, // mov rdx, fs:[0x28]
                0x64,0x48,0x33,0x14,0x25,0x28,0x00,0x00,0x00, // xor rdx, fs:[0x28]
                0x0f,0xb6,0x75,0xef,                          // movzx esi, byte [rbp-17]
                0x48,0x0f,0xbe,0x7d,0xef,                     // movsx rdi, byte [rbp-17]
                0x48,0x63,0x45,0xf0,                          // movsxd rax, dword [rbp-16]
                0x80,0x7d,0xef,0xa5,                          // cmp byte [rbp-17], 0xa5
                0x48,0x39,0x45,0xf0,                          // cmp [rbp-16], rax
                0xf6,0x45,0xef,0x05,                          // test byte [rbp-17], 5
                0x48,0x0f,0x44,0x55,0xf8,                     // cmove rdx, [rbp-8]
                0x0f,0x45,0x55,0xf8,                          // cmovne edx, [rbp-8] (false -> zero-extends edx!)
                0x48,0x0f,0xaf,0x45,0xf0,                     // imul rax, [rbp-16]
                0x6b,0x4d,0xf0,0x07,                          // imul ecx, [rbp-16], 7
                0xe8,0x07,0x00,0x00,0x00,                     // call +7 -> sub1 (at +104)
                0xc9,                                         // leave
                0xf3,0xc3,                                    // rep ret
                0x90,0x90,0x90,0x90,                          // pad
                // sub1:
                0xf3,0x0f,0x1e,0xfa,                          // endbr64
                0x48,0x83,0xc0,0x01,                          // add rax, 1
                0xc3                                          // ret
            ];
            // Place a caller stub at 0x4200 that calls 0x4000 via indirect call [rip+disp], then cpuid (unsupported -> straight-line exit)
            byte[] caller=[
                0x48,0x8b,0x05,0x19,0x00,0x00,0x00,           // mov rax, [rip+0x19] -> 0x4220
                0x3e,0xff,0x15,0x12,0x00,0x00,0x00,           // notrack call [rip+0x12] -> 0x4220 (0x4000)
                0x48,0x83,0xc0,0x05,                          // add rax, 5
                0x48,0x83,0xc3,0x02,                          // add rbx, 2
                0x0f,0xa2,                                    // cpuid (straight-line block stops before this!)
                0xeb,0xfe                                     // jmp $
            ];
            memProg.CopyTo(ram,5*4096);memProg.CopyTo(ram2,5*4096);
            caller.CopyTo(ram,5*4096+0x200);caller.CopyTo(ram2,5*4096+0x200);
            BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(5*4096+0x220),0x4000);
            BinaryPrimitives.WriteUInt64LittleEndian(ram2.AsSpan(5*4096+0x220),0x4000);
            BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(6*4096+0x128),0x1122334455667788UL);
            BinaryPrimitives.WriteUInt64LittleEndian(ram2.AsSpan(6*4096+0x128),0x1122334455667788UL);
            rand.NextBytes(src);Seed(plain,src,0x4200);Seed(hot,src,0x4200);
            foreach(var c in new[]{plain,hot}){SetReg(c,4,0x7800);SetReg(c,3,0x7000);SetReg(c,1,3);Set(c,280,0x7100);} // fs=0x7100
            ulong b0=hot.BlockSteps,i0=hot.IlSteps;
            CheckSame(plain,ram,hot,ram2,34,"memory/stack/call/ret/straight-line");
            Need(hot.BlockSteps-b0>=25&&(!il||hot.IlSteps-i0>=25),"memory block should execute in block/IL tier");
        }

        // Mid-block PageFault precision: read fault, write fault (RO page), stack push fault, CMOV false read fault, flag preservation before fault.
        {
            // 1) Flag-writing op -> faulting Load -> flag-overwriting op (Dead() must NOT elide flags before faulting Load!)
            (plain,ram)=Machine(false);(hot,ram2)=Machine(true);hot.EnableIl=il;hot.IlPromotion=1;
            byte[] faultRead=[
                0x48,0x83,0xc0,0x01,       // add rax, 1 (sets flags!)
                0x48,0x8b,0x0b,            // mov rcx, [rbx] (faults when rbx=0x9000!)
                0x48,0x31,0xc0,            // xor rax, rax (would overwrite flags if Dead() missed fault!)
                0xeb,0xf4                  // jmp start
            ];
            faultRead.CopyTo(ram,5*4096);faultRead.CopyTo(ram2,5*4096);
            rand.NextBytes(src);Seed(plain,src,0x4000);Seed(hot,src,0x4000);
            foreach(var c in new[]{plain,hot}){SetReg(c,0,0x7fffffffffffffffUL);SetReg(c,3,0x9000);}
            CheckSame(plain,ram,hot,ram2,10,"mid-block read fault + RFLAGS precision",Kind.Fault);
            Need(hot.Count==1&&hot.Address==0x9000&&hot.Direction==(uint)Access.Read,"read fault count/addr");

            // 2) Stack push fault on RO page (0x8000): RSP must stay unchanged!
            (plain,ram)=Machine(false);(hot,ram2)=Machine(true);hot.EnableIl=il;hot.IlPromotion=1;
            byte[] faultPush=[
                0x48,0x83,0xc0,0x07,       // add rax, 7
                0x50,                      // push rax -> writes [rsp-8] in RO 0x8000 page -> FAULT!
                0x48,0x83,0xc0,0x01,       // add rax, 1
                0xeb,0xf5
            ];
            faultPush.CopyTo(ram,5*4096);faultPush.CopyTo(ram2,5*4096);
            rand.NextBytes(src);Seed(plain,src,0x4000);Seed(hot,src,0x4000);
            foreach(var c in new[]{plain,hot}){SetReg(c,0,10);SetReg(c,4,0x8100);}
            CheckSame(plain,ram,hot,ram2,10,"mid-block push RO fault",Kind.Fault);
            Need(hot.Count==1&&GetReg(hot,4)==0x8100&&hot.Direction==(uint)Access.Write,"push fault keeps RSP");

            // 3) CMOVcc with false condition still faults on unmapped memory!
            (plain,ram)=Machine(false);(hot,ram2)=Machine(true);hot.EnableIl=il;hot.IlPromotion=1;
            byte[] faultCmov=[
                0x31,0xc0,                 // xor eax, eax (ZF=1)
                0x48,0x0f,0x45,0x0b,       // cmovne rcx, [rbx] (cond false, still reads [rbx]!)
                0xeb,0xf8
            ];
            faultCmov.CopyTo(ram,5*4096);faultCmov.CopyTo(ram2,5*4096);
            rand.NextBytes(src);Seed(plain,src,0x4000);Seed(hot,src,0x4000);
            foreach(var c in new[]{plain,hot})SetReg(c,3,0x9008);
            CheckSame(plain,ram,hot,ram2,10,"cmov false memory fault",Kind.Fault);
            Need(hot.Count==1&&hot.Address==0x9008,"cmov fault count/addr");
        }

        // Mid-block self-modifying code: store patches the immediate of the very next instruction in the same block!
        {
            (plain,ram)=Machine(false);(hot,ram2)=Machine(true);hot.EnableIl=il;hot.IlPromotion=1;
            // 0x4000: mov byte ptr [rbx], 0x2a   (c6 03 2a) -> patches imm8 at 0x4005 (alias 0x6005) from 0x01 to 0x2a!
            // 0x4003: add eax, 0x01              (83 c0 01)
            // 0x4006: jmp 0x4006                 (eb fe)
            byte[] smc=[0xc6,0x03,0x2a, 0x83,0xc0,0x01, 0xeb,0xfe];
            smc.CopyTo(ram,5*4096);smc.CopyTo(ram2,5*4096);
            rand.NextBytes(src);Seed(plain,src,0x4000);Seed(hot,src,0x4000);
            foreach(var c in new[]{plain,hot}){SetReg(c,0,0x10);SetReg(c,3,0x6005);}
            CheckSame(plain,ram,hot,ram2,2,"mid-block SMC exit");
            Need(GetReg(hot,0)==0x3a,"mid-block SMC observed patched immediate");
        }

        // Self-loop faulting mid-iteration (iter 5, op 1) + real CRC32 table loop with random partial budgets!
        {
            (plain,ram)=Machine(false);(hot,ram2)=Machine(true);hot.EnableIl=il;hot.IlPromotion=1;
            // CRC32-style inner loop (7 ops, self-loop to 0x4000):
            // movzx eax, byte ptr [rsi]         (0f b6 06)
            // xor eax, edx                      (31 d0)
            // and eax, 0xff                     (25 ff 00 00 00)
            // shr edx, 8                        (c1 ea 08)
            // xor edx, dword ptr [r8 + rax*4]   (41 33 14 80)
            // add rsi, 1                        (48 83 c6 01)
            // cmp rsi, rdi                      (48 39 fe)
            // jne 0x4000                        (75 e6)  (len = 3+2+5+3+4+4+3+2 = 26 -> -26 = 0xe6)
            byte[] crc=[0x0f,0xb6,0x06, 0x31,0xd0, 0x25,0xff,0x00,0x00,0x00, 0xc1,0xea,0x08, 0x41,0x33,0x14,0x80, 0x48,0x83,0xc6,0x01, 0x48,0x39,0xfe, 0x75,0xe6];
            crc.CopyTo(ram,5*4096);crc.CopyTo(ram2,5*4096);
            // Seed 256-entry uint32 CRC table at 0x7000 and 128-byte input at 0x7800.
            for(int i=0;i<256;i++){uint v=(uint)i;for(int b=0;b<8;b++)v=(v&1)!=0?(v>>1)^0xedb88320U:v>>1;
                BinaryPrimitives.WriteUInt32LittleEndian(ram.AsSpan(6*4096+i*4),v);BinaryPrimitives.WriteUInt32LittleEndian(ram2.AsSpan(6*4096+i*4),v);}
            for(int i=0;i<128;i++){byte b=(byte)(i*37+13);ram[6*4096+0x800+i]=b;ram2[6*4096+0x800+i]=b;}
            rand.NextBytes(src);Seed(plain,src,0x4000);Seed(hot,src,0x4000);
            foreach(var c in new[]{plain,hot}){SetReg(c,6,0x7800);SetReg(c,7,0x7880);SetReg(c,2,0xffffffffU);SetReg(c,8,0x7000);}
            int left=128*8;ulong i0=hot.IlSteps;
            while(left>0){int budget=Math.Min(left,rand.Next(1,70));CheckSame(plain,ram,hot,ram2,(uint)budget,"CRC32 self-loop partial budget");left-=budget;}
            Need(!il||hot.IlSteps-i0>=700,"CRC32 loop executed in IL");

            // Now start rsi at 0x8ffb -> iter 5 reads unmapped 0x9000!
            Seed(plain,src,0x4000);Seed(hot,src,0x4000);
            foreach(var c in new[]{plain,hot}){SetReg(c,6,0x8ffb);SetReg(c,7,0x9010);SetReg(c,2,0xffffffffU);SetReg(c,8,0x7000);}
            CheckSame(plain,ram,hot,ram2,200,"self-loop fault on iter 5",Kind.Fault);
            Need(hot.Count==5*8&&hot.Address==0x9000,"self-loop iter 5 fault exact count");
        }

        // Cross-ASLR VA reuse of position-independent compiled block on shared physical frame 5 (0x4000 -> 0xa000),
        // plus 16-bit load/store and 8-bit ALU.
        {
            (plain,ram)=Machine(false);(hot,ram2)=Machine(true);hot.EnableIl=il;hot.IlPromotion=1;
            // 0x00: lea rax, [rip+0x29]   (7B -> +0x30)
            // 0x07: mov rcx, [rip+0x22]   (7B -> +0x30)
            // 0x0e: mov word [rbx], 0xabcd (6B: 66 c7 03 cd ab -> wait 5B: 66 c7 03 cd ab!)
            // 0x13: mov dx, word [rbx]    (3B: 66 8b 13)
            // 0x16: add al, 7             (2B: 04 07)
            // 0x18: call +3               (5B -> 0x20; 0x1d..0x1f is 3B)
            // 0x1d: nop; jmp $            (3B: 90 eb fe)
            // 0x20: add rcx, 1            (4B: 48 83 c1 01)
            // 0x24: ret                   (1B: c3)
            byte[] pic=[
                0x48,0x8d,0x05,0x29,0x00,0x00,0x00, // 0x00..0x06 -> next=0x07, +0x29 = 0x30
                0x48,0x8b,0x0d,0x22,0x00,0x00,0x00, // 0x07..0x0d -> next=0x0e, +0x22 = 0x30
                0x66,0xc7,0x03,0xcd,0xab,           // 0x0e..0x12
                0x66,0x8b,0x13,                     // 0x13..0x15
                0x04,0x07,                          // 0x16..0x17
                0xe8,0x03,0x00,0x00,0x00,           // 0x18..0x1c -> next=0x1d, +3 = 0x20
                0x90,0xeb,0xfe,                     // 0x1d..0x1f
                0x48,0x83,0xc1,0x01,                // 0x20..0x23
                0xc3                                // 0x24
            ];
            pic.CopyTo(ram,5*4096);pic.CopyTo(ram2,5*4096);
            BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(5*4096+0x30),0x0102030405060708UL);
            BinaryPrimitives.WriteUInt64LittleEndian(ram2.AsSpan(5*4096+0x30),0x0102030405060708UL);
            rand.NextBytes(src);
            foreach(ulong baseVa in new[]{0x4000UL,0xa000UL}){
                Seed(plain,src,baseVa);Seed(hot,src,baseVa);
                foreach(var c in new[]{plain,hot}){SetReg(c,3,0x7200);SetReg(c,4,0x7900);}
                CheckSame(plain,ram,hot,ram2,9,$"PIC ASLR reuse at 0x{baseVa:x}");
                Need(GetReg(hot,0)==(((baseVa+0x30+7)&0xff)|((baseVa+0x30)&~0xffUL)),"PIC RIP-rel lea + add al");
            }
        }

        if(il){(hot,ram2)=Machine(true);hot.EnableIl=true;hot.IlPromotion=1;byte[] seq=[0x89,0xc6,0xd1,0xee,0x83,0xe0,1,0xf7,0xd8,0x25,0x20,0x83,0xb8,0xed,0x31,0xf0,0x83,0xc2,0xff,0x75,0xeb];seq.CopyTo(ram2,5*4096);seq.CopyTo(ram,5*4096);
            for(int n=1;n<24;n++){rand.NextBytes(src);Seed(plain,src,0x4000);Seed(hot,src,0x4000);Set(plain,88,(uint)n);Set(hot,88,(uint)n);int left=n*8;while(left>0){int budget=Math.Min(left,rand.Next(1,35));Need(plain.Run((uint)budget,0,false,ulong.MaxValue)==hot.Run((uint)budget,0,false,ulong.MaxValue)&&plain.Packet.SequenceEqual(hot.Packet),"IL flag liveness / partial budget");left-=budget;}}Need(hot.IlSteps>64,"IL loop not reached");}
    }
}
