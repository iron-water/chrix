// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using Chrix.G2;
using Chrix.X64;

internal static class ScalarTestCases
{
    internal static void Run(string path)
    {
        const int page=4096, code=0x4000, data=0x6fff;
        const uint ro=0x53, rx=0x5b, execOnly=0x59, af=0x10;
        const ulong count=41;
        byte[] ram=new byte[9*page]; var cpu=new Cpu(new Physical(ram)); ulong epoch=0;
        void Pte(int frame,int entry,ulong pte)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*page+8*entry),pte);
        void Map(int vaPage,int frame,uint permissions){Pte(4,vaPage,((ulong)frame<<10)|permissions);cpu.M.Context(page,++epoch);}
        for(int i=1;i<4;i++)Pte(i,0,((ulong)(i+1)<<10)|1);
        Map(4,5,rx);Map(5,6,rx);Map(6,7,ro);Map(7,8,ro);
        void Put(int offset,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(offset),v);
        ulong Get(int offset)=>BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(offset));
        void Check(bool ok,string msg){if(!ok)throw new InvalidDataException(msg);}

        void Retires(int len,uint nativeFlags,string label){
            var packet=cpu.Packet.ToArray();var memory=ram.ToArray();ulong steps=cpu.Steps;
            BinaryPrimitives.WriteUInt64LittleEndian(packet.AsSpan(256),Get(256)+(uint)len);
            var kind=cpu.Run(1,count,false,ulong.MaxValue);
            Check(kind==Kind.Budget&&cpu.Count==count+1&&cpu.Left==0&&cpu.Steps==steps+1,"TEST did not retire: "+label);
            // AF alone is architecturally undefined. Compare all other flags (including DF),
            // GPRs including their high halves, the rest of the packet, and all guest memory.
            BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(264),(nativeFlags&~af)|((uint)Get(264)&af));
            Check(cpu.Packet.SequenceEqual(packet)&&ram.SequenceEqual(memory),"TEST state divergence: "+label);
        }
        void Fault(Access access,ulong address,string label){
            var packet=cpu.Packet.ToArray();var memory=ram.ToArray();ulong steps=cpu.Steps;
            Check(cpu.Run(1,count,false,ulong.MaxValue)==Kind.Fault&&cpu.Direction==(uint)access&&cpu.Address==address,
                "wrong TEST fault: "+label);
            Check(cpu.Count==count&&cpu.Left==1&&cpu.Steps==steps&&cpu.Packet.SequenceEqual(packet)&&ram.SequenceEqual(memory),
                "TEST fault committed state: "+label);
        }

        int rows=0; HashSet<string> encodings=[];
        foreach(string line in File.ReadLines(path)){
            var s=line.Split(' '); byte[] ins=Convert.FromHexString(s[0]); encodings.Add(s[0]);
            ulong a=Convert.ToUInt64(s[1],16),b=Convert.ToUInt64(s[2],16);
            Put(0,a);Put(80,b);Put(88,data);Put(120,~b);Put(152,a); // RAX, RCX, RDX=&cell, RSI, R10
            Put(256,code);Put(264,Convert.ToUInt32(s[3],16));ins.CopyTo(ram,5*page);
            BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(8*page-1),a); // unaligned, both pages read-only
            Retires(ins.Length,Convert.ToUInt32(s[4],16),line);rows++;
        }
        Check(rows==240&&encodings.Count==30&&encodings.Contains("4584d2"),"incomplete native TEST vectors");

        // Even a zero mask requires a data read. An executable page need not be readable.
        Put(256,code);Put(264,0xed7);Put(88,data);Put(80,0);new byte[]{0x84,0x0a}.CopyTo(ram,5*page);
        Map(6,7,execOnly);Fault(Access.Read,data,"byte on execute-only page");
        Map(6,7,ro);Retires(2,0x646,"read-only byte retry");

        // testw $0x8000,disp32(%rip): the EA is relative to the END of the immediate.
        // First the instruction straddles NX, then its word straddles unreadable data.
        const int split=0x4ff8; byte[] insn=[0x66,0xf7,0x05,0,0,0,0,0,0x80];
        BinaryPrimitives.WriteInt32LittleEndian(insn.AsSpan(3),data-(split+insn.Length));insn.CopyTo(ram,5*page+split-code);
        BinaryPrimitives.WriteUInt16LittleEndian(ram.AsSpan(8*page-1),0x8000);Put(256,split);Put(264,0xed7);
        Map(5,6,ro);Map(7,8,execOnly);Fault(Access.Exec,0x5000,"split immediate fetch");
        Map(5,6,rx);Fault(Access.Read,0x7000,"second data page");
        Map(7,8,ro);Retires(insn.Length,0x686,"split TEST retry");
        Console.WriteLine($"PASS {rows} native TEST vectors ({encodings.Count} encodings), read/fetch faults and retries; oracle.test.tsv sha256={Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)))}");
    }
}
