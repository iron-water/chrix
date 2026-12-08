// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using Chrix.G2;
using Chrix.X64;

internal static class RotateCases
{
    internal static void Run(string path){
        byte[] ram=new byte[9*4096];var cpu=new Cpu(new Physical(ram));
        void Pte(int frame,int slot,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*4096+8*slot),value);
        void Set(int off,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off),value);
        ulong Get(int off)=>BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(off));
        void Need(bool ok,string why){if(!ok)throw new InvalidDataException("rotate/flags: "+why);}
        for(int i=1;i<4;i++)Pte(i,0,(ulong)((i+1)<<10)|1);Pte(4,4,(5UL<<10)|0x5b);cpu.M.Context(4096,1);
        int rows=0;
        foreach(string line in File.ReadLines(path)){
            var s=line.Split(' ');byte[] ins=Convert.FromHexString(s[0]);
            ulong a=Convert.ToUInt64(s[1],16),c=Convert.ToUInt64(s[2],16),fin=Convert.ToUInt64(s[3],16);
            ulong wantA=Convert.ToUInt64(s[4],16),wantF=Convert.ToUInt64(s[5],16),mask=Convert.ToUInt64(s[6],16);
            ins.CopyTo(ram,5*4096);Set(0,a);Set(80,c);Set(256,0x4000);Set(264,fin);
            var ev=cpu.Run(1,0,false,ulong.MaxValue);
            Need(ev==Kind.Budget&&cpu.Count==1&&Get(256)==0x4000UL+(uint)ins.Length&&Get(0)==wantA&&(Get(264)&mask)==wantF,
                $"row {rows} {s[0]} got rax={Get(0):x16} f={Get(264)&mask:x3} want rax={wantA:x16} f={wantF:x3}");
            rows++;
        }
        Need(rows==484,"expected 484 native rotate/flag rows");
        // Go runtime exact instruction: 48 d1 db (rcr rbx, 1) and memory-operand fault precision.
        new byte[]{0x48,0xd1,0xdb}.CopyTo(ram,5*4096);Set(96,0x8000000000000001UL);Set(256,0x4000);Set(264,0x202);
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Get(96)==0x4000000000000000UL&&(Get(264)&0x801)==0x801,"rcr rbx,1");
        Pte(4,6,(7UL<<10)|0x53);BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(7*4096),3);cpu.M.Context(4096,2);
        new byte[]{0x48,0xd1,0x18}.CopyTo(ram,5*4096);Set(0,0x6000);Set(256,0x4000);Set(264,0x203);
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Fault&&cpu.Direction==(uint)Access.Write&&Get(264)==0x203&&Get(256)==0x4000,"read-only RCR memory must fault cleanly");
        Pte(4,6,(7UL<<10)|0xd7);cpu.M.Context(4096,3);
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(7*4096))==(1UL<<63|1)&&(Get(264)&0x801)==0x801,"writable RCR memory retry");
        Console.WriteLine($"PASS {rows} native rotate/flag vectors (RCL/RCR/CLC/STC/CMC/SAHF/LAHF); oracle.rotate.tsv sha256={Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)))}");
    }
}
