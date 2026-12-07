// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using Chrix.G2;
using Chrix.X64;

internal static class NopCases
{
    internal static void Run(string path)
    {
        const string loader="66662e0f1f840000000000";
        const int page=4096, code=0x4000, boundary=code+page;
        const ulong count=325;
        byte[] ram=new byte[7*page]; var cpu=new Cpu(new Physical(ram)); ulong epoch=0;
        void Pte(int frame,int slot,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*page+8*slot),value);
        void NextPage(bool executable){Pte(4,5,(6UL<<10)|(executable?0x59U:0x53U));cpu.M.Context(page,++epoch);}
        void Set(int off,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off),v);
        for(int i=1;i<4;i++)Pte(i,0,((ulong)(i+1)<<10)|1);
        Pte(4,4,(5UL<<10)|0x59); // execute-only; dummy r/m addresses have no data mapping
        for(int i=0;i<16;i++)Set(i switch{0=>0,4=>248,_=>(9+i)*8},0xfeedface00000000UL+(uint)i);
        void Place(byte[] ins,int pc,ulong flags){ins.CopyTo(ram,5*page+pc-code);Set(256,(uint)pc);Set(264,flags);}
        void Check(bool ok,string why){if(!ok)throw new InvalidDataException(why);}
        void Step(Kind expected,ulong address,int length,ulong flags,string label){
            var packet=cpu.Packet.ToArray();var memory=ram.ToArray();ulong steps=cpu.Steps;
            var kind=cpu.Run(1,count,false,ulong.MaxValue);
            Check(kind==expected,$"NOP {label}: expected {expected}, got {kind}");
            bool retired=expected==Kind.Budget;
            if(retired){
                ulong pc=BinaryPrimitives.ReadUInt64LittleEndian(packet.AsSpan(256));
                BinaryPrimitives.WriteUInt64LittleEndian(packet.AsSpan(256),pc+(uint)length);
                BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(264),(uint)flags);
            }else Check(cpu.Address==address&&(expected!=Kind.Fault||cpu.Direction==(uint)Access.Exec),"NOP fault address/access: "+label);
            ulong n=retired?1UL:0UL;
            Check(cpu.Count==count+n&&cpu.Steps==steps+n&&cpu.Left==1-n&&cpu.Packet.SequenceEqual(packet)&&ram.SequenceEqual(memory),
                  "NOP retirement/state divergence: "+label);
        }

        HashSet<int> lengths=[];int rows=0,nativeSplits=0;
        foreach(string row in File.ReadLines(path)){
            var v=row.Split(' ');var ins=Convert.FromHexString(v[0]);int len=int.Parse(v[1]),cut=int.Parse(v[4]);
            ulong before=Convert.ToUInt64(v[2],16),after=Convert.ToUInt64(v[3],16);
            Check(len==ins.Length&&len is >=1 and <=15,"invalid hardware length");lengths.Add(len);rows++;
            NextPage(false);Place(ins,boundary-len,before);Step(Kind.Budget,0,len,after,row); // no speculative next-page fetch
            if(cut==0)continue;
            Check(v[0]==loader&&cut==10,"unexpected native NX vector");nativeSplits++;
            // Linux faulted at cut=10, then single-stepped 11 bytes after restoring X.
            // Also put the boundary inside the prefixes, opcode, ModR/M, SIB and disp32.
            for(int n=1;n<len;n++){
                NextPage(false);Place(ins,boundary-n,before);Step(Kind.Fault,boundary,0,0,row);
                NextPage(true);Step(Kind.Budget,0,len,after,row);
            }
        }
        Check(rows==36&&lengths.Count==15&&nativeSplits==2,"missing NOP reference cases");
        foreach(string hex in new[]{"f00f1f00","66662e0f0b","66662e0f1f08","66662e4190","66662e89c0",
                                    "6666666666666666"+"0f1f840000000000"}){
            // LOCK, unknown second opcode, non-/0 group, XCHG r8, non-NOP, over 15 bytes.
            Place(Convert.FromHexString(hex),code,0xed7);Step(Kind.Illegal,code,0,0,hex);
        }
        Console.WriteLine($"PASS {rows} native NOP vectors (1..15 bytes), split fetch and retry; oracle.nop.tsv sha256={Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)))}");
    }
}
