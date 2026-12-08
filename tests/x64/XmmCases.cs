// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using Chrix.G2;
using Chrix.X64;

internal static class XmmCases
{
    internal static void Run(string path,bool host=false)
    {
        const int page=4096, code=0x4000, data=0x6000, vectors=288;
        const ulong count=450;
        byte[] ram=new byte[9*page];var cpu=new Cpu(new Physical(ram));if(host&&!cpu.EnableHostMath())throw new InvalidDataException("missing host math");ulong epoch=0;
        void Pte(int frame,int slot,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*page+8*slot),value);
        void Map(int va,int frame,uint perm){Pte(4,va,((ulong)frame<<10)|perm);cpu.M.Context(page,++epoch);}
        for(int i=1;i<4;i++)Pte(i,0,((ulong)(i+1)<<10)|1);
        Map(4,5,0x59);Map(6,7,0xd7);
        void Set(int off,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off),value);
        void Need(bool ok,string why){if(!ok)throw new InvalidDataException(why);}
        void Fault(Kind kind,ulong address,Access access,string label){
            var packet=cpu.Packet.ToArray();var mem=ram.ToArray();ulong steps=cpu.Steps;
            Need(cpu.Run(1,count,false,ulong.MaxValue)==kind&&cpu.Address==address&&cpu.Direction==(uint)access,"XMM fault: "+label);
            Need(cpu.Left==1&&cpu.Steps==steps&&cpu.Count==count&&packet.SequenceEqual(cpu.Packet)&&mem.SequenceEqual(ram),
                 "XMM fault retired or partially committed: "+label);
        }

        int n=0;HashSet<string> encodings=[],faults=[];
        foreach(string line in File.ReadLines(path)){
            var s=line.Split(' ');var ins=Convert.FromHexString(s[0]);int offset=int.Parse(s[1]),prot=int.Parse(s[2]);
            string fault=s[3],label=$"{s[0]} offset={offset} {fault}";encodings.Add(s[0]);faults.Add(fault);
            int pc=n==0?0x4ffe:code;new Random(n+712).NextBytes(cpu.Packet);Set(256,(uint)pc);Set(264,Convert.ToUInt32(s[4],16));
            if(host)BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(276),0x58465033);
            Set(120,(uint)(data+offset));Set(152,(uint)(data+offset+16)); // RSI, R10 as in the native fixture
            Convert.FromHexString(s[6]).CopyTo(cpu.Packet,vectors);ins.CopyTo(ram,5*page+pc-code);
            Convert.FromHexString(s[8]).CopyTo(ram,7*page+offset);
            Map(5,6,n==0?0x53U:0x59U);Map(7,8,prot switch{0=>0U,1=>0x53U,3=>0xd7U,_=>throw new InvalidDataException()});
            if(n++==0){Fault(Kind.Fault,0x5000,Access.Exec,label);Map(5,6,0x59);}
            if(fault=="gp"){
                // Legacy PXOR m128 requires alignment even if the second page is absent.
                // The fixed worker wire exposes an alignment event, not the Linux x86 #GP signal ABI.
                Fault(Kind.Misaligned,(uint)(data+offset),Access.Read,label);continue;
            }
            if(fault!="ok"){
                Fault(Kind.Fault,0x7000,fault=="write"?Access.Write:Access.Read,label);Map(7,8,0xd7);
            }
            var expected=cpu.Packet.ToArray();var memory=ram.ToArray();ulong retired=cpu.Steps;
            BinaryPrimitives.WriteUInt64LittleEndian(expected.AsSpan(256),(uint)(pc+ins.Length));
            BinaryPrimitives.WriteUInt32LittleEndian(expected.AsSpan(264),Convert.ToUInt32(s[5],16));
            Convert.FromHexString(s[7]).CopyTo(expected,vectors);Convert.FromHexString(s[9]).CopyTo(memory,7*page+offset);
            Need(cpu.Run(1,count,false,ulong.MaxValue)==Kind.Budget&&cpu.Count==count+1&&cpu.Left==0&&cpu.Steps==retired+1,
                 "XMM did not retire: "+label);
            Need(expected.SequenceEqual(cpu.Packet)&&memory.SequenceEqual(ram),"XMM differs from native: "+label);
        }
        Need(n==58&&encodings.Count==12&&encodings.Contains("660fefc0")&&faults.SetEquals(["ok","read","write","gp"]),"incomplete XMM vectors");
        var saved=cpu.Packet.ToArray();ulong irqSteps=cpu.Steps;
        Need(cpu.Run(1,count,true,ulong.MaxValue)==Kind.Interrupt&&cpu.Count==count&&cpu.Left==1&&cpu.Steps==irqSteps&&
             saved.SequenceEqual(cpu.Packet),"pending IRQ changed the task packet");
        // The unprefixed 0F EF form now operates on the separate MMX/x87 alias bank
        // (verified against Linux in PackedCases); it is never an alias for PXOR xmm.
        foreach(string hex in new[]{"f30fefc0","f20fefc0","f0660fefc0","c5f9efc0"}){
            Set(256,code);Convert.FromHexString(hex).CopyTo(ram,5*page);
            Fault(Kind.Illegal,code,Access.Read,hex); // other mandatory prefixes, LOCK and AVX do not alias PXOR xmm
        }
        Console.WriteLine($"PASS {n} native XMM vectors (PXOR/MOVDQU), registers, flags, memory and precise faults; oracle.xmm.tsv sha256={Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)))}");
    }
}
