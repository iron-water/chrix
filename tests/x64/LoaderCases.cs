// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using Chrix.G2;
using Chrix.X64;

internal static class LoaderCases
{
    internal static void Run(string path){
        const int page=4096,pc=0x4000,data=0x6000;byte[] ram=new byte[10*page];var cpu=new Cpu(new Physical(ram));ulong epoch=0;
        void Pte(int frame,int slot,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*page+8*slot),value);
        void Map(int i,int frame,uint p){Pte(4,i,((ulong)frame<<10)|p);cpu.M.Context(page,++epoch);}
        for(int i=1;i<4;i++)Pte(i,0,((ulong)(i+1)<<10)|1);Map(4,5,0x59);Map(6,7,0xd7);Map(7,8,0xd7);
        int[] g=[0,1,2,3,9,10];int Slot(int reg)=>reg switch{0=>0,4=>248,_=>(9+reg)*8};
        static ulong Read(byte[] b,int off)=>BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(off));
        static void Put(byte[] b,int off,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(off),v);
        void Set(int off,ulong v)=>Put(cpu.Packet,off,v);
        static void Need(bool b,string m){if(!b)throw new InvalidDataException(m);}
        int rows=0;
        foreach(string row in File.ReadLines(path)){
            string[] f=row.Split(' ');byte[] code=Convert.FromHexString(f[0]),before=Convert.FromHexString(f[2]),after=Convert.FromHexString(f[3]);
            uint undef=Convert.ToUInt32(f[1],16);Need(before.Length==352&&after.Length==352,"native state layout");
            new Random(rows).NextBytes(cpu.Packet);Set(256,pc);Set(264,Read(before,48));Set(Slot(8),data);
            for(int i=0;i<g.Length;i++)Set(Slot(g[i]),Read(before,8*i));before.AsSpan(64,256).CopyTo(cpu.Packet.AsSpan(288));
            code.CopyTo(ram,5*page);before.AsSpan(320,32).CopyTo(ram.AsSpan(7*page));var memory=ram.ToArray();var packet=cpu.Packet.ToArray();
            for(int i=0;i<g.Length;i++)Put(packet,Slot(g[i]),Read(after,8*i));after.AsSpan(64,256).CopyTo(packet.AsSpan(288));after.AsSpan(320,32).CopyTo(memory.AsSpan(7*page));
            Put(packet,256,(uint)(pc+code.Length));var kind=cpu.Run(1,0,false,ulong.MaxValue);Put(packet,264,(Read(after,48)&~(ulong)undef)|(Read(cpu.Packet,264)&undef));
            Need(kind==Kind.Budget&&cpu.Count==1&&cpu.Packet.SequenceEqual(packet)&&ram.SequenceEqual(memory),$"loader oracle row {rows}: {f[0]}, event={kind}");rows++;
        }
        // A 16-byte aligned access never crosses a 4 KiB page. For MOVAPS #GP wins
        // over the inaccessible second page; an aligned store to a read-only page is a #PF.
        Map(7,8,0x53);foreach(bool store in new[]{false,true}){
            new byte[]{0x41,0x0f,(byte)(store?0x29:0x28),0x00}.CopyTo(ram,5*page);Set(256,pc);Set(Slot(8),0x6ff8);
            var before=cpu.Packet.ToArray();var mem=ram.ToArray();Need(cpu.Run(1,7,false,ulong.MaxValue)==Kind.Misaligned&&cpu.Address==0x6ff8&&cpu.Direction==(uint)(store?Access.Write:Access.Read)&&cpu.Count==7&&cpu.Packet.SequenceEqual(before)&&ram.SequenceEqual(mem),"imprecise MOVAPS alignment");
        }
        Set(Slot(8),0x7000);var ro=ram.ToArray();Need(cpu.Run(1,7,false,ulong.MaxValue)==Kind.Fault&&cpu.Count==7&&cpu.Address==0x7000&&cpu.Direction==1&&ram.SequenceEqual(ro),"read-only MOVAPS");
        // REP STOSQ: one committed element before the fault, exact RCX/RDI and original RIP on retry.
        new byte[]{0xf3,0x48,0xab}.CopyTo(ram,5*page);Set(0,0xfedcba9812345678);Set(256,pc);Set(264,0x202);Set(Slot(1),2);Set(Slot(7),0x6ff8);
        Need(cpu.Run(1,3,false,ulong.MaxValue)==Kind.Fault&&cpu.Address==0x7000&&cpu.Direction==1&&cpu.Count==3&&Read(cpu.Packet,256)==pc&&Read(cpu.Packet,Slot(1))==1&&Read(cpu.Packet,Slot(7))==0x7000&&Read(ram,8*page-8)==Read(cpu.Packet,0),"REP restart state");
        Map(7,8,0xd7);Need(cpu.Run(1,3,false,ulong.MaxValue)==Kind.Budget&&cpu.Count==4&&Read(cpu.Packet,Slot(1))==0&&Read(ram,8*page)==Read(cpu.Packet,0),"REP retry");
        // #DE must not first write RAX/RDX, the budget, or RIP. The x64 kernel consumes the tag as SIGFPE.
        new byte[]{0x48,0xf7,0xf1}.CopyTo(ram,5*page);Set(256,pc);Set(Slot(1),0);var de=cpu.Packet.ToArray();
        Need(cpu.Run(1,9,false,ulong.MaxValue)==Kind.Illegal&&cpu.Instruction==0x5844363444450000&&cpu.Count==9&&de.SequenceEqual(cpu.Packet),"#DE restart state");
        // FXSAVE64/FXRSTOR64: second page not writable/readable, neither half committed.
        foreach(bool save in new[]{true,false}){
            new byte[]{0x49,0x0f,0xae,(byte)(save?0:8)}.CopyTo(ram,5*page);Set(256,pc);Set(Slot(8),0x6ff0);Set(268,0x1f80);Map(7,8,save?0x53U:0x59U);
            var old=cpu.Packet.ToArray();var mem=ram.ToArray();Need(cpu.Run(1,9,false,ulong.MaxValue)==Kind.Fault&&cpu.Count==9&&cpu.Address==0x7000&&cpu.Direction==(uint)(save?Access.Write:Access.Read)&&old.SequenceEqual(cpu.Packet)&&mem.SequenceEqual(ram),"partial FX state");
        }
        // Zero-count REP must not access unmapped memory. Long REP must yield even with no timer deadline.
        Map(7,8,0xd7);new byte[]{0xf3,0xaa}.CopyTo(ram,5*page);Set(256,pc);Set(264,0x202);Set(Slot(1),0);Set(Slot(7),0xffffffffffffffff);
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Read(cpu.Packet,Slot(7))==ulong.MaxValue,"zero-count REP");
        Set(256,pc);Set(Slot(1),4097);Set(Slot(7),data);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Interrupt&&cpu.Count==0&&Read(cpu.Packet,Slot(1))==1&&Read(cpu.Packet,Slot(7))==data+4096&&Read(cpu.Packet,256)==pc,"bounded REP latency");
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&cpu.Count==1&&Read(cpu.Packet,Slot(1))==0,"REP continuation");
        // Guest feature enumeration is not forwarded from the host, or inflated to pass the real loader's ISA check.
        new byte[]{0x0f,0xa2}.CopyTo(ram,5*page);Set(256,pc);Set(0,1);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Read(cpu.Packet,Slot(1))==0&&Read(cpu.Packet,Slot(2))==0x01008110,"CPUID profile drift");
        Console.WriteLine($"PASS {rows} native loader vectors, MOVAPS permissions and REP restart; oracle.loader.tsv sha256={Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)))}");
    }
}
