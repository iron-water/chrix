// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using Chrix.G2;
using Chrix.X64;

internal static class PackedCases
{
    internal static void Run(string path,string bank,bool host=false){
        const int page=4096,pc=0x4000,data=0x6000;
        byte[] ram=new byte[9*page];var cpu=new Cpu(new Physical(ram));if(host&&!cpu.EnableHostMath())throw new InvalidDataException("missing host math");ulong serial=1;
        void Pte(int frame,int i,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*page+i*8),v);
        void Map(int i,int f,uint perm){Pte(4,i,((ulong)f<<10)|perm);cpu.M.Context(page,++serial);}
        for(int i=1;i<4;i++)Pte(i,0,((ulong)(i+1)<<10)|1);Map(4,5,0x59);Map(6,7,0xd7);
        static void Put(byte[] p,int i,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(p.AsSpan(i),v);
        static void Need(bool ok,string why){if(!ok)throw new InvalidDataException(why);}
        static void ImportFx(byte[] packet,byte[] fx){Need(fx.Length==416,"bad FXSAVE image");
            fx.AsSpan(0,24).CopyTo(packet.AsSpan(544));fx.AsSpan(24,4).CopyTo(packet.AsSpan(268));
            fx.AsSpan(32,128).CopyTo(packet.AsSpan(576));fx.AsSpan(160,256).CopyTo(packet.AsSpan(288));}

        int rows=0;HashSet<string> forms=[];HashSet<int> mfCodes=[];HashSet<int> faults=[];
        foreach(string line in File.ReadLines(path)){
            var f=line.Split(' ');string label=f[0]+" row "+rows;var ins=Convert.FromHexString(f[1]);forms.Add(f[1]);
            int offset=int.Parse(f[2]),prot=int.Parse(f[3]),fault=int.Parse(f[4]),si=int.Parse(f[5]);faults.Add(fault);
            var before=Convert.FromHexString(f[9]);var after=Convert.FromHexString(f[10]);
            new Random(rows+191).NextBytes(cpu.Packet);ImportFx(cpu.Packet,before);Put(cpu.Packet,256,pc);BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(264),Convert.ToUInt32(f[6],16));
            BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(276),host?0x58465033u:0x58465032u);
            ulong target=fault is 5 or 6?1UL<<60:(uint)(data+offset);bool fs=f[0]=="using_fs",gs=f[0]=="using_gsbp";
            Put(cpu.Packet,280,fs?0x2000UL:0);Put(cpu.Packet,216,gs?0x1000UL:0);target-=fs?0x2000UL:gs?0x1000UL:0;
            Put(cpu.Packet,136,target|(ins[0]==0x67?0x1234567800000000UL:0));Put(cpu.Packet,112,target);Put(cpu.Packet,176,target);
            Put(cpu.Packet,144,16);Put(cpu.Packet,152,Convert.ToUInt64(f[7],16));Put(cpu.Packet,0,Convert.ToUInt64(f[7],16));
            Map(7,8,prot switch{0=>0U,1=>0x53U,3=>0xd7U,_=>throw new InvalidDataException()});
            ins.CopyTo(ram,5*page);Convert.FromHexString(f[11]).CopyTo(ram,7*page+offset);var packet=cpu.Packet.ToArray();var memory=ram.ToArray();
            bool retires=fault==0;if(retires)Put(packet,256,(uint)(pc+ins.Length));ImportFx(packet,after);Put(packet,f[0]=="sw_ax"?0:152,Convert.ToUInt64(f[8],16));Convert.FromHexString(f[12]).CopyTo(memory,7*page+offset);
            ulong steps=cpu.Steps;var kind=cpu.Run(1,73,false,ulong.MaxValue);
            if(fault==1||fault==2)Need(kind==Kind.Fault&&cpu.Address==0x7000&&cpu.Direction==(fault==2?1U:0U)&&si==2,label+" #PF");
            else if(fault==3){uint p=(uint)(before[2]&~before[0]&63);mfCodes.Add(si);
                Need(kind==Kind.Illegal&&cpu.Address==pc&&cpu.Instruction==(0x584436344d460000UL|p)&&si==((p&1)!=0?7:(p&4)!=0?3:(p&8)!=0?4:(p&18)!=0?5:6),label+" #MF");}
            else if(fault is 4 or 6)Need(kind==Kind.Illegal&&cpu.Address==pc&&cpu.Instruction==(0x5844363441440000UL|(fault==4?17U:12U))&&si==(fault==4?1:128),label+" #AC/#SS");
            else if(fault==5)Need(kind==Kind.Misaligned&&cpu.Address==(1UL<<60)&&si==128&&cpu.Direction==(f[0]=="store64"?1U:0U),label+" #GP");
            else Need(kind==Kind.Budget&&si==0,label+" expected retirement, got "+kind);
            Need(cpu.Count==(retires?74UL:73UL)&&cpu.Left==(retires?0UL:1UL)&&cpu.Steps==steps+(retires?1UL:0UL),label+" retirement");
            byte[] actual=cpu.Packet;
            if(fault!=0&&f[0] is "store64" or "store32"){
                // Native cores may normalize TOP before reporting a faulting store. Compare
                // the same physical x87 registers, not two differently rotated FXSAVE images.
                actual=cpu.Packet.ToArray();int top=actual[547]>>3&7;Need(top==0||top==(before[3]>>3&7),label+" invalid TOP");
                for(int i=0;i<8;i++)cpu.Packet.AsSpan(576+16*((i-top)&7),16).CopyTo(actual.AsSpan(576+16*i));actual[547]&=0xc7;
            }
            if(!packet.SequenceEqual(actual)){int i=0;while(packet[i]==actual[i])i++;
                throw new InvalidDataException($"{label}: packet[{i}] expected {packet[i]:x2}, got {actual[i]:x2}");}
            Need(memory.SequenceEqual(ram),label+" memory");rows++;
        }
        var (targetRows,targetForms)=bank switch{"mmx"=>(1333,161),"sse2i"=>(976,122),"x87env"=>(95,7),_=>throw new ArgumentException()};
        Need(rows==targetRows&&forms.Count==targetForms&&(bank=="sse2i"||mfCodes.SetEquals([3,4,5,6,7])),"incomplete "+bank+" vectors");
        if(bank=="mmx"&&!host){
            Need(faults.SetEquals([0,1,2,3,4,5,6]),"MMX fault coverage");
            // Previously released kernels cannot translate #MF. Never advertise a larger
            // profile on such a packet, even when scheduled immediately after a new packet.
            new byte[]{0x0f,0xa2}.CopyTo(ram,5*page);
            foreach(var marker in new uint[]{0x58465032,0x58465033,0,0x58465031}){
                Put(cpu.Packet,0,1);Put(cpu.Packet,256,pc);BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(276),marker);
                Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(88))==(marker is 0x58465032 or 0x58465033?0x01808110UL:0x01008110UL),"CPUID pairing");
            }
        }
        Console.WriteLine($"PASS {rows} native {bank} vectors ({forms.Count} encodings); oracle.{bank}.tsv sha256={Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)))}");
    }
}
