// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using Chrix.G2;
using Chrix.X64;

internal static class PortableFpCases
{
    internal static void Run(string? file=null,bool host=false){
        byte[] ram=new byte[9*4096];var cpu=new Cpu(new Physical(ram));if(host){if(!cpu.EnableHostMath())throw new InvalidDataException("missing host math");BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(276),0x58465033);}
        void Map(int p,int slot,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(p*4096+8*slot),v);
        void Put(int off,ulong x)=>BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off),x);
        ulong Get(int off)=>BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(off));
        void Mx(uint x)=>BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(268),x);
        void Need(bool ok,string why){if(!ok)throw new InvalidDataException("musl ISA: "+why);}
        for(int i=1;i<4;i++)Map(i,0,(ulong)((i+1)<<10)|1);Map(4,4,(5UL<<10)|0x5b);Map(4,6,(7UL<<10)|0xd7);cpu.M.Context(4096,1);
        Kind Once(byte[] code){code.CopyTo(ram,5*4096);Put(256,0x4000);return cpu.Run(1,0,false,ulong.MaxValue);}
        void Ok(params byte[] code)=>Need(Once(code)==Kind.Budget,"decode "+Convert.ToHexString(code));
        const ulong high=0x57ea213872b45f02;Put(296,high);Mx(0x1f80);
        foreach(int rc in new[]{0,1,2,3}){Mx((uint)(0x1f80|(rc<<13)));Put(0,(1UL<<53)+1);Ok(0xf2,0x48,0x0f,0x2a,0xc0);
            Need(Get(288)==0x4340000000000000UL+(rc==2?1UL:0)&&Get(296)==high&&((Get(268)&32)!=0),"single rounding 2^53+1");}
        Put(288,BitConverter.DoubleToUInt64Bits(-3.75));Ok(0xf2,0x48,0x0f,0x2c,0xc0);Need(Get(0)==unchecked((ulong)-3L),"CVTT truncation");
        Put(288,BitConverter.DoubleToUInt64Bits(1.0));Put(304,BitConverter.DoubleToUInt64Bits(10.0));Mx(0x1f80);Ok(0xf2,0x0f,0x5e,0xc1);Need(Get(288)==0x3fb999999999999a&&Get(296)==high&&(Get(268)&32)!=0,"nearest 1/10");
        Put(288,0x7ff8000000000001);Put(264,0x202);Mx(0x1f80);Ok(0x66,0x0f,0x2e,0xc1);Need((Get(264)&0x45)==0x45&&(Get(268)&1)==0,"quiet unordered");
        Ok(0x66,0x0f,0x2f,0xc1);Need((Get(268)&1)!=0,"COMISD masked invalid");
        // x87 must retain 64 significand bits across a multiply and a task-state round trip.
        Ok(0xdb,0xe3);Put(0,0x6000);var data=ram.AsSpan(7*4096,8);BinaryPrimitives.WriteUInt64LittleEndian(data,(1UL<<53)+1);
        Ok(0xdf,0x28);Need(Get(576)==((1UL<<53)+1)<<10&&(Get(584)&0xffff)==0x4034,"exact FILD i64");
        Ok(0xd9,0xe8);Ok(0xde,0xc9);Need(Get(576)==((1UL<<53)+1)<<10&&cpu.Packet[548]==128,"x87 multiply with pop");
        Ok(0xdd,0x18);Need(BinaryPrimitives.ReadUInt64LittleEndian(data)==0x4340000000000000&&cpu.Packet[548]==0,"one rounding on FSTP");
        Put(0,0x7000);var before=cpu.Packet[546..].ToArray();Need(Once([0xdb,0x00])==Kind.Fault&&cpu.Address==0x7000&&cpu.Packet[546..].SequenceEqual(before),"faulted load changed x87 stack");
        Put(0,0x8000000000000001);Put(80,3);Ok(0x48,0x0f,0xa4,0xc8,1);Need(Get(0)==2&&(Get(264)&0x801)==0x801,"SHLD bits and overflow");
        Put(304,0x0004000300020001);Put(312,0x0008000700060005);Ok(0xf2,0x0f,0x70,0xc1,0x1b);Need(Get(288)==0x0001000200030004&&Get(296)==0x0008000700060005,"PSHUFLW source and lanes");Ok(0xf3,0x0f,0x70,0xc1,0x1b);Need(Get(288)==0x0004000300020001&&Get(296)==0x0005000600070008,"PSHUFHW source and lanes");
        Put(288,0x1122334455667788);Put(296,high);Put(0,(1U<<24)+1);Mx(0x1f80);Ok(0xf3,0x48,0x0f,0x2a,0xc0);Need(Get(288)==0x112233444b800000&&Get(296)==high&&(Get(268)&32)!=0,"int64 to single nearest/even and merge");
        Put(304,0x3eaaaaab);Ok(0xf3,0x0f,0x5a,0xc1);Need(Get(288)==BitConverter.DoubleToUInt64Bits((double)BitConverter.UInt32BitsToSingle(0x3eaaaaab))&&Get(296)==high,"widen single to double");
        if(file!=null){int rows=0;foreach(string row in File.ReadLines(file)){var v=row.Split(' ');ulong U(int i)=>Convert.ToUInt64(v[i],16);Put(288,U(2));Put(296,high);Put(304,U(3));Mx((uint)U(1));Ok(0xf2,0x0f,(byte)U(0),0xc1);Need(Get(288)==U(4)&&Get(296)==high&&(uint)Get(268)==U(5),$"native row {rows}: {row}, got {Get(288):x16} {(uint)Get(268):x8}");rows++;}Need(rows==288,"expected 288 independent scalar FP rows");}
    }
}
