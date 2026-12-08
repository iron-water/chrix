// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using Chrix.G2;
using Chrix.X64;

internal static class BitTestCases
{
    internal static void Run(){
        byte[] ram=new byte[9*4096];var cpu=new Cpu(new Physical(ram));
        void Pte(int frame,int slot,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*4096+8*slot),value);
        void Set(int off,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off),value);
        ulong Get(int off)=>BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(off));
        void Need(bool ok,string why){if(!ok)throw new InvalidDataException("BT: "+why);}
        for(int i=1;i<4;i++)Pte(i,0,(ulong)((i+1)<<10)|1);Pte(4,4,(5UL<<10)|0x5b);cpu.M.Context(4096,1);
        void Arm(byte[] ins,ulong ax,ulong flags){ins.CopyTo(ram,5*4096);Set(0,ax);Set(256,0x4000);Set(264,flags);}
        foreach(int width in new[]{2,4,8})foreach(byte bit in new byte[]{0,1,15,26,31,32,63,255})foreach(ulong value in new[]{0UL,0xa000000084008001UL}){
            byte[] ins=(width==2?new byte[]{0x66}:width==8?new byte[]{0x48}:[]).Concat(new byte[]{0x0f,0xba,0xe0,bit}).ToArray();
            Arm(ins,value,0x8d7);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&cpu.Count==1&&Get(0)==value&&Get(256)==0x4000UL+(uint)ins.Length&&
                (Get(264)&1)==((value>>(bit%(width*8)))&1),"width, masked index or unexpected write");
        }
        // RIP-relative address must use the end of the immediate. A failed read leaves CF/RIP unchanged.
        byte[] mem=[0x0f,0xba,0x25,0xf8,0x1f,0,0,3];Arm(mem,0,0x202);var ev=cpu.Run(1,0,false,ulong.MaxValue);
        Need(ev==Kind.Fault&&cpu.Address==0x6000&&cpu.Count==0&&Get(264)==0x202&&Get(256)==0x4000,"precise missing operand");
        Pte(4,6,(7UL<<10)|0x53);ram[7*4096]=8;cpu.M.Context(4096,2);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&(Get(264)&1)==1&&ram[7*4096]==8,"read-only retry");
        Arm([0xf0,0x0f,0xba,0xe0,0],1,0x202);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Illegal&&cpu.Count==0,"LOCK BT must not retire");
    }
}
