// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
namespace Chrix.G2;
internal static class Corpus
{
    internal static void Check(string path,bool jit){using var input=new BinaryReader(File.OpenRead(path));if(input.ReadUInt32()!=0x31563247||input.ReadUInt32()!=840)throw new InvalidDataException("vector header");
        byte[] ram=new byte[10*4096];var e=new Engine(new Physical(ram),jit){Hot=4};var s=e.S;
        void Pte(int p,int i,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(p*4096+i*8),v);
        for(int i=1;i<=3;i++)Pte(i,0,(ulong)((i+1)<<10)|1);Pte(4,4,(5UL<<10)|0x5b);Pte(4,6,(6UL<<10)|0xd7);s.Put8(Semantics.Cpu,255);
        for(int i=0;i<840;i++){
            uint word=input.ReadUInt32(),flags=input.ReadUInt32();byte[] before=input.ReadBytes(800),after=input.ReadBytes(800);var kind=(Kind)input.ReadUInt32();uint access=input.ReadUInt32();
            ulong addr=input.ReadUInt64(),insn=input.ReadUInt64(),left=input.ReadUInt64(),count=input.ReadUInt64(),expectMem=input.ReadUInt64();
            BinaryPrimitives.WriteUInt32LittleEndian(ram.AsSpan(5*4096),word);Pte(4,7,(7UL<<10)|flags);e.M.Context(4096,(uint)i);
            for(int rep=0;rep<(jit?10:1);rep++){
                Span<byte> data=ram.AsSpan(6*4096,8192);for(int k=0;k<data.Length;k++)data[k]=(byte)(k*73+i*11);
                before.CopyTo(s.Registers);s.LoadPc();s.ClearReservation();var exit=e.Run(1,17,false);s.SavePc();
                ulong digest=14695981039346656037;foreach(byte b in data)digest=unchecked((digest^b)*1099511628211);
                if(exit!=kind||e.Direction!=access||e.Address!=addr||e.Instruction!=insn||e.Left!=left||e.Count!=count||!s.Registers.SequenceEqual(after)||digest!=expectMem){
                    int k=0;while(k<800 && s.Registers[k]==after[k])k++;
                    throw new InvalidDataException($"vector={i} word={word:x8} jit={jit} rep={rep} event {exit}/{kind} va {e.Address:x}/{addr:x} insn {e.Instruction:x}/{insn:x} firstRegByte={k} mem={digest:x}/{expectMem:x}");}
            }
        }
        if(input.BaseStream.Position!=input.BaseStream.Length||jit&&e.CompiledSteps==0)throw new InvalidDataException("corpus coverage");
        Console.WriteLine($"PASS corpus mode={(jit?"jit":"interp")} cases=840 regs=800 memory=8192 seed=34629e7d37f10b51 ilRetired={e.CompiledSteps}");
    }
}
