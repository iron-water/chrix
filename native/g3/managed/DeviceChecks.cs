// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
namespace Chrix.Devices;
internal static class DeviceChecks
{
    sealed class Sink():Virtio(3,1,0){internal int Hits;protected override int? Handle(int i,Chain c){if(c.Count(true)!=0)throw new InvalidDataException("wrong direction");Hits++;return 0;}}
    internal static int Run(){int rejects=0;
        void Each(string name,Action<byte[],Action<uint,uint>> mutate,bool bad){byte[] mem=new byte[8192];var d=new Sink();var bus=new DeviceBus([d]);var dma=new Dma(mem);
            void W(uint off,uint v)=>bus.Access(dma,0,off,4,true,v);
            W(112,1);W(112,3);W(36,1);W(32,1);W(112,11);W(48,0);W(56,4);W(128,128);W(144,256);W(160,384);W(68,1);W(112,15);
            BinaryPrimitives.WriteUInt64LittleEndian(mem.AsSpan(128),1024);BinaryPrimitives.WriteUInt32LittleEndian(mem.AsSpan(136),4);BinaryPrimitives.WriteUInt16LittleEndian(mem.AsSpan(258),1);
            mutate(mem,W);W(80,0);var used=dma.U16(386);
            if(bad){if(d.Rejects!=1||d.Hits!=0||used!=0||(d.Status&64)==0)throw new InvalidDataException("missing queue denial: "+name);rejects++;W(112,0);W(80,0);if(d.Status!=0||d.Hits!=0)throw new Exception("reset replay");}
            else if(d.Hits!=1||used!=1||d.Completions!=1)throw new InvalidDataException("completion");}
        Each("valid",(_,_)=>{},false);Each("cycle",(b,_)=>b[140]=1,true);Each("meta",(b,_)=>BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(128),256),true);Each("overflow",(b,_)=>BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(128),ulong.MaxValue-1),true);
        Each("indirect",(b,_)=>b[140]=4,true);Each("avail",(b,_)=>b[258]=5,true);Each("head",(b,_)=>b[260]=7,true);Each("len",(b,_)=>b[139]=0x10,true);Each("direction",(b,_)=>b[140]=2,true);Each("live",(_,w)=>w(128,512),true);
        var f=new Sink();var m=new Dma(new byte[4096]);f.Register(m,112,4,true,3);f.Register(m,32,4,true,uint.MaxValue);f.Register(m,112,4,true,11);if((f.Status&8)!=0)throw new Exception("unsupported features accepted");
        var c=new ConsoleDevice(Stream.Null,Stream.Null);c.Resize(132,43);if(c.Register(m,256,2,false,0)!=132||c.Register(m,258,2,false,0)!=43||c.Register(m,252,4,false,0)!=1||c.Irq!=2)throw new Exception("resize/config IRQ");
        using var block=new TestBlock();var bd=new BlockDevice(block);uint features=bd.Register(m,16,4,false,0),segment=bd.Register(m,264,4,false,0),count=bd.Register(m,268,4,false,0);if((features&6)!=6||segment==0||count==0||(ulong)segment*count+17>2*1024*1024)throw new Exception("guest advertised geometry exceeds transport");
        Console.WriteLine($"PASS transport: negotiated modern MMIO, TX used=1, nine negative chains/registers={rejects}, no partial completion, reset/retry, feature refusal, resize/IRQ");return 0;}
    sealed class TestBlock:IBlock {public long Length=>1L<<26;public bool ReadOnly=>false;public void Read(long at,Span<byte> b)=>throw new NotSupportedException();public void Write(long at,ReadOnlySpan<byte> b)=>throw new NotSupportedException();public void Flush(){}public void Dispose(){}}
}
