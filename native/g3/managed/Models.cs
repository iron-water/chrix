// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Threading.Channels;
namespace Chrix.Devices;

internal sealed class ConsoleDevice:Virtio
{
    readonly Stream output;readonly Channel<byte[]> input=Channel.CreateBounded<byte[]>(8);byte[]? chunk;int cursor;
    internal ulong Tx,Rx;internal ushort Cols=80,Rows=24;internal long Resizes;internal ConsoleDevice(Stream source,Stream destination,bool interactive=false):base(3,2,1){output=destination;if(interactive&& !Console.IsInputRedirected)_=Task.Run(Keys);else _=Fill(source);}
    async Task Keys(){try{for(;;){var k=Console.ReadKey(true);string s=k.Key switch{ConsoleKey.Enter=>"\r",ConsoleKey.Backspace=>"\x7f",ConsoleKey.UpArrow=>"\x1b[A",ConsoleKey.DownArrow=>"\x1b[B",ConsoleKey.RightArrow=>"\x1b[C",ConsoleKey.LeftArrow=>"\x1b[D",_=>k.KeyChar.ToString()};await input.Writer.WriteAsync(System.Text.Encoding.UTF8.GetBytes(s));}}catch(InvalidOperationException){}finally{input.Writer.TryComplete();}}
    async Task Fill(Stream src){try{for(;;){byte[] b=new byte[4096];int n=await src.ReadAsync(b);if(n==0)break;await input.Writer.WriteAsync(n==b.Length?b:b[..n]);}}catch(IOException){}finally{input.Writer.TryComplete();}}
    long nextSize;internal Func<uint>? GetSize{get;set;}internal void PollSize(){if(GetSize==null||Environment.TickCount64<nextSize)return;nextSize=Environment.TickCount64+250;uint both=GetSize();Resize((ushort)both,(ushort)(both>>16));}
    uint generation;internal void Resize(ushort cols,ushort rows){if(cols is <1 or >1024||rows is <1 or >1024||cols==Cols&&rows==Rows)return;Cols=cols;Rows=rows;Resizes++;generation++;Irq|=2;}
    internal override uint Generation=>generation;
    protected override uint Config(uint off,int size){uint val=Cols|((uint)Rows<<16);return off<4?(val>>(int)(off*8))&(size==1?255u:size==2?65535u:uint.MaxValue):0;}
    protected override int? Handle(int index,Chain chain){
        if(index==1){if(chain.Count(true)!=0)throw new InvalidDataException("console TX direction");var b=chain.Read();output.Write(b);output.Flush();Tx+=(uint)b.Length;return 0;}
        if(chain.Count(false)!=0||chain.Count(true)==0)throw new InvalidDataException("console RX direction");if(chunk==null&&!input.Reader.TryRead(out chunk))return null;
        int n=Math.Min(chain.Count(true),chunk!.Length-cursor);chain.Write(chunk.AsSpan(cursor,n).ToArray());cursor+=n;if(cursor==chunk.Length){cursor=0;chunk=null;}Rx+=(uint)n;return n;
    }
}
internal interface IBlock:IDisposable
{
    long Length{get;}bool ReadOnly{get;}void Read(long at,Span<byte> b);void Write(long at,ReadOnlySpan<byte> b);void Flush();
}
internal sealed class FileBlock(FileStream f,bool ro):IBlock
{
    readonly long len=f.Length;
    public long Length=>len;public bool ReadOnly=>ro;
    public void Read(long at,Span<byte> b){int done=0;while(done<b.Length){int n=RandomAccess.Read(f.SafeFileHandle,b[done..],at+done);if(n==0)throw new EndOfStreamException();done+=n;}}
    public void Write(long at,ReadOnlySpan<byte> b){if(ro)throw new UnauthorizedAccessException();RandomAccess.Write(f.SafeFileHandle,b,at);}
    public void Flush(){if(!ro)f.Flush(true);}public void Dispose()=>f.Dispose();
}
internal sealed class BlockDevice(IBlock store):Virtio(2,1,(1u<<1)|(1u<<2)|(1u<<6)|(1u<<9)|(store.ReadOnly?1u<<5:0))
{
    internal long Reads,Writes,Flushes;internal IBlock Store=>store;
    byte[] readBuf=new byte[65536+1];
    internal bool Settled(Dma ram)=>Configured && Q[0].Ready && ram.U16(Q[0].Avail+2)==Q[0].Next;
    // Linux must split valid large I/O BEFORE it reaches our 2 MiB transport limit. Previously
    // SEG_MAX=120 without SIZE_MAX allowed a single legal request larger than the RPC aperture.
    internal const uint MaxSegment=64*1024,MaxSegments=24;
    protected override uint Config(uint off,int size){Span<byte> b=stackalloc byte[64];b.Clear();BinaryPrimitives.WriteUInt64LittleEndian(b,(ulong)store.Length/512);BinaryPrimitives.WriteUInt32LittleEndian(b[8..],MaxSegment);BinaryPrimitives.WriteUInt32LittleEndian(b[12..],MaxSegments);BinaryPrimitives.WriteUInt32LittleEndian(b[20..],512);return off+size<=64?size switch{1=>b[(int)off],2=>BinaryPrimitives.ReadUInt16LittleEndian(b[(int)off..]),_=>BinaryPrimitives.ReadUInt32LittleEndian(b[(int)off..])}:0;}
    protected override int? Handle(int index,Chain c){
        if(c.Parts.Count<2||c.Parts[0].Write||!c.Parts[^1].Write||c.Parts[^1].Size!=1)throw new InvalidDataException("invalid block chain");var header=c.Read();if(header.Length<16)throw new InvalidDataException("short block header");
        uint type=BinaryPrimitives.ReadUInt32LittleEndian(header);ulong sector=BinaryPrimitives.ReadUInt64LittleEndian(header.AsSpan(8));int n=type==0?c.Count(true)-1:header.Length-16;
        try{
            if(type==4){if(header.Length!=16||c.Count(true)!=1)throw new InvalidDataException("flush payload");store.Flush();Flushes++;}
            else if(type==8){if(header.Length!=16||c.Count(true)<21)throw new InvalidDataException("ID payload");var id=new byte[20];"chrix-virtio"u8.CopyTo(id);c.Write(id);c.LastByte(0);return 21;}
            else if(type is 0 or 1){if(sector>(ulong)store.Length/512||n%512!=0||(uint)n>(ulong)store.Length-sector*512||type==1&&(store.ReadOnly||c.Count(true)!=1)||type==0&&header.Length!=16){c.LastByte(1);return 1;}
                long at=(long)sector*512;if(type==0){if(readBuf.Length<n+1)readBuf=new byte[n+1];store.Read(at,readBuf.AsSpan(0,n));readBuf[n]=0;c.Write(readBuf,n+1);Reads++;return n+1;}else{store.Write(at,header.AsSpan(16));Writes++;}}
            else{c.LastByte(2);return 1;}c.LastByte(0);return 1;
        }catch(IOException){c.LastByte(1);return 1;}
    }
}
internal sealed class DeviceBus(Virtio?[] devs)
{
    readonly List<(ulong p,ulong size)> rings=[];internal long Accesses;
    uint ParkBlockBoundary(Dma mem){var blocks=devs.OfType<BlockDevice>().ToArray();uint code=0;int durable=0;
        try{if(blocks.Any(b=>!b.Settled(mem)))code=16;
            else foreach(var b in blocks)if(!b.Store.ReadOnly){b.Store.Flush();durable++;}}
        catch(Exception e)when(e is IOException or InvalidDataException or UnauthorizedAccessException){code=5;}
        Console.Error.WriteLine($"[park-block] drives={blocks.Length} flushed={durable} errno={code}");return 0x43484200U|code;}
    internal (uint val,uint irq) Access(Dma mem,uint slot,uint off,int width,bool wr,uint val){Accesses++;uint result=0,irq=0;
        if(slot==0xfffffffe && off==0 && width==0 && !wr && val==0)return(ParkBlockBoundary(mem),0);
        if(slot==uint.MaxValue&&devs.Length!=0&&devs[0] is ConsoleDevice console)console.PollSize();
        if(slot!=uint.MaxValue){if(slot>=devs.Length)return default;var d=devs[slot];if(d==null)return default;
            try{result=d.Register(mem,off,width,wr,val);if(wr&&(off==68||off==112)){rings.Clear();foreach(var x in devs)if(x!=null)rings.AddRange(x.ActiveRings);
                for(int i=0;i<rings.Count;i++)for(int j=0;j<i;j++)if(VQueue.Overlap(rings[i].p,rings[i].size,rings[j].p,rings[j].size))throw new InvalidDataException("queue aliases another ring");}}
            catch(InvalidDataException ex){Console.Error.WriteLine($"[virtio] reject {slot}/{off:x}: {ex.Message}");d.Fail();}}
        for(int i=0;i<devs.Length;i++)if(devs[i] is {} d){try{if(slot==uint.MaxValue||wr&&off==80&&slot==i)d.Pump(mem,rings);}catch(InvalidDataException ex){Console.Error.WriteLine($"[virtio] reject queue {i}: {ex.Message}");d.Fail();}if(d.Irq!=0)irq|=1u<<(16+i);}
        return(result,irq);
    }
}
