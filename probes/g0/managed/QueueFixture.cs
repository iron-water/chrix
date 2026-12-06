using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

// Track D fixture: four split-ring entries, one read-only console TX queue, memory only.
// Not an MMIO device or a production concurrent shared-memory protocol.
internal sealed class QueueFixture
{
    const int Avail=64, Used=80, Payload=128, Count=4;
    readonly byte[] memory=new byte[256]; ushort next; uint generation=1;
    static ushort U16(byte[] b,int p)=>BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(p));
    static uint U32(byte[] b,int p)=>BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(p));
    static void W16(byte[] b,int p,ushort v)=>BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(p),v);
    static void W32(byte[] b,int p,uint v)=>BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(p),v);
    void Desc(int id,ulong addr,uint len,ushort flags,ushort link){int d=id*16;BinaryPrimitives.WriteUInt64LittleEndian(memory.AsSpan(d),addr);W32(memory,d+8,len);W16(memory,d+12,flags);W16(memory,d+14,link);}
    void Publish(ushort head){W16(memory,Avail+4+2*(next%Count),head);W16(memory,Avail+2,unchecked((ushort)(next+1)));}
    byte[] Take(uint epoch)
    {
        if(epoch!=generation)throw new InvalidDataException("stale-generation");
        byte[] s=(byte[])memory.Clone();int pending=unchecked((ushort)(U16(s,Avail+2)-next));
        if(pending==0||pending>Count)throw new InvalidDataException("avail-index");
        ushort head=U16(s,Avail+4+2*(next%Count)), id=head; int seen=0;var data=new List<byte>();
        for(;;){if(id>=Count)throw new InvalidDataException("descriptor-index");if((seen&(1<<id))!=0)throw new InvalidDataException("cycle");seen|=1<<id;
            int d=16*id;ulong a=BinaryPrimitives.ReadUInt64LittleEndian(s.AsSpan(d));uint n=U32(s,d+8);ushort flags=U16(s,d+12);
            if((flags&~1)!=0)throw new InvalidDataException("tx-flags"); // no device-writable or indirect descriptors in this fixture
            if(a<Payload||a>(ulong)s.Length||n>(ulong)s.Length-a||n>64-data.Count)throw new InvalidDataException("extent");
            data.AddRange(s.AsSpan((int)a,(int)n).ToArray());if((flags&1)==0)break;id=U16(s,d+14);
        }
        int slot=Used+4+8*(next%Count);W32(memory,slot,head);W32(memory,slot+4,0); // TX: zero bytes written to guest buffers
        next=unchecked((ushort)(next+1));W16(memory,Used+2,next);return data.ToArray();
    }
    static QueueFixture Sample(){var q=new QueueFixture();q.Desc(0,128,2,1,1);q.Desc(1,136,1,0,0);q.memory[128]=71;q.memory[129]=48;q.memory[136]=10;q.Publish(0);return q;}
    public static int Run(){var q=Sample();var bytes=q.Take(1);q.memory[128]=0;
        if(Encoding.ASCII.GetString(bytes)!="G0\n"||U16(q.memory,Used+2)!=1||U32(q.memory,Used+8)!=0)throw new InvalidDataException("completion");
        int rejected=0;void Reject(QueueFixture v,string why,uint epoch=1){var old=(byte[])v.memory.Clone();var cursor=v.next;
            try{v.Take(epoch);}catch(InvalidDataException ex)when(ex.Message==why){if(cursor!=v.next||!old.SequenceEqual(v.memory))throw new Exception("partial completion");rejected++;return;}throw new Exception("missing denial: "+why);}
        Reject(q,"avail-index");q=Sample();q.Desc(1,136,1,1,0);Reject(q,"cycle");
        q=Sample();q.Desc(1,ulong.MaxValue-1,4,0,0);Reject(q,"extent");q=Sample();q.Desc(1,64,1,0,0);Reject(q,"extent");
        q=Sample();q.Desc(1,136,1,2,0);Reject(q,"tx-flags");q=Sample();q.Desc(1,136,1,4,0);Reject(q,"tx-flags");
        q=Sample();q.Publish(4);Reject(q,"descriptor-index");q=Sample();W16(q.memory,Avail+2,5);Reject(q,"avail-index");
        q=Sample();q.generation++;Reject(q,"stale-generation");q=Sample();q.next=ushort.MaxValue;q.Publish(0);
        if(!q.Take(1).SequenceEqual(bytes)||q.next!=0||U16(q.memory,Used+2)!=0)throw new Exception("16-bit index wrap");
        Console.WriteLine(JsonSerializer.Serialize(new {gate="queue",chainedBytes=bytes.Length,usedBytes=0,invalidRejected=rejected,noPartialCommit=true,indexWrap16=true}));return 0;
    }
}
