// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
namespace Chrix.Devices;

// Virtio-vsock STREAM, guest CID 3, host CID 2. A port is a broker capability, never an OS port.
// Packet counters use modulo-2^32 credit arithmetic; queues and frames are bounded.
internal sealed class VsockDevice(Func<byte[],byte[]> service):Virtio(19,3,0)
{
    const uint Port=4040,Window=256*1024;const int Chunk=4096;
    sealed class Flow { internal uint Forward,Sent,PeerForward,PeerWindow;internal MemoryStream Rx=new();internal Queue<byte[]> Pending=[];internal bool Reading=true; }
    readonly Dictionary<uint,Flow> flows=[];readonly Queue<byte[]> rx=[]; internal long Frames,Denials,Messages;
    protected override uint Config(uint off,int size)=>off==0?3U:0;
    internal override void ResetDevice(){flows.Clear();rx.Clear();}
    byte[] Packet(uint peer,ushort op,Flow? f,ReadOnlySpan<byte> data=default,uint flags=0,uint source=Port){var b=new byte[44+data.Length];BinaryPrimitives.WriteUInt64LittleEndian(b,2);BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8),3);W(b,16,source);W(b,20,peer);W(b,24,(uint)data.Length);BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(28),1);BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(30),op);W(b,32,flags);W(b,36,Window);W(b,40,f?.Forward??0);data.CopyTo(b.AsSpan(44));return b;}
    static uint U(byte[] b,int i)=>BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(i));static void W(byte[] b,int i,uint v)=>BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(i),v);
    void Send(byte[] b){if(rx.Count>=256)throw new InvalidDataException("vsock receive queue full");rx.Enqueue(b);}
    void Drain(uint peer,Flow f){while(f.Pending.TryPeek(out var data)){uint pending=unchecked(f.Sent-f.PeerForward);if(pending>f.PeerWindow||f.PeerWindow-pending<data.Length)break;Send(Packet(peer,5,f,data));f.Sent+= (uint)data.Length;f.Pending.Dequeue();}}
    protected override int? Handle(int index,Chain c){
        if(index==2)return null; // no transport reset event since DEVICE_NEEDS_RESET is not negotiated
        if(index==0){if(c.Count(false)!=0||c.Count(true)<44)throw new InvalidDataException("vsock RX");if(!rx.TryPeek(out var packet))return null;if(packet.Length>c.Count(true))throw new InvalidDataException("vsock short RX");c.Write(packet);rx.Dequeue();return packet.Length;}
        if(c.Count(true)!=0)throw new InvalidDataException("vsock TX");var b=c.Read();if(b.Length<44||U(b,24)!=b.Length-44||b.Length>Window+44)throw new InvalidDataException("vsock framing");Frames++;
        uint peer=U(b,16),dst=U(b,20);ushort op=BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(30));flows.TryGetValue(peer,out var f);
        if(BinaryPrimitives.ReadUInt64LittleEndian(b)!=3||BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(8))!=2||BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(28))!=1||dst!=Port){Denials++;if(op!=3)Send(Packet(peer,3,null,source:dst));return 0;}
        if(op==1){if(f!=null||flows.Count>=16){Send(Packet(peer,3,null));return 0;}flows[peer]=f=new();f.PeerWindow=U(b,36);Send(Packet(peer,2,f));return 0;}
        if(f==null){if(op!=3)Send(Packet(peer,3,null));return 0;}f.PeerForward=U(b,40);f.PeerWindow=U(b,36);
        if(op==3){flows.Remove(peer);return 0;}if(op==4){uint flags=U(b,32);if((flags&2)!=0)f.Reading=false;if((flags&3)==3){Send(Packet(peer,3,f));flows.Remove(peer);}return 0;}
        if(op==7){Send(Packet(peer,6,f));Drain(peer,f);return 0;}if(op==6){Drain(peer,f);return 0;}
        if(op!=5||!f.Reading||f.Rx.Length+b.Length-44>Window){Send(Packet(peer,3,f));flows.Remove(peer);return 0;}
        f.Rx.Write(b,44,b.Length-44);f.Forward+=(uint)(b.Length-44);var joined=f.Rx.ToArray();int at=0;
        while(joined.Length-at>=4){uint size=U(joined,at);if(size==0||size>Window-4){Send(Packet(peer,3,f));flows.Remove(peer);return 0;}if(joined.Length-at-4<size)break;var reply=service(joined.AsSpan(at+4,(int)size).ToArray());if(reply.Length>Window-4||f.Pending.Count>64)throw new InvalidDataException("vsock service bounds");var frame=new byte[reply.Length+4];W(frame,0,(uint)reply.Length);reply.CopyTo(frame,4);for(int j=0;j<frame.Length;j+=Chunk)f.Pending.Enqueue(frame.AsSpan(j,Math.Min(Chunk,frame.Length-j)).ToArray());at+=4+(int)size;Messages++;}
        f.Rx.SetLength(0);f.Rx.Write(joined,at,joined.Length-at);Drain(peer,f);return 0;
    }
}
