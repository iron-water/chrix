// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Devices;
// Each private pipe pair belongs to one execution. No GUID is treated as a substitute for pipe ownership.
internal sealed class ResourceClient:IDisposable
{
    const int Max=2*1024*1024;readonly Stream input,output;readonly Guid epoch;readonly object callLock=new();uint seq;
    internal ResourceClient(string readHandle,string writeHandle,Guid session){input=new AnonymousPipeClientStream(PipeDirection.In,readHandle);output=new AnonymousPipeClientStream(PipeDirection.Out,writeHandle);epoch=session;}
    internal byte[] Call(ushort op,ulong off=0,uint size=0,byte[]? payload=null){lock(callLock){payload??=[];if(payload.Length>Max||size>Max)throw new InvalidDataException("RPC limit");Span<byte> h=stackalloc byte[48];h.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(h,0x58524843);BinaryPrimitives.WriteUInt16LittleEndian(h[4..],1);BinaryPrimitives.WriteUInt16LittleEndian(h[6..],op);epoch.TryWriteBytes(h[8..24]);uint serial=checked(++seq);BinaryPrimitives.WriteUInt32LittleEndian(h[24..],serial);BinaryPrimitives.WriteUInt32LittleEndian(h[28..],(uint)payload.Length);BinaryPrimitives.WriteUInt64LittleEndian(h[32..],off);BinaryPrimitives.WriteUInt32LittleEndian(h[40..],size);
        output.Write(h);output.Write(payload);output.Flush();input.ReadExactly(h);if(BinaryPrimitives.ReadUInt32LittleEndian(h)!=0x58524843||new Guid(h[8..24])!=epoch||BinaryPrimitives.ReadUInt16LittleEndian(h[4..])!=1||BinaryPrimitives.ReadUInt16LittleEndian(h[6..])!=op||BinaryPrimitives.ReadUInt32LittleEndian(h[24..])!=serial)throw new IOException("wrong RPC reply");uint len=BinaryPrimitives.ReadUInt32LittleEndian(h[28..]);if(len>Max)throw new IOException("invalid reply length");byte[] response=new byte[len];input.ReadExactly(response);if(BinaryPrimitives.ReadUInt32LittleEndian(h[44..])!=0)throw new IOException("broker denied request");return response;}}
    public void Dispose(){input.Dispose();output.Dispose();}
}
internal sealed class RemoteBlock(ResourceClient client,int disk,long length):IBlock
{
    public long Length=>length;public bool ReadOnly=>disk==0;
    public void Read(long at,Span<byte> b){var result=client.Call((ushort)(disk==0?2:3),(ulong)at,(uint)b.Length);if(result.Length!=b.Length)throw new IOException("short block");result.CopyTo(b);}
    public void Write(long at,ReadOnlySpan<byte> b){if(ReadOnly)throw new IOException("read-only disk");client.Call(4,(ulong)at,(uint)b.Length,b.ToArray());}
    public void Flush(){if(!ReadOnly)client.Call(5);}public void Dispose(){}
}
internal sealed class ResourceSession(IBlock? ro,IBlock? rw,NinePShare? share,Guid session,Func<byte[],byte[]> control,NetworkBackend? network=null,Func<byte[],byte[]>? hostCmd=null,Func<byte[],byte[]>? shm=null,uint cpus=1)
{
    const int Max=2*1024*1024;uint seq;internal long Calls,Denied;readonly object grants=new();bool shareRevoked,hostCmdRevoked,shmRevoked;
    int geometry=80|(24<<16);internal void Resize(int cols,int rows){if(cols is <1 or >1024||rows is <1 or >1024)throw new ArgumentException("console size out of range");Volatile.Write(ref geometry,cols|(rows<<16));}
    internal Action<byte[]>? Observe;
    internal Action? OnRevokeHostCmd{get;set;}
    internal Action? OnRevokeShm{get;set;}
    internal void Revoke(string kind){if(kind=="network"){network?.Dispose();return;}lock(grants){if(kind=="share"){shareRevoked=true;share?.Dispose();}else if(kind=="observe")Observe=null;else if(kind=="hostcmd"){hostCmdRevoked=true;OnRevokeHostCmd?.Invoke();}else if(kind=="shm"){shmRevoked=true;OnRevokeShm?.Invoke();}else throw new ArgumentException("unknown revocation");}}
    internal void Serve(Stream input,Stream output){byte[] h=new byte[48];while(true){int first=input.ReadByte();if(first<0)return;h[0]=(byte)first;input.ReadExactly(h.AsSpan(1));uint id=BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(24)),len=BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(28)),size=BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(40));ulong off=BinaryPrimitives.ReadUInt64LittleEndian(h.AsSpan(32));ushort op=BinaryPrimitives.ReadUInt16LittleEndian(h.AsSpan(6));
        if(BinaryPrimitives.ReadUInt32LittleEndian(h)!=0x58524843||BinaryPrimitives.ReadUInt16LittleEndian(h.AsSpan(4))!=1||new Guid(h.AsSpan(8,16))!=session||id!=checked(++seq)||len>Max||size>Max||BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(44))!=0)throw new InvalidDataException("RPC header rejected");
        byte[] data=new byte[len];input.ReadExactly(data);uint status=0;byte[] response=[];
        try{response=Dispatch(op,off,size,data);Calls++;}catch(Exception ex)when(ex is IOException or UnauthorizedAccessException or ArgumentException){Interlocked.Increment(ref Denied);status=13;}
        if(response.Length>Max)throw new IOException("RPC response overflow");BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(28),(uint)response.Length);BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(44),status);output.Write(h);output.Write(response);output.Flush();}}
    internal byte[] Dispatch(ushort op,ulong off,uint size,byte[] bytes){
        if(op is 8 or 9 or 14){if(network==null||off!=0||size!=0)throw new UnauthorizedAccessException();
            if(op==8){switch(network.Offer(bytes)){case NetworkBackend.Admission.Accepted:return [];case NetworkBackend.Admission.Busy:return [NetworkBackend.Retry];}}
            else if(op==9){if(bytes.Length!=0)throw new UnauthorizedAccessException();if(network.Poll(out var frame))return frame;}
            else{if(bytes.Length!=0)throw new UnauthorizedAccessException();if(network.PollBatch(out var batch))return batch;}
            // Running guest still has an adapter: link-down is a consumed TX/empty RX, not a fatal RPC error.
            Interlocked.Increment(ref Denied);return [];
        }
        lock(grants)return DispatchLocked(op,off,size,bytes);
    }
    byte[] DispatchLocked(ushort op,ulong off,uint size,byte[] bytes){
        if(op==10&&off==0&&size==0&&bytes.Length==0){var r=new byte[4];BinaryPrimitives.WriteInt32LittleEndian(r,Volatile.Read(ref geometry));return r;}
        if(op==11&&off==0&&size==0&&bytes.Length==24){var sink=Observe;if(sink==null)return [0];sink(bytes);return [1];}
        if(op==1&&bytes.Length==0&&off==0&&size==0){var r=new byte[24];BinaryPrimitives.WriteInt64LittleEndian(r,ro?.Length??0);BinaryPrimitives.WriteInt64LittleEndian(r.AsSpan(8),rw?.Length??0);r[16]=(byte)(share==null||shareRevoked?0:1);r[17]=(byte)(network?.Enabled==true?1:0);r[18]=(byte)(Observe==null?0:1);r[19]=(byte)(hostCmd==null||hostCmdRevoked?0:1);r[20]=(byte)(shm==null||shmRevoked?0:1);r[21]=(byte)Math.Clamp(cpus,1U,8U);return r;}
        if(op is 2 or 3 or 4){IBlock d=(op==2?ro:rw)??throw new UnauthorizedAccessException();if(off>(ulong)d.Length||size>(ulong)d.Length-off||off%512!=0||size%512!=0||size>Max||bytes.Length!=(op==4?size:0))throw new UnauthorizedAccessException();if(op==4){d.Write((long)off,bytes);return [];}var r=new byte[size];d.Read((long)off,r);return r;}
        if(op==5&&rw!=null&&bytes.Length==0&&off==0&&size==0){rw.Flush();return [];}
        if(op==6&&share!=null&&off==0&&size==0&&bytes.Length<=65536){if(shareRevoked){if(bytes.Length<7)throw new UnauthorizedAccessException();byte[] err=[11,0,0,0,7,bytes[5],bytes[6],13,0,0,0];Interlocked.Increment(ref Denied);return err;}return share.Serve(bytes);}
        if(op==7&&off==0&&size==0&&bytes.Length<=256*1024)return control(bytes);
        if(op==12&&off==0&&size==0&&bytes.Length<=256*1024){if(hostCmd==null||hostCmdRevoked){Interlocked.Increment(ref Denied);throw new UnauthorizedAccessException();}return hostCmd(bytes);}
        if(op==13&&off==0&&size==0&&bytes.Length<=256*1024){if(shm==null||shmRevoked){Interlocked.Increment(ref Denied);throw new UnauthorizedAccessException();}return shm(bytes);}
        throw new UnauthorizedAccessException();
    }
}
