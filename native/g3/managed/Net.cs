// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.Threading.Channels;
namespace Chrix.Devices;

internal sealed class EthernetDevice(Func<byte[],byte[]> submit,Func<byte[]> receive):Virtio(1,2,1u<<5)
{
    static readonly byte[] Mac=[2,0,0,0,3,1];byte[]? frame;long nextCheck;internal long Sent,Received;
    protected override uint Config(uint off,int width){uint n=0;for(int i=0;i<width&&off+i<Mac.Length;i++)n|=(uint)Mac[off+i]<<(8*i);return n;}
    internal override void ResetDevice(){frame=null;nextCheck=0;}
    protected override int? Handle(int index,Chain c){
        if(index==1){if(c.Count(true)!=0)throw new InvalidDataException("network TX direction");var b=c.Read();if(b.Length<26||b.Length>1530||b[0]!=0||b[1]!=0||!b.AsSpan(18,6).SequenceEqual(Mac))throw new InvalidDataException("network TX envelope");submit(b[12..]);Sent++;return 0;}
        if(c.Count(false)!=0||c.Count(true)<26)throw new InvalidDataException("network RX direction");if(frame==null){long now=Environment.TickCount64;if(now<nextCheck)return null;nextCheck=now+1;var b=receive();if(b.Length==0)return null;if(b.Length is <14 or >1518)throw new InvalidDataException("network RX length");frame=b;}
        byte[] ret=new byte[12+frame.Length];frame.CopyTo(ret,12);if(c.Count(true)<ret.Length)throw new InvalidDataException("network RX short buffer");c.Write(ret);frame=null;Received++;return ret.Length;
    }
}
internal sealed class NetworkBackend:IDisposable
{
    readonly Process proc;readonly Channel<byte[]> inbound=Channel.CreateBounded<byte[]>(128);readonly CancellationTokenSource stop=new();readonly object gate=new();int disposed;
    internal NetworkBackend(string exe,IEnumerable<string> forwards){var start=new ProcessStartInfo(Path.GetFullPath(exe)){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true};foreach(string f in forwards)start.ArgumentList.Add(f);proc=Process.Start(start)??throw new IOException("network helper did not start");_=Receive();}
    async Task Receive(){try{var h=new byte[4];var s=proc.StandardOutput.BaseStream;while(!stop.IsCancellationRequested){await s.ReadExactlyAsync(h,stop.Token);uint n=BinaryPrimitives.ReadUInt32BigEndian(h);if(n is <14 or >1518)throw new IOException("helper frame too large");var b=new byte[n];await s.ReadExactlyAsync(b,stop.Token);await inbound.Writer.WriteAsync(b,stop.Token);}}catch(Exception e)when(e is IOException or OperationCanceledException or ObjectDisposedException){}finally{inbound.Writer.TryComplete();}}
    internal byte[] Send(byte[] b){if(b.Length is <14 or >1518||!b.AsSpan(6,6).SequenceEqual(new byte[]{2,0,0,0,3,1}))throw new UnauthorizedAccessException("invalid ethernet source/frame");lock(gate){if(proc.HasExited)throw new IOException("network helper unavailable");var h=new byte[4];BinaryPrimitives.WriteUInt32BigEndian(h,(uint)b.Length);var s=proc.StandardInput.BaseStream;s.Write(h);s.Write(b);s.Flush();}return [];}
    internal byte[] Poll(){if(proc.HasExited)throw new IOException("network helper stopped");return inbound.Reader.TryRead(out var frame)?frame:[];}
    public void Dispose(){if(Interlocked.Exchange(ref disposed,1)!=0)return;stop.Cancel();try{proc.StandardInput.Close();if(!proc.WaitForExit(2000)){proc.Kill();proc.WaitForExit();}}finally{proc.Dispose();stop.Dispose();}}
}
