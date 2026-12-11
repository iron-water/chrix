// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.Threading.Channels;
namespace Chrix.Devices;

internal sealed class EthernetDevice(Func<byte[],byte[]> submit,Func<byte[]> receive):Virtio(1,2,1u<<5)
{
    static readonly byte[] Mac=[2,0,0,0,3,1];byte[]? frame;long nextCheck,nextTx;internal long Sent,Received;
    protected override uint Config(uint off,int width){uint n=0;for(int i=0;i<width&&off+i<Mac.Length;i++)n|=(uint)Mac[off+i]<<(8*i);return n;}
    internal override void ResetDevice(){frame=null;nextCheck=nextTx=0;}
    protected override int? Handle(int index,Chain c){
        if(index==1){long now=Environment.TickCount64;if(now<nextTx)return null;
            if(c.Count(true)!=0)throw new InvalidDataException("network TX direction");var b=c.Read();if(b.Length<26||b.Length>1530||b[0]!=0||b[1]!=0||!b.AsSpan(18,6).SequenceEqual(Mac))throw new InvalidDataException("network TX envelope");
            var result=submit(b[12..]);if(result is [NetworkBackend.Retry]){nextTx=now+1;return null;} // keep this descriptor; no duplicate admission
            if(result.Length!=0)throw new InvalidDataException("network TX reply");Sent++;return 0;}
        if(c.Count(false)!=0||c.Count(true)<26)throw new InvalidDataException("network RX direction");if(frame==null){long now=Environment.TickCount64;if(now<nextCheck)return null;var b=receive();if(b.Length==0){nextCheck=now+1;return null;}if(b.Length is <14 or >1518)throw new InvalidDataException("network RX length");frame=b;}
        byte[] ret=new byte[12+frame.Length];frame.CopyTo(ret,12);if(c.Count(true)<ret.Length)throw new InvalidDataException("network RX short buffer");c.Write(ret);frame=null;Received++;return ret.Length;
    }
}
internal sealed class NetworkBackend:IDisposable
{
    // One backend object = one non-renewable grant generation in one ResourceSession.
    // Both mailboxes, the child and the cancellation token belong exclusively to it.
    internal const byte Retry=1;
    internal enum Admission { Accepted, Busy, Retired }
    const int GraceMs=2000, CloseMs=3500;
    static readonly byte[] SourceMac=[2,0,0,0,3,1];
    readonly Process proc;
    readonly Channel<byte[]> inbound,outbound;
    readonly CancellationTokenSource stop=new();readonly object gate=new();
    readonly Task tx,rx;Task? closing;readonly int maxInFlight;int inFlight; // includes frames currently in the pipe write
    internal bool FastMode{get;}
    internal NetworkBackend(string exe,IEnumerable<string> forwards,bool fastMode=false){
        FastMode=fastMode;
        maxInFlight=fastMode?64:1;
        inbound=Channel.CreateBounded<byte[]>(fastMode?512:128);
        outbound=Channel.CreateBounded<byte[]>(maxInFlight);
        var start=new ProcessStartInfo(Path.GetFullPath(exe)){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true};
        if(fastMode)start.ArgumentList.Add("--fast");
        foreach(string f in forwards)start.ArgumentList.Add(f);proc=Process.Start(start)??throw new IOException("network helper did not start");
        tx=Task.Run(Transmit);rx=Task.Run(Receive);
        _=Task.WhenAny(tx,rx).ContinueWith(_=>{BeginClose();},TaskScheduler.Default); // either pipe ending retires this generation
    }
    bool Live=>closing==null&&!tx.IsCompleted&&!rx.IsCompleted; // checked under gate, including before the exit watcher runs
    internal bool Enabled {get{lock(gate)return Live;}}
    internal Admission Offer(byte[] b){
        if(b.Length is <14 or >1518||!b.AsSpan(6,6).SequenceEqual(SourceMac))throw new UnauthorizedAccessException("invalid ethernet source/frame");
        lock(gate){if(!Live)return Admission.Retired;if(inFlight>=maxInFlight)return Admission.Busy;
            var packet=new byte[4+b.Length];BinaryPrimitives.WriteUInt32BigEndian(packet,(uint)b.Length);b.CopyTo(packet,4);
            if(!outbound.Writer.TryWrite(packet))throw new IOException("network TX mailbox closed");inFlight++;return Admission.Accepted;}
    }
    internal bool Poll(out byte[] bytes){lock(gate){bytes=[];if(!Live)return false;
        if(inbound.Reader.TryRead(out var frame))bytes=frame;return true;}}
    async Task Transmit(){
        try{using var stream=proc.StandardInput.BaseStream;await foreach(var packet in outbound.Reader.ReadAllAsync(stop.Token)){
            lock(gate){if(closing!=null)break;} // claimed before cutoff: at most this one write may be in flight
            await stream.WriteAsync(packet,stop.Token);
            if(!FastMode||!outbound.Reader.TryPeek(out _))await stream.FlushAsync(stop.Token);
            lock(gate){inFlight--;}
        }}catch(Exception e)when(e is IOException or OperationCanceledException or ObjectDisposedException){}
    }
    async Task Receive(){
        try{using var stream=proc.StandardOutput.BaseStream;var h=new byte[4];while(!stop.IsCancellationRequested){await stream.ReadExactlyAsync(h,stop.Token);uint n=BinaryPrimitives.ReadUInt32BigEndian(h);
            if(n is <14 or >1518)throw new IOException("helper frame length");var b=new byte[n];await stream.ReadExactlyAsync(b,stop.Token);
            await inbound.Writer.WriteAsync(b,stop.Token);}}
        catch(Exception e)when(e is IOException or OperationCanceledException or ObjectDisposedException){}finally{inbound.Writer.TryComplete();}
    }
    Task BeginClose(){lock(gate)return closing??=Task.Run(Drain).WaitAsync(TimeSpan.FromMilliseconds(CloseMs));}
    async Task Drain(){
        // The pump owns stdin/EOF. Closing its StreamWriter from the control thread could
        // flush behind a blocked Write. Exiting the child also wakes non-cancellable OS pipe I/O.
        var cancel=stop.CancelAsync();outbound.Writer.TryComplete();var exited=proc.WaitForExitAsync();
        try{if(await Task.WhenAny(exited,Task.Delay(GraceMs))!=exited){try{proc.Kill();}catch(InvalidOperationException)when(proc.HasExited){}}}
        finally{try{await Task.WhenAll(tx,rx,cancel,exited);}
            finally{while(inbound.Reader.TryRead(out _)){}while(outbound.Reader.TryRead(out _)){}proc.Dispose();stop.Dispose();}}
    }
    public void Dispose(){
        // Publish the cutoff first; simultaneous revoke/normal dispose join the SAME reaper.
        // Never acknowledge success on timeout. The retired grant stays closed even if OS cleanup is late.
        try{BeginClose().GetAwaiter().GetResult();}
        catch(TimeoutException e){throw new IOException("network helper exit/drain deadline",e);}
        catch(System.ComponentModel.Win32Exception e){throw new IOException("network helper could not be reaped",e);}
    }
}
