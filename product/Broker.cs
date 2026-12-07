// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using Chrix.Devices;
namespace Chrix.Product;
internal sealed record BootPlan(string Runtime,string Initrd,string Digest,string Cmdline,uint Ram,string Mode,string? Lower,string? LowerHash,string? Upper,string? Share,bool ShareWrite,bool Network,string[] Forwards,int Timeout,string Arch="arm64",bool Observe=false,string? InstanceId=null);
internal static class Broker
{
    [DllImport("chrix-job",CharSet=CharSet.Unicode,ExactSpelling=true)]static extern nint chrix_launch_owned(in Guid session,SafeProcessHandle guardian,nuint ownerJob,string arguments,uint ram,uint machine,nint input,nint output,nint requests,nint responses);
    [DllImport("chrix-job",ExactSpelling=true)]static extern uint chrix_wait(nint session,uint milliseconds,out uint code);
    [DllImport("chrix-job",ExactSpelling=true)]static extern void chrix_close(nint session);
    internal static int Run(BootPlan p,Stream input,Stream output,Control? control=null,CancellationToken cancel=default){
        if(p.Mode is not ("interp" or "jit")||p.Ram is <128 or >1536||p.Timeout is <1 or >86400||p.Cmdline.Length>450||p.Cmdline.Any(c=>c<' '||c>'~'||c=='"'||c=='\\')||p.Digest.Length!=64)throw new ArgumentException("invalid launch parameters");
        if(!OperatingSystem.IsWindows()||RuntimeInformation.ProcessArchitecture!=Architecture.X64)throw new PlatformNotSupportedException("requires Windows x64");
        using var admission=Admission.Take(p.Ram);
        using var init=File.OpenRead(p.Initrd);if(!Convert.ToHexString(SHA256.HashData(init)).Equals(p.Digest,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("initramfs digest mismatch");
        using var ro=p.Lower==null?null:new FileStream(p.Lower,FileMode.Open,FileAccess.Read,FileShare.Read);if(ro!=null&&!Convert.ToHexString(SHA256.HashData(ro)).Equals(p.LowerHash,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("root image digest mismatch");
        if(p.Upper!=null&&(Path.GetFileName(p.Upper)!="overlay.ext4"||File.GetAttributes(p.Upper).HasFlag(FileAttributes.ReparsePoint)))throw new InvalidDataException("not an owned upper disk");
        using var rw=p.Upper==null?null:new FileStream(p.Upper,FileMode.Open,FileAccess.ReadWrite,FileShare.None);if(rw!=null){Span<byte> sb=stackalloc byte[136];rw.Position=1024;rw.ReadExactly(sb);if(rw.Length%512!=0||sb[56]!=0x53||sb[57]!=0xef||!sb.Slice(120,12).SequenceEqual("chrix-g1-rw\0"u8))throw new InvalidDataException("not a Chrix ext4 upper");}
        uint machine=p.Arch switch{"arm64"=>183u,"amd64" when p.Mode=="interp"=>62u,_=>throw new ArgumentException("unsupported guest ISA / CPU mode")};
        using var owner=RuntimeOwner.Start(p.Runtime,p.Initrd,machine,p.InstanceId);
        using var share=p.Share==null?null:new NinePShare(p.Share,p.ShareWrite);using var net=p.Network?new NetworkBackend(Path.Combine(p.Runtime,"chrix-net.exe"),p.Forwards):null;
        using var cin=new AnonymousPipeServerStream(PipeDirection.Out,HandleInheritability.Inheritable);using var cout=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable);using var req=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable);using var rsp=new AnonymousPipeServerStream(PipeDirection.Out,HandleInheritability.Inheritable);
        Guid epoch=Guid.NewGuid();var session=new ResourceSession(ro==null?null:new FileBlock(ro,true),rw==null?null:new FileBlock(rw,false),share,epoch,control!=null?control.Service:b=>b.AsSpan().SequenceEqual("G3-CONTROL-PING"u8)?b:"DENY"u8.ToArray(),net);if(control!=null){control.Revoke=session.Revoke;control.Resize=session.Resize;}
        if(control!=null&&p.Observe){string kernel=Program.Hash(Path.Combine(p.Runtime,"chrix-kernel.dll"));byte[]? sample=null;session.Observe=z=>Volatile.Write(ref sample,z);control.Observation=()=>{var z=Volatile.Read(ref sample);return session.Observe==null||z==null?null:System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new{kernelSha256=kernel,executionExits=BinaryPrimitives.ReadUInt64LittleEndian(z),syscalls=BinaryPrimitives.ReadUInt64LittleEndian(z.AsSpan(8)),pageFaults=BinaryPrimitives.ReadUInt64LittleEndian(z.AsSpan(16))});};}
        string args=$"{p.Digest} \"{p.Cmdline}\" {p.Ram} {p.Mode} {epoch:N} {machine}";nint job=chrix_launch_owned(owner.Id,owner.Guardian,owner.RemoteJob,args,p.Ram,machine,cin.ClientSafePipeHandle.DangerousGetHandle(),cout.ClientSafePipeHandle.DangerousGetHandle(),req.ClientSafePipeHandle.DangerousGetHandle(),rsp.ClientSafePipeHandle.DangerousGetHandle());if(job==0)throw new IOException("isolated worker launch refused");
        Task? rpc=null,reader=null;uint exit=255;try{
            cin.DisposeLocalCopyOfClientHandle();cout.DisposeLocalCopyOfClientHandle();req.DisposeLocalCopyOfClientHandle();rsp.DisposeLocalCopyOfClientHandle();
            rpc=Task.Run(()=>session.Serve(req,rsp));reader=Task.Run(()=>cout.CopyTo(output));bool keys=!Console.IsInputRedirected;bool old=false;if(keys){old=Console.TreatControlCAsInput;Console.TreatControlCAsInput=true;}try{
            if(!keys)_=Task.Run(async()=>{try{await input.CopyToAsync(cin);cin.Close();}catch(Exception ex)when(ex is IOException or ObjectDisposedException){}});
            long deadline=Environment.TickCount64+p.Timeout*1000L;for(;;){cancel.ThrowIfCancellationRequested();if(rpc.IsFaulted)rpc.GetAwaiter().GetResult();if(reader.IsFaulted)reader.GetAwaiter().GetResult();if(keys){if(!Console.IsOutputRedirected)session.Resize(Math.Clamp(Console.WindowWidth,1,1024),Math.Clamp(Console.WindowHeight,1,1024));while(Console.KeyAvailable){var k=Console.ReadKey(true);string text=k.Key switch{ConsoleKey.Enter=>"\r",ConsoleKey.Backspace=>"\x7f",ConsoleKey.UpArrow=>"\x1b[A",ConsoleKey.DownArrow=>"\x1b[B",ConsoleKey.RightArrow=>"\x1b[C",ConsoleKey.LeftArrow=>"\x1b[D",_=>k.KeyChar.ToString()};cin.Write(System.Text.Encoding.UTF8.GetBytes(text));cin.Flush();}}uint result=chrix_wait(job,keys?15u:100u,out exit);if(result==0)break;if(result!=258)throw new IOException("wait failed");if(Environment.TickCount64>=deadline)throw new TimeoutException("guest deadline");}
            }finally{if(keys)Console.TreatControlCAsInput=old;}
        }finally{chrix_close(job); // Closing the job wakes the pipe services and cannot leave a detached worker.
            if(reader!=null&&!reader.Wait(10000))throw new IOException("output drain timed out");if(rpc!=null&&!rpc.Wait(10000))throw new IOException("resource drain timed out");}
        Console.Error.WriteLine($"[broker] appContainer=true capabilities=0 jobLimit=1 calls={session.Calls} denied={session.Denied} exit={exit}");return unchecked((int)exit);
    }
}
