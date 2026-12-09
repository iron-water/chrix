// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.CompilerServices;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Chrix.G2;

namespace Chrix.Devices;
internal static class Program
{
    const string Shim="chrix-device-shim";
    [DllImport(Shim,ExactSpelling=true)]static extern int g2_boot(IntPtr initrd,uint size,string cmdline,uint memoryMiB,nint noDisk0,nint noDisk1);
    [DllImport(Shim,ExactSpelling=true)]static extern uint g2_version();
    [DllImport(Shim,ExactSpelling=true)]static extern nint g2_packet();
    [DllImport(Shim,ExactSpelling=true)]static extern int g2_resume(Kind ev,uint access,ulong addr,ulong insn,ulong budget,ulong count);
    [DllImport(Shim,ExactSpelling=true)]static extern nint g3_io_packet();
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_io_resume(uint tag,uint result,uint irq);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_select_machine(uint machine);
    [DllImport("kernel32",ExactSpelling=true)]static extern uint GetCurrentThreadId();
    internal static int Main(string[] a){try{return Run(a);}catch(Exception ex){Console.Error.WriteLine("[chrix] "+ex.Message);return 1;}}
    static int Run(string[] a){
        if(a is ["--selftest"])return DeviceChecks.Run();
        if(a.Length==9&&a[0]=="--broker")return FromBroker(a);
        Console.Error.WriteLine("Start this worker through chrix; no direct disk, share or network mode.");return 2;
    }
    static int FromBroker(string[] a){if(!Guid.TryParseExact(a[5],"N",out var session)||a[4] is not ("interp" or "jit")||!uint.TryParse(a[3],out uint mib)||mib<48||mib>1536||a[2].Length>450||a[2].Any(c=>c<' '||c>'~'))return 2;
        string path=Path.Combine(AppContext.BaseDirectory,"boot.cpio");if(new FileInfo(path).Length>(long)mib<<19)return 2;byte[] b=File.ReadAllBytes(path);if(!Convert.ToHexString(SHA256.HashData(b)).Equals(a[1],StringComparison.OrdinalIgnoreCase))return 3;
        if(!uint.TryParse(a[6],out uint machine)||g3_select_machine(machine)!=1)return 252;using var client=new ResourceClient(a[7],a[8],session);var limits=client.Call(1);if(limits.Length!=24)return 252;long lo=BinaryPrimitives.ReadInt64LittleEndian(limits),hi=BinaryPrimitives.ReadInt64LittleEndian(limits.AsSpan(8));
        if(lo<0||hi<0||lo%512!=0||hi%512!=0)return 252;
        // Test one capability that is absent even in a trusted profile; the worker cannot supply a path or an arbitrary capability ID.
        bool denied=false;try{client.Call(0xfffe);}catch(IOException){denied=true;}if(!denied)return 252;
        var devs=new Virtio?[]{new ConsoleDevice(Console.OpenStandardInput(),Console.OpenStandardOutput()),lo==0?null:new BlockDevice(new RemoteBlock(client,0,lo)),hi==0?null:new BlockDevice(new RemoteBlock(client,1,hi)),new VsockDevice(bytes=>client.Call(7,payload:bytes),limits[19]==0?null:bytes=>client.Call(12,payload:bytes),limits[20]==0?null:bytes=>client.Call(13,payload:bytes)),limits[16]==0?null:new NinePDevice(bytes=>client.Call(6,payload:bytes)),limits[17]==0?null:new EthernetDevice(x=>client.Call(8,payload:x),()=>client.Call(9))};
        ((ConsoleDevice)devs[0]!).GetSize=()=>BinaryPrimitives.ReadUInt32LittleEndian(client.Call(10));return Boot(b,a[2],mib,a[4],new DeviceBus(devs),devs,machine,limits[18]!=0?z=>client.Call(11,payload:z).AsSpan().SequenceEqual(new byte[]{1}):null);
    }
    internal static int Boot(byte[] bytes,string cmd,uint mib,string mode,DeviceBus bus,Virtio?[] ds,uint machine,Func<byte[],bool>? observe){
        if(g2_version()!=1)return 252;bool jit=mode=="jit"&&RuntimeFeature.IsDynamicCodeSupported;Engine? cpu=null;Chrix.X64.Cpu? x64=null;Dma? dma=null;
        nint box=g2_packet(),io=g3_io_packet();uint tid=GetCurrentThreadId();ulong epoch=0,handoffs=0;var pin=GCHandle.Alloc(bytes,GCHandleType.Pinned);
        ulong Field(int off)=>(ulong)Marshal.ReadInt64(box,off); uint IO(int off)=>(uint)Marshal.ReadInt32(io,off);
        ulong syscalls=0,faults=0;long nextSample=0;void Sample(Kind ev){if(observe==null)return;if(ev==Kind.Syscall)syscalls++;if(ev==Kind.Fault)faults++;if(Environment.TickCount64<nextSample)return;nextSample=Environment.TickCount64+1000;byte[] z=new byte[24];BinaryPrimitives.WriteUInt64LittleEndian(z,handoffs);BinaryPrimitives.WriteUInt64LittleEndian(z.AsSpan(8),syscalls);BinaryPrimitives.WriteUInt64LittleEndian(z.AsSpan(16),faults);if(!observe(z))observe=null;}
        bool stats=cmd.Split(' ').Contains("chrix.x64-stats=1");
        long tBoot=stats?System.Diagnostics.Stopwatch.GetTimestamp():0;
        long kernelTicks=0,ioTicks=0,copyTicks=0,runTicks=0;
        try{long tk=stats?System.Diagnostics.Stopwatch.GetTimestamp():0;int rc=g2_boot(pin.AddrOfPinnedObject(),(uint)bytes.Length,cmd,mib,0,0);if(stats)kernelTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tk;
            while(rc is 256 or 257){if(tid!=GetCurrentThreadId())throw new InvalidDataException("rendezvous thread");
                if(rc==257){if(IO(0)!=1||IO(4)!=56||(ulong)Marshal.ReadInt64(io,48)!=(mib<<20))throw new InvalidDataException("device packet");
                    long ti=stats?System.Diagnostics.Stopwatch.GetTimestamp():0;
                    dma??=new Dma(Marshal.ReadIntPtr(io,32),(ulong)Marshal.ReadInt64(io,40),(ulong)Marshal.ReadInt64(io,48));var (v,irq)=bus.Access(dma,IO(8),IO(12),(int)IO(16),IO(20)!=0,IO(24));
                    long tr=stats?System.Diagnostics.Stopwatch.GetTimestamp():0;if(stats)ioTicks+=tr-ti;
                    rc=g3_io_resume(IO(28),v,irq);if(stats)kernelTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tr;continue;}
                if(Marshal.ReadInt32(box)!=1||Marshal.ReadInt32(box,4)!=920||Field(48)>uint.MaxValue||Field(56)==0||Field(72)!=(mib<<20))throw new InvalidDataException("CPU packet");
                if(machine==62){if(x64==null){x64=new(new Physical((nint)Field(56),checked((uint)Field(64)),mib<<20,checked((uint)Field(80)))){EnableIl=jit,ReportFirstUnknown=cmd.Split(' ').Contains("chrix.x64-decode=1"),DiagnoseSyscalls=cmd.Split(' ').Contains("chrix.x64-syscalls=1"),DiagnoseStats=stats};if(!cmd.Split(' ').Contains("chrix.x64-reference=1"))x64.EnableHostMath();}x64.M.Context(Field(8),Field(16));
                    long tr0=stats?System.Diagnostics.Stopwatch.GetTimestamp():0;var trap=x64.RunNative(box+120,Field(24),Field(32),Field(48)!=0,Field(88));
                    long tk0=stats?System.Diagnostics.Stopwatch.GetTimestamp():0;if(stats)runTicks+=tk0-tr0;
                    handoffs++;Sample(trap);rc=g2_resume(trap,x64.Direction,x64.Address,x64.Instruction,x64.Left,x64.Count);if(stats)kernelTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tk0;continue;}
                cpu??=new Engine(new Physical((nint)Field(56),checked((uint)Field(64)),mib<<20,checked((uint)Field(80))),jit);
                var s=cpu.S;ulong serial=Field(16);cpu.M.Context(Field(8),(uint)serial);if((serial>>32)!=(epoch>>32))s.ClearReservation();epoch=serial;s.Put8(Semantics.Cpu,Field(40));
                Marshal.Copy(box+120,s.Buf,Semantics.Regs,800);s.LoadPc();var ev=cpu.Run(Field(24),Field(32),Field(48)!=0,Field(88));s.SavePc();Marshal.Copy(s.Buf,Semantics.Regs,box+120,800);handoffs++;
                Sample(ev);rc=g2_resume(ev,cpu.Direction,cpu.Address,cpu.Instruction,cpu.Left,cpu.Count);
            }
            Console.Error.WriteLine("[devices] "+JsonSerializer.Serialize(new{rc,machine,mode=jit?"jit":"interp",retired=cpu?.Steps??x64?.Steps,compiled=cpu?.CompiledSteps??x64?.IlSteps??0,hostMath=x64?.UsingHostMath??false,mathSteps=x64?.HostMathSteps??0,handoffs,mmio=bus.Accesses,devices=ds.OfType<Virtio>().Select(v=>new{v.Id,v.Status,v.Completions,v.Rejects,v.Resets,tx=(v as ConsoleDevice)?.Tx,rx=(v as ConsoleDevice)?.Rx,reads=(v as BlockDevice)?.Reads,writes=(v as BlockDevice)?.Writes,flush=(v as BlockDevice)?.Flushes})},new JsonSerializerOptions{IncludeFields=true}));
            if(stats){double ms(long t)=>Math.Round(t*1000.0/System.Diagnostics.Stopwatch.Frequency,1);Console.Error.WriteLine($"[worker-stats] totalMs={ms(System.Diagnostics.Stopwatch.GetTimestamp()-tBoot)} runMs={ms(runTicks)} kernelMs={ms(kernelTicks)} ioMs={ms(ioTicks)} copyMs={ms(copyTicks)} handoffs={handoffs}");}
            if(x64!=null&&stats)Console.Error.WriteLine("[x64-stats] "+x64.StatsLine());
            return rc;
        }finally{pin.Free();}
    }
}
