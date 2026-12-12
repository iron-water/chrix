// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.CompilerServices;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Chrix.G2;

namespace Chrix.Devices;
internal static class Program
{
    const string Shim="chrix-device-shim";
    [DllImport(Shim,ExactSpelling=true)]static extern int g2_boot(IntPtr initrd,uint size,string cmdline,uint memoryMiB,nint noDisk0,nint noDisk1);
    [DllImport(Shim,ExactSpelling=true)]static extern uint g2_version();
    [DllImport(Shim,ExactSpelling=true)]static extern nint g2_packet();
    [DllImport(Shim,ExactSpelling=true)]static extern nint g2_irq_ptr();
    [DllImport(Shim,ExactSpelling=true)]static extern int g2_resume(Kind ev,uint access,ulong addr,ulong insn,ulong budget,ulong count);
    [DllImport(Shim,ExactSpelling=true)]static extern nint g3_io_packet();
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_io_resume(uint tag,uint result,uint irq);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_select_machine(uint machine);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_set_cpus(uint cpus);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_secondary_boot(uint cpuId);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_set_ram_section(nint sectionHandle);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_large_pages_active();
    [DllImport("kernel32",ExactSpelling=true)]static extern uint GetCurrentThreadId();
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true)]static extern bool SetStdHandle(int nStdHandle,nint hHandle);
    internal static int Main(string[] a){try{return Run(a);}catch(Exception ex){Console.Error.WriteLine("[chrix] "+ex.Message);return 1;}}
    static int Run(string[] a){
        if(a is ["--selftest"])return DeviceChecks.Run();
        if((a.Length is 9 or 10)&&a[0]=="--broker")return FromBroker(a);
        if(a.Length==2&&a[0]=="--standby")return FromStandby(a[1]);
        Console.Error.WriteLine("Start this worker through chrix; no direct disk, share or network mode.");return 2;
    }
    static string ResolveInitrdPath(string? overridePath=null){
        if(!string.IsNullOrWhiteSpace(overridePath)&&Path.IsPathFullyQualified(overridePath)&&File.Exists(overridePath))return overridePath;
        string local=Path.Combine(AppContext.BaseDirectory,"boot.cpio");
        if(File.Exists(local))return local;
        string refFile=Path.Combine(AppContext.BaseDirectory,"initrd.path");
        if(File.Exists(refFile)){
            string candidate=File.ReadAllText(refFile).Trim();
            if(!string.IsNullOrEmpty(candidate)&&Path.IsPathFullyQualified(candidate)&&File.Exists(candidate))return candidate;
        }
        return local;
    }
    static int RunActivated(string digest,string cmdline,uint mib,string mode,Guid session,uint machine,bool machineSelected,string rspHandle,string reqHandle,nint ramSec,Stream cinStream,Stream coutStream,nint initrdHandle){
        if(ramSec!=0)g3_set_ram_section(ramSec);
        Task<int>? preloadTask=!machineSelected?Task.Run(()=>{int ok=g3_select_machine(machine);if(ok==1&&machine==62)_=Chrix.X64.Cpu.PreloadAot();return ok;}):null;
        byte[] b;
        if(initrdHandle!=0){
            using var ifs=new FileStream(new SafeFileHandle(initrdHandle,ownsHandle:true),FileAccess.Read);
            if(ifs.Length>(long)mib<<19)return 2;
            ifs.Position=0;
            b=new byte[ifs.Length];
            ifs.ReadExactly(b);
        }else{
            string path=ResolveInitrdPath();
            if(!File.Exists(path)||new FileInfo(path).Length>(long)mib<<19)return 2;
            b=File.ReadAllBytes(path);
        }
        if(!Convert.ToHexString(SHA256.HashData(b)).Equals(digest,StringComparison.OrdinalIgnoreCase))return 3;
        if(preloadTask!=null&&preloadTask.GetAwaiter().GetResult()!=1)return 252;
        using var client=new ResourceClient(rspHandle,reqHandle,session);var limits=client.Call(1);if(limits.Length!=24)return 252;long lo=BinaryPrimitives.ReadInt64LittleEndian(limits),hi=BinaryPrimitives.ReadInt64LittleEndian(limits.AsSpan(8));
        if(lo<0||hi<0||lo%512!=0||hi%512!=0)return 252;
        uint cpus=limits[21] is >=1 and <=8?limits[21]:1U;
        // Test one capability that is absent even in a trusted profile; the worker cannot supply a path or an arbitrary capability ID.
        bool denied=false;try{client.Call(0xfffe);}catch(IOException){denied=true;}if(!denied)return 252;
        var devs=new Virtio?[]{new ConsoleDevice(cinStream,coutStream),lo==0?null:new BlockDevice(new RemoteBlock(client,0,lo)),hi==0?null:new BlockDevice(new RemoteBlock(client,1,hi)),new VsockDevice(bytes=>client.Call(7,payload:bytes),limits[19]==0?null:bytes=>client.Call(12,payload:bytes),limits[20]==0?null:bytes=>client.Call(13,payload:bytes)),limits[16]==0?null:new NinePDevice(bytes=>client.Call(6,payload:bytes)),limits[17]==0?null:new EthernetDevice(x=>client.Call(8,payload:x),()=>client.Call(9),()=>client.Call(14))};
        ((ConsoleDevice)devs[0]!).GetSize=()=>BinaryPrimitives.ReadUInt32LittleEndian(client.Call(10));return Boot(b,cmdline,mib,mode,new DeviceBus(devs),devs,machine,limits[18]!=0?z=>client.Call(11,payload:z).AsSpan().SequenceEqual(new byte[]{1}):null,cpus);
    }
    static int FromBroker(string[] a){if(!Guid.TryParseExact(a[5],"N",out var session)||a[4] is not ("interp" or "jit")||!uint.TryParse(a[3],out uint mib)||mib<48||mib>1536||a[2].Length>450||a[2].Any(c=>c<' '||c>'~'))return 2;
        if(!uint.TryParse(a[6],out uint machine))return 252;
        nint ramSec=(a.Length==10&&nuint.TryParse(a[9],out nuint sec)&&sec!=0)?(nint)sec:0;
        return RunActivated(a[1],a[2],mib,a[4],session,machine,false,a[7],a[8],ramSec,Console.OpenStandardInput(),Console.OpenStandardOutput(),0);
    }
    static int FromStandby(string machineArg){
        if(!uint.TryParse(machineArg,out uint machine)||g2_version()!=1||g3_select_machine(machine)!=1)return 252;
        // Pre-warm runtime primitives, JSON/device types & optional read-only AOT image while zero-capability sandbox is idle.
        _ = SHA256.HashData(ReadOnlySpan<byte>.Empty);
        using (JsonDocument.Parse("{\"digest\":\"\",\"cmdline\":\"\",\"ram\":64,\"mode\":\"jit\",\"epoch\":\"\",\"cin\":0,\"cout\":0,\"req\":0,\"rsp\":0,\"initrd\":0,\"ramSection\":0}")) { }
        _ = new DeviceBus(Array.Empty<Virtio?>());
        if (machine == 62)
        {
            _ = Chrix.X64.Cpu.PreloadAot();
            RuntimeHelpers.RunClassConstructor(typeof(Chrix.X64.Cpu).TypeHandle);
            foreach (var m in typeof(Chrix.X64.Cpu).GetMethods(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public))
                if (m.Name is "RunNative" or "EnableAot" or "EnableHostMath" && !m.IsGenericMethodDefinition) RuntimeHelpers.PrepareMethod(m.MethodHandle);
        }
        Console.WriteLine("WARM");
        Console.Out.Flush();
        string? line=Console.ReadLine();
        if(string.IsNullOrWhiteSpace(line))return 0;
        using var doc=JsonDocument.Parse(line);
        var root=doc.RootElement;
        string digest=root.GetProperty("digest").GetString()??"";
        string cmdline=root.GetProperty("cmdline").GetString()??"";
        uint mib=root.GetProperty("ram").GetUInt32();
        string mode=root.GetProperty("mode").GetString()??"";
        string epochStr=root.GetProperty("epoch").GetString()??"";
        nuint cinH=(nuint)root.GetProperty("cin").GetUInt64();
        nuint coutH=(nuint)root.GetProperty("cout").GetUInt64();
        nuint initrdH=(nuint)root.GetProperty("initrd").GetUInt64();
        string rspH=root.GetProperty("rsp").GetUInt64().ToString(System.Globalization.CultureInfo.InvariantCulture);
        string reqH=root.GetProperty("req").GetUInt64().ToString(System.Globalization.CultureInfo.InvariantCulture);
        nint ramSec=(nint)root.GetProperty("ramSection").GetUInt64();
        if(!Guid.TryParseExact(epochStr,"N",out var session)||mode is not ("interp" or "jit")||mib<48||mib>1536||cmdline.Length>450||cmdline.Any(c=>c<' '||c>'~')||cinH==0||coutH==0||initrdH==0)return 2;
        // Bind duplicated broker console pipes to both Win32 STD handles (for native kernel shim) and managed ConsoleDevice.
        SetStdHandle(-10,(nint)cinH);
        SetStdHandle(-11,(nint)coutH);
        SetStdHandle(-12,(nint)coutH);
        var cinFs=new FileStream(new SafeFileHandle((nint)cinH,ownsHandle:false),FileAccess.Read);
        var coutFs=new FileStream(new SafeFileHandle((nint)coutH,ownsHandle:false),FileAccess.Write);
        Console.SetError(new StreamWriter(coutFs,new System.Text.UTF8Encoding(false),4096,leaveOpen:true){AutoFlush=true});
        return RunActivated(digest,cmdline,mib,mode,session,machine,true,rspH,reqH,ramSec,cinFs,coutFs,(nint)initrdH);
    }
    internal static int Boot(byte[] bytes,string cmd,uint mib,string mode,DeviceBus bus,Virtio?[] ds,uint machine,Func<byte[],bool>? observe,uint cpus=1){
        if(g2_version()!=1)return 252;
        cpus=Math.Clamp(cpus,1U,8U);
        if(cpus>1U&&g3_set_cpus(cpus)!=1)return 252;
        bool jit=mode=="jit"&&RuntimeFeature.IsDynamicCodeSupported;
        string[] cmdParts=cmd.Split(' ');
        bool stats=cmdParts.Contains("chrix.x64-stats=1");
        bool hotPages=cmdParts.Contains("chrix.x64-hotpages=1");
        bool decodeDiag=cmdParts.Contains("chrix.x64-decode=1");
        bool syscallDiag=cmdParts.Contains("chrix.x64-syscalls=1");
        bool aotTrace=cmdParts.Contains("chrix.x64-aot-trace=1");
        bool refMode=cmdParts.Contains("chrix.x64-reference=1");
        bool noAot=cmdParts.Contains("chrix.x64-noaot=1");
        object busLock=new();object ramLock=new();Physical? sharedRam=null;Dma? sharedDma=null;
        Physical GetRam(nint origin,uint first,uint end,uint zero){
            var r=Volatile.Read(ref sharedRam);if(r!=null)return r;
            lock(ramLock){
                if(sharedRam==null){
                    sharedRam=new Physical(origin,first,end,zero){IsSmp=cpus>1U};
                    lock(busLock){sharedDma?.SetZeroPage(zero);}
                }
                return sharedRam;
            }
        }
        long totalRetired=0,totalCompiled=0,totalAotSteps=0,totalMathSteps=0,totalHandoffs=0;
        bool anyAot=false,anyHostMath=false;
        Chrix.X64.Cpu? cpu0X64=null;
        long syscalls=0,faults=0;long nextSample=0;
        void Sample(Kind ev){if(observe==null)return;if(ev==Kind.Syscall)Interlocked.Increment(ref syscalls);if(ev==Kind.Fault)Interlocked.Increment(ref faults);long now=Environment.TickCount64;if(now<Volatile.Read(ref nextSample))return;if(Interlocked.Exchange(ref nextSample,now+1000)>now)return;byte[] z=new byte[24];BinaryPrimitives.WriteUInt64LittleEndian(z,(ulong)Volatile.Read(ref totalHandoffs));BinaryPrimitives.WriteUInt64LittleEndian(z.AsSpan(8),(ulong)Volatile.Read(ref syscalls));BinaryPrimitives.WriteUInt64LittleEndian(z.AsSpan(16),(ulong)Volatile.Read(ref faults));if(!observe(z))observe=null;}

        long tBoot=stats?System.Diagnostics.Stopwatch.GetTimestamp():0;
        long kernelTicks=0,ioTicks=0,copyTicks=0,runTicks=0;
        Exception? secError=null;
        static bool SyscallMayTouchCode(Mmu m,long nr,ulong a0,ulong a1,ulong a2,ulong a3,ulong a4)=>nr switch{
            1 or 2 or 3 or 8 or 10 or 12 or 15 or 18 or 20 or 21 or 24 or 32 or 33 or 39 or 42 or 44 or 46 or 48 or 49 or 50 or 54 or
            72 or 73 or 74 or 75 or 76 or 77 or 80 or 81 or 82 or 83 or 84 or 85 or 86 or 87 or 88 or 90 or 91 or 92 or 93 or 94 or 95 or
            102 or 104 or 107 or 108 or 110 or 111 or 112 or 121 or 158 or 186 or 200 or 218 or 233 or 234 or 257 or 258 or 260 or 261 or
            263 or 264 or 265 or 266 or 268 or 269 or 273 or 280 or 284 or 285 or 290 or 291 or 292 or 316 or 334 or 437 or 439 => false,
            202 => m.RangeTouchesCodeFrame(a0,4),
            0 or 17 or 217 or 89 => m.RangeTouchesCodeFrame(a1,a2),
            4 or 5 or 6 => m.RangeTouchesCodeFrame(a1,144),
            7 or 271 => a1>4096||m.RangeTouchesCodeFrame(a0,a1*8),
            13 => a2!=0&&m.RangeTouchesCodeFrame(a2,32),
            14 => a2!=0&&m.RangeTouchesCodeFrame(a2,16),
            22 or 293 => m.RangeTouchesCodeFrame(a0,8),
            35 => a1!=0&&m.RangeTouchesCodeFrame(a1,16),
            61 => (a1!=0&&m.RangeTouchesCodeFrame(a1,4))||(a3!=0&&m.RangeTouchesCodeFrame(a3,144)),
            79 => m.RangeTouchesCodeFrame(a0,a1),
            96 => m.RangeTouchesCodeFrame(a0,16)||(a1!=0&&m.RangeTouchesCodeFrame(a1,8)),
            97 => m.RangeTouchesCodeFrame(a1,16),
            98 => m.RangeTouchesCodeFrame(a1,144),
            137 or 138 => m.RangeTouchesCodeFrame(a1,120),
            228 or 229 => a1!=0&&m.RangeTouchesCodeFrame(a1,16),
            230 => a3!=0&&m.RangeTouchesCodeFrame(a3,16),
            232 or 281 => a2>4096||m.RangeTouchesCodeFrame(a1,a2*12),
            262 => m.RangeTouchesCodeFrame(a2,144),
            267 => m.RangeTouchesCodeFrame(a2,a3),
            302 => a3!=0&&m.RangeTouchesCodeFrame(a3,16),
            318 => m.RangeTouchesCodeFrame(a0,a1),
            332 => m.RangeTouchesCodeFrame(a4,256),
            _ => true,
        };
        int RunVcpuLoop(uint vcpuId,int rc){
            Engine? cpu=null;Chrix.X64.Cpu? x64=null;
            nint box=g2_packet(),io=g3_io_packet();uint tid=GetCurrentThreadId();ulong epoch=0,localHandoffs=0,prevRsp=ulong.MaxValue;bool needCodeBump=true,aotBumpKe=true,aotForceRecheck=false;long lastDmaEpoch=0;
            ulong Field(int off)=>(ulong)Marshal.ReadInt64(box,off); uint IO(int off)=>(uint)Marshal.ReadInt32(io,off);
            while(rc is 256 or 257){if(tid!=GetCurrentThreadId())throw new InvalidDataException("rendezvous thread");
                if(rc==257){if(IO(0)!=1||IO(4)!=56||(ulong)Marshal.ReadInt64(io,48)!=(mib<<20))throw new InvalidDataException("device packet");
                    long ti=stats&&vcpuId==0?System.Diagnostics.Stopwatch.GetTimestamp():0;
                    uint v,irq;
                    lock(busLock){if(sharedDma==null){sharedDma=new Dma(Marshal.ReadIntPtr(io,32),(ulong)Marshal.ReadInt64(io,40),(ulong)Marshal.ReadInt64(io,48)){OnWrite=(p,n)=>Volatile.Read(ref sharedRam)?.InvalidateCodeRange(p,n)};var r=Volatile.Read(ref sharedRam);if(r!=null)sharedDma.SetZeroPage(r.Zero);}(v,irq)=bus.Access(sharedDma,IO(8),IO(12),(int)IO(16),IO(20)!=0,IO(24));}
                    long tr=stats&&vcpuId==0?System.Diagnostics.Stopwatch.GetTimestamp():0;if(stats&&vcpuId==0)ioTicks+=tr-ti;
                    rc=g3_io_resume(IO(28),v,irq);if(stats&&vcpuId==0)kernelTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tr;continue;}
                int pktSize=Marshal.ReadInt32(box,4);
                if(Marshal.ReadInt32(box)!=1||(pktSize!=920&&pktSize!=1184)||Field(48)>uint.MaxValue||Field(56)==0||Field(72)!=(mib<<20))throw new InvalidDataException("CPU packet");
                if(machine==62){
                    if(x64==null){
                        x64=new(GetRam((nint)Field(56),checked((uint)Field(64)),mib<<20,checked((uint)Field(80)))){VcpuId=vcpuId,EnableIl=jit,ReportFirstUnknown=decodeDiag,DiagnoseSyscalls=syscallDiag,DiagnoseStats=stats&&vcpuId==0,DiagnoseHotPages=hotPages&&vcpuId==0,DiagnoseAotTrace=aotTrace&&vcpuId==0};
                        bool prefetchAot=mib>=256||cmdParts.Contains("chrix.aot-prefetch=1");
                        if(!refMode){x64.EnableHostMath();if(jit&&!noAot)x64.EnableAot(prefetch:prefetchAot);}
                        if(vcpuId==0)cpu0X64=x64;
                    }
                    // Low 32 bits of Field(16) track TLB flushes/PGD switches; upper 32 bits are ARM64 LL/SC reservation epochs.
                    x64.M.Context(Field(8),(uint)Field(16));
                    x64.IrqWordPtr=g2_irq_ptr();
                    ulong curRsp=(ulong)Marshal.ReadInt64(box,120+248);
                    bool bumpSlice=needCodeBump||cpus>1||(curRsp!=prevRsp&&x64.M.RangeTouchesCodeFrame(curRsp,2048));
                    long curDma=Volatile.Read(ref x64.M.Ram.DmaWriteEpoch);
                    if(curDma!=lastDmaEpoch){lastDmaEpoch=curDma;aotBumpKe=true;}
                    x64.AotBumpKernelEpoch=aotBumpKe||cpus>1;
                    x64.AotForceExecRecheck=aotForceRecheck||cpus>1;
                    long tr0=stats&&vcpuId==0?System.Diagnostics.Stopwatch.GetTimestamp():0;var trap=x64.RunNative(box+120,Field(24),Field(32),Field(48)!=0,Field(88),bumpSlice);
                    long tk0=stats&&vcpuId==0?System.Diagnostics.Stopwatch.GetTimestamp():0;if(stats&&vcpuId==0)runTicks+=tk0-tr0;
                    prevRsp=(ulong)Marshal.ReadInt64(box,120+248);
                    if(cpus>1){needCodeBump=true;aotBumpKe=true;aotForceRecheck=true;}
                    else if(trap is Kind.Interrupt or Kind.Budget){needCodeBump=false;aotBumpKe=false;aotForceRecheck=false;}
                    else if(trap==Kind.Fault){needCodeBump=false;aotBumpKe=x64.Direction==2U;aotForceRecheck=false;}
                    else if(trap==Kind.Syscall){
                        long snr=Marshal.ReadInt64(box,120+64);
                        ulong sa0=(ulong)Marshal.ReadInt64(box,120+0),sa1=(ulong)Marshal.ReadInt64(box,120+8),sa2=(ulong)Marshal.ReadInt64(box,120+16),sa3=(ulong)Marshal.ReadInt64(box,120+24),sa4=(ulong)Marshal.ReadInt64(box,120+32);
                        needCodeBump=SyscallMayTouchCode(x64.M,snr,sa0,sa1,sa2,sa3,sa4);
                        if(needCodeBump&&snr is 0 or 17 or 89 or 217)x64.M.InvalidateCodeRange(sa1,sa2);
                        if(snr is 59 or 322){aotBumpKe=true;aotForceRecheck=false;}
                        else if(snr==9){aotBumpKe=(sa3&0x8000UL)!=0;aotForceRecheck=false;}
                        else if(snr is 10 or 11 or 12 or 25 or 28 or 56 or 57 or 58 or 60 or 231 or 435){aotBumpKe=false;aotForceRecheck=false;}
                        else if(snr is 19 or 78 or 101 or 267 or 295 or 311 or 327){aotBumpKe=true;aotForceRecheck=true;}
                        else{aotBumpKe=needCodeBump;aotForceRecheck=needCodeBump;}
                    }
                    else{needCodeBump=true;aotBumpKe=true;aotForceRecheck=true;}
                    localHandoffs++;if(observe!=null)Sample(trap);
                    rc=g2_resume(trap,x64.Direction,x64.Address,x64.Instruction,x64.Left,x64.Count);
                    if(stats&&vcpuId==0)kernelTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tk0;continue;
                }
                cpu??=new Engine(GetRam((nint)Field(56),checked((uint)Field(64)),mib<<20,checked((uint)Field(80))),jit);
                var s=cpu.S;ulong serial=Field(16);cpu.M.Context(Field(8),(uint)serial);if((serial>>32)!=(epoch>>32))s.ClearReservation();epoch=serial;s.Put8(Semantics.Cpu,Field(40));
                Marshal.Copy(box+120,s.Buf,Semantics.Regs,800);s.LoadPc();var ev=cpu.Run(Field(24),Field(32),Field(48)!=0,Field(88));s.SavePc();Marshal.Copy(s.Buf,Semantics.Regs,box+120,800);localHandoffs++;
                if(observe!=null)Sample(ev);rc=g2_resume(ev,cpu.Direction,cpu.Address,cpu.Instruction,cpu.Left,cpu.Count);
            }
            Interlocked.Add(ref totalHandoffs,(long)localHandoffs);
            if(x64!=null){Interlocked.Add(ref totalRetired,(long)x64.Steps);Interlocked.Add(ref totalCompiled,(long)(x64.IlSteps+x64.AotSteps));Interlocked.Add(ref totalAotSteps,(long)x64.AotSteps);Interlocked.Add(ref totalMathSteps,(long)x64.HostMathSteps);if(x64.UsingAot)anyAot=true;if(x64.UsingHostMath)anyHostMath=true;}
            else if(cpu!=null){Interlocked.Add(ref totalRetired,(long)cpu.Steps);Interlocked.Add(ref totalCompiled,(long)cpu.CompiledSteps);}
            return rc;
        }

        var secThreads=new List<Thread>((int)cpus-1);
        for(uint cid=1U;cid<cpus;cid++){
            uint myId=cid;
            var th=new Thread(()=>{try{int src=g3_secondary_boot(myId);RunVcpuLoop(myId,src);}catch(Exception ex){Interlocked.CompareExchange(ref secError,ex,null);}}){Name=$"chrix-vcpu-{myId}",IsBackground=false};
            th.Start();secThreads.Add(th);
        }
        var pin=GCHandle.Alloc(bytes,GCHandleType.Pinned);
        try{
            long tk=stats?System.Diagnostics.Stopwatch.GetTimestamp():0;
            int rc0=g2_boot(pin.AddrOfPinnedObject(),(uint)bytes.Length,cmd,mib,0,0);
            if(stats)kernelTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tk;
            int rc=RunVcpuLoop(0U,rc0);
            foreach(var th in secThreads)th.Join(5000);
            if(secError!=null)Console.Error.WriteLine("[chrix-smp] secondary error: "+secError.Message);
            Console.Error.WriteLine("[devices] "+FormatDevicesJson(rc,machine,cpus,jit,g3_large_pages_active()!=0,(ulong)totalRetired,(ulong)totalCompiled,anyAot,(ulong)totalAotSteps,anyHostMath,(ulong)totalMathSteps,(ulong)totalHandoffs,bus.Accesses,ds));
            if(stats){double ms(long t)=>Math.Round(t*1000.0/System.Diagnostics.Stopwatch.Frequency,1);Console.Error.WriteLine($"[worker-stats] totalMs={ms(System.Diagnostics.Stopwatch.GetTimestamp()-tBoot)} runMs={ms(runTicks)} kernelMs={ms(kernelTicks)} ioMs={ms(ioTicks)} copyMs={ms(copyTicks)} handoffs={totalHandoffs}");}
            if(cpu0X64!=null&&stats)Console.Error.WriteLine("[x64-stats] "+cpu0X64.StatsLine());
            if(cpu0X64!=null&&hotPages)cpu0X64.DumpHotPages(Console.Error);
            return rc;
        }finally{pin.Free();}
    }
    static string FormatDevicesJson(int rc,uint machine,uint cpus,bool jit,bool largePages,ulong retired,ulong compiled,bool aot,ulong aotSteps,bool hostMath,ulong mathSteps,ulong handoffs,long mmio,Virtio?[] ds){
        var ic=System.Globalization.CultureInfo.InvariantCulture;
        var sb=new System.Text.StringBuilder(384);
        sb.Append("{\"rc\":").Append(rc.ToString(ic))
          .Append(",\"machine\":").Append(machine.ToString(ic))
          .Append(",\"cpus\":").Append(cpus.ToString(ic))
          .Append(",\"mode\":\"").Append(jit?"jit":"interp")
          .Append("\",\"largePages\":").Append(largePages?"true":"false")
          .Append(",\"retired\":").Append(retired.ToString(ic))
          .Append(",\"compiled\":").Append(compiled.ToString(ic))
          .Append(",\"aot\":").Append(aot?"true":"false")
          .Append(",\"aotSteps\":").Append(aotSteps.ToString(ic))
          .Append(",\"hostMath\":").Append(hostMath?"true":"false")
          .Append(",\"mathSteps\":").Append(mathSteps.ToString(ic))
          .Append(",\"handoffs\":").Append(handoffs.ToString(ic))
          .Append(",\"mmio\":").Append(mmio.ToString(ic))
          .Append(",\"devices\":[");
        bool first=true;
        foreach(var v in ds){
            if(v==null)continue;
            if(!first)sb.Append(',');
            first=false;
            var con=v as ConsoleDevice;var blk=v as BlockDevice;
            sb.Append("{\"Id\":").Append(v.Id.ToString(ic))
              .Append(",\"Status\":").Append(v.Status.ToString(ic))
              .Append(",\"Completions\":").Append(v.Completions.ToString(ic))
              .Append(",\"Rejects\":").Append(v.Rejects.ToString(ic))
              .Append(",\"Resets\":").Append(v.Resets.ToString(ic))
              .Append(",\"tx\":").Append(con!=null?con.Tx.ToString(ic):"null")
              .Append(",\"rx\":").Append(con!=null?con.Rx.ToString(ic):"null")
              .Append(",\"reads\":").Append(blk!=null?blk.Reads.ToString(ic):"null")
              .Append(",\"writes\":").Append(blk!=null?blk.Writes.ToString(ic):"null")
              .Append(",\"flush\":").Append(blk!=null?blk.Flushes.ToString(ic):"null")
              .Append('}');
        }
        sb.Append("]}");
        return sb.ToString();
    }
}
