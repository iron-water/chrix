using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.Json;

internal static class Program
{
    [InlineArray(31)] struct Gpr { private ulong first; }
    [StructLayout(LayoutKind.Sequential)] struct V128 { public ulong Lo,Hi; }
    [InlineArray(32)] struct Vec { private V128 first; }
    [StructLayout(LayoutKind.Sequential)] struct Regs { public Gpr X; public ulong Sp,Pc; public uint Nzcv,Fpcr,Fpsr,Pad; public ulong Tls; public Vec V; }
    [StructLayout(LayoutKind.Sequential)] struct Header { public uint Version,Size,Isa,Features; }
    [StructLayout(LayoutKind.Sequential)] struct FiberResult { public uint Trips,Bad,Handshakes,Caught,Depth,Shadow,Strict,Dynamic,PeerTrips; }
    [DllImport("g0_boundary",ExactSpelling=true)] static extern void g0_layout([Out] uint[] fields);
    [DllImport("g0_boundary",ExactSpelling=true)] static extern uint g0_entries();
    [DllImport("g0_boundary",ExactSpelling=true)] static extern int g0_enter(in Header h,IntPtr regs,out ulong answer);
    [DllImport("g0_fiber",ExactSpelling=true)] static extern uint g0_fibers(IntPtr ready,IntPtr done,int strict,int fault,out FiberResult r);
    [DllImport("kernel32",ExactSpelling=true)] static extern uint GetCurrentThreadId();
    static void Need(bool yes,string why) { if(!yes) throw new InvalidOperationException(why); }
    static void Report(object data) => Console.WriteLine(JsonSerializer.Serialize(data));
    static int Abi()
    {
        var fields=new uint[12]; g0_layout(fields);
        string[] names=["X","Sp","Pc","Nzcv","Fpcr","Fpsr","Pad","Tls","V"];
        uint[] managed=[(uint)Unsafe.SizeOf<Regs>(),16,..names.Select(n=>(uint)Marshal.OffsetOf<Regs>(n)),(uint)Marshal.SizeOf<Header>()];
        Need(fields.SequenceEqual(managed) && fields.SequenceEqual(new uint[]{800,16,0,248,256,264,268,272,276,280,288,16}),"C/CLR layout");
        Need(Marshal.SizeOf<Regs>()==800,"marshalled size");
        IntPtr allocation=Marshal.AllocHGlobal(816);
        try {
            IntPtr p=(IntPtr)((allocation.ToInt64()+15)&~15L);
            // Independent golden byte pattern covers all GPRs, SIMD lanes, flags and padding.
            byte[] raw=Enumerable.Range(0,800).Select(i=>(byte)((i*37+131)&255)).ToArray();
            Marshal.Copy(raw,0,p,800); var h=new Header{Version=1,Size=800,Isa=0xa64};
            var decoded=Marshal.PtrToStructure<Regs>(p);
            Need(decoded.X[30]==BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(240)) && decoded.V[31].Hi==BitConverter.ToUInt64(raw,792),"high lanes");
            uint start=g0_entries(); Need(start==0,"fresh process");
            var wrong=h; wrong.Version++; Need(g0_enter(wrong,p,out _)==1,"bad version");
            wrong=h; wrong.Size--; Need(g0_enter(wrong,p,out _)==2,"bad size");
            wrong=h; wrong.Isa=0; Need(g0_enter(wrong,p,out _)==3,"bad ISA");
            wrong=h; wrong.Features=1; Need(g0_enter(wrong,p,out _)==3,"unknown features");
            Need(g0_enter(h,p+1,out _)==4,"unaligned pointer");
            var actual=new byte[800]; Marshal.Copy(p,actual,0,800); Need(g0_entries()==0 && actual.SequenceEqual(raw),"rejection touched state");
            uint[] weights=[1,3,5,7,11,13,17,19]; ulong expected=0;
            for(int i=0;i<8;i++) expected=unchecked(expected+weights[i]*decoded.X[i]);
            Need(g0_enter(h,p,out ulong answer)==0 && answer==expected && g0_entries()==1,"Win64/SysV entry/canaries");
            BinaryPrimitives.WriteUInt64LittleEndian(raw,expected);
            BinaryPrimitives.WriteUInt64LittleEndian(raw.AsSpan(256),unchecked(decoded.Pc+4));
            BinaryPrimitives.WriteUInt64LittleEndian(raw.AsSpan(280),decoded.Tls^0x100000000UL);
            BinaryPrimitives.WriteUInt64LittleEndian(raw.AsSpan(792),~decoded.V[31].Hi);
            Marshal.Copy(p,actual,0,800); Need(raw.SequenceEqual(actual),"golden return bytes");
            Report(new {gate="abi",size=fields[0],alignment=(uint)16,offsets=fields.Skip(2).Take(9),rejected=5,entries=1,calleeSaved="RDI,RSI,XMM6",value=$"{answer:x16}"});
        } finally { Marshal.FreeHGlobal(allocation); }
        return 0;
    }
    [MethodImpl(MethodImplOptions.NoInlining)] static void ManagedBoundary() => throw new ArithmeticException("controlled managed exception");
    [MethodImpl(MethodImplOptions.NoInlining)] static void Pressure(AutoResetEvent ready,AutoResetEvent done,ManualResetEvent stop,Action sample)
    {
        while(WaitHandle.WaitAny([stop,ready])==1) {
            var garbage=new byte[16][]; for(int i=0;i<garbage.Length;i++) garbage[i]=new byte[90_000];
            GC.Collect(2,GCCollectionMode.Forced,blocking:true,compacting:true);
            Need(Environment.StackTrace.Contains(nameof(Pressure)),"managed stack sample");
            GC.KeepAlive(garbage); sample(); done.Set();
        }
    }
    static int Fiber(string mode)
    {
        using var ready=new AutoResetEvent(false); using var done=new AutoResetEvent(false); using var stop=new ManualResetEvent(false);
        int samples=0; var tid=GetCurrentThreadId(); int before=GC.CollectionCount(2); var marker=new byte[]{0xc7};
        var t=new Thread(()=>Pressure(ready,done,stop,()=>Interlocked.Increment(ref samples))) {IsBackground=true}; t.Start();
        uint error; FiberResult r;
        try { error=g0_fibers(ready.SafeWaitHandle.DangerousGetHandle(),done.SafeWaitHandle.DangerousGetHandle(),mode=="strict"?1:0,mode=="fault"?1:0,out r); }
        finally { stop.Set(); Need(t.Join(6000),"GC worker did not join"); }
        Need(error==0,$"fiber {mode}: Win32 {error}");
        bool caught=false; try{ManagedBoundary();}catch(ArithmeticException e){caught=e.StackTrace!.Contains(nameof(ManagedBoundary));}
        int gc=GC.CollectionCount(2)-before;
        Need(mode!="fault" && tid==GetCurrentThreadId() && marker[0]==0xc7 && r.Trips==4096 && r.PeerTrips==4096 && r.Bad==0 && r.Handshakes==4 && samples==4 && gc>=4 && r.Depth>=3 && r.Caught==1 && caught && (mode!="strict" || r.Strict==1),"fiber acceptance");
        Report(new {gate="fiber",mode,runtime=RuntimeInformation.FrameworkDescription,roundTrips=r.Trips,peerTrips=r.PeerTrips,bad=r.Bad,fullGC=gc,gcOnFiber=r.Handshakes,managedSamples=samples,nativeFrames=r.Depth,nativeCaught=r.Caught,managedCaught=caught,sameThread=true,shadowStack=r.Shadow,strictShadowStack=r.Strict,prohibitDynamicCode=r.Dynamic}); return 0;
    }
    static int Denied(Action action) { try{action();}catch(UnauthorizedAccessException e){return e.HResult&65535;} return 0; }
    static int Worker(string[] a)
    {
        Need(a.Length==5 && Environment.GetEnvironmentVariable("G0_PARENT_ONLY")==null,"worker arguments/environment");
        Need(File.ReadAllText(a[1])=="public-control","granted canary");
        int noRead=Denied(()=>File.ReadAllText(a[2])); int noWrite=Denied(()=>{using var f=File.Open(a[1],FileMode.Open,FileAccess.Write);});
        string socketResult="connected";
        using(var s=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp)) {
            try { s.ConnectAsync(IPAddress.Loopback,int.Parse(a[3])).WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult(); }
            catch(SocketException e) when(e.SocketErrorCode==SocketError.AccessDenied){socketResult="WSAEACCES";}
            catch(TimeoutException){socketResult="deadline";} // a filtered local SYN need not return WSAEACCES
        }
        Console.WriteLine($"RESULT read={noRead} write={noWrite} socket={socketResult}"); Console.Out.Flush();
        Need(noRead==5 && noWrite==5 && socketResult!="connected","unexpected OS grant/denial");
        foreach(var (query,want) in new[]{($"{a[4]} PING","PONG"),($"{a[4]} READ_PRIVATE","DENY"),($"{a[4]} CONNECT","DENY"),("foreign PING","DENY")}) {
            Console.WriteLine(query); Console.Out.Flush(); Need(Console.ReadLine()==want,"broker verdict");
        }
        Console.WriteLine("READY"); Console.Out.Flush(); Thread.Sleep(15000); return 91; // parent should close its job first
    }
    public static int Main(string[] a)
    {
        try { if(a.Length==0) return 2; return a[0] switch {"abi"=>Abi(),"fiber" or "strict" or "fault"=>Fiber(a[0]),"queue"=>QueueFixture.Run(),"worker"=>Worker(a),_=>2}; }
        catch(Exception e){Console.Error.WriteLine(e); return 1;}
    }
}
