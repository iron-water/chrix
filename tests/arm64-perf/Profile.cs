// SPDX-License-Identifier: GPL-2.0-or-later
// Test-only worker overlay. Never linked into the timed candidate or either production project.
using System.Diagnostics;
using System.Text;
using System.Text.Json;
namespace Chrix.G2;
internal static class Perf {
    internal static long Now()=>Stopwatch.GetTimestamp();
    static readonly Dictionary<string,object> results=[];
    static long begin,cpu,native,io,jit,firstIL,steps,compiled;static int events,mapped,firstCalls;
    static long probes,misses,sampled,missTicks,faultStart,faults,faultTicks;
    static readonly Dictionary<int,(long n,long t)> reasons=[];
    static readonly Dictionary<uint,(long n,long t)> words=[];
    static string line="";static double Ms(long t)=>Math.Round(1000.0*t/Stopwatch.Frequency,3);
    internal static void ConsoleBytes(byte[] b){foreach(byte ch in b){if(ch==10){Mark(line.TrimEnd('\r'));line="";}else if(line.Length<180)line+=(char)ch;}}
    static void Mark(string s){if(s=="PAIR-READY"){begin=Now();return;}if(begin==0||!(s.StartsWith("PERF-")||s.StartsWith("PAIR-WORK=")))return;
        var wall=Now()-begin;results[s]=new{wallMs=Ms(wall),cpuMs=Ms(cpu),nativeResumeMs=Ms(native),deviceMs=Ms(io),otherMs=Ms(wall-cpu-native-io),
            emitIlMs=Ms(jit),methods=mapped,firstInvokeMs=Ms(firstIL),firstInvokes=firstCalls,retired=steps,compiledSteps=compiled,handoffs=events,blockProbes=probes,blockMisses=misses,sampledMisses=sampled,sampledMissMs=Ms(missTicks),faults,throwToCatchMs=Ms(faultTicks),
            nativeByReason=reasons.OrderByDescending(x=>x.Value.t).Take(12).Select(x=>new{id=x.Key,count=x.Value.n,ms=Ms(x.Value.t)}).ToArray(),
            fallbackCalls=words.Sum(x=>x.Value.n),fallbackMs=Ms(words.Sum(x=>x.Value.t)),
            fallback=words.OrderByDescending(x=>x.Value.t).Take(15).Select(x=>new{word=x.Key.ToString("x8"),count=x.Value.n,ms=Ms(x.Value.t)}).ToArray()};
        cpu=native=io=jit=firstIL=steps=compiled=probes=misses=sampled=missTicks=faults=faultTicks=0;events=mapped=firstCalls=0;reasons.Clear();words.Clear();begin=s.StartsWith("PAIR-WORK=")?0:Now();}
    internal static Kind Run(Engine e,ulong budget,ulong count,bool pending,ulong deadline){long t=Now();ulong n=e.Steps,c=e.CompiledSteps;var k=e.Run(budget,count,pending,deadline);
        if(begin!=0){cpu+=Now()-t;steps+=(long)(e.Steps-n);compiled+=(long)(e.CompiledSteps-c);events++;}return k;}
    internal static void Resume(long t,int reason){if(begin==0||t<begin)return;long dt=Now()-t;native+=dt;var v=reasons.GetValueOrDefault(reason);reasons[reason]=(v.n+1,v.t+dt);}
    internal static void Device(long t){if(begin!=0&&t>=begin)io+=Now()-t;}
    internal static void Emit(long t){if(begin!=0){jit+=Now()-t;mapped++;}}
    internal static Action<Engine> FirstInvoke(Action<Engine> code){bool first=true;return e=>{
        if(!first){code(e);return;}first=false;long t=Now();try{code(e);}finally{if(begin!=0){firstCalls++;firstIL+=Now()-t;}}};}
    internal static long Probe()=>begin!=0&&(++probes&63)==0?Now():0;
    internal static void Miss(long t){if(begin!=0){misses++;if(t!=0){sampled++;missTicks+=Now()-t;}}}
    internal static PageFault Fault(ulong va,Access a){faultStart=Now();return new(va,a);}
    internal static void Caught(){if(begin!=0){faults++;faultTicks+=Now()-faultStart;}}
    internal static ulong Word(Semantics sem,uint w){if(begin==0)return sem.Word(w);long t=Now();try{return sem.Word(w);}finally{long dt=Now()-t;var v=words.GetValueOrDefault(w);words[w]=(v.n+1,v.t+dt);}}
    internal static void Report()=>Console.Error.WriteLine("[perf] "+JsonSerializer.Serialize(results));
}
internal sealed partial class Engine {
    bool ProfileBlock(ulong pc){long t=Perf.Probe();bool hit=TryBlock(pc);if(!hit)Perf.Miss(t);return hit;}
}
