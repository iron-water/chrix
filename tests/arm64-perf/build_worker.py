"""Make a private worker from an exact git tree; overlay ONLY named managed CPU files from this checkout.
--profile additionally instruments a scratch copy. The timed candidate must be built without it.
"""
from pathlib import Path
import argparse, hashlib, json, shutil, subprocess, uuid, zipfile

ROOT=Path(__file__).resolve().parents[2]


def build(a):
    rev=subprocess.check_output(['git','rev-parse','--verify',a.base+'^{commit}'],cwd=ROOT,text=True).strip();d=ROOT/'.work/arm64-perf'/('worker-'+uuid.uuid4().hex[:10]);d.mkdir(parents=True)
    src=d/'src';rt=d/'runtime';feed=d/'offline-feed';feed.mkdir();archive=d/'src.zip'
    subprocess.run(['git','archive','--format=zip','--output='+str(archive),rev,'native/g3/managed','native/g2/managed','native/g2/generated/Semantics.g.cs','native/x64/Engine.cs'],cwd=ROOT,check=True)
    with zipfile.ZipFile(archive) as z:z.extractall(src)
    overlays={}
    for name in a.overlay:
        f=Path(name);dst=src/f
        if f.parent!=Path('native/g2/managed') or f.suffix!='.cs' or not dst.is_file():raise ValueError('expected an existing managed CPU source')
        body=(ROOT/f).read_bytes();dst.write_bytes(body);overlays[f.as_posix()]=hashlib.sha256(body).hexdigest()
    def replace(file,old,new):
        p=src/'native'/file;s=p.read_text(encoding='utf8');
        if s.count(old)!=1:raise ValueError('unsupported instrumentation anchor: '+old)
        p.write_bytes(s.replace(old,new).encode())
    if a.profile:
        # All original calls, arguments and checks remain. No reverse P/Invoke or new guest memory access.
        shutil.copyfile(Path(__file__).with_name('Profile.cs'),src/'native/g3/managed/Perf.cs')
        replace('g3/managed/Models.cs','output.Write(b);','Chrix.G2.Perf.ConsoleBytes(b);output.Write(b);')
        p='g3/managed/Program.cs';replace(p,'var (v,irq)=bus.Access','long dt=Perf.Now();var (v,irq)=bus.Access')
        replace(p,'rc=g3_io_resume(IO(28),v,irq);','Perf.Device(dt);dt=Perf.Now();rc=g3_io_resume(IO(28),v,irq);Perf.Resume(dt,-100);')
        replace(p,'var ev=cpu.Run(','var ev=Perf.Run(cpu,');replace(p,'Sample(ev);rc=g2_resume','Sample(ev);int reason=ev==Kind.Syscall?(int)cpu.R(8):-1-(int)ev;long nt=Perf.Now();rc=g2_resume')
        replace(p,'cpu.Left,cpu.Count);','cpu.Left,cpu.Count);Perf.Resume(nt,reason);');replace(p,'Console.Error.WriteLine("[devices]','Perf.Report();Console.Error.WriteLine("[devices]')
        replace('g2/managed/Engine.cs','ulong e=S.Word(w);','ulong e=Perf.Word(S,w);')
        replace('g2/managed/Engine.cs','Jit && TryBlock(pc)','Jit && ProfileBlock(pc)')
        replace('g2/managed/Engine.cs','catch(PageFault f){','catch(PageFault f){Perf.Caught();')
        mem=src/'native/g2/managed/Memory.cs';s=mem.read_text();assert s.count('throw new PageFault(va,access)')==3;mem.write_bytes(s.replace('throw new PageFault(va,access)','throw Perf.Fault(va,access)').encode())
        replace('g2/managed/BlockJit.cs','b.Code=Compile(ws);','long t=Perf.Now();b.Code=Compile(ws);Perf.Emit(t);')
        replace('g2/managed/BlockJit.cs','return dm.CreateDelegate<Action<Engine>>();','return Perf.FirstInvoke(dm.CreateDelegate<Action<Engine>>());')
    if a.feed:
        feed=a.feed.resolve()
        if not feed.is_dir():raise ValueError('local package feed missing')
    b=a.bundle.resolve();version=json.loads((b/'notices/components.json').read_bytes())['dotnetRuntime'];print('Building',d,flush=True)
    subprocess.run(['dotnet','publish',src/'native/g3/managed/Chrix.Worker.csproj','-c','Release','-r','win-x64','--self-contained','true','-p:PublishSingleFile=true','-p:DebugType=None',
                    '-p:UseSharedCompilation=false',f'-p:RuntimeFrameworkVersion={version}',f'-p:RestoreSources={feed}','--artifacts-path',d/'obj','-o',rt,'--nologo'],check=True)
    for n in ('chrix-kernel.dll','chrix-device-shim.dll','self-contained-v1'):shutil.copyfile(b/'worker'/n,rt/n)
    with (rt/'Chrix.Worker.exe').open('rb') as f:worker=hashlib.file_digest(f,'sha256').hexdigest()
    (d/'build.json').write_text(json.dumps(dict(base=rev,overlays=overlays,profile=a.profile,workerSha256=worker),indent=2)+'\n');print(rt)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--base',required=True);p.add_argument('--bundle',required=True,type=Path);p.add_argument('--profile',action='store_true');p.add_argument('--feed',type=Path,help='optional prepared offline NuGet directory');p.add_argument('--overlay',action='append',default=[]);build(p.parse_args())
