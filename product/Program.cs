// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text.Json;
namespace Chrix.Product;
internal static class Program
{
    internal static string Runtime=>Path.GetFullPath(Environment.GetEnvironmentVariable("CHRIX_RUNTIME")??Path.Combine(AppContext.BaseDirectory,"worker"));
    internal static string Hash(string file){using var f=File.OpenRead(file);return Convert.ToHexString(SHA256.HashData(f)).ToLowerInvariant();}
    internal static int Main(string[] a){try{
        if(a.Length>0&&a[0]=="--internal-runtime-owner")return RuntimeOwner.Serve(a);
        if(a.Length==0||a[0] is "--help" or "help")Console.WriteLine("Native amd64: create NAME restricted --arch amd64 --offline; start NAME interp|jit [--init chrix|systemd]. Uses assets/amd64/manifest.json; CHRIX_ASSETS can select a matching local build.");
        if(a.Length==0||a[0] is "--help" or "help")Console.WriteLine("chrix pkg NAME install-local TRUSTED.deb|SIGNED.apk (inside the selected guest, no implicit repository access)");
        if(a.Length==0||a[0] is "--help" or "help")Console.WriteLine("chrix distro list | distro add alpine|debian IMAGE.erofs\nchrix create NAME [trusted|restricted] [--distro default|alpine|debian] [--offline]\nchrix run NAME [--abi native|amd64|i386] -- /GUEST/PROGRAM [ARG ...]\nchrix service NAME define UNIT [--autostart] [--cwd /DIR] -- /GUEST/PROGRAM [ARG ...]\nchrix service NAME list | start|status|restart|stop|logs|remove UNIT");
        if(a.Length==0||a[0] is "--help" or "help")Console.WriteLine("chrix shell NAME (new guest PTY; Ctrl+] closes only this shell)\nchrix run NAME [--cwd /DIR] [--stdin] [--timeout SECONDS] -- /PROGRAM [ARG ...]\nchrix upload NAME HOST_FILE /GUEST/NEW_FILE | chrix download NAME /GUEST/FILE NEW_HOST_FILE (streamed, up to 1 GiB)");
        if(a.Length<1||a[0] is "--help" or "help"){Console.WriteLine("chrix create|configure NAME [trusted|restricted] [--offline] [--share-ro DIR|--share-rw DIR] [--forward IP:PORT=GUESTPORT]\nchrix list | start NAME [interp|jit] [--observe] | exec NAME COMMAND [--timeout SECONDS] | stop NAME\nchrix revoke NAME share|network|observe | observe NAME | resize NAME COLSxROWS\nchrix put NAME HOST_FILE /GUEST/PATH | get NAME /GUEST/PATH NEW_HOST_FILE\nchrix fork SOURCE NEW | snapshot NAME LABEL | restore SOURCE LABEL NEW\nchrix export NAME LABEL NEW_ARCHIVE | import ARCHIVE NEW | mcp [NAME]\nchrix desktop NAME | open NAME explorer|code\nchrix boot INITRD SHA256 CMDLINE RAM {interp|jit} [--arch arm64|amd64] [--lower FILE SHA256 --upper overlay.ext4] [--share-ro DIR|--share-rw DIR] [--offline] [--forward IP:PORT=GUESTPORT]");return a.Length==0?2:0;}
        int Emit(object o){Console.WriteLine(JsonSerializer.Serialize(o,Workspace.Json));return 0;}
        if(a[0]=="distro"&&a.Length==2&&a[1]=="list")return Emit(DistroImages.List());
        if(a[0]=="distro"&&a.Length==4&&a[1]=="add")return Emit(DistroImages.Register(a[2],a[3]));
        if(a[0]=="distro"&&a.Length>=3&&a[1]=="index"){string img=a[2],name="custom",arch="arm64",fmt="erofs";int chunk=262144;string? outFile=null;for(int i=3;i<a.Length;i++)switch(a[i]){case "--name":name=a[++i];break;case "--arch":arch=a[++i];break;case "--format":fmt=a[++i];break;case "--chunk-size":chunk=int.Parse(a[++i]);break;case "--out":outFile=a[++i];break;default:throw new ArgumentException("unknown distro index option");}var m=RangeImageStore.BuildIndex(img,name,arch,fmt,chunk,outFile);return Emit(new{m.Name,m.Architecture,m.Format,m.Bytes,m.ChunkSize,chunks=m.Chunks.Length,m.Sha256,output=outFile});}
        if(a[0]=="distro"&&a.Length==5&&a[1]=="add-range"&&a[3]=="--url")return Emit(RangeImageStore.Register(a[2],a[4]));
        if(a[0]=="distro"&&a.Length is 2 or 3&&a[1]=="range-status")return Emit(RangeImageStore.Status(a.Length==3?a[2]:null));
        if(a[0]=="distro"&&a.Length==5&&a[1]=="range-read"){using var rb=RangeImageStore.OpenBlock(a[2]);long off=long.Parse(a[3]);int len=int.Parse(a[4]);if(len is <=0 or >4*1024*1024)throw new ArgumentException("read length 1..4 MiB");byte[] buf=new byte[len];rb.Read(off,buf);return Emit(new{offset=off,length=len,sha256=Convert.ToHexStringLower(SHA256.HashData(buf)),fetchedChunks=rb.FetchedChunks,cacheHits=rb.CacheHitChunks,fetchedBytes=rb.FetchedBytes,sparse=rb.IsSparseFile});}
        if(a[0]=="run")return GuestProgram.Cli(a);
        if(a[0]=="pkg"&&a.Length==4&&a[2]=="install-local")return GuestPackage.Install(a[1],a[3]);
        if(a[0]=="service"&&a.Length>=3){if(a[2] is not ("define" or "list" or "start" or "status" or "restart" or "stop" or "logs" or "remove"))throw new ArgumentException("unknown service action");var r=Workspace.Call(a[1],GuestProgram.Pack("/usr/local/lib/chrix/service",a[2..],"/",[],60));var parts=GuestProgram.Split(r);Console.OpenStandardOutput().Write(parts.Out);Console.OpenStandardError().Write(parts.Err);return r.Exit;}
        if(a[0]=="shell"&&a.Length==2)return GuestTerminal.ConsoleSession(a[1]);
        if(a[0]=="upload"&&a.Length==4)return FileTransfer.Copy(a[1],a[2],a[3],true);
        if(a[0]=="download"&&a.Length==4)return FileTransfer.Copy(a[1],a[3],a[2],false);
        if(a[0]=="mcp"&&a.Length is 1 or 2)return Mcp.Run(a.Length==2?a[1]:null);
        if(a[0]=="desktop"&&a.Length==2)return Emit(Desktop.Describe(a[1]));
        if(a[0]=="open"&&a.Length==3)return Desktop.Open(a[1],a[2]);
        if(a[0]=="list"&&a.Length==1)return Emit(Workspace.List());
        if(a[0]=="overlay"&&a.Length==3&&a[1]=="status")return Emit(Workspace.OverlayStatus(a[2]));
        if(a[0]=="overlay"&&a.Length==3&&a[1]=="discard")return Emit(Workspace.DiscardOverlay(a[2]));
        if(a[0]=="slot"&&a.Length>=3){
            if(a[1]=="status"&&a.Length==3)return Emit(SlotManager.Status(a[2]));
            if(a[1]=="commit"&&a.Length==3)return Emit(SlotManager.Commit(a[2]));
            if(a[1]=="rollback"&&(a.Length==3||a.Length==5&&a[3]=="--reason"))return Emit(SlotManager.Rollback(a[2],a.Length==5?a[4]:"manual rollback"));
            if(a[1]=="stage"){string? initrd=null,cmdline=null,kernel=null;uint? sram=null,scpus=null;string label="trial";int attempts=1;
                for(int i=3;i<a.Length;i++)switch(a[i]){case "--initrd":initrd=a[++i];break;case "--kernel":kernel=a[++i];break;case "--cmdline":cmdline=a[++i];break;case "--ram":sram=uint.Parse(a[++i]);break;case "--cpus":scpus=uint.Parse(a[++i]);break;case "--label":label=a[++i];break;case "--attempts":attempts=int.Parse(a[++i]);break;default:throw new ArgumentException("unknown slot stage option");}
                return Emit(SlotManager.Stage(a[2],initrd,cmdline,sram,label,attempts,kernel,scpus));}
            throw new ArgumentException("unknown slot action");
        }
        if(a[0]=="kernel"&&a.Length>=2){
            if(a[1]=="status"&&a.Length==3)return Emit(KernelManager.Status(a[2]));
            if(a[1]=="commit"&&a.Length==3)return Emit(SlotManager.Commit(a[2]));
            if(a[1]=="rollback"&&(a.Length==3||a.Length==5&&a[3]=="--reason"))return Emit(SlotManager.Rollback(a[2],a.Length==5?a[4]:"manual kernel rollback"));
            if(a[1]=="rebuild"){string arch="amd64";bool xfp4=true,smp=true;string? outDir=null,bslot=null;
                for(int i=2;i<a.Length;i++)switch(a[i]){case "--arch":arch=a[++i];break;case "--xfp4":xfp4=a[++i]!="0";break;case "--smp":smp=a[++i]!="0";break;case "--out":outDir=a[++i];break;case "--slot":bslot=a[++i];break;default:throw new ArgumentException("unknown kernel rebuild option");}
                return Emit(KernelManager.Rebuild(arch,xfp4,smp,outDir,bslot));}
            if(a[1]=="stage"&&a.Length>=4){string label="kernel-trial";uint? kcpus=null;int attempts=1;string? cmdExtra=null;
                for(int i=4;i<a.Length;i++)switch(a[i]){case "--label":label=a[++i];break;case "--cpus":kcpus=uint.Parse(a[++i]);break;case "--attempts":attempts=int.Parse(a[++i]);break;case "--cmdline":cmdExtra=a[++i];break;default:throw new ArgumentException("unknown kernel stage option");}
                return Emit(KernelManager.Stage(a[2],a[3],label,kcpus,attempts,cmdExtra));}
            if(a[1]=="swap"&&a.Length>=3){string? kfile=null;bool rebuild=false,xfp4=true,smp=true;uint? kcpus=null;string mode="jit",verify="uname -a && nproc",label="agent-kernel-swap";int timeout=45;
                int i=3;if(i<a.Length&&!a[i].StartsWith("--"))kfile=a[i++];
                for(;i<a.Length;i++)switch(a[i]){case "--rebuild":rebuild=true;break;case "--xfp4":xfp4=a[++i]!="0";break;case "--smp":smp=a[++i]!="0";break;case "--cpus":kcpus=uint.Parse(a[++i]);break;case "--mode":mode=a[++i];break;case "--verify-cmd":verify=a[++i];break;case "--timeout":timeout=int.Parse(a[++i]);break;case "--label":label=a[++i];break;default:throw new ArgumentException("unknown kernel swap option");}
                var (ec,res)=KernelManager.Swap(a[2],kfile,rebuild,xfp4,smp,kcpus,mode,verify,timeout,label);Emit(res);return ec;}
            throw new ArgumentException("unknown kernel action");
        }
        if(a[0]=="create"||a[0]=="configure"){if(a.Length<2)return 2;string profile="trusted";string? dir=null,distro=null,arch=null;bool wr=false,offline=false,lightweight=false;uint ram=0,cpus=0;List<string> ports=[];int i=2;if(i<a.Length&&!a[i].StartsWith("--"))profile=a[i++];else if(a[0]=="configure")throw new ArgumentException("configure requires an explicit replacement profile");for(;i<a.Length;i++)switch(a[i]){case "--arch" when a[0]=="create"&&arch==null&&i+1<a.Length:arch=a[++i];break;case "--distro" when a[0]=="create"&&distro==null&&i+1<a.Length:distro=a[++i];break;case "--lightweight":lightweight=true;break;case "--ram" when i+1<a.Length:ram=uint.Parse(a[++i]);break;case "--cpus" when i+1<a.Length:cpus=uint.Parse(a[++i]);break;case "--offline":offline=true;break;case "--share-ro":case "--cache":case "--share-rw":if(dir!=null)throw new ArgumentException("one share per environment");wr=a[i]=="--share-rw";dir=a[++i];break;case "--forward":ports.Add(a[++i]);break;default:throw new ArgumentException("unknown or repeated environment option");}return Emit(a[0]=="create"?Workspace.Create(a[1],profile,dir,wr,ports.ToArray(),offline,distro??"default",arch,lightweight,ram,cpus==0?1u:cpus):Workspace.Configure(a[1],profile,dir,wr,ports.ToArray(),offline,lightweight?true:null,ram,cpus));}
        if(a[0]=="template"&&a.Length>=2){
            if(a[1]=="list"&&a.Length==2)return Emit(Workspace.TemplateList());
            if(a[1]=="save"&&a.Length is 4 or 6&&(a.Length==4||a[4]=="--label"))return Emit(Workspace.TemplateSave(a[2],a[3],a.Length==6?a[5]:""));
            if(a[1]=="fork"&&a.Length>=4){string prof="restricted";string? cache=null;for(int i=4;i<a.Length;i++)switch(a[i]){case "restricted":case "trusted":prof=a[i];break;case "--cache" when i+1<a.Length:cache=a[++i];break;default:throw new ArgumentException("unknown template fork option");}return Emit(Workspace.TemplateFork(a[2],a[3],prof,cache));}
            if(a[1]=="delete"&&a.Length==3)return Emit(Workspace.TemplateDelete(a[2]));
            throw new ArgumentException("unknown template action");
        }
        if(a[0]=="start"&&a.Length>=2){bool obs=false,safe=false,discard=false,autoRecover=false,allowShm=false,enableHostCmd=false;uint ram=0,cpus=0;string? init=null,mode=null;List<string> hostCmds=[];for(int i=2;i<a.Length;i++){if(a[i]=="--observe"&&!obs)obs=true;else if(a[i]=="--safe")safe=true;else if(a[i]=="--discard-upper")discard=true;else if(a[i]=="--auto-recover")autoRecover=true;else if(a[i]=="--shm")allowShm=true;else if(a[i]=="--enable-host-cmds")enableHostCmd=true;else if(a[i]=="--allow-host-cmd"&&++i<a.Length){enableHostCmd=true;hostCmds.Add(a[i]);}else if(a[i]=="--ram"&&ram==0&&++i<a.Length)ram=uint.Parse(a[i]);else if(a[i]=="--cpus"&&cpus==0&&++i<a.Length)cpus=uint.Parse(a[i]);else if(a[i]=="--init"&&init==null&&++i<a.Length)init=a[i];else if(i<a.Length&&mode==null&&a[i] is "interp" or "jit")mode=a[i];else return 2;}return Workspace.Start(a[1],mode??"interp",ram,86400,obs,init,safe,discard,autoRecover,enableHostCmd?hostCmds.ToArray():null,allowShm,cpus);}
        if(a[0]=="fetch"&&a.Length>=4){int port=int.Parse(a[2]);string path=a[3],method="GET";byte[] body=[];int timeout=15;Dictionary<string,string> hdrs=new(StringComparer.OrdinalIgnoreCase);for(int i=4;i<a.Length;i++)switch(a[i]){case "--method":method=a[++i];break;case "--body":body=System.Text.Encoding.UTF8.GetBytes(a[++i]);break;case "--header":var kv=a[++i].Split(':',2);if(kv.Length!=2)throw new ArgumentException("expected Key:Value header");hdrs[kv[0].Trim()]=kv[1].Trim();break;case "--timeout":timeout=int.Parse(a[++i]);break;default:throw new ArgumentException("unknown fetch option");}var op=GuestHttp.BuildOperation(port,path,method,hdrs,body,timeout);var rr=Workspace.Call(a[1],op);if(rr.Exit!=0)throw new IOException("guest HTTP loopback failed: errno "+rr.Exit);return Emit(GuestHttp.ParseResponse(Convert.FromBase64String(rr.Base64),method));}
        if(a[0]=="hostcmd"&&a.Length>=3){
            if(a[2]=="list"&&a.Length==3){var r=Workspace.Call(a[1],new("hostcmd-list",""));Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));return r.Exit;}
            if(a[2]=="register"&&a.Length==4){var r=Workspace.Call(a[1],new("hostcmd-register",a[3]));Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));return r.Exit;}
            if(a[2]=="unregister"&&a.Length==4){var r=Workspace.Call(a[1],new("hostcmd-unregister",a[3]));Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));return r.Exit;}
            if(a[2]=="poll"&&(a.Length==3||a.Length==5&&a[3]=="--timeout")){int s=a.Length==5?int.Parse(a[4]):2;var r=Workspace.Call(a[1],new("hostcmd-poll","",Timeout:Math.Clamp(s,1,5)));Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));return r.Exit;}
            if(a[2]=="reply"&&a.Length==5){var r=Workspace.Call(a[1],new("hostcmd-reply",a[3],Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(a[4]))));Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));return r.Exit;}
            throw new ArgumentException("unknown hostcmd action");
        }
        if(a[0]=="shm"&&a.Length>=3){
            object reqObj=a[2] switch{
                "list"=>new{Op="list"},
                "create"=>new{Op="create",Name=a[3],Size=int.Parse(a[4]),Writable=!(a.Length>5&&a[5]=="--ro")},
                "stat"=>new{Op="stat",Name=a[3]},
                "read"=>new{Op="read",Name=a[3],Offset=int.Parse(a[4]),Length=int.Parse(a[5])},
                "write"=>new{Op="write",Name=a[3],Offset=int.Parse(a[4]),DataBase64=Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(a[5]))},
                "write-b64"=>new{Op="write",Name=a[3],Offset=int.Parse(a[4]),DataBase64=a[5]},
                "close"=>new{Op="close",Name=a[3]},
                _=>throw new ArgumentException("unknown shm action"),
            };
            var r=Workspace.Call(a[1],new("shm","",Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(reqObj))));
            Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));Console.WriteLine();return r.Exit;
        }
        if(a[0]=="exec"&&(a.Length==3||a.Length==5&&a[3]=="--timeout")){int seconds=a.Length==3?120:int.Parse(a[4]);if(seconds is <1 or >120)throw new ArgumentException("exec timeout 1..120 seconds");var result=Workspace.Call(a[1],new("exec",a[2],Timeout:seconds));Console.OpenStandardOutput().Write(Convert.FromBase64String(result.Base64));return result.Exit;}
        if(a[0]=="stop"&&a.Length==2)return Workspace.Stop(a[1]);
        if(a[0]=="revoke"&&a.Length==3&&a[2] is "share" or "network" or "observe" or "hostcmd" or "shm")return Workspace.Call(a[1],new("revoke",a[2])).Exit;
        if(a[0]=="observe"&&a.Length==2){var res=Workspace.Call(a[1],new("observe",""));Console.OpenStandardOutput().Write(Convert.FromBase64String(res.Base64));return res.Exit;}
        if(a[0]=="resize"&&a.Length==3)return Workspace.Call(a[1],new("resize",a[2])).Exit;
        if(a[0]=="put"&&a.Length==4){if(new FileInfo(a[2]).Length>65536)throw new ArgumentException("64 KiB transfer limit");return Workspace.Call(a[1],new("put",a[3],Convert.ToBase64String(File.ReadAllBytes(a[2])))).Exit;}
        if(a[0]=="get"&&a.Length==4){var res=Workspace.Call(a[1],new("get",a[2]));if(res.Exit!=0)return res.Exit;using var f=new FileStream(a[3],FileMode.CreateNew,FileAccess.Write,FileShare.None);f.Write(Convert.FromBase64String(res.Base64));return 0;}
        if(a[0]=="fork"&&a.Length==3)return Emit(Workspace.Fork(a[1],a[2]));if(a[0]=="snapshot"&&a.Length==3)return Emit(Workspace.Checkpoint(a[1],a[2]));if(a[0]=="restore"&&a.Length==4)return Emit(Workspace.Restore(a[1],a[2],a[3]));if(a[0]=="export"&&a.Length==4)return Emit(Workspace.Export(a[1],a[2],a[3]));if(a[0]=="import"&&a.Length==3)return Emit(Workspace.Import(a[1],a[2]));
        if(a[0]=="boot"&&a.Length>=6){string? lower=null,sha=null,upper=null,share=null,rangeManifest=null,rangeUrl=null,kernelPath=null,kernelSha=null;string arch="arm64";bool write=false,net=true,allowShm=false,enableHostCmd=false;uint cpus=1;List<string> fw=[],hostCmds=[];int timeout=1800;
            for(int i=6;i<a.Length;i++)switch(a[i]){case "--arch":arch=a[++i];break;case "--cpus":cpus=uint.Parse(a[++i]);break;case "--kernel":kernelPath=Path.GetFullPath(a[++i]);kernelSha=Program.Hash(kernelPath);break;case "--lower":lower=Path.GetFullPath(a[++i]);sha=a[++i];break;case "--lower-range":rangeManifest=Path.GetFullPath(a[++i]);rangeUrl=a[++i];break;case "--upper":upper=Path.GetFullPath(a[++i]);break;case "--share-ro":case "--share-rw":write=a[i]=="--share-rw";share=Path.GetFullPath(a[++i]);break;case "--offline":net=false;break;case "--forward":fw.Add(a[++i]);break;case "--shm":allowShm=true;break;case "--enable-host-cmds":enableHostCmd=true;break;case "--allow-host-cmd":enableHostCmd=true;hostCmds.Add(a[++i]);break;case "--timeout":timeout=int.Parse(a[++i]);break;default:throw new ArgumentException("unknown boot option");}
            if(!net&&fw.Count!=0||(lower==null&&rangeManifest==null)&&upper!=null||(lower!=null&&rangeManifest!=null))throw new ArgumentException("contradictory resource grants");return Broker.Run(new(Runtime,Path.GetFullPath(a[1]),a[2],a[3],uint.Parse(a[4]),a[5],lower,sha,upper,share,write,net,fw.ToArray(),timeout,arch,RangeManifest:rangeManifest,RangeUrl:rangeUrl,AllowHostCmds:enableHostCmd?hostCmds.ToArray():null,AllowShm:allowShm,Cpus:cpus,KernelPath:kernelPath,KernelSha256:kernelSha),Console.OpenStandardInput(),Console.OpenStandardOutput());}
        return 2;
    }catch(Exception e){Console.Error.WriteLine("chrix: "+e.GetBaseException().Message);return 1;}}
}
