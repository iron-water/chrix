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
        if(a[0] is "create" or "configure"&&a.Length>=2){string profile="trusted";string? dir=null,distro=null,arch=null;bool wr=false,offline=false;List<string> ports=[];int i=2;if(i<a.Length&&!a[i].StartsWith("--"))profile=a[i++];else if(a[0]=="configure")throw new ArgumentException("configure requires an explicit replacement profile");for(;i<a.Length;i++)switch(a[i]){case "--arch" when a[0]=="create"&&arch==null&&i+1<a.Length:arch=a[++i];break;case "--distro" when a[0]=="create"&&distro==null&&i+1<a.Length:distro=a[++i];break;case "--offline":offline=true;break;case "--share-ro":case "--share-rw":if(dir!=null)throw new ArgumentException("one share per environment");wr=a[i]=="--share-rw";dir=a[++i];break;case "--forward":ports.Add(a[++i]);break;default:throw new ArgumentException("unknown or repeated environment option");}return Emit(a[0]=="create"?Workspace.Create(a[1],profile,dir,wr,ports.ToArray(),offline,distro??"default",arch):Workspace.Configure(a[1],profile,dir,wr,ports.ToArray(),offline));}
        if(a[0]=="start"&&a.Length>=2){bool obs=false;string? init=null,mode=null;for(int i=2;i<a.Length;i++){if(a[i]=="--observe"&&!obs)obs=true;else if(a[i]=="--init"&&init==null&&++i<a.Length)init=a[i];else if(i<a.Length&&mode==null&&a[i] is "interp" or "jit")mode=a[i];else return 2;}return Workspace.Start(a[1],mode??"interp",512,86400,obs,init);}
        if(a[0]=="exec"&&(a.Length==3||a.Length==5&&a[3]=="--timeout")){int seconds=a.Length==3?120:int.Parse(a[4]);if(seconds is <1 or >120)throw new ArgumentException("exec timeout 1..120 seconds");var result=Workspace.Call(a[1],new("exec",a[2],Timeout:seconds));Console.OpenStandardOutput().Write(Convert.FromBase64String(result.Base64));return result.Exit;}
        if(a[0]=="stop"&&a.Length==2)return Workspace.Stop(a[1]);
        if(a[0]=="revoke"&&a.Length==3&&a[2] is "share" or "network" or "observe")return Workspace.Call(a[1],new("revoke",a[2])).Exit;
        if(a[0]=="observe"&&a.Length==2){var res=Workspace.Call(a[1],new("observe",""));Console.OpenStandardOutput().Write(Convert.FromBase64String(res.Base64));return res.Exit;}
        if(a[0]=="resize"&&a.Length==3)return Workspace.Call(a[1],new("resize",a[2])).Exit;
        if(a[0]=="put"&&a.Length==4){if(new FileInfo(a[2]).Length>65536)throw new ArgumentException("64 KiB transfer limit");return Workspace.Call(a[1],new("put",a[3],Convert.ToBase64String(File.ReadAllBytes(a[2])))).Exit;}
        if(a[0]=="get"&&a.Length==4){var res=Workspace.Call(a[1],new("get",a[2]));if(res.Exit!=0)return res.Exit;using var f=new FileStream(a[3],FileMode.CreateNew,FileAccess.Write,FileShare.None);f.Write(Convert.FromBase64String(res.Base64));return 0;}
        if(a[0]=="fork"&&a.Length==3)return Emit(Workspace.Fork(a[1],a[2]));if(a[0]=="snapshot"&&a.Length==3)return Emit(Workspace.Checkpoint(a[1],a[2]));if(a[0]=="restore"&&a.Length==4)return Emit(Workspace.Restore(a[1],a[2],a[3]));if(a[0]=="export"&&a.Length==4)return Emit(Workspace.Export(a[1],a[2],a[3]));if(a[0]=="import"&&a.Length==3)return Emit(Workspace.Import(a[1],a[2]));
        if(a[0]=="boot"&&a.Length>=6){string? lower=null,sha=null,upper=null,share=null;string arch="arm64";bool write=false,net=true;List<string> fw=[];int timeout=1800;
            for(int i=6;i<a.Length;i++)switch(a[i]){case "--arch":arch=a[++i];break;case "--lower":lower=Path.GetFullPath(a[++i]);sha=a[++i];break;case "--upper":upper=Path.GetFullPath(a[++i]);break;case "--share-ro":case "--share-rw":write=a[i]=="--share-rw";share=Path.GetFullPath(a[++i]);break;case "--offline":net=false;break;case "--forward":fw.Add(a[++i]);break;case "--timeout":timeout=int.Parse(a[++i]);break;default:throw new ArgumentException("unknown boot option");}
            if(!net&&fw.Count!=0||lower==null&&upper!=null)throw new ArgumentException("contradictory resource grants");return Broker.Run(new(Runtime,Path.GetFullPath(a[1]),a[2],a[3],uint.Parse(a[4]),a[5],lower,sha,upper,share,write,net,fw.ToArray(),timeout,arch),Console.OpenStandardInput(),Console.OpenStandardOutput());}
        return 2;
    }catch(Exception e){Console.Error.WriteLine("chrix: "+e.GetBaseException().Message);return 1;}}
}
