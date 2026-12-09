// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;

namespace Chrix.Product;

// Immutable, explicitly imported distribution roots. The runtime never reaches
// GitHub or pulls an image by a user-controlled URL. Each environment owns its upper.
internal static class DistroImages
{
    internal const string Reference="v0.3.0-261202-b033dc7";
    sealed record Root(string Name,string Digest,long Bytes);
    static readonly Root[] Catalog=[
        new("alpine","2826402c876e22d1ac0fa07d9324eb66273234aaaf8e81b8b8521db517e3c395",4046848),
        new("debian","3287d779063081d036e1e616ef0b41c601736ad46ad778ad048644a26eaa7450",77791232)];
    static string Registry=>Path.Combine(Workspace.Home,".distro-images-v1");
    static Root ByName(string name)=>Catalog.FirstOrDefault(x=>x.Name==name)??throw new ArgumentException("expected alpine or debian");
    internal static string NameOf(string digest)=>Catalog.FirstOrDefault(x=>x.Digest==digest)?.Name??(RangeImageStore.TryLoad(digest,out var rm,out _)&&rm!=null?rm.Name:"default");
    static string PathOf(Root x)=>Path.Combine(Registry,x.Digest+".erofs");
    static void NotLink(string p){if(File.GetAttributes(p).HasFlag(FileAttributes.ReparsePoint))throw new IOException("linked distribution registry or image refused");}
    static void Verify(FileStream f,Root x){if(f.Length!=x.Bytes)throw new InvalidDataException("wrong distribution image size");f.Position=0;
        if(Convert.ToHexStringLower(SHA256.HashData(f))!=x.Digest)throw new InvalidDataException("distribution image SHA-256 mismatch");}
    static bool Present(Root x){if(!Directory.Exists(Registry))return false;NotLink(Registry);var p=PathOf(x);if(!File.Exists(p))return false;NotLink(p);return true;}
    internal static object List()=>new{reference=Reference,defaultImage="runtime manifest",roots=Catalog.Select(x=>new{name=x.Name,sha256=x.Digest,bytes=x.Bytes,registered=Present(x)}).ToArray()};
    internal static object Register(string name,string source){
        var x=ByName(name);using var src=new FileStream(Path.GetFullPath(source),FileMode.Open,FileAccess.Read,FileShare.Read);Verify(src,x);
        Directory.CreateDirectory(Workspace.Home);NotLink(Workspace.Home);Directory.CreateDirectory(Registry);NotLink(Registry);var final=PathOf(x);
        if(Present(x)){using var f=File.OpenRead(final);Verify(f,x);return new{name,sha256=x.Digest,added=false};}
        string tmp=Path.Combine(Registry,".pending-"+Guid.NewGuid().ToString("N"));bool created=false;
        try{using(var dst=new FileStream(tmp,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None)){created=true;src.Position=0;src.CopyTo(dst);dst.Flush(true);Verify(dst,x);}
            File.Move(tmp,final,false);created=false;return new{name,sha256=x.Digest,added=true};}
        finally{if(created)File.Delete(tmp);}
    }
    internal static string Select(string name,Assets a){
        if(name=="default")return a.RootSha;
        var rm=RangeImageStore.FindByName(name,a.Architecture);
        if(rm!=null)return rm.Sha256;
        var x=ByName(name);_=Resolve(x.Digest,a);return x.Digest;
    }
    internal static (string Path,bool Erofs,bool RangeBacked) Resolve(string digest,Assets a){
        var x=Catalog.FirstOrDefault(x=>x.Digest==digest);
        if(digest==a.RootSha)return(Workspace.Asset(a,a.Root),x!=null,false);
        if(RangeImageStore.TryLoad(digest,out var rm,out _)&&rm!=null){
            if(rm.Architecture!=a.Architecture)throw new InvalidDataException("range image architecture mismatch");
            return("range:"+rm.Sha256,rm.Format=="erofs",true);
        }
        if(x==null)throw new InvalidDataException("incompatible snapshot or base image mismatch");
        if(!Present(x))throw new IOException($"{x.Name} image not registered: chrix distro add {x.Name} IMAGE.erofs");
        return(PathOf(x),true,false); // broker independently hashes the same opened read-only stream it serves
    }
}
