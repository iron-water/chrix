// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Product;

internal static class GuestPackage
{
    internal static int Install(string name,string file){
        string id=Workspace.Get(name).Id,ext=Path.GetExtension(file).ToLowerInvariant();if(ext is not (".apk" or ".deb"))throw new ArgumentException("expected a local trusted .apk or .deb; other formats are not executed");
        // An open read-only source handle denies replacement while it is hashed and transferred.
        using var src=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read);string digest=Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(src));
        string dest="/tmp/.chrix-pkg-"+Guid.NewGuid().ToString("N")+ext;
        (int Code,byte[] Out,byte[] Err) Run(string path,string[] args){var r=Workspace.Call(name,GuestProgram.Pack(path,args,"/",[],120),default,id);var x=GuestProgram.Split(r);return(r.Exit,x.Out,x.Err);}
        FileTransfer.Copy(name,file,dest,true,id,false);try{
            var check=Run("/bin/sh",["-c","exec sha256sum \"$1\"","chrix",dest]);if(check.Code!=0||!System.Text.Encoding.ASCII.GetString(check.Out).StartsWith(digest+" ",StringComparison.Ordinal))throw new IOException("guest package bytes did not match before installation");
            var r=ext==".deb"?Run("/usr/bin/dpkg",["--install",dest]):Run("/sbin/apk",["--no-network","add",dest]);
            Console.OpenStandardOutput().Write(r.Out);Console.OpenStandardError().Write(r.Err);return r.Code;
        }finally{try{var clean=Run("/bin/sh",["-c","exec rm -f -- \"$1\"","chrix",dest]);if(clean.Code!=0)Console.Error.WriteLine("chrix: unable to remove this guest's temporary package "+dest);}catch(IOException){Console.Error.WriteLine("chrix: guest disconnected; temporary package may remain at "+dest);}}
    }
}
