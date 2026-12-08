// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;

namespace Chrix.Product;

// A guest pathname and argv are data, never a shell command. The broker revalidates
// the complete envelope before admission; the guest checks it again before execv.
internal static class GuestProgram
{
    const int MetaLimit=12288,InputLimit=49152,ArgLimit=64;
    static readonly UTF8Encoding Utf8=new(false,true);
    static void Require(bool ok,string message){if(!ok)throw new InvalidDataException(message);}
    static void Absolute(string path){Require(path.StartsWith('/')&&!path.Contains('\0')&&Utf8.GetByteCount(path)<=4095,"expected an absolute Linux path (max 4095 UTF-8 bytes)");}
    static void Text(BinaryWriter w,string text){Require(!text.Contains('\0'),"NUL in guest argument");var b=Utf8.GetBytes(text);Require(b.Length<=4095,"guest argument too long");w.Write((ushort)b.Length);w.Write(b);}
    internal static Operation Pack(string path,string[] args,string cwd,byte[] input,int seconds){
        Absolute(path);Absolute(cwd);Require(args.Length<=ArgLimit&&input.Length<=InputLimit&&seconds is >=1 and <=120,"guest run exceeds argument, input or timeout limit");
        using var s=new MemoryStream();using var w=new BinaryWriter(s,Utf8,true);w.Write("ARG1"u8);w.Write((ushort)args.Length);w.Write((ushort)input.Length);Text(w,cwd);
        foreach(var arg in args){Text(w,arg);Require(s.Length<=MetaLimit,"guest argument vector too large");}w.Write(input);
        return new("run",path,Convert.ToBase64String(s.ToArray()),seconds);
    }
    internal static Operation ForAbi(string abi,string path,string[] args,string cwd,byte[] input,int seconds){
        if(abi=="native")return Pack(path,args,cwd,input,seconds);
        if(abi is not ("amd64" or "i386"))throw new ArgumentException("expected native, amd64 or i386 guest ABI");
        Absolute(path);Absolute(cwd);
        return Pack("/usr/local/lib/chrix/compat-run",[abi,cwd,path,..args],"/",input,seconds);
    }
    static string ReadText(byte[] data,ref int offset){
        Require(offset+2<=data.Length,"truncated guest argument");int n=BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(offset));offset+=2;
        Require(n<=4095&&offset+n<=data.Length&&offset+n<=MetaLimit,"invalid guest argument length");var span=data.AsSpan(offset,n);
        Require(span.IndexOf((byte)0)<0,"NUL in guest argument");offset+=n;return Utf8.GetString(span);
    }
    internal static void Validate(string path,byte[] data){
        Absolute(path);Require(data.Length>=10&&data.Length<=MetaLimit+InputLimit&&data.AsSpan(0,4).SequenceEqual("ARG1"u8),"invalid structured run request");
        int argc=BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(4)),input=BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(6)),off=8;
        Require(argc<=ArgLimit&&input<=InputLimit,"guest run limit");Absolute(ReadText(data,ref off));for(int i=0;i<argc;i++)ReadText(data,ref off);
        Require(off+input==data.Length,"guest run envelope length mismatch");
    }
    internal static (byte[] Out,byte[] Err) Split(Outcome rr){
        var b=Convert.FromBase64String(rr.Base64);if(b.Length<4)throw new IOException(rr.Exit==124?"guest program deadline expired":"guest did not return a structured result; use a matching broker and guest agent");
        int n=BinaryPrimitives.ReadInt32LittleEndian(b);Require(n>=0&&n<=b.Length-4,"bad guest program output lengths");return(b[4..(4+n)],b[(4+n)..]);
    }
    internal static int Cli(string[] a){
        if(a.Length<4)throw new ArgumentException("run NAME [--cwd /DIR] [--stdin] [--timeout SECONDS] -- /PROGRAM [ARG ...]");
        int i=2,seconds=120;bool stdin=false;string cwd="/",abi="native";
        while(i<a.Length&&a[i]!="--"){switch(a[i++]){
            case "--cwd" when i<a.Length:cwd=a[i++];break;
            case "--timeout" when i<a.Length:seconds=int.Parse(a[i++]);break;
            case "--abi" when i<a.Length:abi=a[i++];break;
            case "--stdin":stdin=true;break;
            default:throw new ArgumentException("unknown or incomplete run option; use -- before the program");}}
        if(i>=a.Length-1)throw new ArgumentException("run requires -- /absolute/guest/program");string path=a[++i];var args=a[(i+1)..];
        byte[] input=[];if(stdin){using var source=Console.OpenStandardInput();var buf=new byte[InputLimit+1];int n=source.ReadAtLeast(buf,buf.Length,false);Require(n<=InputLimit,"guest stdin limit is 48 KiB");input=buf[..n];}
        var r=Workspace.Call(a[1],ForAbi(abi,path,args,cwd,input,seconds));var parts=Split(r);Console.OpenStandardOutput().Write(parts.Out);Console.OpenStandardError().Write(parts.Err);return r.Exit;
    }
}
