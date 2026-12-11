// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
namespace Chrix.Product;

internal static class GuestTerminal
{
    internal static bool Is(string op)=>op is "pty-open" or "pty-io" or "pty-size" or "pty-close";
    internal static byte Opcode(string op)=>op switch{"pty-open"=>14,"pty-io"=>15,"pty-size"=>16,"pty-close"=>17,_=>throw new InvalidDataException()};
    internal static byte[] Geometry(int w,int h){if(w is <1 or >1024 || h is <1 or >1024)throw new ArgumentException("terminal dimensions 1..1024");byte[] b=new byte[4];BinaryPrimitives.WriteUInt16LittleEndian(b,(ushort)w);BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(2),(ushort)h);return b;}
    internal static void Validate(Operation op,byte[] b){
        if(op.Op=="pty-open"?op.Path!="/bin/bash":op.Path.Length!=32||op.Path.Any(c=>!(c>='0'&&c<='9'||c>='a'&&c<='f')))throw new InvalidDataException("bad terminal handle");
        bool ok=op.Op switch{"pty-open" or "pty-size"=>b.Length==4&&BinaryPrimitives.ReadUInt16LittleEndian(b) is >=1 and <=1024&&BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(2)) is >=1 and <=1024,"pty-io"=>b.Length<=4096,"pty-close"=>b.Length==0,_=>false};if(!ok)throw new InvalidDataException("invalid terminal request");
    }
    internal static byte[] Rpc(string name,string id,string op,string path,byte[] data,CancellationToken cancel=default,Control.PersistentClient? client=null){Outcome r;if(client!=null){_=Workspace.Get(name,id);r=client.Request(new(op,path,Convert.ToBase64String(data),10),cancel);}else r=Workspace.Call(name,new(op,path,Convert.ToBase64String(data),10),cancel,id);if(r.Exit!=0)throw new IOException($"{op}: guest error {r.Exit}");return Convert.FromBase64String(r.Base64);}
    internal static string Token(byte[] b){if(b.Length!=24)throw new IOException("matching PTY guest agent required");return Convert.ToHexString(b.AsSpan(0,16)).ToLowerInvariant();}
    internal sealed record Batch(int Accepted,int? Exit,byte[] Output);
    internal static Batch Parse(byte[] b,int sent){if(b.Length<12||b.Length>32780)throw new IOException("invalid PTY response");int n=BinaryPrimitives.ReadInt32LittleEndian(b),e=BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(4)),c=BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(8));if(n<0||n>sent||e is <0 or >1||(e==0?c!=-1:c is <0 or >255))throw new IOException("invalid PTY status");return new(n,e==1?c:null,b[12..]);}
    internal static object Tool()=>new{name="guest_terminal",description="Open, exchange bytes with, resize or close an owned local Linux PTY. Poll at least once per minute.",inputSchema=new{type="object",properties=new{environment=new{type="string"},action=new{type="string",@enum=new[]{"open","io","resize","close"}},handle=new{type="string"},columns=new{type="integer",minimum=1,maximum=1024},rows=new{type="integer",minimum=1,maximum=1024},inputBase64=new{type="string",maxLength=5464}},required=new[]{"environment","action"},additionalProperties=false}};
    internal static object Dispatch(string name,string id,JsonElement a,CancellationToken cancel,Control.PersistentClient? client=null){
        string action=a.GetProperty("action").GetString()??"";byte[] Size()=>Geometry(a.GetProperty("columns").GetInt32(),a.GetProperty("rows").GetInt32());
        if(action=="open")return new{handle=Token(Rpc(name,id,"pty-open","/bin/bash",Size(),cancel,client))};
        string h=a.GetProperty("handle").GetString()??"";
        if(action=="io"){byte[] data=a.TryGetProperty("inputBase64",out var input)?Convert.FromBase64String(input.GetString()??""):[];if(data.Length>4096)throw new ArgumentException("PTY input limit exceeded");var r=Parse(Rpc(name,id,"pty-io",h,data,cancel,client),data.Length);return new{accepted=r.Accepted,exit=r.Exit,outputBase64=Convert.ToBase64String(r.Output)};}
        if(action=="resize"){Rpc(name,id,"pty-size",h,Size(),cancel,client);return new{resized=true};}
        if(action=="close"){Rpc(name,id,"pty-close",h,[],cancel,client);return new{closed=true};}throw new ArgumentException("unknown terminal action");
    }
    internal static int ConsoleSession(string name){
        if(Console.IsInputRedirected||Console.IsOutputRedirected)throw new IOException("shell needs a terminal; for automation use run or the SDK terminal");
        string id=Workspace.Get(name).Id;int w=Math.Clamp(Console.WindowWidth,1,1024),h=Math.Clamp(Console.WindowHeight,1,1024);var handle=Token(Rpc(name,id,"pty-open","/bin/bash",Geometry(w,h)));
        bool old=Console.TreatControlCAsInput;var pending=new List<byte>();var stdout=Console.OpenStandardOutput();try{Console.TreatControlCAsInput=true;while(true){
            int cols=Math.Clamp(Console.WindowWidth,1,1024),rows=Math.Clamp(Console.WindowHeight,1,1024);if(cols!=w||rows!=h){Rpc(name,id,"pty-size",handle,Geometry(cols,rows));w=cols;h=rows;}
            while(pending.Count<4000&&Console.KeyAvailable){var k=Console.ReadKey(true);if(k.KeyChar=='\u001d')return 0;
                string str=k.Key switch{ConsoleKey.Enter=>"\r",ConsoleKey.Backspace=>"\x7f",ConsoleKey.UpArrow=>"\x1b[A",ConsoleKey.DownArrow=>"\x1b[B",ConsoleKey.RightArrow=>"\x1b[C",ConsoleKey.LeftArrow=>"\x1b[D",ConsoleKey.Home=>"\x1b[H",ConsoleKey.End=>"\x1b[F",ConsoleKey.Delete=>"\x1b[3~",ConsoleKey.PageUp=>"\x1b[5~",ConsoleKey.PageDown=>"\x1b[6~",_=>k.KeyChar=='\0'?"":k.KeyChar.ToString()};pending.AddRange(Encoding.UTF8.GetBytes(str));}
            var r=Parse(Rpc(name,id,"pty-io",handle,pending.ToArray()),pending.Count);pending.RemoveRange(0,r.Accepted);stdout.Write(r.Output);stdout.Flush();if(r.Exit is int code)return code;
        }}finally{Console.TreatControlCAsInput=old;try{Rpc(name,id,"pty-close",handle,[]);}catch(IOException){/* A retired instance already owns the cleanup. */}}
    }
}
