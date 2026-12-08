// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Chrix.Product;

// A temporary object belongs to one live guest-agent connection. An abandoned
// transfer expires in the guest; no Windows paths enter the guest protocol.
internal static class FileTransfer
{
    const int Block=49152;const long MaxFile=1L<<30;
    static readonly HashSet<string> Ops=["file-read","file-write","file-data","file-seal","file-abort"];
    internal static bool Is(string op)=>Ops.Contains(op);
    internal static void Validate(Operation o,byte[] data){
        bool begin=o.Op is "file-read" or "file-write";
        if(begin?(!o.Path.StartsWith('/')||o.Path.Length<2||o.Path.EndsWith('/')):(o.Path.Length!=32||o.Path.Any(c=>!(c>='0'&&c<='9'||c>='a'&&c<='f'))))throw new InvalidDataException("invalid guest stream path or handle");
        bool ok=o.Op switch{"file-read"=>data.Length==0,"file-write"=>data.Length==8&&BinaryPrimitives.ReadUInt64LittleEndian(data)<=(ulong)MaxFile,"file-data"=>data.Length>=8&&data.Length<=Block+8&&BinaryPrimitives.ReadUInt64LittleEndian(data)<=(ulong)MaxFile,"file-seal" or "file-abort"=>data.Length==0,_=>false};
        if(!ok)throw new InvalidDataException("invalid stream payload");
    }
    internal static byte Opcode(string op)=>op switch{"file-read"=>9,"file-write"=>10,"file-data"=>11,"file-seal"=>12,"file-abort"=>13,_=>throw new InvalidDataException()};
    internal static int Copy(string name,string host,string guest,bool upload,string? expectedId=null,bool emit=true){
        if(!guest.StartsWith('/')||guest.Length<2||guest.EndsWith('/')||guest.Contains('\0'))throw new ArgumentException("expected absolute regular-file guest path");
        string id=Workspace.Get(name,expectedId).Id;string? handle=null,stage=null;long size;FileStream? input=null,output=null;using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] Rpc(string op,string path,byte[] payload){var r=Workspace.Call(name,new(op,path,Convert.ToBase64String(payload),30),default,id);if(r.Exit!=0)throw new IOException($"{op}: guest exit {r.Exit}; destination not replaced");return Convert.FromBase64String(r.Base64);}
        byte[] Size(long n){byte[] buf=new byte[8];BinaryPrimitives.WriteInt64LittleEndian(buf,n);return buf;}
        try{
            host=Path.GetFullPath(host);byte[] hello;
            if(upload){input=new FileStream(host,FileMode.Open,FileAccess.Read,FileShare.Read);size=input.Length;if(size>MaxFile)throw new IOException("file exceeds 1 GiB limit");hello=Rpc("file-write",guest,Size(size));}
            else{if(File.Exists(host)||Directory.Exists(host))throw new IOException("destination already exists");hello=Rpc("file-read",guest,[]);}
            if(hello.Length!=24)throw new IOException("guest does not support streamed file transfer");handle=Convert.ToHexString(hello.AsSpan(0,16)).ToLowerInvariant();size=BinaryPrimitives.ReadInt64LittleEndian(hello.AsSpan(16));
            if(size<0||size>MaxFile||upload&&size!=input!.Length)throw new IOException("invalid guest file length");
            if(!upload){string temp=Path.Combine(Path.GetDirectoryName(host)!,".chrix-part-"+Guid.NewGuid().ToString("N"));output=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None);stage=temp;}
            for(long offset=0;offset<size;){int count=(int)Math.Min(Block,size-offset);if(upload){byte[] data=new byte[8+count];BinaryPrimitives.WriteInt64LittleEndian(data,offset);input!.ReadExactly(data.AsSpan(8));hash.AppendData(data.AsSpan(8));if(Rpc("file-data",handle,data).Length!=0)throw new IOException("unexpected write reply");}
                else{var data=Rpc("file-data",handle,Size(offset));if(data.Length!=count)throw new IOException("short guest file read");output!.Write(data);hash.AppendData(data);}offset+=count;}
            if(upload&&input!.ReadByte()!=-1)throw new IOException("source changed during transfer");
            if(Rpc("file-seal",handle,[]).Length!=0)throw new IOException("bad seal response");handle=null;
            if(output!=null){output.Flush(true);output.Dispose();output=null;File.Move(stage!,host,false);stage=null;}
            if(emit)Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new{bytes=size,sha256=Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant()}));return 0;
        }finally{input?.Dispose();output?.Dispose();if(handle!=null)try{Rpc("file-abort",handle,[]);}catch(IOException){}if(stage!=null)File.Delete(stage);}
    }
}
