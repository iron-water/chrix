// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace Chrix.Devices;

internal sealed class NinePDevice(Func<byte[],byte[]> serve):Virtio(9,1,1)
{
    static readonly byte[] Tag=[4,0,(byte)'h',(byte)'o',(byte)'s',(byte)'t'];internal long Requests;
    protected override uint Config(uint off,int width){uint v=0;for(int i=0;i<width&&off+i<Tag.Length;i++)v|=(uint)Tag[off+i]<<(8*i);return v;}
    protected override int? Handle(int index,Chain c){if(c.Count(false)<7||c.Count(false)>65536||c.Count(true)<7)throw new InvalidDataException("9P framing");var r=serve(c.Read());if(r.Length>c.Count(true))throw new InvalidDataException("short 9P reply buffer");c.Write(r);Requests++;return r.Length;}
}

// Deliberately small 9P2000.L host sharing profile. Only existing, regular, single-component files
// or directories. No symlink following, metadata mutation or host-side special file creation.
internal sealed class NinePShare(string directory,bool writable):IDisposable
{
    sealed class Fid(string name){internal string Name=name;internal FileStream? File;}
    readonly Dictionary<uint,Fid> fids=[];readonly Dictionary<string,ulong> ids=new(StringComparer.Ordinal);ulong nextId=1;
    readonly string root=Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));readonly UTF8Encoding utf=new(false,true);uint msize=65536;
    readonly Dictionary<string,SafeFileHandle> pins=new(StringComparer.OrdinalIgnoreCase);
    [DllImport("kernel32",EntryPoint="CreateFileW",SetLastError=true,CharSet=CharSet.Unicode)]static extern SafeFileHandle OpenDir(string name,uint access,uint share,nint sa,uint creation,uint flags,nint template);
    [StructLayout(LayoutKind.Sequential)]struct FileInfoWin{internal uint Attr;internal System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;internal uint Volume,High,Low,Links,IdH,IdL;}
    [DllImport("kernel32",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle f,out FileInfoWin info);
    void Guard(string path,bool directory){if(pins.ContainsKey(path))return;var h=OpenDir(path,128,directory?1u:3u,0,3,0x02200000,0);if(h.IsInvalid){var e=Marshal.GetLastWin32Error();h.Dispose();throw new P9Exception(e is 2 or 3?2:13);}if(!GetFileInformationByHandle(h,out var inf)||(inf.Attr&1024)!=0||!directory&&inf.Links!=1){h.Dispose();throw new P9Exception(13);}pins.Add(path,h);}
    static void Need(bool ok,int error){if(!ok)throw new P9Exception(error);}sealed class P9Exception(int error):Exception{internal int Err=error;}
    string Safe(string path){string rel=Path.GetRelativePath(root,path);Need(!Path.IsPathRooted(rel)&&rel!=".."&&!rel.StartsWith(".."+Path.DirectorySeparatorChar,StringComparison.Ordinal),13);
        // Pin directories without write/delete sharing throughout this request. A renamed/reparsed
        // intermediate path cannot redirect the subsequent open/create. Regular-file aliases are rejected.
        var parents=new Stack<string>();for(var d=new DirectoryInfo(root);d!=null;d=d.Parent)parents.Push(d.FullName);while(parents.Count>0)Guard(parents.Pop(),true);
        string p=root;if(rel!=".")foreach(var s in rel.Split(Path.DirectorySeparatorChar)){p=Path.Combine(p,s);Guard(p,Directory.Exists(p));}return path;}
    string Leaf(string parent,string name){if(name==".")return Safe(parent);if(name=="..")return Safe(parent==root?root:Path.GetDirectoryName(parent)!);
        Need(name.Length is >0 and <256&&!name.EndsWith('.')&&!name.EndsWith(' ')&&name.IndexOfAny(Path.GetInvalidFileNameChars())<0&&!name.Contains('/')&&!name.Contains('\\'),22);
        var stem=name.Split('.')[0].ToUpperInvariant();Need(stem is not ("CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$")&&!(stem.Length==4&&(stem.StartsWith("COM")||stem.StartsWith("LPT"))&&char.IsDigit(stem[3])),13);
        return Path.Combine(Safe(parent),name);}
    ulong Id(string name){if(!ids.TryGetValue(name,out var i)){Need(ids.Count<65536,28);ids.Add(name,i=nextId++);}return i;}
    void Qid(BinaryWriter w,string path){w.Write((byte)(Directory.Exists(path)?128:0));w.Write(0u);w.Write(Id(path));}
    Fid Get(uint id){Need(fids.TryGetValue(id,out _),9);return fids[id];}
    void Add(uint id,string p){Need(fids.Count<1024&&!fids.ContainsKey(id),16);fids.Add(id,new(p));}
    string Str(BinaryReader r){int n=r.ReadUInt16();var b=r.ReadBytes(n);Need(b.Length==n,22);return utf.GetString(b);}
    void Str(BinaryWriter w,string s){var b=utf.GetBytes(s);Need(b.Length<=65535,22);w.Write((ushort)b.Length);w.Write(b);}
    byte[] Packet(byte type,ushort tag,Action<BinaryWriter> fill){using var ms=new MemoryStream();using var w=new BinaryWriter(ms);w.Write(0u);w.Write(type);w.Write(tag);fill(w);var b=ms.ToArray();Need(b.Length<=msize,90);BinaryPrimitives.WriteUInt32LittleEndian(b,(uint)b.Length);return b;}
    public void Dispose(){foreach(var f in fids.Values)f.File?.Dispose();fids.Clear();}
    void Open(Fid f,uint flags,bool create){int mode=(int)(flags&3);Need(mode<=2,22);bool modify=create||mode!=0||(flags&(512|64))!=0;Need(!modify||writable,30);
        if(Directory.Exists(f.Name)){Need(mode==0,21);Safe(f.Name);return;}if(!create)Safe(f.Name);
        f.File?.Dispose();f.File=new FileStream(f.Name,create?FileMode.CreateNew:FileMode.Open,mode==0?FileAccess.Read:mode==1?FileAccess.Write:FileAccess.ReadWrite,FileShare.ReadWrite);if(!GetFileInformationByHandle(f.File.SafeFileHandle,out var record)||record.Links!=1||(record.Attr&1024)!=0){f.File.Dispose();f.File=null;throw new P9Exception(13);}
        if((flags&512)!=0)f.File.SetLength(0);}
    public byte[] Serve(byte[] p){ushort tag=p.Length>=7?BinaryPrimitives.ReadUInt16LittleEndian(p.AsSpan(5)):(ushort)0xffff;
        try{Need(p.Length>=7&&p.Length<=msize&&BinaryPrimitives.ReadUInt32LittleEndian(p)==p.Length,22);using var input=new MemoryStream(p,7,p.Length-7,false);using var r=new BinaryReader(input);byte type=p[4];
            return Packet((byte)(type+1),tag,w=>{switch(type){
            case 100:{uint req=r.ReadUInt32();string version=Str(r);Need(req>=256,22);Dispose();msize=Math.Min(req,65536);w.Write(msize);Str(w,version=="9P2000.L"?version:"unknown");break;}
            case 104:{uint fid=r.ReadUInt32();Need(r.ReadUInt32()==uint.MaxValue,13);Str(r);Str(r);r.ReadUInt32();Add(fid,Safe(root));Qid(w,root);break;}
            case 108:r.ReadUInt16();break;
            case 110:{uint id=r.ReadUInt32(),nid=r.ReadUInt32();int n=r.ReadUInt16();Need(n<=16,22);var f=Get(id);string path=Safe(f.Name);List<string> walked=[];
                for(int i=0;i<n;i++){string leaf=Str(r);if(walked.Count!=i)continue;string v=Leaf(path,leaf);if(!Path.Exists(v)){Need(i>0,2);continue;}path=Safe(v);walked.Add(path);}if(n==walked.Count){if(id!=nid)Add(nid,path);else{Need(f.File==null,16);f.Name=path;}}w.Write((ushort)walked.Count);foreach(string s in walked)Qid(w,s);break;}
            case 24:{var path=Safe(Get(r.ReadUInt32()).Name);r.ReadUInt64();bool dir=Directory.Exists(path);var info=dir?(FileSystemInfo)new DirectoryInfo(path):new FileInfo(path);ulong size=dir?0:(ulong)((FileInfo)info).Length;
                w.Write(0x7ffUL);Qid(w,path);w.Write((uint)((dir?0x4000:0x8000)|(dir?0x1ed:writable?0x1a4:0x124)));w.Write(0u);w.Write(0u);w.Write(1UL);w.Write(0UL);w.Write(size);w.Write(4096UL);w.Write((size+511)/512);
                foreach(var t in new[]{info.LastAccessTimeUtc,info.LastWriteTimeUtc,info.LastWriteTimeUtc,info.CreationTimeUtc}){w.Write((ulong)Math.Max(0,new DateTimeOffset(t).ToUnixTimeSeconds()));w.Write(0UL);}w.Write(0UL);w.Write(0UL);break;}
            case 12:{var f=Get(r.ReadUInt32());Open(f,r.ReadUInt32(),false);Qid(w,f.Name);w.Write(msize-24);break;}
            case 14:{Need(writable,30);var f=Get(r.ReadUInt32());string file=Leaf(f.Name,Str(r));uint flags=r.ReadUInt32();r.ReadUInt32();r.ReadUInt32();Need(!Path.Exists(file),17);var tmp=new Fid(file);Open(tmp,flags,true);f.File?.Dispose();f.File=tmp.File;f.Name=file;Qid(w,file);w.Write(msize-24);break;}
            case 116:case 118:{var f=Get(r.ReadUInt32());ulong off=r.ReadUInt64();uint n=r.ReadUInt32();Need(n<=msize-24&&off<=(ulong)long.MaxValue-n,22);Need(f.File!=null,9);if(type==116){var data=new byte[n];int got=RandomAccess.Read(f.File!.SafeFileHandle,data,(long)off);w.Write((uint)got);w.Write(data,0,got);}else{Need(writable,30);var data=r.ReadBytes((int)n);Need(data.Length==n,22);RandomAccess.Write(f.File!.SafeFileHandle,data,(long)off);w.Write(n);}break;}
            case 40:{var dir=Safe(Get(r.ReadUInt32()).Name);ulong off=r.ReadUInt64();uint lim=Math.Min(r.ReadUInt32(),msize-24);Need(Directory.Exists(dir),20);using var ms=new MemoryStream();using var records=new BinaryWriter(ms);ulong index=0;
                foreach(string file in Directory.EnumerateFileSystemEntries(dir).Take(65537)){Need(index<65536,28);if((File.GetAttributes(file)&FileAttributes.ReparsePoint)!=0)continue;if(index++<off)continue;long last=ms.Length;Qid(records,file);records.Write(index);records.Write((byte)(Directory.Exists(file)?4:8));Str(records,Path.GetFileName(file));if(ms.Length>lim){ms.SetLength(last);break;}}w.Write((uint)ms.Length);w.Write(ms.ToArray());break;}
            case 8:{Safe(Get(r.ReadUInt32()).Name);var disk=new DriveInfo(Path.GetPathRoot(root)!);w.Write(0x1021997u);w.Write(4096u);w.Write((ulong)disk.TotalSize/4096);w.Write((ulong)disk.AvailableFreeSpace/4096);w.Write((ulong)disk.AvailableFreeSpace/4096);w.Write(0UL);w.Write(0UL);w.Write(0UL);w.Write(255u);break;}
            case 50:{var f=Get(r.ReadUInt32());r.ReadUInt32();f.File?.Flush(true);break;}
            case 120:{uint id=r.ReadUInt32();Get(id).File?.Dispose();fids.Remove(id);break;}
            default:throw new P9Exception(95);}
            Need(input.Position==input.Length,22);});
        }catch(Exception ex)when(ex is P9Exception or IOException or ArgumentException or UnauthorizedAccessException or NotSupportedException){
            int errno=ex switch{P9Exception x=>x.Err,FileNotFoundException or DirectoryNotFoundException=>2,UnauthorizedAccessException=>13,EndOfStreamException=>22,NotSupportedException=>95,_=>5};return Packet(7,tag,w=>w.Write((uint)errno));}
        finally{foreach(var h in pins.Values)h.Dispose();pins.Clear();}
    }
}
