// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Chrix.G2;
internal enum Access:uint { Read, Write, Exec }
internal sealed class PageFault(ulong va, Access access):Exception { public readonly ulong Va=va;public readonly Access Access=access; }

// Offsets are guest physical offsets, never host pointers from an ELF, PTE, or kernel packet.
// The native range is obtained once from the trusted shim after its own VirtualAlloc succeeded.
internal sealed class Physical
{
    // UP only: native kernel and managed CPU never run simultaneously. Keep a bounded, coherent
    // slice-local view. Publish dirty ranges before delivering *every* event (including faults).
    sealed class DataPage {internal readonly byte[] Data=new byte[4096];internal uint Frame;internal ulong Slice;internal int Lo=4096,Hi;internal bool Listed;}
    readonly DataPage?[] data=new DataPage[4096];readonly List<DataPage> dirty=[];ulong slice=1;internal long FillCount;
    private readonly byte[]? bytes;
    private readonly IntPtr origin;
    internal readonly uint First,End,Zero;
    public Physical(byte[] memory){bytes=memory;End=(uint)memory.Length;Zero=uint.MaxValue;}
    public Physical(IntPtr root,uint first,uint end,uint zero){
        if(root==IntPtr.Zero||first%4096!=0||end%4096!=0||first>=end||end>1536U<<20||zero%4096!=0||zero>=first)throw new ArgumentException("invalid physical arena");
        origin=root;First=first;End=end;Zero=zero;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal bool Page(ulong p)=>p>=First && p+4096<=End && p<=End && (p&4095)==0;
    internal void CodeWords(uint frame,int[] into){
        if(frame==Zero){Array.Clear(into);return;}
        if(!Page(frame)||into.Length!=1024)throw new InvalidDataException("invalid code page");
        var p=data[(frame>>12)&4095];if(p!=null&&p.Frame==frame&&p.Slice==slice){Buffer.BlockCopy(p.Data,0,into,0,4096);return;}
        if(bytes!=null)Buffer.BlockCopy(bytes,(int)frame,into,0,4096);
        else Marshal.Copy(IntPtr.Add(origin,(int)frame),into,0,1024);
    }
    internal void Begin(){Flush();slice++;}
    void Commit(DataPage p){if(p.Hi<=p.Lo)return;int pos=checked((int)p.Frame+p.Lo),len=p.Hi-p.Lo;
        if(bytes!=null)Buffer.BlockCopy(p.Data,p.Lo,bytes,pos,len);else Marshal.Copy(p.Data,p.Lo,IntPtr.Add(origin,pos),len);p.Lo=4096;p.Hi=0;}
    internal void Flush(){foreach(var p in dirty){Commit(p);p.Listed=false;}dirty.Clear();}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]DataPage Data(uint addr){uint f=addr&~4095U;var p=data[(f>>12)&4095];return p!=null&&p.Frame==f&&p.Slice==slice?p:Fill(f);}
    [MethodImpl(MethodImplOptions.NoInlining)]DataPage Fill(uint frame){if(!Page(frame))throw new InvalidDataException("invalid data page");FillCount++;ref var slot=ref data[(frame>>12)&4095];var p=slot??=new DataPage();Commit(p);p.Frame=frame;p.Slice=slice;
        if(bytes!=null)Buffer.BlockCopy(bytes,(int)frame,p.Data,0,4096);else Marshal.Copy(IntPtr.Add(origin,(int)frame),p.Data,0,4096);return p;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong DataRead(uint p,int size){if((p&~4095U)==Zero)return 0;var mem=Data(p).Data;int off=(int)p&4095;return size switch{1=>mem[off],2=>BinaryPrimitives.ReadUInt16LittleEndian(mem.AsSpan(off)),4=>BinaryPrimitives.ReadUInt32LittleEndian(mem.AsSpan(off)),8=>BinaryPrimitives.ReadUInt64LittleEndian(mem.AsSpan(off)),_=>throw new ArgumentException()};}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void DataWrite(uint p,int size,ulong v){var page=Data(p);int off=(int)p&4095;var mem=page.Data;page.Lo=Math.Min(page.Lo,off);page.Hi=Math.Max(page.Hi,off+size);if(!page.Listed){dirty.Add(page);page.Listed=true;}
        switch(size){case 1:mem[off]=(byte)v;break;case 2:BinaryPrimitives.WriteUInt16LittleEndian(mem.AsSpan(off),(ushort)v);break;case 4:BinaryPrimitives.WriteUInt32LittleEndian(mem.AsSpan(off),(uint)v);break;case 8:BinaryPrimitives.WriteUInt64LittleEndian(mem.AsSpan(off),v);break;default:throw new ArgumentException();}}
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal ulong Read(uint p,int size){
        if((p&~4095U)==Zero && ((p&4095)+size)<=4096)return 0;
        if(p<First || (ulong)p+(uint)size>End)throw new InvalidDataException("outside managed physical aperture");
        if(bytes is not null){var s=bytes.AsSpan((int)p,size);return size switch {1=>s[0],2=>BinaryPrimitives.ReadUInt16LittleEndian(s),4=>BinaryPrimitives.ReadUInt32LittleEndian(s),8=>BinaryPrimitives.ReadUInt64LittleEndian(s),_=>throw new ArgumentException()};}
        return size switch {1=>Marshal.ReadByte(origin,(int)p),2=>(ushort)Marshal.ReadInt16(origin,(int)p),4=>(uint)Marshal.ReadInt32(origin,(int)p),8=>(ulong)Marshal.ReadInt64(origin,(int)p),_=>throw new ArgumentException()};
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal void Write(uint p,int size,ulong v){
        if(p<First||(ulong)p+(uint)size>End)throw new InvalidDataException("outside writable aperture");
        if(bytes is not null){var s=bytes.AsSpan((int)p,size);switch(size){case 1:s[0]=(byte)v;break;case 2:BinaryPrimitives.WriteUInt16LittleEndian(s,(ushort)v);break;case 4:BinaryPrimitives.WriteUInt32LittleEndian(s,(uint)v);break;case 8:BinaryPrimitives.WriteUInt64LittleEndian(s,v);break;default:throw new ArgumentException();}return;}
        switch(size){case 1:Marshal.WriteByte(origin,(int)p,(byte)v);break;case 2:Marshal.WriteInt16(origin,(int)p,(short)v);break;case 4:Marshal.WriteInt32(origin,(int)p,(int)v);break;case 8:Marshal.WriteInt64(origin,(int)p,(long)v);break;default:throw new ArgumentException();}
    }
}

internal sealed class Mmu(Physical ram)
{
    internal sealed class CodePage {internal readonly int[] Words=new int[1024];internal uint Frame;internal ulong Slice,Version;}
    readonly CodePage?[] codeFast=new CodePage[8192];readonly Dictionary<uint,CodePage> codeAll=new(4096);readonly ulong[] isCodeFrame=new ulong[6144];readonly int[] previous=new int[1024];ulong slice;ulong lastVa=ulong.MaxValue;CodePage? lastPage;
    internal ulong WritesToCode;internal long WalkCount,CodeReloads;internal long FillCount=>ram.FillCount;internal void BeginSlice(){ram.Begin();slice++;lastVa=ulong.MaxValue;}internal void EndSlice()=>ram.Flush();
    private struct Entry{internal ulong Tag;internal uint Frame,Generation;}
    readonly Entry[] entries=new Entry[3*4096]; uint gen=1; ulong root; ulong epoch=ulong.MaxValue;
    internal void Context(ulong pgd,ulong serial){if(pgd==root&&serial==epoch)return;root=pgd;epoch=serial;lastVa=ulong.MaxValue;if(++gen==0){Array.Clear(entries);gen=1;}}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal uint Translate(ulong va,Access access){
        ulong vpn=va>>12;ref var e=ref entries[((int)access<<12)+(int)(vpn&4095)];
        if(e.Generation!=gen||e.Tag!=vpn) e=new Entry{Frame=Walk(va,access),Generation=gen,Tag=vpn};
        return e.Frame+(uint)(va&4095);
    }
    [MethodImpl(MethodImplOptions.NoInlining)]uint Walk(ulong va,Access access){
        WalkCount++;ulong p=root;if((va>>48)!=0)throw new PageFault(va,access);
        for(int shift=39;shift>=12;shift-=9){
            if(!ram.Page(p))throw new PageFault(va,access);ulong e=ram.Read((uint)(p+((va>>shift)&511)*8),8);
            p=((e>>10)&0xfffffffffffUL)<<12;
            if((e&1)==0)break;
            if((e&14)==0){if(shift==12)break;continue;}
            ulong need=access switch{Access.Read=>0x52UL,Access.Write=>0xd4UL,_=>0x58UL};
            if(shift!=12||(e&need)!=need||(e&6)==4||(!ram.Page(p)&&!(p==ram.Zero&&access!=Access.Write)))break;
            return (uint)p;
        }
        throw new PageFault(va,access);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal CodePage Code(ulong pc)=>lastVa==pc>>12?lastPage!:LoadCode(pc);
    [MethodImpl(MethodImplOptions.NoInlining)]CodePage LoadCode(ulong pc){
        uint frame=Translate(pc,Access.Exec)&~4095U;int idx=(int)(frame>>12)&8191;var p=codeFast[idx];
        if(p==null||p.Frame!=frame){
            if(!codeAll.TryGetValue(frame,out p)){
                if(codeAll.Count>=24576){codeAll.Clear();Array.Clear(codeFast);Array.Clear(isCodeFrame);}
                p=new CodePage{Frame=frame,Version=1,Slice=slice};ram.CodeWords(frame,p.Words);
                codeAll[frame]=p;uint pg=frame>>12;isCodeFrame[pg>>6]|=1UL<<(int)(pg&63);CodeReloads++;
            }
            codeFast[idx]=p;
        }
        if(p.Slice!=slice){ram.CodeWords(frame,previous);if(!p.Words.AsSpan().SequenceEqual(previous)){previous.CopyTo(p.Words,0);p.Version++;CodeReloads++;}p.Slice=slice;}
        lastVa=pc>>12;lastPage=p;return p;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal uint Fetch(ulong pc)=>(uint)Code(pc).Words[(int)(pc>>2)&1023];
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void Modified(uint p){uint pg=p>>12;if((isCodeFrame[pg>>6]&(1UL<<(int)(pg&63)))!=0)ModifiedSlow(p&~4095U);}
    [MethodImpl(MethodImplOptions.NoInlining)]void ModifiedSlow(uint frame){if(codeAll.TryGetValue(frame,out var slot)){
        slot.Slice=ulong.MaxValue;slot.Version++;WritesToCode++;lastVa=ulong.MaxValue;}}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong Read(ulong a,int n){
        uint p=Translate(a,Access.Read);if((int)(a&4095)+n<=4096)return ram.DataRead(p,n);
        ulong v=0;for(int i=0;i<n;i++)v|=ram.DataRead(Translate(a+(uint)i,Access.Read),1)<<(8*i);return v;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void Write(ulong a,int n,ulong v){
        uint p=Translate(a,Access.Write);if((int)(a&4095)+n<=4096){ram.DataWrite(p,n,v);Modified(p);return;}
        // Probe every byte's page before writing even the first byte.
        uint p2=Translate((a|4095UL)+1,Access.Write);for(int i=0;i<n;i++)ram.DataWrite(Translate(a+(uint)i,Access.Write),1,v>>(8*i));Modified(p);Modified(p2);
    }
}
