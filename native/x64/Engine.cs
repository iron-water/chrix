// SPDX-License-Identifier: GPL-2.0-or-later
// Bring-up interpreter, UP only. Never execute guest bytes on the host CPU. Unknown encodings
// trap at the original RIP. Each fetch checks EXEC, each operand checks its own permission.
using System.Buffers.Binary;
using System.Diagnostics;
using System.Numerics;
using System.Runtime.CompilerServices;
using Chrix.G2;
namespace Chrix.X64;

internal sealed partial class Cpu(Physical ram)
{
    internal readonly Mmu M=new(ram);internal readonly byte[] Packet=new byte[800];
    readonly ulong[] r=new ulong[16];ulong rip,cur,fs,gs,segment;uint flags;byte rex,segPrefix;int width;bool hasRex,addr32;
    internal ulong Left,Count,Steps,Address,Instruction;internal uint Direction;internal bool DiagnoseSyscalls{get;set;}readonly HashSet<long> reportedSyscalls=[];
    // Debugging a trusted image only: translate the bytes *already consumed* by
    // its first failed decode. Never inspect past the fault or log registers.
    internal bool ReportFirstUnknown;
    void Unknown(){if(!ReportFirstUnknown)return;ReportFirstUnknown=false;
        int n=(int)Math.Min(cur-rip,15);Span<byte> bytes=stackalloc byte[n];for(int i=0;i<n;i++){ulong p=rip+(uint)i;bytes[i]=(byte)(M.Fetch(p)>>(int)((p&3)*8));}
        Console.Error.WriteLine($"[x64-decode] rip=0x{rip:x} consumed={Convert.ToHexString(bytes)}");}
    const uint CF=1,PF=4,AF=16,ZF=64,SF=128,OF=2048;
    sealed class Unsupported:Exception;
    ulong Field(int i)=>BinaryPrimitives.ReadUInt64LittleEndian(Packet.AsSpan(i));
    void Put(int i,ulong n)=>BinaryPrimitives.WriteUInt64LittleEndian(Packet.AsSpan(i),n);
    void Load(){for(int i=0;i<16;i++)r[i]=Field(i switch{0=>0,4=>248,_=>(9+i)*8});rip=Field(256);flags=BinaryPrimitives.ReadUInt32LittleEndian(Packet.AsSpan(264));fs=Field(280);gs=Field(27*8);}
    void Store(){for(int i=0;i<16;i++)Put(i switch{0=>0,4=>248,_=>(9+i)*8},r[i]);Put(256,rip);BinaryPrimitives.WriteUInt32LittleEndian(Packet.AsSpan(264),flags);}
    // UP instruction bytes use the same checked, coherent executable-page view as
    // ARM64. Never access the next guest page until the decoder actually needs it.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]byte Next(){if(cur-rip>=15)throw new Unsupported();ulong p=cur;uint word=M.Fetch(p);cur=p+1;return (byte)(word>>(8*(int)(p&3)));}
    ulong Imm(int n){
        if((cur&4095)+(uint)n<=4096 && cur-rip+(uint)n<=15){var words=M.Code(cur).Words;int i=(int)(cur>>2)&1023,shift=(int)(cur&3)*8;
            ulong v=(uint)words[i]>>shift;if(shift+8*n>32)v|=(ulong)(uint)words[i+1]<<(32-shift);
            if(shift+8*n>64)v|=(ulong)(uint)words[i+2]<<(64-shift);cur+=(uint)n;return v&Mask(n);}
        ulong slow=0;for(int i=0;i<n;i++)slow|=(ulong)Next()<<(8*i);return slow;
    }
    static ulong Sign(ulong x,int n)=>n switch{1=>(ulong)(long)(sbyte)x,2=>(ulong)(long)(short)x,4=>(ulong)(long)(int)x,_=>x};
    static ulong Mask(int n)=>n==8?ulong.MaxValue:(1UL<<(n*8))-1;
    readonly record struct Operand(int Reg,ulong Base,bool Rip=false,bool Stack=false);
    Operand Mod(int spec){int mod=spec>>6,rm=spec&7,baseReg=rm+((rex&1)<<3);if(mod==3)return new(baseReg,0);
        ulong a=0;bool rel=false,stack=false;if(rm==4){int sib=Next(),idx=(sib>>3&7)+((rex&2)<<2),bp=sib&7;if(idx!=4)a=r[idx]<<(sib>>6);if(bp==5&&mod==0)a+=Sign(Imm(4),4);else{int b=bp+((rex&1)<<3);a+=r[b];stack=b is 4 or 5;}}
        else if(rm==5&&mod==0){a=Sign(Imm(4),4);rel=true;}else{a=r[baseReg];stack=baseReg==5;}
        if(mod==1)a+=Sign(Imm(1),1);if(mod==2)a+=Sign(Imm(4),4);return new(-1,a,rel,stack);}
    int Ext(int s)=>(s>>3&7)+((rex&4)<<1);
    ulong Addr(Operand o){ulong a=o.Base+(o.Rip?cur:0);return addr32?(uint)a:a;}
    bool High(Operand o)=>width==1&&!hasRex&&o.Reg is >=4 and <=7;
    ulong Get(Operand o)=>o.Reg<0?M.Read(segment+Addr(o),width):High(o)?(r[o.Reg-4]>>8)&255:r[o.Reg]&Mask(width);
    void Set(Operand o,ulong v){v&=Mask(width);if(o.Reg<0)M.Write(segment+Addr(o),width,v);else if(High(o))r[o.Reg-4]=(r[o.Reg-4]&~0xff00UL)|(v<<8);else r[o.Reg]=width<4?(r[o.Reg]&~Mask(width))|v:v;}
    void Exchange(Operand rm,Operand rg){ulong a=Get(rm),b=Get(rg);Set(rm,b);Set(rg,a);} // UP: no intervening handoff
    void ProbeWrite(Operand rm){if(rm.Reg>=0)return;ulong a=segment+Addr(rm);M.Translate(a,Access.Write);if((a&4095)+(uint)width>4096)M.Translate((a|4095UL)+1,Access.Write);}
    void CompareExchange(byte op,bool locked){if(op==0xb0)width=1;byte spec=Next();var rm=Mod(spec);if(locked&&rm.Reg>=0)throw new Unsupported();ProbeWrite(rm);
        var acc=new Operand(0,0);ulong old=Get(rm),src=Get(new(Ext(spec),0)),a=Get(acc);Alu(7,acc,old);
        if(a==old)Set(rm,src);else{if(rm.Reg<0)Set(rm,old);Set(acc,old);}}
    void CompareExchange8(){byte spec=Next();if(spec>=0xc0||(spec&56)!=8||(rex&8)!=0)throw new Unsupported();var rm=Mod(spec);width=8;ProbeWrite(rm);
        ulong old=Get(rm),match=((ulong)(uint)r[2]<<32)|(uint)r[0];bool same=old==match;
        Set(rm,same?((ulong)(uint)r[1]<<32)|(uint)r[3]:old);if(!same){r[0]=(uint)old;r[2]=old>>32;}flags=(flags&~ZF)|(same?ZF:0);}
    void Xadd(byte op,bool locked){byte spec=Next();if(locked&&spec>=0xc0)throw new Unsupported();if(op==0xc0)width=1;var dst=Mod(spec);var src=new Operand(Ext(spec),0);ProbeWrite(dst);ulong old=Get(dst),add=Get(src);Alu(0,dst,add);if(dst.Reg!=src.Reg)Set(src,old);}
    void BitString(byte op,bool locked){byte spec=Next();int k=op==0xba?spec>>3&7:op switch{0xa3=>4,0xab=>5,0xb3=>6,_=>7};if(k<4||locked&&(spec>=0xc0||k==4))throw new Unsupported();var dst=Mod(spec);ulong index=op==0xba?Next():r[Ext(spec)];int bit=(int)index&(width*8-1);
        if(op!=0xba&&dst.Reg<0){long word=(long)Sign(index,width)>>(width==8?6:width==4?5:4);dst=dst with{Base=dst.Base+unchecked((ulong)(word*width))};}
        if(k!=4)ProbeWrite(dst);ulong v=Get(dst),mask=1UL<<bit;if(k!=4)Set(dst,k==5?v|mask:k==6?v&~mask:v^mask);flags=(flags&~CF)|(uint)((v>>bit)&1);}
    void Locked(byte op){if(op==0x0f){byte second=Next();if(second==0xc7){CompareExchange8();return;}if(second is 0xc0 or 0xc1){Xadd(second,true);return;}if(second is 0xba or 0xab or 0xb3 or 0xbb){BitString(second,true);return;}if(second is not (0xb0 or 0xb1))throw new Unsupported();CompareExchange(second,true);return;}
        if(op<=0x31&&(op&7)<=1){byte m=Next();if(m>=0xc0)throw new Unsupported();var dest=Mod(m);if((op&1)==0)width=1;ulong right=Get(new(Ext(m),0));ProbeWrite(dest);Alu(op>>3,dest,right);return;}
        if(op is 0xff or 0xfe){byte m=Next();int sub=m>>3&7;if(m>=0xc0||sub>1)throw new Unsupported();if(op==0xfe)width=1;var dest=Mod(m);ProbeWrite(dest);Alu(sub==0?0:5,dest,1,true);return;}
        if(op is not (0x80 or 0x81 or 0x83))throw new Unsupported();byte spec=Next();int k=spec>>3&7;if(spec>=0xc0||k==7)throw new Unsupported();var rm=Mod(spec);
        if(op==0x80)width=1;int n=op is 0x80 or 0x83?1:Math.Min(4,width);ulong b=Sign(Imm(n),n);ProbeWrite(rm);Alu(k,rm,b);} // UP: no kernel/CPU handoff within RMW
    // AMD64 XMM0..15 occupy kw_regs.v[0..15] in the kernel-owned 800-byte task packet.
    // No worker-local vector cache: scheduling two threads sharing a PGD must not share XMM.
    static int XmmSlot(int reg)=>288+16*reg;
    sealed class VectorAlignment(ulong address,Access access):Exception {internal readonly ulong Address=address;internal readonly Access Access=access;}
    (ulong Lo,ulong Hi) ReadXmm(Operand src,bool aligned=false){
        if(src.Reg>=0){int off=XmmSlot(src.Reg);return (Field(off),Field(off+8));}
        ulong a=segment+Addr(src);
        if(aligned&&(a&15)!=0)throw new VectorAlignment(a,Access.Read); // #GP before paging
        return (M.Read(a,8),M.Read(a+8,8)); // complete both reads before changing a register
    }
    void WriteXmm(Operand dst,(ulong Lo,ulong Hi) v,bool aligned=false){
        if(dst.Reg>=0){int off=XmmSlot(dst.Reg);Put(off,v.Lo);Put(off+8,v.Hi);return;}
        ulong a=segment+Addr(dst);
        if(aligned&&(a&15)!=0)throw new VectorAlignment(a,Access.Write);
        if((a&4095)>4080){M.Translate(a,Access.Write);M.Translate((a|4095UL)+1,Access.Write);}
        M.Write(a,8,v.Lo);M.Write(a+8,8,v.Hi);
    }
    void VectorMove(bool store,bool aligned=false){byte spec=Next();var rm=Mod(spec);var reg=new Operand(Ext(spec),0);
        if(store)WriteXmm(rm,ReadXmm(reg),aligned);else WriteXmm(reg,ReadXmm(rm,aligned));}
    void MoveIntXmm(bool store){byte spec=Next();var rm=Mod(spec);var reg=new Operand(Ext(spec),0);
        width=(rex&8)!=0?8:4;if(store)Set(rm,ReadXmm(reg).Lo);else WriteXmm(reg,(Get(rm),0));}
    void MoveLowQ(bool store){byte spec=Next();var rm=Mod(spec);var x=new Operand(Ext(spec),0);
        if(!store)(rm,x)=(x,rm);
        ulong val=x.Reg>=0?ReadXmm(x).Lo:M.Read(segment+Addr(x),8);
        if(rm.Reg>=0)WriteXmm(rm,(val,0));else M.Write(segment+Addr(rm),8,val);}
    static UInt128 Bits((ulong Lo,ulong Hi) x)=>((UInt128)x.Hi<<64)|x.Lo;
    static (ulong Lo,ulong Hi) Halves(UInt128 x)=>((ulong)x,(ulong)(x>>64));
    // Shared value semantics, not shared register banks: MMX aliases physical x87 registers;
    // the 66-prefixed SSE2 forms use independent, twice-as-wide XMM registers.
    static bool OriginalMmxBinary(byte op)=>op is >=0x60 and <=0x6b or >=0x74 and <=0x76
        or 0xd1 or 0xd2 or 0xd3 or 0xd5 or 0xd8 or 0xd9 or 0xdb or 0xdc or 0xdd or 0xdf
        or 0xe1 or 0xe2 or 0xe5 or 0xe8 or 0xe9 or 0xeb or 0xec or 0xed or 0xef
        or 0xf1 or 0xf2 or 0xf3 or 0xf5 or 0xf8 or 0xf9 or 0xfa or 0xfc or 0xfd or 0xfe;
    static ulong Lane(UInt128 v,int i,int bits)=>(ulong)(v>>(i*bits))&Mask(bits/8);
    static long SignedLane(ulong v,int bits)=>(long)(v<<(64-bits))>>(64-bits);
    static ulong Saturate(long n,int bits,bool signed)=>signed?(ulong)Math.Clamp(n,-(1L<<(bits-1)),(1L<<(bits-1))-1):
        (ulong)Math.Clamp(n,0L,(long)Mask(bits/8));
    static UInt128 PackedResult(byte op,UInt128 a,UInt128 b,int size){
        int total=size*8;
        if(op is 0xdb or 0xdf or 0xeb or 0xef)return op switch{0xdb=>a&b,0xdf=>~a&b,0xeb=>a|b,_=>a^b};
        UInt128 z=0;
        if(op is 0x60 or 0x61 or 0x62 or >=0x68 and <=0x6a or 0x6c or 0x6d){
            int bits=op>=0x6c?64:8<<(op&3),half=total/(2*bits),first=op is >=0x68 and <=0x6a or 0x6d?half:0;
            for(int i=0;i<half;i++)z|=((UInt128)Lane(a,first+i,bits)|((UInt128)Lane(b,first+i,bits)<<bits))<<(2*i*bits);
        }else if(op is 0x63 or 0x67 or 0x6b){
            int bits=op==0x6b?16:8,half=total/(bits*2);ulong mask=Mask(bits/8);
            for(int i=0;i<2*half;i++){long n=SignedLane(Lane(i<half?a:b,i%half,bits*2),bits*2);z|=(UInt128)(Saturate(n,bits,op!=0x67)&mask)<<(i*bits);}
        }else if(op is >=0xd1 and <=0xd3 or 0xe1 or 0xe2 or >=0xf1 and <=0xf3){
            int bits=8<<(op&3);ulong n=(ulong)b,mask=Mask(bits/8);
            for(int i=0;i<total/bits;i++){ulong x=Lane(a,i,bits);ulong v=(op&0xf0)==0xe0?(ulong)(SignedLane(x,bits)>>(int)Math.Min(n,(ulong)bits-1)):
                n>=(uint)bits?0:(op&0xf0)==0xd0?x>>(int)n:x<<(int)n;z|=(UInt128)(v&mask)<<(i*bits);}
        }else if(op==0xf5){
            for(int i=0;i<total/32;i++){int p=i*2;long v=SignedLane(Lane(a,p,16),16)*SignedLane(Lane(b,p,16),16)
                    +SignedLane(Lane(a,p+1,16),16)*SignedLane(Lane(b,p+1,16),16);z|=(UInt128)(uint)v<<(i*32);}
        }else if(op==0xf4){for(int i=0;i<total/64;i++)z|=(UInt128)(Lane(a,i*2,32)*Lane(b,i*2,32))<<(64*i);
        }else if(op==0xf6){for(int i=0;i<total/8;i++)z+=(UInt128)(uint)Math.Abs((int)Lane(a,i,8)-(int)Lane(b,i,8))<<(64*(i/8));
        }else{
            int bits=op switch{0x65 or 0x75 or 0xd5 or 0xd9 or 0xdd or 0xe3 or 0xe4 or 0xe5 or 0xe9 or 0xea or 0xed or 0xee or 0xf9 or 0xfd=>16,
                0x66 or 0x76 or 0xfa or 0xfe=>32,0xd4 or 0xfb=>64,_=>8};ulong mask=Mask(bits/8);
            for(int i=0;i<total/bits;i++){ulong x=Lane(a,i,bits),y=Lane(b,i,bits);long sx=SignedLane(x,bits),sy=SignedLane(y,bits);
                ulong v=op switch{0xfc or 0xfd or 0xfe or 0xd4=>x+y,0xf8 or 0xf9 or 0xfa or 0xfb=>x-y,
                    0xdc or 0xdd=>Saturate((long)x+(long)y,bits,false),0xd8 or 0xd9=>Saturate((long)x-(long)y,bits,false),
                    0xec or 0xed=>Saturate(sx+sy,bits,true),0xe8 or 0xe9=>Saturate(sx-sy,bits,true),
                    0x64 or 0x65 or 0x66=>sx>sy?mask:0,0x74 or 0x75 or 0x76=>x==y?mask:0,
                    0xd5=>x*y,0xe5=>(ulong)((sx*sy)>>16),0xe4=>(x*y)>>16,0xe0 or 0xe3=>(x+y+1)/2,
                    0xda=>Math.Min(x,y),0xde=>Math.Max(x,y),0xea=>(ulong)Math.Min(sx,sy),0xee=>(ulong)Math.Max(sx,sy),_=>throw new Unsupported()};z|=(UInt128)(v&mask)<<(i*bits);}
        }return z;}

    // FXStack stores FXSAVE's *logical* ST(0)..ST(7); MMn always denotes physical Rn.
    const uint MmxTrapAbi=0x58465032; // XFP2 in kw_regs._pad: paired #MF, #AC and #SS delivery
    const uint SimdTrapAbi=0x58465033; // XFP3 also distinguishes SIMD #XM (vector 19)
    const ulong MmxFaultTag=0x584436344d460000UL;
    const ulong SimdFaultTag=0x58443634584d0000UL;
    const ulong AddressTrapTag=0x5844363441440000UL;
    sealed class PendingX87(uint bits):Exception {internal readonly uint Bits=bits;}
    sealed class SimdFault(uint bits):Exception {internal readonly uint Bits=bits;}
    sealed class AddressTrap(uint vector):Exception {internal readonly uint Vector=vector;}
    int Top=>(Packet[FxEnv+3]>>3)&7;
    void WaitX87(){uint faults=(uint)(Packet[FxEnv+2]&~Packet[FxEnv]&63);if(faults!=0)throw new PendingX87(faults);}
    ulong FpuAddress(Operand rm,int n,Access access){ulong a=segment+Addr(rm);
        static bool Canon(ulong v)=>((long)v>>47) is 0 or -1;
        if(!Canon(a)||!Canon(a+(uint)n-1)){if(rm.Stack&&segPrefix is not (0x64 or 0x65))throw new AddressTrap(12);throw new VectorAlignment(a,access);}
        if((flags&0x40000)!=0&&(a&(uint)(n-1))!=0)throw new AddressTrap(17);return a;}
    ulong Mm(int physical)=>Field(FxStack+16*((physical-Top)&7));
    void ZeroTop(){int top=Top;if(top==0)return;Span<byte> slots=stackalloc byte[128];Packet.AsSpan(FxStack,128).CopyTo(slots);
        for(int phys=0;phys<8;phys++)slots.Slice(((phys-top)&7)*16,16).CopyTo(Packet.AsSpan(FxStack+phys*16));Packet[FxEnv+3]&=0xc7;}
    void FinishMmx(int dst,ulong result){ZeroTop();Packet[FxEnv+4]=0xff;if(dst<0)return;int off=FxStack+16*dst;Put(off,result);
        BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(off+8),0xffff);}
    void MmxMove(byte op){byte spec=Next();var rm=Mod(spec);int reg=spec>>3&7;WaitX87();
        width=(op&1)!=0||(rex&8)!=0?8:4;bool gpr=(op&1)==0,store=(op&0x10)!=0;
        if(!store){ulong v=rm.Reg<0?M.Read(FpuAddress(rm,width,Access.Read),width):gpr?Get(rm):Mm(rm.Reg&7);FinishMmx(reg,v);return;}
        ulong src=Mm(reg);if(rm.Reg>=0&&!gpr)FinishMmx(rm.Reg&7,src);
        else if(rm.Reg<0){ulong a=FpuAddress(rm,width,Access.Write);ZeroTop();M.Write(a,width,src);FinishMmx(-1,0);} // store #PF normalizes TOP; #GP/#AC do not
        else{Set(rm,src);FinishMmx(-1,0);}
    }
    void PackedBinary(byte op,bool xmm){byte spec=Next();var rm=Mod(spec);
        if(xmm){var dst=new Operand(Ext(spec),0);var b=Bits(ReadXmm(rm,true));WriteXmm(dst,Halves(PackedResult(op,Bits(ReadXmm(dst)),b,16)));}
        else{int dst=spec>>3&7;WaitX87();int n=op is >=0x60 and <=0x62?4:8;ulong b=rm.Reg>=0?Mm(rm.Reg&7):M.Read(FpuAddress(rm,n,Access.Read),n);
            FinishMmx(dst,(ulong)PackedResult(op,Mm(dst),b,8));}}
    void PackedImmediate(byte op,bool xmm){byte spec=Next();if(spec<0xc0)throw new Unsupported();int sub=spec>>3&7,n=Next();
        if(xmm&&op==0x73&&sub is 3 or 7){var dst=Mod(spec);var v=Bits(ReadXmm(dst));WriteXmm(dst,Halves(n>=16?0:sub==3?v>>(8*n):v<<(8*n)));return;}
        byte shift=(byte)((sub switch{2=>0xd0,4 when op!=0x73=>0xe0,6=>0xf0,_=>throw new Unsupported()})+(op&3));
        if(xmm){var dst=Mod(spec);WriteXmm(dst,Halves(PackedResult(shift,Bits(ReadXmm(dst)),(uint)n,16)));}
        else{WaitX87();int dst=spec&7;FinishMmx(dst,(ulong)PackedResult(shift,Mm(dst),(uint)n,8));}}
    ushort Fsw {get=>BinaryPrimitives.ReadUInt16LittleEndian(Packet.AsSpan(FxEnv+2));set=>BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv+2),value);}
    void X87Control(byte op){byte spec=Next();
        if(op==0xdb&&spec==0xe3){ZeroTop();Packet.AsSpan(FxEnv,24).Clear();BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv),0x37f);return;}
        if(op==0xdb&&spec==0xe2){Fsw&=0x7f00;return;} // FNCLEX incl. SF/ES/B, no wait
        if(op==0xdf&&spec==0xe0){r[0]=(r[0]&~0xffffUL)|Fsw;return;}
        int sub=spec>>3&7;if(spec>=0xc0||!(op==0xd9&&sub is 5 or 7||op==0xdd&&sub==7)){X87Data(op,spec);return;}var rm=Mod(spec);
        if(sub==5){WaitX87();ushort cw=(ushort)((M.Read(FpuAddress(rm,2,Access.Read),2)&0x1f3f)|0x40);
            BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv),cw);ushort fsw=Fsw;Fsw=(ushort)((fsw&~0x8080)|((fsw&~cw&63)!=0?0x8080:0));}
        else M.Write(FpuAddress(rm,2,Access.Write),2,op==0xdd?Fsw:BinaryPrimitives.ReadUInt16LittleEndian(Packet.AsSpan(FxEnv)));}
    void ShuffleDwords(){byte spec=Next();var rm=Mod(spec);int n=Next();UInt128 src=Bits(ReadXmm(rm,true)),z=0;for(int i=0;i<4;i++)z|=(UInt128)(uint)(src>>(32*(n>>(i*2)&3)))<<(i*32);WriteXmm(new(Ext(spec),0),Halves(z));}
    void ShuffleWords(bool high){byte spec=Next();var rm=Mod(spec);int ctl=Next();var src=ReadXmm(rm,true);ulong v=high?src.Hi:src.Lo,z=0;for(int i=0;i<4;i++)z|=(v>>(16*(ctl>>(2*i)&3))&65535)<<(16*i);WriteXmm(new(Ext(spec),0),high?(src.Lo,z):(z,src.Hi));}
    void ByteMask(){byte spec=Next();if(spec<0xc0)throw new Unsupported();var v=Bits(ReadXmm(Mod(spec)));uint result=0;for(int i=0;i<16;i++)result|=(uint)(v>>(i*8+7)&1)<<i;r[Ext(spec)]=result;}
    void MoveHalf(byte op,bool pd){byte spec=Next();var rm=Mod(spec);var x=new Operand(Ext(spec),0);var v=ReadXmm(x);bool high=(op&4)!=0;
        if((op&1)!=0){if(rm.Reg>=0)throw new Unsupported();M.Write(segment+Addr(rm),8,high?v.Hi:v.Lo);return;}
        if(pd&&rm.Reg>=0)throw new Unsupported();ulong value=rm.Reg<0?M.Read(segment+Addr(rm),8):high?ReadXmm(rm).Lo:ReadXmm(rm).Hi;
        WriteXmm(x,high?(v.Lo,value):(value,v.Hi));}
    // First 16 wire vector slots are XMM. The next ten preserve the legacy FPU
    // environment and 8x80-bit aliased ST/MM slots for FXSAVE/signal round trips.
    // MMX is enumerated only with the matching trap ABI; there is no full x87, XSAVE or AVX unit.
    const int FxEnv=544,FxStack=576;const uint MxcsrMask=0xffbf;
    void FxState(){byte spec=Next();int group=spec>>3&7;if(spec>=0xc0||group>3)throw new Unsupported();var rm=Mod(spec);ulong a=segment+Addr(rm);
        if(group>=2){if(group==2){uint value=(uint)M.Read(a,4);if((value&~MxcsrMask)!=0)throw new VectorAlignment(a,Access.Read);PutMxcsr(value);}else M.Write(a,4,GetMxcsr());return;}
        bool save=group==0;Access access=save?Access.Write:Access.Read;if((a&15)!=0)throw new VectorAlignment(a,access);
        // Architectural area is 512 bytes; the SW-reserved tail [464,512) is not written.
        // Stage the defined fields; failed loads never partially restore a task's state.
        Span<byte> fx=stackalloc byte[416];
        if(save){Packet.AsSpan(FxEnv,24).CopyTo(fx);if((rex&8)==0){fx.Slice(12,4).Clear();fx.Slice(20,4).Clear();}
            BinaryPrimitives.WriteUInt32LittleEndian(fx[24..],GetMxcsr());BinaryPrimitives.WriteUInt32LittleEndian(fx[28..],MxcsrMask);
            Packet.AsSpan(FxStack,128).CopyTo(fx[32..]);Packet.AsSpan(288,256).CopyTo(fx[160..]);
            M.Translate(a,access);if((a&4095)+(uint)fx.Length>4096)M.Translate((a|4095UL)+1,access);
            for(int i=0;i<fx.Length;i+=8)M.Write(a+(uint)i,8,BinaryPrimitives.ReadUInt64LittleEndian(fx[i..]));
        }else{for(int i=0;i<fx.Length;i+=8)BinaryPrimitives.WriteUInt64LittleEndian(fx[i..],M.Read(a+(uint)i,8));
            uint mx=BinaryPrimitives.ReadUInt32LittleEndian(fx[24..]);if((mx&~MxcsrMask)!=0)throw new VectorAlignment(a,Access.Read);
            if((rex&8)==0){fx.Slice(12,4).Clear();fx.Slice(20,4).Clear();}fx[5]=0;
            for(int i=0;i<8;i++)fx.Slice(32+i*16+10,6).Clear();fx[..24].CopyTo(Packet.AsSpan(FxEnv));fx.Slice(32,128).CopyTo(Packet.AsSpan(FxStack));
            fx[160..].CopyTo(Packet.AsSpan(288));PutMxcsr(mx);}}
    uint GetMxcsr()=>BinaryPrimitives.ReadUInt32LittleEndian(Packet.AsSpan(268));
    void PutMxcsr(uint v)=>BinaryPrimitives.WriteUInt32LittleEndian(Packet.AsSpan(268),v);
    ulong sliceDeadline;
    sealed class StringInterrupt:Exception;
    void StringMove(byte op,bool repeat){if((op&1)==0)width=1;bool move=(op&0xfe)==0xa4;ulong delta=(flags&0x400)!=0?0UL-(uint)width:(uint)width;
        for(int i=0;!repeat||r[1]!=0;i++){if(i==4096||(i!=0&&(i&63)==0&&(ulong)Stopwatch.GetTimestamp()>=sliceDeadline))throw new StringInterrupt();
            ulong v=move?M.Read(segment+r[6],width):r[0];M.Write(r[7],width,v);if(move)r[6]+=delta;r[7]+=delta;if(!repeat)break;r[1]--;}}
    uint ResultFlags(ulong raw){ulong v=raw&Mask(width),sign=1UL<<(width*8-1);return (v==0?ZF:0)|((v&sign)!=0?SF:0)|((BitOperations.PopCount((uint)(byte)v)&1)==0?PF:0);}
    void Alu(int k,Operand dst,ulong b,bool preserveCarry=false){ulong a=Get(dst),mask=Mask(width),s=1UL<<(8*width-1);b&=mask;ulong carry=k is 2 or 3?flags&CF:0;ulong value=k switch{0 or 2=>a+b+carry,1=>a|b,4=>a&b,3 or 5 or 7=>a-b-carry,6=>a^b,_=>throw new Unsupported()};ulong v=value&mask;uint f=ResultFlags(v);
        if(k is 0 or 2 or 3 or 5 or 7){bool sub=k is 3 or 5 or 7;if(sub?(UInt128)a<(UInt128)b+carry:(UInt128)a+b+carry>mask)f|=CF;if(((a^b^v)&16)!=0)f|=AF;if(((sub?a^b:~(a^b))&(a^v)&s)!=0)f|=OF;}
        if(k!=7)Set(dst,v);if(preserveCarry)f=(f&~CF)|(flags&CF);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;}
    void ScalarTest(byte op){
        if((op&1)==0)width=1;
        Operand lhs=new(0,0);ulong rhs;
        if(op is 0x84 or 0x85){byte spec=Next();lhs=Mod(spec);rhs=Get(new(Ext(spec),0));}
        else rhs=width==8?Sign(Imm(4),4):Imm(width);
        // Decode the entire instruction (RIP-relative EA includes the immediate), then
        // read the operand. No write, even for EAX; a fault must leave RFLAGS untouched.
        uint result=ResultFlags(Get(lhs)&rhs);
        flags=(flags&~(CF|PF|AF|ZF|SF|OF))|result; // CF=OF=0; choose zero for undefined AF.
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]bool Test(int c){bool s=(flags&SF)!=0,o=(flags&OF)!=0,z=(flags&ZF)!=0,cf=(flags&CF)!=0;bool yes=(c>>1) switch{0=>o,1=>cf,2=>z,3=>cf||z,4=>s,5=>(flags&PF)!=0,6=>s!=o,_=>s!=o||z};return (c&1)==0?yes:!yes;}
    void Push(ulong v){ulong a=r[4]-8;M.Write(a,8,v);r[4]=a;}
    void Multiply(ulong a,ulong b,Operand dest,bool wide,bool signed){int bits=width*8;UInt128 prod=signed?(UInt128)((Int128)(long)Sign(a,width)*(long)Sign(b,width)):(UInt128)(a&Mask(width))*(b&Mask(width));
        ulong lo=(ulong)prod&Mask(width),hi=(ulong)(prod>>bits)&Mask(width);bool overflow=signed?(Int128)prod!=(long)Sign(lo,width):hi!=0;
        if(wide&&width==1){r[0]=(r[0]&~0xffffUL)|(ushort)prod;}else{Set(dest,lo);if(wide)Set(new(2,0),hi);}
        flags=(flags&~(CF|OF))|(overflow?CF|OF:0);}
    sealed class DivideFault:Exception;
    void Divide(ulong d,bool signed){int bits=width*8;ulong mask=Mask(width);if(d==0)throw new DivideFault();
        UInt128 raw=width==1?(ushort)r[0]:((UInt128)(r[2]&mask)<<bits)|(r[0]&mask);ulong q,rem;
        if(signed){int shift=128-2*bits;Int128 a=(Int128)(raw<<shift)>>shift,b=(long)Sign(d,width);
            if(a==Int128.MinValue&&b==-1)throw new DivideFault();Int128 v=a/b,bound=(Int128)1<<(bits-1);
            if(v < -bound||v>=bound)throw new DivideFault();q=(ulong)v&mask;rem=(ulong)(a%b)&mask;
        }else{UInt128 v=raw/d;if(v>mask)throw new DivideFault();q=(ulong)v;rem=(ulong)(raw%d);}
        if(width==1)r[0]=(r[0]&~0xffffUL)|(rem<<8)|q;else{Set(new(0,0),q);Set(new(2,0),rem);}}
    void Negate(Operand rm,ulong a){ulong v=0-a;Set(rm,v);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|ResultFlags(v)|(a!=0?CF:0)|((a&15)!=0?AF:0)|(a==(1UL<<(width*8-1))?OF:0);}
    void Group3(byte op){if(op==0xf6)width=1;byte spec=Next();int k=spec>>3&7;var rm=Mod(spec);
        if(k==0){int len=Math.Min(4,width);ulong imm=Sign(Imm(len),len);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|ResultFlags(Get(rm)&imm);return;}
        if(k==1)throw new Unsupported();ulong a=Get(rm);
        if(k==2)Set(rm,~a);else if(k==3)Negate(rm,a);
        else if(k<=5)Multiply(r[0],a,new(0,0),true,k==5);else Divide(a,k==7);}
    void ScanBit(bool reverse){byte spec=Next();ulong val=Get(Mod(spec));if(val!=0)Set(new(Ext(spec),0),(uint)(reverse?63-BitOperations.LeadingZeroCount(val):BitOperations.TrailingZeroCount(val)));flags=(flags&~ZF)|(val==0?ZF:0);}
    void DoubleShift(byte op){byte spec=Next();var dst=Mod(spec);int bits=width*8,count=((op&1)==0?Next():(byte)r[1])&(bits==64?63:31);ulong a=Get(dst),b=Get(new(Ext(spec),0));if(count==0){if(width==4&&dst.Reg>=0)r[dst.Reg]=(uint)a;return;}
        bool right=(op&8)!=0;UInt128 both=right?((UInt128)b<<bits)|a:((UInt128)a<<bits)|b;ulong result=(ulong)(right?both>>count:(both<<count)>>bits)&Mask(width);
        bool cf=((both>>(right?count-1:2*bits-count))&1)!=0;uint of=count==1&&((a^result)&(1UL<<(bits-1)))!=0?OF:0;Set(dst,result);flags=(flags&~(CF|PF|SF|ZF|(count==1?OF:0)))|ResultFlags(result)|(cf?CF:0)|of;}
    void CpuId(){uint leaf=(uint)r[0];r[0]=r[1]=r[2]=r[3]=0;
        if(PairedMath){var c=hostMath!;if(leaf==0){r[0]=1;r[3]=(uint)c.Vendor.B;r[2]=(uint)c.Vendor.D;r[1]=(uint)c.Vendor.C;}
            else if(leaf==1){r[0]=(uint)c.Model.A;r[1]=(1U<<31)|(1U<<23)|(c.Isa>=1?1U:0)|(c.Isa>=2?1U<<9:0)|(c.Isa>=3?1U<<19:0)|(c.Isa>=4?1U<<20:0);r[2]=(uint)c.Model.D&0x07808111U;}
            else if(leaf==0x40000000){r[0]=0x40000000;r[3]=0x69726843;r[1]=0x72695678;r[2]=0x55504374;}
            else if(leaf==0x80000000)r[0]=0x80000001;else if(leaf==0x80000001)r[2]=(1U<<29)|(1U<<11);return;}
        // Synthetic UP CPU, not the host's CPUID. No optional AVX/XSAVE/IFUNC fast paths.
        if(leaf==0){r[0]=1;r[3]=0x69726843;r[2]=0x72695678;r[1]=0x55504374;} // ChrixVirtCPU
        else if(leaf==1){r[0]=0x600;r[2]=(1U<<4)|(1U<<8)|(1U<<15)|(1U<<24); // virtual TSC, CX8, CMOV, FXSR
            if(BinaryPrimitives.ReadUInt32LittleEndian(Packet.AsSpan(276)) is MmxTrapAbi or SimdTrapAbi)r[2]|=1U<<23;} // paired #MF-capable kernel only
        else if(leaf==0x80000000)r[0]=0x80000001;else if(leaf==0x80000001)r[2]=(1U<<29)|(1U<<11);}
    void Shift(int k,Operand dst,int n){if(k is not (0 or 1 or 2 or 3 or 4 or 5 or 7))throw new Unsupported();ulong v=Get(dst);int bits=width*8;n&=bits==64?63:31;if(n==0){if(width==4&&dst.Reg>=0)r[dst.Reg]=(uint)v;return;}ulong sign=1UL<<(bits-1),mask=Mask(width),signed=(v&sign)!=0?v|~mask:v;
        if(k<=1){int c=n%bits;ulong zrot=c==0?v:(k==0?v<<c|v>>(bits-c):v>>c|v<<(bits-c))&mask;Set(dst,zrot);bool cf=(zrot&(k==0?1UL:sign))!=0;flags=(flags&~CF)|(cf?CF:0);if(n==1){bool of=(zrot&sign)!=0^(k==0?cf:(zrot&(sign>>1))!=0);flags=(flags&~OF)|(of?OF:0);}return;}
        if(k<=3){int c=bits<32?n%(bits+1):n;UInt128 ring=((UInt128)(flags&CF)<<bits)|v;UInt128 rot=c==0?ring:(k==2?(ring<<c)|(ring>>(bits+1-c)):(ring>>c)|(ring<<(bits+1-c)));ulong zrot=(ulong)rot&mask;Set(dst,zrot);
            if(c!=0){bool cf=((rot>>bits)&1)!=0;flags=(flags&~CF)|(cf?CF:0);}
            if(n==1){bool of=((zrot&sign)!=0)^(k==2?(flags&CF)!=0:(zrot&(sign>>1))!=0);flags=(flags&~OF)|(of?OF:0);}return;}
        ulong z=(k==4?v<<n:k==5?v>>n:(ulong)((long)signed>>n))&mask;uint f=ResultFlags(z);if(n<=bits&&((k==4?v>>(bits-n):v>>(n-1))&1)!=0)f|=CF;
        if(n==1&&(k==4?((z&sign)!=0)!=((f&CF)!=0):k==5&&(v&sign)!=0))f|=OF;Set(dst,z);flags=(flags&~(CF|PF|ZF|SF|(n==1?OF:0)))|f;}
    Kind One(){cur=rip;rex=segPrefix=0;hasRex=addr32=false;segment=0;byte op=Next();
        bool locked=false,f3=false,f2=false,shortWord=false,repeat66=false;
        // Last segment override and last effective REX win. A legacy prefix after REX
        // cancels that REX. Next still enforces executable fetch and the 15-byte limit.
        while(true){
            if(op is >=0x40 and <=0x4f){hasRex=true;rex=(byte)(op-0x40);op=Next();continue;}
            if(op==0xf0)locked=true;else if(op==0xf3){f3=true;f2=false;}else if(op==0xf2){f2=true;f3=false;}else if(op==0x67)addr32=true;
            else if(op==0x66){repeat66|=shortWord;shortWord=true;}
            else if(op is 0x26 or 0x2e or 0x36 or 0x3e or 0x64 or 0x65)segPrefix=op;else break;
            hasRex=false;rex=0;op=Next();}
        segment=segPrefix==0x64?fs:segPrefix==0x65?gs:0;bool notrack=segPrefix==0x3e&&op==0xff;
        // 67 does not alter the relative displacement, stack width or target
        // width of direct branches in long mode (e.g. linker-relaxed PLT calls).
        bool relBranch=op is 0xe8 or 0xe9 or 0xeb or >=0x70 and <=0x7f;
        bool addrScalar=op<0x40 || op is >=0x50 and <=0x5f or 0x69 or 0x6b or >=0x80 and <=0x8f or >=0x90 and <=0x99 or >=0xa0 and <=0xa3 or >=0xb0 and <=0xbf or 0xc0 or 0xc1 or 0xc6 or 0xc7 or >=0xd0 and <=0xd3 or 0xf6 or 0xf7 or 0xfe or 0xff;
        bool limited=addr32&&!relBranch&&!addrScalar||segPrefix is 0x26 or 0x36||segPrefix==0x3e&&!notrack,nopOnly=repeat66||segPrefix==0x2e;
        // ELF TLS descriptors use the standard linker relaxation padding
        // 66 48 8d ... / 66 66 48 e8 ...; REX.W wins for the LEA.
        if(!locked&&!f2&&!f3&&shortWord&&((op==0x8d&&(rex&8)!=0)||op==0xe8)){shortWord=false;nopOnly=false;}
        bool control=op==0x9b||op is >=0xd8 and <=0xdf;
        if(PairedMath&&!locked){if(op is >=0xd8 and <=0xdf&&!f2&&!f3){HostX87(op,shortWord);rip=cur;return Kind.Budget;}
            if(op==0x0f&&HostSimd(f2?(shortWord?4:2):f3?3:shortWord?1:0)){rip=cur;return Kind.Budget;}}
        if(limited&&((op!=0x0f&&!control)||locked||f3||shortWord))throw new Unsupported();
        if(notrack&&(shortWord||f3))throw new Unsupported();width=(rex&8)!=0?8:shortWord?2:4;
        if(f2){if(locked||limited||nopOnly||shortWord||op!=0x0f)throw new Unsupported();byte second=Next();
            if(second is 0x2a or 0x2c or 0x2d or 0x58 or 0x59 or 0x5a or >=0x5c and <=0x5f)ScalarFp(second);
            else if(second==0x70)ShuffleWords(false);
            else if(second is 0x10 or 0x11){byte spec=Next();var rm=Mod(spec);int dst=XmmSlot(Ext(spec));if(second==0x11){if(rm.Reg>=0)Put(XmmSlot(rm.Reg),Field(dst));else M.Write(segment+Addr(rm),8,Field(dst));}
                else if(rm.Reg>=0)Put(dst,Field(XmmSlot(rm.Reg)));else{ulong v=M.Read(segment+Addr(rm),8);Put(dst,v);Put(dst+8,0);}} // MOVSD: register dest keeps upper half only for reg-to-reg
            else throw new Unsupported();}
        else if(locked){if(nopOnly||notrack||f3)throw new Unsupported();Locked(op);}
        else if(!nopOnly&&op is 0xa4 or 0xa5 or 0xaa or 0xab)StringMove(op,f3);
        else if(f3&&op is 0xc3 or 0x90 && !shortWord&&!nopOnly){if(op==0xc3){ulong v=M.Read(r[4],8);r[4]+=8;cur=v;}else if((rex&1)!=0)throw new Unsupported();} // REP RET is an ordinary near return; PAUSE is a hint on UP
        else if(f3){if(op!=0x0f||nopOnly)throw new Unsupported();byte second=Next();if(shortWord&&second!=0xb8)throw new Unsupported();
            if(second is 0x6f or 0x7f)VectorMove(second==0x7f);
            else if(second is 0x2a or 0x2c or 0x2d or 0x58 or 0x59 or 0x5a or >=0x5c and <=0x5f)ScalarFp(second,true);
            else if(second is 0x10 or 0x11){byte spec=Next();var rm=Mod(spec);int dst=XmmSlot(Ext(spec));if(second==0x11){uint v=(uint)Field(dst);if(rm.Reg>=0){int to=XmmSlot(rm.Reg);Put(to,(Field(to)&0xffffffff00000000UL)|v);}else M.Write(segment+Addr(rm),4,v);}
                else if(rm.Reg>=0)Put(dst,(Field(dst)&0xffffffff00000000UL)|(uint)Field(XmmSlot(rm.Reg)));else{ulong v=M.Read(segment+Addr(rm),4);Put(dst,v);Put(dst+8,0);}}
            else if(second==0x70)ShuffleWords(true);
            else if(second==0xb8&&PairedMath){byte spec=Next();ulong value=Get(Mod(spec));Set(new(Ext(spec),0),(uint)BitOperations.PopCount(value));flags=(flags&~(CF|OF|SF|AF|ZF|PF))|(value==0?ZF:0);}
            else if(second==0x7e)MoveLowQ(false);
            else if(second is 0xbc or 0xbd)ScanBit(second==0xbd); // legacy fallback: no BMI1/LZCNT advertised
            else if(second==0x1e){byte spec=Next();if(!(spec==0xfa&&!hasRex)&&((spec&0xf8)!=0xc8))throw new Unsupported();
                // ENDBR64 / RDSSP{D,Q}: IBT/SHSTK are disabled in this *guest*. RDSSP
                // leaves the destination intact (not zeroed); never read a host shadow stack pointer.
            }else throw new Unsupported();
        }
        else if(op==0x90&&(rex&1)==0){} // REX.B instead selects XCHG with r8, not a NOP.
        else if(control&&!shortWord){if(op==0x9b)WaitX87();else X87Control(op);}
        else if(nopOnly&&op!=0x0f)throw new Unsupported();
        else if(op is >=0x90 and <=0x97)Exchange(new((op&7)+((rex&1)<<3),0),new(0,0));
        else if(op is 0x86 or 0x87){if(op==0x86)width=1;byte spec=Next();var rm=Mod(spec);Exchange(rm,new(Ext(spec),0));}
        else if(op==0x8f){byte spec=Next();if((spec&56)!=0)throw new Unsupported();width=shortWord?2:8;ulong old=r[4],v=M.Read(old,width);r[4]=old+(uint)width;try{var dst=Mod(spec);Set(dst,v);}catch{r[4]=old;throw;}} // memory EA sees post-POP RSP; fault retains old RSP
        else if(op==0xfe){byte spec=Next();int k=spec>>3&7;if(k>1)throw new Unsupported();width=1;Alu(k==0?0:5,Mod(spec),1,true);}
        else if(op is 0x84 or 0x85 or 0xa8 or 0xa9)ScalarTest(op);
        else if(op is >=0xa0 and <=0xa3){if((op&1)==0)width=1;ulong address=segment+Imm(addr32?4:8);var ax=new Operand(0,0);if((op&2)==0)Set(ax,M.Read(address,width));else M.Write(address,width,Get(ax));}
        else if(op is 0xf6 or 0xf7)Group3(op);
        else if(op is 0x69 or 0x6b){byte spec=Next();var rm=Mod(spec);int n=op==0x6b?1:Math.Min(4,width);ulong imm=Sign(Imm(n),n);Multiply(Get(rm),imm,new(Ext(spec),0),false,true);}
        else if(op<0x40&&(op&7)<=5){int form=op&7,k=op>>3;if((form&1)==0)width=1;
            if(form>=4){int n=Math.Min(width,4);Alu(k,new(0,0),Sign(Imm(n),n));}
            else{byte spec=Next();var rm=Mod(spec);var reg=new Operand(Ext(spec),0);if(form<2)Alu(k,rm,Get(reg));else Alu(k,reg,Get(rm));}}
        else if(shortWord&&op is not (0x0f or 0x89 or 0x8b or 0x81 or 0x83 or 0xc7 or 0x98 or 0x99 or 0xc1 or 0xd1 or 0xd3 or 0xff) && op is not (>=0xb8 and <=0xbf))throw new Unsupported();
        else if(op==0x98)Set(new(0,0),Sign(r[0],width/2));
        else if(op==0x99)Set(new(2,0),(r[0]&(1UL<<(width*8-1)))!=0?ulong.MaxValue:0);
        else if(op==0xc9){ulong sp=r[5],bp=M.Read(sp,8);r[4]=sp+8;r[5]=bp;}
        else if(op is 0xfc or 0xfd)flags=(flags&~0x400U)|(op==0xfd?0x400U:0);
        else if(op is 0xf5 or 0xf8 or 0xf9)flags=op==0xf5?flags^CF:op==0xf8?flags&~CF:flags|CF;
        else if(op==0x9e)flags=(flags&~0xd5U)|((uint)(r[0]>>8)&0xd5U);
        else if(op==0x9f)r[0]=(r[0]&~0xff00UL)|(((ulong)((flags&0xd5U)|2U))<<8);
        else if(op==0x9c)Push(flags&~0x30000U);else if(op==0x9d){uint v=(uint)M.Read(r[4],8);const uint user=0x240cd5;flags=(flags&~user)|(v&user);r[4]+=8;}
        else if(op is >=0xb0 and <=0xb7){width=1;Set(new((op&7)+((rex&1)<<3),0),Next());}
        else if(op is >=0xb8 and <=0xbf)Set(new((op&7)+((rex&1)<<3),0),Imm(width));
        else if(op is >=0x50 and <=0x57)Push(r[(op&7)+((rex&1)<<3)]);
        else if(op is >=0x58 and <=0x5f){ulong v=M.Read(r[4],8);r[4]+=8;r[(op&7)+((rex&1)<<3)]=v;}
        else if(op is 0x68 or 0x6a){int n=op==0x68?4:1;Push(Sign(Imm(n),n));}
        else if(op is 0xe8 or 0xe9 or 0xeb||op is >=0x70 and <=0x7f){int n=op is 0xe8 or 0xe9?4:1;ulong d=Sign(Imm(n),n);if(op==0xe8)Push(cur);if(op>=0xe8||Test(op&15))cur+=d;}
        else if(op is 0xc3 or 0xc2){ulong args=op==0xc2?Imm(2):0;ulong v=M.Read(r[4],8);r[4]+=8+args;cur=v;}
        else if(op==0x0f){byte second=Next();bool mmx=!shortWord&&(OriginalMmxBinary(second)||second is 0x6e or 0x6f or >=0x71 and <=0x73 or 0x77 or 0x7e or 0x7f);
            if(limited&&!mmx||nopOnly&&second!=0x1f&&!mmx)throw new Unsupported();
            if(second==5){if(DiagnoseSyscalls&&reportedSyscalls.Count<128&&reportedSyscalls.Add((long)r[0]))Console.Error.WriteLine($"[x64-syscall] nr={(long)r[0]} (first use)");rip=cur;r[1]=cur;r[11]=flags; // SYSCALL clobbers rcx,r11; kernel writes RAX at offset 0.
                Put(8*8,r[0]);Put(8,r[6]);Put(16,r[2]);Put(24,r[10]);Put(32,r[8]);Put(40,r[9]);r[0]=r[7];return Kind.Syscall;}
            if(second is >=0x80 and <=0x8f&&!shortWord){ulong d=Sign(Imm(4),4);if(Test(second&15))cur+=d;}
            else if(OriginalMmxBinary(second))PackedBinary(second,shortWord);
            else if(!shortWord&&second is 0x6e or 0x6f or 0x7e or 0x7f)MmxMove(second);
            else if(!shortWord&&second==0x77){WaitX87();ZeroTop();Packet[FxEnv+4]=0;}
            else if(second is >=0x71 and <=0x73)PackedImmediate(second,shortWord);
            else if(shortWord&&second is 0x6c or 0x6d or 0xd4 or 0xda or 0xde or 0xe0 or 0xe3 or 0xe4 or 0xea or 0xee or 0xf4 or 0xf6 or 0xfb)PackedBinary(second,true);
            else if(shortWord&&second==0x70)ShuffleDwords();
            else if(second==0xc6){byte spec=Next();var rm=Mod(spec);var dst=new Operand(Ext(spec),0);byte imm=Next();var a=ReadXmm(dst);var b=ReadXmm(rm,true);if(shortWord)WriteXmm(dst,((imm&1)==0?a.Lo:a.Hi,(imm&2)==0?b.Lo:b.Hi));
                else{uint Lane32((ulong Lo,ulong Hi) v,int i)=>(uint)((i<2?v.Lo:v.Hi)>>(32*(i&1)));WriteXmm(dst,(Lane32(a,imm&3)|(ulong)Lane32(a,imm>>2&3)<<32,Lane32(b,imm>>4&3)|(ulong)Lane32(b,imm>>6)<<32));}}
            else if(shortWord&&second==0xd7)ByteMask();
            else if(shortWord&&second is 0x6e or 0x7e)MoveIntXmm(second==0x7e);
            else if(shortWord&&second==0xd6)MoveLowQ(true);
            else if(second is 0x12 or 0x13 or 0x16 or 0x17)MoveHalf(second,shortWord);
            else if(second is 0x10 or 0x11 or 0x28 or 0x29)VectorMove((second&1)!=0,second>=0x28); // MOV[AU]P{S,D}
            else if(second is 0x2e or 0x2f)ScalarFp(second,!shortWord);
            else if(second is >=0x54 and <=0x57){byte spec=Next();var rm=Mod(spec);var dst=new Operand(Ext(spec),0);UInt128 a=Bits(ReadXmm(dst)),b=Bits(ReadXmm(rm,true));WriteXmm(dst,Halves(second switch{0x54=>a&b,0x55=>~a&b,0x56=>a|b,_=>a^b}));}
            else if(shortWord&&second is 0x6f or 0x7f)VectorMove(second==0x7f,true); // MOVDQA
            else if(second==0x1f){byte spec=Next();if((spec&56)!=0)throw new Unsupported();_=Mod(spec);} // /0: consume SIB/disp; no operand access
            else if(second==0x18&&!shortWord){byte spec=Next();if(spec>=0xc0||(spec&0x20)!=0)throw new Unsupported();_=Mod(spec);} // PREFETCHNTA/T0/T1/T2: hint, not a demand load
            else if(second==0x31&&!shortWord){r[0]=(uint)Count;r[2]=Count>>32;} // virtual instruction clock; not a host timing oracle
            else if(second==0xa2&&!shortWord)CpuId();
            else if(second==0xae&&!shortWord)FxState();
            else if(second==0xc7&&!shortWord)CompareExchange8();
            else if(second is >=0xc8 and <=0xcf && width!=2){var d=new Operand((second&7)+((rex&1)<<3),0);ulong v=Get(d);Set(d,width==8?BinaryPrimitives.ReverseEndianness(v):BinaryPrimitives.ReverseEndianness((uint)v));}
            else if(second==0xaf){byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);Multiply(Get(rg),Get(rm),rg,false,true);}
            else if(second is 0xa4 or 0xa5 or 0xac or 0xad)DoubleShift(second);
            else if(second is 0xb0 or 0xb1)CompareExchange(second,false);
            else if(second is 0xc0 or 0xc1)Xadd(second,false);
            else if(second is 0xbc or 0xbd)ScanBit(second==0xbd);
            else if(second is 0xa3 or 0xab or 0xb3 or 0xbb or 0xba)BitString(second,false);
            else if(second is 0xb6 or 0xb7 or 0xbe or 0xbf){byte spec=Next();var rm=Mod(spec);int dst=width;width=(second&1)==0?1:2;ulong val=Get(rm);if((second&8)!=0 && (val&(1UL<<(width*8-1)))!=0)val|=~Mask(width);width=dst;Set(new(Ext(spec),0),val);}
            else if(second is >=0x90 and <=0x9f){byte spec=Next();var rm=Mod(spec);width=1;Set(rm,Test(second&15)?1UL:0);}
            else if(second is >=0x40 and <=0x4f){byte spec=Next();var rm=Mod(spec);ulong val=Get(rm);if(Test(second&15))Set(new(Ext(spec),0),val);else if(width==4)r[Ext(spec)]=(uint)r[Ext(spec)];}
            else throw new Unsupported();}
        else if(op is 0xc0 or 0xc1 or 0xd0 or 0xd1 or 0xd2 or 0xd3){byte spec=Next();var rm=Mod(spec);if((op&1)==0)width=1;int n=op<0xd0?Next():op<0xd2?1:(byte)r[1];Shift(spec>>3&7,rm,n);}
        else if(op is 0x80 or 0x88 or 0x8a){width=1;byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);if(op==0x80){ulong imm=Next();Alu(spec>>3&7,rm,imm);}else if(op==0x88)Set(rm,Get(rg));else Set(rg,Get(rm));}
        else if(op==0x63){byte spec=Next();var rm=Mod(spec);int dst=width;width=4;ulong v=Sign(Get(rm),4);width=dst;Set(new(Ext(spec),0),v);}
        else if(op is 0x89 or 0x8b or 0x8d or 0xc6 or 0xc7 or 0x81 or 0x83 or 0xff){
            byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);int k=spec>>3&7;
            if(notrack&&k is not (2 or 4) || op==0xff&&width==2&&k>1)throw new Unsupported();
            switch(op){case 0x89:Set(rm,Get(rg));break;case 0x8b:Set(rg,Get(rm));break;case 0x8d:if(rm.Reg>=0)throw new Unsupported();Set(rg,Addr(rm));break;
            case 0xc6:case 0xc7:if(k!=0)throw new Unsupported();if(op==0xc6)width=1;int len=Math.Min(4,width);Set(rm,Sign(Imm(len),len));break;
            case 0x81:case 0x83:int n=op==0x83?1:Math.Min(4,width);ulong b=Sign(Imm(n),n);Alu(k,rm,b);break;
            case 0xff:if(k is 0 or 1)Alu(k==0?0:5,rm,1,true);else if(k is 2 or 4 or 6){width=8;ulong target=Get(rm);if(k==2)Push(cur);if(k==6)Push(target);else cur=target;}else throw new Unsupported();break;
            }}
        else throw new Unsupported();rip=cur;return Kind.Budget;}
    // A bounded managed decode + IL tier for frequently executed x86-64 basic blocks.
    // No guest bytes execute on the host CPU and no unsafe pointers touch guest memory.
    // Every memory operand goes through checked Mmu.Read/Write with exact fault RIP/count
    // and immediate self-modifying-code exit via M.WritesToCode.
    enum Op:byte {
        Nop,Mov,Imm,Lea,Load,Movzx,Movsx,Store,StoreImm,Push,PushImm,Pop,Leave,
        AluReg,AluImm,AluLoad,CmpMemReg,CmpMemImm,TestReg,TestImm,TestMemReg,TestMemImm,
        Shift,ShiftCl,Neg,Not,Inc,Dec,ImulReg,ImulImm,Cmov,Setcc,
        Jcc,Jmp,CallRel,CallInd,JmpInd,Ret
    }
    readonly record struct Micro(Op Op,byte Width,sbyte Dst,sbyte Src,byte Sub,sbyte Base,sbyte Index,byte ScaleSeg,ushort Off,ushort Next,ulong Val,ulong Imm2=0);
    sealed class Block{internal uint Paddr;internal ulong Version,TargetDelta;internal uint FallDelta;internal Mmu.CodePage? Page;internal Micro[]? Ops;internal byte[]? Raw;internal int Hits;internal bool SelfLoop;internal Func<Cpu,int,int>? Code;}
    readonly Block?[] blocks=new Block[65536];readonly Dictionary<uint,Block> compiled=new(1024);internal int BlockThreshold=4,IlPromotion=512;internal bool EnableBlocks=true;internal ulong BlockSteps;
    ulong blockPc,blockStamp,pollAt;int blockMeta;
    [MethodImpl(MethodImplOptions.AggressiveInlining)]bool Coherent()=>M.WritesToCode==blockStamp;
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong BlkRead1(ulong a,int meta){blockMeta=meta;return M.Read(a,1);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong BlkRead2(ulong a,int meta){blockMeta=meta;return M.Read(a,2);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong BlkRead4(ulong a,int meta){blockMeta=meta;return M.Read(a,4);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong BlkRead8(ulong a,int meta){blockMeta=meta;return M.Read(a,8);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void BlkWrite1(ulong a,ulong v,int meta){blockMeta=meta;M.Write(a,1,v);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void BlkWrite2(ulong a,ulong v,int meta){blockMeta=meta;M.Write(a,2,v);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void BlkWrite4(ulong a,ulong v,int meta){blockMeta=meta;M.Write(a,4,v);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void BlkWrite8(ulong a,ulong v,int meta){blockMeta=meta;M.Write(a,8,v);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static uint Flags8(byte v)=>(v==0?ZF:0)|((v&0x80)!=0?SF:0)|((BitOperations.PopCount(v)&1)==0?PF:0);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static uint Flags32(uint v)=>(v==0?ZF:0)|((v&0x80000000U)!=0?SF:0)|((BitOperations.PopCount((uint)(byte)v)&1)==0?PF:0);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static uint Flags64(ulong v)=>(v==0?ZF:0)|((v&(1UL<<63))!=0?SF:0)|((BitOperations.PopCount((uint)(byte)v)&1)==0?PF:0);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastCmp8(ulong a,ulong b){byte x=(byte)a,y=(byte)b,v=(byte)(x-y);uint f=Flags8(v)|(x<y?CF:0)|(((x^y^v)&16)!=0?AF:0)|(((x^y)&(x^v)&0x80)!=0?OF:0);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastCmp32(ulong a,ulong b){uint x=(uint)a,y=(uint)b,v=x-y;uint f=Flags32(v)|(x<y?CF:0)|(((x^y^v)&16)!=0?AF:0)|(((x^y)&(x^v)&0x80000000U)!=0?OF:0);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastCmp64(ulong a,ulong b){ulong v=a-b;uint f=Flags64(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&(1UL<<63))!=0?OF:0);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastTest8(ulong a,ulong b){flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags8((byte)(a&b));}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastTest32(ulong a,ulong b){flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags32((uint)(a&b));}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastTest64(ulong a,ulong b){flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags64(a&b);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAlu8(int k,ulong aa,ulong bb){
        byte a=(byte)aa,b=(byte)bb,v;uint f;
        switch(k){
            case 0:v=(byte)(a+b);f=Flags8(v)|((uint)a+b>255?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x80)!=0?OF:0);break;
            case 1:v=(byte)(a|b);f=Flags8(v);break;
            case 4:v=(byte)(a&b);f=Flags8(v);break;
            case 5:case 7:v=(byte)(a-b);f=Flags8(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x80)!=0?OF:0);break;
            case 6:v=(byte)(a^b);f=Flags8(v);break;
            case 2:{uint c=flags&CF;v=(byte)(a+b+c);f=Flags8(v)|((uint)a+b+c>255?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x80)!=0?OF:0);break;}
            default:{uint c=flags&CF;v=(byte)(a-b-c);f=Flags8(v)|((uint)a<(uint)b+c?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x80)!=0?OF:0);break;}
        }
        flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;return v;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAlu32(int k,ulong aa,ulong bb){
        uint a=(uint)aa,b=(uint)bb,v;uint f;
        switch(k){
            case 0:v=a+b;f=Flags32(v)|(v<a?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x80000000U)!=0?OF:0);break;
            case 1:v=a|b;f=Flags32(v);break;
            case 4:v=a&b;f=Flags32(v);break;
            case 5:case 7:v=a-b;f=Flags32(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x80000000U)!=0?OF:0);break;
            case 6:v=a^b;f=Flags32(v);break;
            case 2:{uint c=flags&CF;v=a+b+c;f=Flags32(v)|(v<a||(c!=0&&v==a)?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x80000000U)!=0?OF:0);break;}
            default:{uint c=flags&CF;v=a-b-c;f=Flags32(v)|(a<b||(c!=0&&a==b)?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x80000000U)!=0?OF:0);break;}
        }
        flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;return v;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAlu64(int k,ulong a,ulong b){
        ulong v;uint f;
        switch(k){
            case 0:v=a+b;f=Flags64(v)|(v<a?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&(1UL<<63))!=0?OF:0);break;
            case 1:v=a|b;f=Flags64(v);break;
            case 4:v=a&b;f=Flags64(v);break;
            case 5:case 7:v=a-b;f=Flags64(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&(1UL<<63))!=0?OF:0);break;
            case 6:v=a^b;f=Flags64(v);break;
            case 2:{ulong c=flags&CF;v=a+b+c;f=Flags64(v)|(v<a||(c!=0&&v==a)?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&(1UL<<63))!=0?OF:0);break;}
            default:{ulong c=flags&CF;v=a-b-c;f=Flags64(v)|(a<b||(c!=0&&a==b)?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&(1UL<<63))!=0?OF:0);break;}
        }
        flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;return v;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastIncDec(int sub,int w,ulong a){
        if(w==8){ulong v=sub==0?a+1:a-1;uint f=Flags64(v)|(((a^1UL^v)&16)!=0?AF:0)|(v==(sub==0?1UL<<63:(1UL<<63)-1)?OF:0);flags=(flags&~(PF|AF|ZF|SF|OF))|f;return v;}
        uint x=(uint)a,u=sub==0?x+1:x-1;uint f32=Flags32(u)|(((x^1U^u)&16)!=0?AF:0)|(u==(sub==0?0x80000000U:0x7fffffffU)?OF:0);flags=(flags&~(PF|AF|ZF|SF|OF))|f32;return u;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastNeg(int w,ulong a){
        if(w==8){ulong v=0-a;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags64(v)|(a!=0?CF:0)|((a&15)!=0?AF:0)|(a==(1UL<<63)?OF:0);return v;}
        uint x=(uint)a,u=0-x;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags32(u)|(x!=0?CF:0)|((x&15)!=0?AF:0)|(x==0x80000000U?OF:0);return u;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastShift(int k,int w,ulong v,int n){
        int bits=w*8;n&=bits==64?63:31;if(n==0)return w==4?(uint)v:v;
        ulong mask=w==8?ulong.MaxValue:uint.MaxValue;v&=mask;ulong sign=1UL<<(bits-1);
        if(k<=1){ulong zrot=(k==0?v<<n|v>>(bits-n):v>>n|v<<(bits-n))&mask;bool cf=(zrot&(k==0?1UL:sign))!=0;flags=(flags&~CF)|(cf?CF:0);
            if(n==1){bool of=((zrot&sign)!=0)^(k==0?cf:(zrot&(sign>>1))!=0);flags=(flags&~OF)|(of?OF:0);}return zrot;}
        ulong z=(k==4?v<<n:k==5?v>>n:w==8?(ulong)((long)v>>n):(uint)((int)v>>n))&mask;
        uint f=w==8?Flags64(z):Flags32((uint)z);if(((k==4?v>>(bits-n):v>>(n-1))&1)!=0)f|=CF;
        if(n==1&&(k==4?((z&sign)!=0)!=((f&CF)!=0):k==5&&(v&sign)!=0))f|=OF;
        flags=(flags&~(CF|PF|ZF|SF|(n==1?OF:0)))|f;return z;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastImul(int w,ulong a,ulong b){
        if(w==8){Int128 p=(Int128)(long)a*(long)b;ulong lo=(ulong)p;flags=(flags&~(CF|OF))|(p!=(long)lo?CF|OF:0);return lo;}
        long p32=(long)(int)a*(int)b;uint lo32=(uint)p32;flags=(flags&~(CF|OF))|(p32!=(int)lo32?CF|OF:0);return lo32;
    }
    static byte CodeByte(int[] words,int at)=>(byte)((uint)words[at>>2]>>((at&3)*8));
    static bool IsTerminal(Op op)=>op is Op.Jcc or Op.Jmp or Op.CallRel or Op.CallInd or Op.JmpInd or Op.Ret;
    static void Decode(Block b,int[] words,int off){
        var ops=new List<Micro>(16);int at=off;b.Ops=[];b.SelfLoop=false;
        bool Take(out byte v){if(at>=4096){v=0;return false;}v=CodeByte(words,at++);return true;}
        bool Immediate(int bytes,out ulong v){v=0;if(at>4096-bytes)return false;for(int i=0;i<bytes;i++)v|=(ulong)CodeByte(words,at++)<<(8*i);return true;}
        static byte[] Snapshot(int[] words,int start,int end){int len=end-start;var raw=new byte[len];for(int i=0;i<len;i++)raw[i]=CodeByte(words,start+i);return raw;}
        void Finish(int endAt){if(ops.Count>=2){b.FallDelta=(uint)(endAt-off);b.Ops=ops.ToArray();b.Raw=Snapshot(words,off,endAt);}}
        bool ParseEa(byte m,byte rex,out sbyte rmReg,out sbyte eaBase,out sbyte eaIdx,out byte eaScale,out ulong eaDisp,out bool isRip){
            int mod=m>>6,rm=m&7;eaBase=-1;eaIdx=-1;eaScale=0;eaDisp=0;isRip=false;
            if(mod==3){rmReg=(sbyte)(rm+((rex&1)<<3));return true;}
            rmReg=-1;
            if(rm==4){if(!Take(out byte sib))return false;eaScale=(byte)(sib>>6);int idx=((sib>>3)&7)+((rex&2)<<2);if(idx!=4)eaIdx=(sbyte)idx;int bp=sib&7;
                if(bp==5&&mod==0){if(!Immediate(4,out ulong d))return false;eaDisp=Sign(d,4);}else eaBase=(sbyte)(bp+((rex&1)<<3));}
            else if(rm==5&&mod==0){if(!Immediate(4,out ulong d))return false;eaDisp=Sign(d,4);eaBase=-2;isRip=true;}
            else eaBase=(sbyte)(rm+((rex&1)<<3));
            if(mod==1){if(!Immediate(1,out ulong d))return false;eaDisp+=Sign(d,1);}
            else if(mod==2){if(!Immediate(4,out ulong d))return false;eaDisp+=Sign(d,4);}
            return true;
        }
        for(int n=0;n<32;n++){
            int insStart=at;ushort uOff=(ushort)(insStart-off);
            if(!Take(out byte op)){Finish(insStart);return;}
            byte rex=0,segPrefix=0;bool hasRex=false,f3=false,p66=false,repeat66=false,badPrefix=false;
            while(true){
                if(op is >=0x40 and <=0x4f){hasRex=true;rex=(byte)(op-0x40);if(!Take(out op)){Finish(insStart);return;}continue;}
                if(op==0xf3){f3=true;}else if(op==0x66){repeat66|=p66;p66=true;}
                else if(op is 0x64 or 0x65 or 0x3e){segPrefix=op;}
                else if(op is 0xf0 or 0xf2 or 0x67 or 0x26 or 0x2e or 0x36){badPrefix=true;break;}
                else break;
                hasRex=false;rex=0;if(!Take(out op)){Finish(insStart);return;}
            }
            if(badPrefix||(segPrefix==0x3e&&op!=0xff)){Finish(insStart);return;}
            byte segCode=segPrefix==0x64?(byte)1:segPrefix==0x65?(byte)2:(byte)0;
            bool IsHigh(int reg)=>!hasRex&&reg is >=4 and <=7;
            if(f3){
                if(p66||segPrefix!=0){Finish(insStart);return;}
                if(op==0x90&&(rex&1)==0){if(at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)(at-off),0));continue;}
                if(op==0xc3){if(at-insStart>15||ops.Count==0){Finish(insStart);return;}ops.Add(new(Op.Ret,8,-1,-1,0,-1,-1,0,uOff,(ushort)(at-off),0));b.FallDelta=(uint)(at-off);b.Ops=ops.ToArray();b.Raw=Snapshot(words,off,at);return;}
                if(op==0x0f&&!hasRex){if(!Take(out byte s2)||!Take(out byte s3)||s2!=0x1e||s3!=0xfa||at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)(at-off),0));continue;}
                Finish(insStart);return;
            }
            if(p66&&((op==0x8d&&(rex&8)!=0)||op==0xe8)){p66=false;repeat66=false;}
            if(op==0x90&&(rex&1)==0){if(at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)(at-off),0));continue;}
            if(p66){
                if(op==0x0f){if(!Take(out byte s2)||s2!=0x1f||!Take(out byte spec)||(spec&56)!=0||!ParseEa(spec,rex,out _,out _,out _,out _,out _,out _)||at-insStart>15){Finish(insStart);return;}
                    ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)(at-off),0));continue;}
                if(!repeat66&&(rex&8)==0&&op is 0x89 or 0x8b or 0xc7){
                    if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rmm,out sbyte ebb,out sbyte eii,out byte ess,out ulong edd,out bool ripp)){Finish(insStart);return;}
                    int sub66=(spec>>3)&7;sbyte rgg=(sbyte)(sub66+((rex&4)<<1));byte ss66=(byte)(ess|(segCode<<2)|(rmm<0?0x10:0));
                    if(op==0xc7){if(sub66!=0||!Immediate(2,out ulong iv16)||at-insStart>15){Finish(insStart);return;}ulong d66=ripp?unchecked((ulong)(at-off)+edd):edd;ushort uN66=(ushort)(at-off);
                        if(rmm>=0)ops.Add(new(Op.Imm,2,rmm,-1,0,-1,-1,0,uOff,uN66,iv16));
                        else ops.Add(new(Op.StoreImm,2,-1,-1,0,ebb,eii,ss66,uOff,uN66,d66,iv16));continue;}
                    if(at-insStart>15){Finish(insStart);return;}ulong dm66=ripp?unchecked((ulong)(at-off)+edd):edd;ushort uNm66=(ushort)(at-off);
                    if(rmm>=0)ops.Add(new(Op.Mov,2,op==0x89?rmm:rgg,op==0x89?rgg:rmm,0,-1,-1,0,uOff,uNm66,0));
                    else ops.Add(new(op==0x89?Op.Store:Op.Load,2,op==0x89?(sbyte)-1:rgg,op==0x89?rgg:(sbyte)-1,0,ebb,eii,ss66,uOff,uNm66,dm66));continue;
                }
                Finish(insStart);return;
            }
            byte w=(rex&8)!=0?(byte)8:(byte)4;int ext=(rex&1)<<3;
            if(op is >=0x50 and <=0x57){if(at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.Push,8,-1,(sbyte)((op&7)+ext),0,-1,-1,0,uOff,(ushort)(at-off),0));continue;}
            if(op is >=0x58 and <=0x5f){if(at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.Pop,8,(sbyte)((op&7)+ext),-1,0,-1,-1,0,uOff,(ushort)(at-off),0));continue;}
            if(op is 0x68 or 0x6a){int ib=op==0x68?4:1;if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.PushImm,8,-1,-1,0,-1,-1,0,uOff,(ushort)(at-off),Sign(iv,ib)));continue;}
            if(op==0xc9){if(at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.Leave,8,-1,-1,0,-1,-1,0,uOff,(ushort)(at-off),0));continue;}
            if(op==0xc3){if(at-insStart>15||ops.Count==0){Finish(insStart);return;}ops.Add(new(Op.Ret,8,-1,-1,0,-1,-1,0,uOff,(ushort)(at-off),0));b.FallDelta=(uint)(at-off);b.Ops=ops.ToArray();b.Raw=Snapshot(words,off,at);return;}
            if(op==0xe8){if(!Immediate(4,out ulong d)||at-insStart>15||ops.Count==0){Finish(insStart);return;}b.FallDelta=(uint)(at-off);b.TargetDelta=unchecked((ulong)(at-off)+Sign(d,4));ops.Add(new(Op.CallRel,8,-1,-1,0,-1,-1,0,uOff,(ushort)(at-off),0));b.Ops=ops.ToArray();b.Raw=Snapshot(words,off,at);return;}
            if(op is >=0x70 and <=0x7f or 0xeb or 0xe9){int rel=op==0xe9?4:1;if(!Immediate(rel,out ulong d)||at-insStart>15||ops.Count==0){Finish(insStart);return;}
                b.FallDelta=(uint)(at-off);b.TargetDelta=unchecked((ulong)(at-off)+Sign(d,rel));bool jcc=op<0xe0;ops.Add(new(jcc?Op.Jcc:Op.Jmp,w,-1,-1,(byte)(op&15),-1,-1,0,uOff,(ushort)(at-off),0));b.SelfLoop=b.TargetDelta==0;b.Ops=ops.ToArray();b.Raw=Snapshot(words,off,at);return;}
            if(op is >=0xb0 and <=0xb7){int reg=(op&7)+ext;if(IsHigh(reg)||!Immediate(1,out ulong iv)||at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.Imm,1,(sbyte)reg,-1,0,-1,-1,0,uOff,(ushort)(at-off),iv));continue;}
            if(op is >=0xb8 and <=0xbf){if(!Immediate(w,out ulong iv)||at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.Imm,w,(sbyte)((op&7)+ext),-1,0,-1,-1,0,uOff,(ushort)(at-off),iv));continue;}
            if(op<=0x3d&&(op&7) is 4 or 5){bool b8=(op&1)==0;int ib=b8?1:4;if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.AluImm,b8?(byte)1:w,0,-1,(byte)(op>>3),-1,-1,0,uOff,(ushort)(at-off),b8?iv:Sign(iv,4)));continue;}
            if(op is 0xa8 or 0xa9){int ib=op==0xa8?1:4;if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.TestImm,op==0xa8?(byte)1:w,0,-1,0,-1,-1,0,uOff,(ushort)(at-off),op==0xa8?iv:Sign(iv,4)));continue;}
            if(op==0x0f){
                if(!Take(out byte s2)){Finish(insStart);return;}
                if(s2 is >=0x80 and <=0x8f){if(!Immediate(4,out ulong d)||at-insStart>15||ops.Count==0){Finish(insStart);return;}
                    b.FallDelta=(uint)(at-off);b.TargetDelta=unchecked((ulong)(at-off)+Sign(d,4));ops.Add(new(Op.Jcc,w,-1,-1,(byte)(s2&15),-1,-1,0,uOff,(ushort)(at-off),0));b.SelfLoop=b.TargetDelta==0;b.Ops=ops.ToArray();b.Raw=Snapshot(words,off,at);return;}
                if(s2==0x1f){if(!Take(out byte spec)||(spec&56)!=0||!ParseEa(spec,rex,out _,out _,out _,out _,out _,out _)||at-insStart>15){Finish(insStart);return;}
                    ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)(at-off),0));continue;}
                if(s2 is >=0x40 and <=0x4f or >=0x90 and <=0x9f or 0xb6 or 0xb7 or 0xbe or 0xbf or 0xaf){
                    if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool ripRel)||at-insStart>15){Finish(insStart);return;}
                    sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(ripRel)ed=unchecked((ulong)(at-off)+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));ushort uNext=(ushort)(at-off);
                    if(s2 is >=0x90 and <=0x9f){if(rm<0||IsHigh(rm)){Finish(insStart);return;}ops.Add(new(Op.Setcc,1,rm,-1,(byte)(s2&15),-1,-1,0,uOff,uNext,0));continue;}
                    if(s2 is >=0x40 and <=0x4f){ops.Add(new(Op.Cmov,w,rg,rm,(byte)(s2&15),eb,ei,ss,uOff,uNext,ed));continue;}
                    if(s2==0xaf){ops.Add(new(Op.ImulReg,w,rg,rm,0,eb,ei,ss,uOff,uNext,ed));continue;}
                    byte sw=(s2&1)==0?(byte)1:(byte)2;if(sw==1&&rm>=0&&IsHigh(rm)){Finish(insStart);return;}
                    ops.Add(new((s2&8)==0?Op.Movzx:Op.Movsx,w,rg,rm,sw,eb,ei,ss,uOff,uNext,ed));continue;
                }
                Finish(insStart);return;
            }
            if(!Take(out byte m)||!ParseEa(m,rex,out sbyte rm2,out sbyte eb2,out sbyte ei2,out byte es2,out ulong ed2,out bool rip2)){Finish(insStart);return;}
            int sub=(m>>3)&7;sbyte rg2=(sbyte)(sub+((rex&4)<<1));
            ulong FinalDisp()=>rip2?unchecked((ulong)(at-off)+ed2):ed2;
            byte Ss(bool hasMem)=>(byte)(es2|(segCode<<2)|(hasMem?0x10:0));
            if(op==0x63){if(at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.Movsx,w,rg2,rm2,4,eb2,ei2,Ss(rm2<0),uOff,(ushort)(at-off),FinalDisp()));continue;}
            if(op is 0x69 or 0x6b){int ib=op==0x6b?1:4;if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.ImulImm,w,rg2,rm2,0,eb2,ei2,Ss(rm2<0),uOff,(ushort)(at-off),FinalDisp(),Sign(iv,ib)));continue;}
            if(op==0x8d){if(rm2>=0||at-insStart>15){Finish(insStart);return;}ops.Add(new(Op.Lea,w,rg2,-1,0,eb2,ei2,es2,uOff,(ushort)(at-off),FinalDisp()));continue;}
            if(op is 0x89 or 0x8b){if(at-insStart>15){Finish(insStart);return;}ushort uN=(ushort)(at-off);
                if(rm2>=0)ops.Add(new(Op.Mov,w,op==0x89?rm2:rg2,op==0x89?rg2:rm2,0,-1,-1,0,uOff,uN,0));
                else ops.Add(new(op==0x89?Op.Store:Op.Load,w,op==0x89?(sbyte)-1:rg2,op==0x89?rg2:(sbyte)-1,0,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
            if(op is 0x88 or 0x8a){if(IsHigh(rg2)||(rm2>=0&&IsHigh(rm2))||at-insStart>15){Finish(insStart);return;}ushort uN=(ushort)(at-off);
                if(rm2>=0)ops.Add(new(Op.Mov,1,op==0x88?rm2:rg2,op==0x88?rg2:rm2,0,-1,-1,0,uOff,uN,0));
                else ops.Add(new(op==0x88?Op.Store:Op.Load,1,op==0x88?(sbyte)-1:rg2,op==0x88?rg2:(sbyte)-1,0,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
            if(op is 0xc6 or 0xc7){if(sub!=0){Finish(insStart);return;}int ib=op==0xc6?1:4;byte iw=op==0xc6?(byte)1:w;
                if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart);return;}ulong val=op==0xc6?iv:Sign(iv,4);ushort uN=(ushort)(at-off);
                if(rm2>=0){if(iw==1&&IsHigh(rm2)){Finish(insStart);return;}ops.Add(new(Op.Imm,iw,rm2,-1,0,-1,-1,0,uOff,uN,val));continue;}
                ops.Add(new(Op.StoreImm,iw,-1,-1,0,eb2,ei2,Ss(true),uOff,uN,FinalDisp(),val));continue;}
            if(op<0x3c&&(op&7)<4){bool b8=(op&1)==0;byte aw=b8?(byte)1:w;if((b8&&(IsHigh(rg2)||(rm2>=0&&IsHigh(rm2))))||at-insStart>15){Finish(insStart);return;}
                bool rev=(op&2)!=0;byte k=(byte)(op>>3);ushort uN=(ushort)(at-off);
                if(rm2>=0){ops.Add(new(Op.AluReg,aw,rev?rg2:rm2,rev?rm2:rg2,k,-1,-1,0,uOff,uN,0));continue;}
                if(rev){ops.Add(new(Op.AluLoad,aw,rg2,-1,k,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
                if(k==7){ops.Add(new(Op.CmpMemReg,aw,-1,rg2,7,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
                Finish(insStart);return;}
            if(op==0x80){if(!Immediate(1,out ulong iv)||at-insStart>15){Finish(insStart);return;}ushort uN=(ushort)(at-off);
                if(rm2>=0){if(IsHigh(rm2)){Finish(insStart);return;}ops.Add(new(Op.AluImm,1,rm2,-1,(byte)sub,-1,-1,0,uOff,uN,iv));continue;}
                if(sub==7){ops.Add(new(Op.CmpMemImm,1,-1,-1,7,eb2,ei2,Ss(true),uOff,uN,FinalDisp(),iv));continue;}
                Finish(insStart);return;}
            if(op is 0x81 or 0x83){int ib=op==0x83?1:4;if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart);return;}ulong val=Sign(iv,ib);ushort uN=(ushort)(at-off);
                if(rm2>=0){ops.Add(new(Op.AluImm,w,rm2,-1,(byte)sub,-1,-1,0,uOff,uN,val));continue;}
                if(sub==7){ops.Add(new(Op.CmpMemImm,w,-1,-1,7,eb2,ei2,Ss(true),uOff,uN,FinalDisp(),val));continue;}
                Finish(insStart);return;}
            if(op is 0x84 or 0x85){byte tw=op==0x84?(byte)1:w;if(tw==1&&(IsHigh(rg2)||(rm2>=0&&IsHigh(rm2)))||at-insStart>15){Finish(insStart);return;}ushort uN=(ushort)(at-off);
                if(rm2>=0)ops.Add(new(Op.TestReg,tw,rm2,rg2,0,-1,-1,0,uOff,uN,0));
                else ops.Add(new(Op.TestMemReg,tw,-1,rg2,0,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
            if(op is 0xf6 or 0xf7){
                if(sub==0){int ib=op==0xf6?1:4;byte tw=op==0xf6?(byte)1:w;if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart);return;}ulong val=op==0xf6?iv:Sign(iv,4);ushort uN=(ushort)(at-off);
                    if(rm2>=0){if(tw==1&&IsHigh(rm2)){Finish(insStart);return;}ops.Add(new(Op.TestImm,tw,rm2,-1,0,-1,-1,0,uOff,uN,val));continue;}
                    ops.Add(new(Op.TestMemImm,tw,-1,-1,0,eb2,ei2,Ss(true),uOff,uN,FinalDisp(),val));continue;}
                if(op==0xf7&&rm2>=0&&sub is 2 or 3&&at-insStart<=15){ops.Add(new(sub==2?Op.Not:Op.Neg,w,rm2,-1,0,-1,-1,0,uOff,(ushort)(at-off),0));continue;}
                Finish(insStart);return;}
            if(op is 0xc1 or 0xd1 or 0xd3&&rm2>=0&&sub is 0 or 1 or 4 or 5 or 7){ulong k=1;if(op==0xc1&&!Immediate(1,out k)){Finish(insStart);return;}if(at-insStart>15){Finish(insStart);return;}
                ops.Add(new(op==0xd3?Op.ShiftCl:Op.Shift,w,rm2,-1,(byte)sub,-1,-1,0,uOff,(ushort)(at-off),k));continue;}
            if(op==0xff){if(at-insStart>15){Finish(insStart);return;}ushort uN=(ushort)(at-off);
                if(sub<2&&rm2>=0&&segPrefix!=0x3e){ops.Add(new(sub==0?Op.Inc:Op.Dec,w,rm2,-1,0,-1,-1,0,uOff,uN,0));continue;}
                if(sub is 2 or 4&&ops.Count>0){ops.Add(new(sub==2?Op.CallInd:Op.JmpInd,8,-1,rm2,0,eb2,ei2,Ss(rm2<0),uOff,uN,FinalDisp()));b.FallDelta=(uint)(at-off);b.Ops=ops.ToArray();b.Raw=Snapshot(words,off,at);return;}
                Finish(insStart);return;}
            Finish(insStart);return;
        }
        Finish(at);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong Ea(in Micro m){
        ulong a=m.Val;if(m.Base>=0)a+=r[m.Base];else if(m.Base==-2)a+=blockPc;if(m.Index>=0)a+=r[m.Index]<<(m.ScaleSeg&3);
        int s=(m.ScaleSeg>>2)&3;if(s==1)a+=fs;else if(s==2)a+=gs;return a;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void PutReg(int reg,int w,ulong v){r[reg]=w==1?(r[reg]&~0xffUL)|(byte)v:w==2?(r[reg]&~0xffffUL)|(ushort)v:w==4?(uint)v:v;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong ReadW(ulong a,int w,int meta)=>w switch{1=>BlkRead1(a,meta),2=>BlkRead2(a,meta),4=>BlkRead4(a,meta),_=>BlkRead8(a,meta)};
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void WriteW(ulong a,int w,ulong v,int meta){if(w==1)BlkWrite1(a,v,meta);else if(w==2)BlkWrite2(a,v,meta);else if(w==4)BlkWrite4(a,v,meta);else BlkWrite8(a,v,meta);}
    int RunBlock(Block b,int maxIters){
        var ops=b.Ops!;int done=0,rem=b.SelfLoop?maxIters:1;ulong pc=blockPc;
        while(true){
            for(int i=0;i<ops.Length;i++){
                ref readonly var m=ref ops[i];int meta=((done+i)<<12)|m.Off;
                switch(m.Op){
                    case Op.Nop:break;
                    case Op.Mov:PutReg(m.Dst,m.Width,r[m.Src]);break;
                    case Op.Imm:PutReg(m.Dst,m.Width,m.Val);break;
                    case Op.Lea:PutReg(m.Dst,m.Width,Ea(m));break;
                    case Op.Load:PutReg(m.Dst,m.Width,ReadW(Ea(m),m.Width,meta));break;
                    case Op.Movzx:{ulong v=(m.ScaleSeg&0x10)!=0?ReadW(Ea(m),m.Sub,meta):m.Sub==1?(byte)r[m.Src]:(ushort)r[m.Src];r[m.Dst]=v;break;}
                    case Op.Movsx:{ulong v=(m.ScaleSeg&0x10)!=0?ReadW(Ea(m),m.Sub,meta):r[m.Src];ulong sv=m.Sub==1?(ulong)(long)(sbyte)v:m.Sub==2?(ulong)(long)(short)v:(ulong)(long)(int)v;PutReg(m.Dst,m.Width,sv);break;}
                    case Op.Store:WriteW(Ea(m),m.Width,r[m.Src],meta);if(!Coherent()){rip=pc+m.Next;return done+i+1;}break;
                    case Op.StoreImm:WriteW(Ea(m),m.Width,m.Imm2,meta);if(!Coherent()){rip=pc+m.Next;return done+i+1;}break;
                    case Op.Push:{ulong a=r[4]-8;BlkWrite8(a,r[m.Src],meta);r[4]=a;if(!Coherent()){rip=pc+m.Next;return done+i+1;}break;}
                    case Op.PushImm:{ulong a=r[4]-8;BlkWrite8(a,m.Val,meta);r[4]=a;if(!Coherent()){rip=pc+m.Next;return done+i+1;}break;}
                    case Op.Pop:{ulong v=BlkRead8(r[4],meta);r[4]+=8;r[m.Dst]=v;break;}
                    case Op.Leave:{ulong sp=r[5];ulong bp=BlkRead8(sp,meta);r[4]=sp+8;r[5]=bp;break;}
                    case Op.AluReg:{if(m.Sub==7){if(m.Width==1)FastCmp8(r[m.Dst],r[m.Src]);else if(m.Width==4)FastCmp32(r[m.Dst],r[m.Src]);else FastCmp64(r[m.Dst],r[m.Src]);}
                        else if(m.Width==1)PutReg(m.Dst,1,FastAlu8(m.Sub,r[m.Dst],r[m.Src]));
                        else r[m.Dst]=m.Width==4?FastAlu32(m.Sub,r[m.Dst],r[m.Src]):FastAlu64(m.Sub,r[m.Dst],r[m.Src]);break;}
                    case Op.AluImm:{if(m.Sub==7){if(m.Width==1)FastCmp8(r[m.Dst],m.Val);else if(m.Width==4)FastCmp32(r[m.Dst],m.Val);else FastCmp64(r[m.Dst],m.Val);}
                        else if(m.Width==1)PutReg(m.Dst,1,FastAlu8(m.Sub,r[m.Dst],m.Val));
                        else r[m.Dst]=m.Width==4?FastAlu32(m.Sub,r[m.Dst],m.Val):FastAlu64(m.Sub,r[m.Dst],m.Val);break;}
                    case Op.AluLoad:{ulong rhs=ReadW(Ea(m),m.Width,meta);if(m.Sub==7){if(m.Width==1)FastCmp8(r[m.Dst],rhs);else if(m.Width==4)FastCmp32(r[m.Dst],rhs);else FastCmp64(r[m.Dst],rhs);}
                        else if(m.Width==1)PutReg(m.Dst,1,FastAlu8(m.Sub,r[m.Dst],rhs));
                        else r[m.Dst]=m.Width==4?FastAlu32(m.Sub,r[m.Dst],rhs):FastAlu64(m.Sub,r[m.Dst],rhs);break;}
                    case Op.CmpMemReg:{ulong lhs=ReadW(Ea(m),m.Width,meta);if(m.Width==1)FastCmp8(lhs,r[m.Src]);else if(m.Width==4)FastCmp32(lhs,r[m.Src]);else FastCmp64(lhs,r[m.Src]);break;}
                    case Op.CmpMemImm:{ulong lhs=ReadW(Ea(m),m.Width,meta);if(m.Width==1)FastCmp8(lhs,m.Imm2);else if(m.Width==4)FastCmp32(lhs,m.Imm2);else FastCmp64(lhs,m.Imm2);break;}
                    case Op.TestReg:{if(m.Width==1)FastTest8(r[m.Dst],r[m.Src]);else if(m.Width==4)FastTest32(r[m.Dst],r[m.Src]);else FastTest64(r[m.Dst],r[m.Src]);break;}
                    case Op.TestImm:{if(m.Width==1)FastTest8(r[m.Dst],m.Val);else if(m.Width==4)FastTest32(r[m.Dst],m.Val);else FastTest64(r[m.Dst],m.Val);break;}
                    case Op.TestMemReg:{ulong lhs=ReadW(Ea(m),m.Width,meta);if(m.Width==1)FastTest8(lhs,r[m.Src]);else if(m.Width==4)FastTest32(lhs,r[m.Src]);else FastTest64(lhs,r[m.Src]);break;}
                    case Op.TestMemImm:{ulong lhs=ReadW(Ea(m),m.Width,meta);if(m.Width==1)FastTest8(lhs,m.Imm2);else if(m.Width==4)FastTest32(lhs,m.Imm2);else FastTest64(lhs,m.Imm2);break;}
                    case Op.Shift:r[m.Dst]=FastShift(m.Sub,m.Width,r[m.Dst],(int)m.Val);break;
                    case Op.ShiftCl:r[m.Dst]=FastShift(m.Sub,m.Width,r[m.Dst],(byte)r[1]);break;
                    case Op.Neg:r[m.Dst]=FastNeg(m.Width,r[m.Dst]);break;
                    case Op.Not:PutReg(m.Dst,m.Width,~r[m.Dst]);break;
                    case Op.Inc:r[m.Dst]=FastIncDec(0,m.Width,r[m.Dst]);break;
                    case Op.Dec:r[m.Dst]=FastIncDec(5,m.Width,r[m.Dst]);break;
                    case Op.ImulReg:{ulong rhs=(m.ScaleSeg&0x10)!=0?ReadW(Ea(m),m.Width,meta):r[m.Src];r[m.Dst]=FastImul(m.Width,r[m.Dst],rhs);break;}
                    case Op.ImulImm:{ulong lhs=(m.ScaleSeg&0x10)!=0?ReadW(Ea(m),m.Width,meta):r[m.Src];r[m.Dst]=FastImul(m.Width,lhs,m.Imm2);break;}
                    case Op.Cmov:{ulong v=(m.ScaleSeg&0x10)!=0?ReadW(Ea(m),m.Width,meta):r[m.Src];if(Test(m.Sub))PutReg(m.Dst,m.Width,v);else if(m.Width==4)r[m.Dst]=(uint)r[m.Dst];break;}
                    case Op.Setcc:r[m.Dst]=(r[m.Dst]&~0xffUL)|(Test(m.Sub)?1UL:0UL);break;
                    case Op.Jcc:done+=ops.Length;if(Test(m.Sub)){if(b.SelfLoop&&--rem>0)goto nextIter;rip=pc+b.TargetDelta;}else rip=pc+b.FallDelta;return done;
                    case Op.Jmp:done+=ops.Length;if(b.SelfLoop&&--rem>0)goto nextIter;rip=pc+b.TargetDelta;return done;
                    case Op.CallRel:{ulong a=r[4]-8;BlkWrite8(a,pc+m.Next,meta);r[4]=a;rip=pc+b.TargetDelta;return done+i+1;}
                    case Op.CallInd:{ulong tgt=(m.ScaleSeg&0x10)!=0?BlkRead8(Ea(m),meta):r[m.Src];ulong a=r[4]-8;BlkWrite8(a,pc+m.Next,meta);r[4]=a;rip=tgt;return done+i+1;}
                    case Op.JmpInd:{ulong tgt=(m.ScaleSeg&0x10)!=0?BlkRead8(Ea(m),meta):r[m.Src];rip=tgt;return done+i+1;}
                    case Op.Ret:{ulong v=BlkRead8(r[4],meta);r[4]+=8;rip=v;return done+i+1;}
                }
            }
            rip=pc+b.FallDelta;return done+ops.Length;
            nextIter:;
        }
    }
    static bool RawMatches(byte[] raw,int[] words,int off){for(int i=0;i<raw.Length;i++)if(raw[i]!=CodeByte(words,off+i))return false;return true;}
    bool TryBlock(){
        var page=M.Code(rip);int off=(int)(rip&4095);uint paddr=page.Frame|(uint)off;
        int idx=(int)((paddr*0x9e3779b1U)>>16);var b=blocks[idx];
        if(b==null||b.Paddr!=paddr||b.Page!=page){
            if(compiled.TryGetValue(paddr,out var hot)){
                if(hot.Page==page){b=hot;blocks[idx]=b;}
                else{compiled.Remove(paddr);liveIlCount--;b=null;}
            }
            if(b==null||b.Paddr!=paddr||b.Page!=page){
                if(b==null||b.Code!=null){b=new Block();blocks[idx]=b;}
                b.Paddr=paddr;b.Page=page;b.Version=page.Version;b.Ops=null;b.Raw=null;b.Code=null;b.Hits=0;
            }
        }
        if(b.Version!=page.Version){
            if(b.Raw!=null&&RawMatches(b.Raw,page.Words,off))b.Version=page.Version;
            else{
                if(b.Code!=null){compiled.Remove(paddr);liveIlCount--;}
                b.Version=page.Version;b.Ops=null;b.Raw=null;b.Code=null;b.Hits=0;
            }
        }
        if(b.Ops==null){if(++b.Hits<BlockThreshold)return false;Decode(b,page.Words,off);}var ops=b.Ops!;if(ops.Length==0)return false;
        ulong avail=Left-pollAt;if((ulong)ops.Length>avail)return false;
        int maxIters=b.SelfLoop?(int)Math.Min(avail/(uint)ops.Length,4096UL):1;
        blockPc=rip;blockStamp=M.WritesToCode;blockMeta=0;
        int promo=b.SelfLoop||IlPromotion<=4?IlPromotion:IlPromotion*4;
        if(EnableIl&&RuntimeFeature.IsDynamicCodeSupported&&(b.Code!=null||(liveIlCount<1024&&totalIlCount<2048&&++b.Hits==BlockThreshold+promo&&(b.Code=CompileBlock(b))!=null))){
            bool first=b.Hits==BlockThreshold+promo;if(first){compiled[paddr]=b;b.Hits++;}
            long t0=DiagnoseStats?Stopwatch.GetTimestamp():0;
            int n;try{n=b.Code!(this,maxIters);}catch(PageFault){if(DiagnoseStats){long dt=Stopwatch.GetTimestamp()-t0;if(first)firstIlTicks+=dt;else ilRunTicks+=dt;}rip=blockPc+(uint)(blockMeta&4095);uint d=(uint)(blockMeta>>12);if(d>0){Left-=d;Count+=d;Steps+=d;BlockSteps+=d;IlSteps+=d;}throw;}
            if(DiagnoseStats){long dt=Stopwatch.GetTimestamp()-t0;if(first)firstIlTicks+=dt;else ilRunTicks+=dt;}
            uint rn=(uint)n;Left-=rn;Count+=rn;Steps+=rn;BlockSteps+=rn;IlSteps+=rn;return true;
        }
        long tb=DiagnoseStats?Stopwatch.GetTimestamp():0;
        int k;try{k=RunBlock(b,maxIters);}catch(PageFault){if(DiagnoseStats)blkRunTicks+=Stopwatch.GetTimestamp()-tb;rip=blockPc+(uint)(blockMeta&4095);uint d=(uint)(blockMeta>>12);if(d>0){Left-=d;Count+=d;Steps+=d;BlockSteps+=d;}throw;}
        if(DiagnoseStats)blkRunTicks+=Stopwatch.GetTimestamp()-tb;
        uint rk=(uint)k;Left-=rk;Count+=rk;Steps+=rk;BlockSteps+=rk;return true;
    }
    internal Kind Run(ulong budget,ulong count,bool irq,ulong deadline){Load();Left=budget;Count=count;sliceDeadline=deadline;Address=Instruction=0;Direction=0;M.BeginSlice();
        pollAt=deadline==ulong.MaxValue?0:budget;try{
        if(irq)return Kind.Interrupt;while(Left!=0){if(Left<=pollAt){if((ulong)Stopwatch.GetTimestamp()>=deadline)return Kind.Interrupt;pollAt=Left>512?Left-512:0;}
            if(EnableBlocks&&Left>1&&TryBlock())continue;long to=DiagnoseStats?Stopwatch.GetTimestamp():0;var ev=One();if(DiagnoseStats)oneTicks+=Stopwatch.GetTimestamp()-to;Count++;Steps++;Left--;if(ev!=Kind.Budget)return ev;}return Kind.Budget;
        }catch(AddressTrap ex){Address=rip;Instruction=AddressTrapTag|ex.Vector;return Kind.Illegal;}
        catch(PendingX87 ex){Address=rip;Instruction=MmxFaultTag|ex.Bits;return Kind.Illegal;} // synchronous #MF, no retirement
        catch(SimdFault ex){Address=rip;Instruction=SimdFaultTag|ex.Bits;return Kind.Illegal;} // synchronous #XM, no destination/flag write
        catch(DivideFault){Address=rip;Instruction=0x5844363444450000UL;return Kind.Illegal;} // x64 synchronous #DE tag; see abi.py
        catch(StringInterrupt){return Kind.Interrupt;}catch(PageFault f){Address=f.Va;Direction=(uint)f.Access;return Kind.Fault;}catch(VectorAlignment f){Address=f.Address;Direction=(uint)f.Access;return Kind.Misaligned;}catch(Unsupported){Unknown();Address=rip;return Kind.Illegal;}finally{Store();M.EndSlice();}}
}
