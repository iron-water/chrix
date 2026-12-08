// SPDX-License-Identifier: GPL-2.0-or-later
// Bring-up interpreter, UP only. Never execute guest bytes on the host CPU. Unknown encodings
// trap at the original RIP. Each fetch checks EXEC, each operand checks its own permission.
using System.Buffers.Binary;
using System.Diagnostics;
using System.Numerics;
using System.Runtime.CompilerServices;
using Chrix.G2;
namespace Chrix.X64;

internal sealed class Cpu(Physical ram)
{
    internal readonly Mmu M=new(ram);internal readonly byte[] Packet=new byte[800];
    readonly ulong[] r=new ulong[16];ulong rip,cur,fs,gs,segment;uint flags;byte rex,segPrefix;int width;bool hasRex,addr32;
    internal ulong Left,Count,Steps,Address,Instruction;internal uint Direction;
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
    void Locked(byte op){if(op==0x0f){byte second=Next();if(second==0xc7){CompareExchange8();return;}if(second is not (0xb0 or 0xb1))throw new Unsupported();CompareExchange(second,true);return;}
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
    const ulong MmxFaultTag=0x584436344d460000UL;
    const ulong AddressTrapTag=0x5844363441440000UL;
    sealed class PendingX87(uint bits):Exception {internal readonly uint Bits=bits;}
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
        int sub=spec>>3&7;if(spec>=0xc0||!(op==0xd9&&sub is 5 or 7||op==0xdd&&sub==7))throw new Unsupported();var rm=Mod(spec);
        if(sub==5){WaitX87();ushort cw=(ushort)((M.Read(FpuAddress(rm,2,Access.Read),2)&0x1f3f)|0x40);
            BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv),cw);ushort fsw=Fsw;Fsw=(ushort)((fsw&~0x8080)|((fsw&~cw&63)!=0?0x8080:0));}
        else M.Write(FpuAddress(rm,2,Access.Write),2,op==0xdd?Fsw:BinaryPrimitives.ReadUInt16LittleEndian(Packet.AsSpan(FxEnv)));}
    void ShuffleDwords(){byte spec=Next();var rm=Mod(spec);int n=Next();UInt128 src=Bits(ReadXmm(rm,true)),z=0;for(int i=0;i<4;i++)z|=(UInt128)(uint)(src>>(32*(n>>(i*2)&3)))<<(i*32);WriteXmm(new(Ext(spec),0),Halves(z));}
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
    bool Test(int c){bool s=(flags&SF)!=0,o=(flags&OF)!=0,z=(flags&ZF)!=0,cf=(flags&CF)!=0;bool yes=(c>>1) switch{0=>o,1=>cf,2=>z,3=>cf||z,4=>s,5=>(flags&PF)!=0,6=>s!=o,_=>s!=o||z};return (c&1)==0?yes:!yes;}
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
    void Group3(byte op){if(op==0xf6)width=1;byte spec=Next();int k=spec>>3&7;var rm=Mod(spec);
        if(k==0){int len=Math.Min(4,width);ulong imm=Sign(Imm(len),len);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|ResultFlags(Get(rm)&imm);return;}
        if(k==1)throw new Unsupported();ulong a=Get(rm);
        if(k==2)Set(rm,~a);else if(k==3){ulong v=0-a;Set(rm,v);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|ResultFlags(v)|(a!=0?CF:0)|((a&15)!=0?AF:0)|(a==(1UL<<(width*8-1))?OF:0);}
        else if(k<=5)Multiply(r[0],a,new(0,0),true,k==5);else Divide(a,k==7);}
    void ScanBit(bool reverse){byte spec=Next();ulong val=Get(Mod(spec));if(val!=0)Set(new(Ext(spec),0),(uint)(reverse?63-BitOperations.LeadingZeroCount(val):BitOperations.TrailingZeroCount(val)));flags=(flags&~ZF)|(val==0?ZF:0);}
    void CpuId(){uint leaf=(uint)r[0];r[0]=r[1]=r[2]=r[3]=0;
        // Synthetic UP CPU, not the host's CPUID. No optional AVX/XSAVE/IFUNC fast paths.
        if(leaf==0){r[0]=1;r[3]=0x69726843;r[2]=0x72695678;r[1]=0x55504374;} // ChrixVirtCPU
        else if(leaf==1){r[0]=0x600;r[2]=(1U<<4)|(1U<<8)|(1U<<15)|(1U<<24); // virtual TSC, CX8, CMOV, FXSR
            if(BinaryPrimitives.ReadUInt32LittleEndian(Packet.AsSpan(276))==MmxTrapAbi)r[2]|=1U<<23;} // paired #MF-capable kernel only
        else if(leaf==0x80000000)r[0]=0x80000001;else if(leaf==0x80000001)r[2]=(1U<<29)|(1U<<11);}
    void Shift(int k,Operand dst,int n){if(k is not (0 or 1 or 4 or 5 or 7))throw new Unsupported();ulong v=Get(dst);int bits=width*8;n&=bits==64?63:31;if(n==0)return;ulong sign=1UL<<(bits-1),mask=Mask(width),signed=(v&sign)!=0?v|~mask:v;
        if(k<=1){int c=n%bits;ulong zrot=c==0?v:(k==0?v<<c|v>>(bits-c):v>>c|v<<(bits-c))&mask;Set(dst,zrot);bool cf=(zrot&(k==0?1UL:sign))!=0;flags=(flags&~CF)|(cf?CF:0);if(n==1){bool of=(zrot&sign)!=0^(k==0?cf:(zrot&(sign>>1))!=0);flags=(flags&~OF)|(of?OF:0);}return;}
        ulong z=(k==4?v<<n:k==5?v>>n:(ulong)((long)signed>>n))&mask;uint f=ResultFlags(z);if(n<=bits&&((k==4?v>>(bits-n):v>>(n-1))&1)!=0)f|=CF;
        if(n==1&&(k==4?((z&sign)!=0)!=((f&CF)!=0):k==5&&(v&sign)!=0))f|=OF;Set(dst,z);flags=(flags&~(CF|PF|ZF|SF|(n==1?OF:0)))|f;}
    Kind One(){cur=rip;rex=segPrefix=0;hasRex=addr32=false;segment=0;byte op=Next();
        bool locked=false,f3=false,shortWord=false,repeat66=false;
        // Last segment override and last effective REX win. A legacy prefix after REX
        // cancels that REX. Next still enforces executable fetch and the 15-byte limit.
        while(true){
            if(op is >=0x40 and <=0x4f){hasRex=true;rex=(byte)(op-0x40);op=Next();continue;}
            if(op==0xf0)locked=true;else if(op==0xf3)f3=true;else if(op==0x67)addr32=true;
            else if(op==0x66){repeat66|=shortWord;shortWord=true;}
            else if(op is 0x26 or 0x2e or 0x36 or 0x3e or 0x64 or 0x65)segPrefix=op;else break;
            hasRex=false;rex=0;op=Next();}
        segment=segPrefix==0x64?fs:segPrefix==0x65?gs:0;bool notrack=segPrefix==0x3e&&op==0xff;
        bool limited=addr32||segPrefix is 0x26 or 0x36||segPrefix==0x3e&&!notrack,nopOnly=repeat66||segPrefix==0x2e;
        bool control=op is 0x9b or 0xd9 or 0xdb or 0xdd or 0xdf;
        if(limited&&((op!=0x0f&&!control)||locked||f3||shortWord))throw new Unsupported();
        if(notrack&&(shortWord||f3))throw new Unsupported();width=(rex&8)!=0?8:shortWord?2:4;
        if(locked){if(nopOnly||notrack||f3)throw new Unsupported();Locked(op);}
        else if(!nopOnly&&op is 0xa4 or 0xa5 or 0xaa or 0xab)StringMove(op,f3);
        else if(f3){if(op!=0x0f||shortWord||nopOnly)throw new Unsupported();byte second=Next();
            if(second is 0x6f or 0x7f)VectorMove(second==0x7f);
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
        else if(op is 0x84 or 0x85 or 0xa8 or 0xa9)ScalarTest(op);
        else if(op is 0xf6 or 0xf7)Group3(op);
        else if(op is 0x69 or 0x6b){byte spec=Next();var rm=Mod(spec);int n=op==0x6b?1:Math.Min(4,width);ulong imm=Sign(Imm(n),n);Multiply(Get(rm),imm,new(Ext(spec),0),false,true);}
        else if(op<0x40&&(op&7)<=5){int form=op&7,k=op>>3;if((form&1)==0)width=1;
            if(form>=4){int n=Math.Min(width,4);Alu(k,new(0,0),Sign(Imm(n),n));}
            else{byte spec=Next();var rm=Mod(spec);var reg=new Operand(Ext(spec),0);if(form<2)Alu(k,rm,Get(reg));else Alu(k,reg,Get(rm));}}
        else if(shortWord&&op is not (0x0f or 0x89 or 0x8b or 0x81 or 0x83 or 0xc7 or 0x98 or 0x99) && op is not (>=0xb8 and <=0xbf))throw new Unsupported();
        else if(op==0x98)Set(new(0,0),Sign(r[0],width/2));
        else if(op==0x99)Set(new(2,0),(r[0]&(1UL<<(width*8-1)))!=0?ulong.MaxValue:0);
        else if(op==0xc9){ulong sp=r[5],bp=M.Read(sp,8);r[4]=sp+8;r[5]=bp;}
        else if(op is 0xfc or 0xfd)flags=(flags&~0x400U)|(op==0xfd?0x400U:0);
        else if(op==0x9c)Push(flags&~0x30000U);else if(op==0x9d){uint v=(uint)M.Read(r[4],8);const uint user=0x240cd5;flags=(flags&~user)|(v&user);r[4]+=8;}
        else if(op is >=0xb0 and <=0xb7){width=1;Set(new((op&7)+((rex&1)<<3),0),Next());}
        else if(op is >=0xb8 and <=0xbf)Set(new((op&7)+((rex&1)<<3),0),Imm(width));
        else if(op is >=0x50 and <=0x57)Push(r[(op&7)+((rex&1)<<3)]);
        else if(op is >=0x58 and <=0x5f){ulong v=M.Read(r[4],8);r[4]+=8;r[(op&7)+((rex&1)<<3)]=v;}
        else if(op is 0x68 or 0x6a){int n=op==0x68?4:1;Push(Sign(Imm(n),n));}
        else if(op is 0xe8 or 0xe9 or 0xeb||op is >=0x70 and <=0x7f){int n=op is 0xe8 or 0xe9?4:1;ulong d=Sign(Imm(n),n);if(op==0xe8)Push(cur);if(op>=0xe8||Test(op&15))cur+=d;}
        else if(op==0xc3){ulong v=M.Read(r[4],8);r[4]+=8;cur=v;}
        else if(op==0x0f){byte second=Next();bool mmx=!shortWord&&(OriginalMmxBinary(second)||second is 0x6e or 0x6f or >=0x71 and <=0x73 or 0x77 or 0x7e or 0x7f);
            if(limited&&!mmx||nopOnly&&second!=0x1f&&!mmx)throw new Unsupported();
            if(second==5){rip=cur;r[1]=cur;r[11]=flags; // SYSCALL clobbers rcx,r11; kernel writes RAX at offset 0.
                Put(8*8,r[0]);Put(8,r[6]);Put(16,r[2]);Put(24,r[10]);Put(32,r[8]);Put(40,r[9]);r[0]=r[7];return Kind.Syscall;}
            if(second is >=0x80 and <=0x8f&&!shortWord){ulong d=Sign(Imm(4),4);if(Test(second&15))cur+=d;}
            else if(OriginalMmxBinary(second))PackedBinary(second,shortWord);
            else if(!shortWord&&second is 0x6e or 0x6f or 0x7e or 0x7f)MmxMove(second);
            else if(!shortWord&&second==0x77){WaitX87();ZeroTop();Packet[FxEnv+4]=0;}
            else if(second is >=0x71 and <=0x73)PackedImmediate(second,shortWord);
            else if(shortWord&&second is 0x6c or 0x6d or 0xd4 or 0xda or 0xde or 0xe0 or 0xe3 or 0xe4 or 0xea or 0xee or 0xf4 or 0xf6 or 0xfb)PackedBinary(second,true);
            else if(shortWord&&second==0x70)ShuffleDwords();
            else if(shortWord&&second==0xd7)ByteMask();
            else if(shortWord&&second is 0x6e or 0x7e)MoveIntXmm(second==0x7e);
            else if(shortWord&&second==0xd6)MoveLowQ(true);
            else if(second is 0x12 or 0x13 or 0x16 or 0x17)MoveHalf(second,shortWord);
            else if(second is 0x10 or 0x11 or 0x28 or 0x29)VectorMove((second&1)!=0,second>=0x28); // MOV[AU]P{S,D}
            else if(shortWord&&second is 0x6f or 0x7f)VectorMove(second==0x7f,true); // MOVDQA
            else if(second==0x1f){byte spec=Next();if((spec&56)!=0)throw new Unsupported();_=Mod(spec);} // /0: consume SIB/disp; no operand access
            else if(second==0x31&&!shortWord){r[0]=(uint)Count;r[2]=Count>>32;} // virtual instruction clock; not a host timing oracle
            else if(second==0xa2&&!shortWord)CpuId();
            else if(second==0xae&&!shortWord)FxState();
            else if(second==0xc7&&!shortWord)CompareExchange8();
            else if(second==0xaf){byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);Multiply(Get(rg),Get(rm),rg,false,true);}
            else if(second is 0xb0 or 0xb1)CompareExchange(second,false);
            else if(second is 0xbc or 0xbd)ScanBit(second==0xbd);
            else if(second==0xba){byte spec=Next();if((spec>>3&7)!=4)throw new Unsupported();var src=Mod(spec);int bit=Next()&(width*8-1);
                // BT r/m16,32,64, imm8: consume the immediate before resolving a RIP-relative EA.
                // No destination write; update CF only after a successful checked operand read.
                ulong v=Get(src);flags=(flags&~CF)|(uint)((v>>bit)&1);}
            else if(second is 0xb6 or 0xb7 or 0xbe or 0xbf){byte spec=Next();var rm=Mod(spec);int dst=width;width=(second&1)==0?1:2;ulong val=Get(rm);if((second&8)!=0 && (val&(1UL<<(width*8-1)))!=0)val|=~Mask(width);width=dst;Set(new(Ext(spec),0),val);}
            else if(second is >=0x90 and <=0x9f){byte spec=Next();var rm=Mod(spec);width=1;Set(rm,Test(second&15)?1UL:0);}
            else if(second is >=0x40 and <=0x4f){byte spec=Next();var rm=Mod(spec);ulong val=Get(rm);if(Test(second&15))Set(new(Ext(spec),0),val);else if(width==4)r[Ext(spec)]=(uint)r[Ext(spec)];}
            else throw new Unsupported();}
        else if(op is 0xc0 or 0xc1 or 0xd0 or 0xd1 or 0xd2 or 0xd3){byte spec=Next();var rm=Mod(spec);if((op&1)==0)width=1;int n=op<0xd0?Next():op<0xd2?1:(byte)r[1];Shift(spec>>3&7,rm,n);}
        else if(op is 0x80 or 0x88 or 0x8a){width=1;byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);if(op==0x80){ulong imm=Next();Alu(spec>>3&7,rm,imm);}else if(op==0x88)Set(rm,Get(rg));else Set(rg,Get(rm));}
        else if(op==0x63){byte spec=Next();var rm=Mod(spec);int dst=width;width=4;ulong v=Sign(Get(rm),4);width=dst;Set(new(Ext(spec),0),v);}
        else if(op is 0x89 or 0x8b or 0x8d or 0xc6 or 0xc7 or 0x81 or 0x83 or 0xff){
            byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);int k=spec>>3&7;
            if(notrack&&k is not (2 or 4))throw new Unsupported();
            switch(op){case 0x89:Set(rm,Get(rg));break;case 0x8b:Set(rg,Get(rm));break;case 0x8d:if(rm.Reg>=0)throw new Unsupported();Set(rg,Addr(rm));break;
            case 0xc6:case 0xc7:if(k!=0)throw new Unsupported();if(op==0xc6)width=1;int len=Math.Min(4,width);Set(rm,Sign(Imm(len),len));break;
            case 0x81:case 0x83:int n=op==0x83?1:Math.Min(4,width);ulong b=Sign(Imm(n),n);Alu(k,rm,b);break;
            case 0xff:if(k is 0 or 1)Alu(k==0?0:5,rm,1,true);else if(k is 2 or 4 or 6){width=8;ulong target=Get(rm);if(k==2)Push(cur);if(k==6)Push(target);else cur=target;}else throw new Unsupported();break;
            }}
        else throw new Unsupported();rip=cur;return Kind.Budget;}
    internal Kind Run(ulong budget,ulong count,bool irq,ulong deadline){Load();Left=budget;Count=count;sliceDeadline=deadline;Address=Instruction=0;Direction=0;M.BeginSlice();try{
        if(irq)return Kind.Interrupt;while(Left!=0){if((Left==budget||(Left&63)==0)&&(ulong)Stopwatch.GetTimestamp()>=deadline)return Kind.Interrupt;
            var ev=One();Count++;Steps++;Left--;if(ev!=Kind.Budget)return ev;}return Kind.Budget;
        }catch(AddressTrap ex){Address=rip;Instruction=AddressTrapTag|ex.Vector;return Kind.Illegal;}
        catch(PendingX87 ex){Address=rip;Instruction=MmxFaultTag|ex.Bits;return Kind.Illegal;} // synchronous #MF, no retirement
        catch(DivideFault){Address=rip;Instruction=0x5844363444450000UL;return Kind.Illegal;} // x64 synchronous #DE tag; see abi.py
        catch(StringInterrupt){return Kind.Interrupt;}catch(PageFault f){Address=f.Va;Direction=(uint)f.Access;return Kind.Fault;}catch(VectorAlignment f){Address=f.Address;Direction=(uint)f.Access;return Kind.Misaligned;}catch(Unsupported){Address=rip;return Kind.Illegal;}finally{Store();M.EndSlice();}}
}
