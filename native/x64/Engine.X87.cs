// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Numerics;
using Chrix.G2;

namespace Chrix.X64;
internal sealed partial class Cpu
{
    // Do not round the guest's 64-bit explicit significand through host Double.
    // The data slots are logical ST(i) in FXSAVE order; FTW bits are physical.
    readonly record struct ExtFloat(ulong Sig, ushort Se){
        internal bool Negative=>(Se&0x8000)!=0;
        internal int Exp=>Se&32767;
        internal static ExtFloat Integer(long n){if(n==0)return default;ulong mag=n<0?0UL-(ulong)n:(ulong)n;int sh=BitOperations.LeadingZeroCount(mag);return new(mag<<sh,(ushort)((n<0?0x8000:0)| (16383+63-sh)));}
        internal static ExtFloat Ieee(ulong raw,int precision,int ebits){int frac=precision-1,max=(1<<ebits)-1,bias=max>>1;var sign=(ushort)((raw>>(frac+ebits))<<15);ulong m=raw&((1UL<<frac)-1);int e=(int)(raw>>frac)&max;
            if(e==0&&m==0)return new(0,sign);
            if(e==max)return new(1UL<<63|m<<(63-frac),(ushort)(sign|32767));
            if(e!=0)m|=1UL<<frac;int sh=BitOperations.LeadingZeroCount(m);e=(e==0?1:e)-bias+63-frac-sh;return new(m<<sh,(ushort)(sign|(e+16383)));}
    }
    const ulong IntBit=1UL<<63;static readonly ExtFloat Indefinite=new(0xc000000000000000,0xffff);
    ushort Cw=>BinaryPrimitives.ReadUInt16LittleEndian(Packet.AsSpan(FxEnv));
    bool Raise87(int bits){if(bits==0)return true;bool masked=(bits&~Cw&63)==0;Fsw|=(ushort)(bits|(masked?0:0x8080));return masked;}
    bool Occupied(int i)=>(Packet[FxEnv+4]&(1<<((Top+i)&7)))!=0;
    ExtFloat St(int i)=>new(Field(FxStack+i*16),BinaryPrimitives.ReadUInt16LittleEndian(Packet.AsSpan(FxStack+i*16+8)));
    void StoreSt(int i,ExtFloat f){int off=FxStack+i*16;Put(off,f.Sig);BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(off+8),f.Se);Packet[FxEnv+4]|=(byte)(1<<((Top+i)&7));}
    void Push87(ExtFloat f){int top=(Top+7)&7;if(Occupied(7)){Fsw|=0x240;if(!Raise87(1))return;f=Indefinite;}else Fsw&=0xfdff;
        Packet.AsSpan(FxStack,112).CopyTo(Packet.AsSpan(FxStack+16));Fsw=(ushort)((Fsw&~0x3800)|(top<<11));StoreSt(0,f);}
    void Pop87(){int top=Top;Span<byte> prev=stackalloc byte[16];Packet.AsSpan(FxStack,16).CopyTo(prev);Packet.AsSpan(FxStack+16,112).CopyTo(Packet.AsSpan(FxStack));prev.CopyTo(Packet.AsSpan(FxStack+112));
        Packet[FxEnv+4]&=(byte)~(1<<top);Fsw=(ushort)((Fsw&~0x3800)|(((top+1)&7)<<11));}
    bool ReadSt(int i,out ExtFloat f){f=Occupied(i)?St(i):Indefinite;if(Occupied(i))return true;Fsw=(ushort)((Fsw&~0x200)|0x40);return Raise87(1);}
    void Track87(byte op,byte spec,ulong? data){BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv+6),(ushort)((op&7)<<8|spec));Put(FxEnv+8,rip);if(data.HasValue)Put(FxEnv+16,data.Value);}

    // Round an extended significand to IEEE binary32/64. precision, underflow,
    // overflow and the rounding direction belong to the guest x87 control word.
    static ulong Narrow(ExtFloat f,int p,int eb,int rc,out int exc,out bool increment){
        exc=0;increment=false;int frac=p-1,max=(1<<eb)-1,bias=max>>1;ulong sign=(f.Negative?1UL:0)<<(frac+eb),infinity=(ulong)max<<frac;
        if(f.Exp==32767){if((f.Sig&IntBit)==0){exc=1;return (1UL<<(frac+eb))|infinity|(1UL<<(frac-1));}ulong payload=f.Sig&~IntBit;if(payload==0)return sign|infinity;if((payload&(IntBit>>1))==0)exc=1;return sign|infinity|(payload>>(63-frac))|(1UL<<(frac-1));}
        if(f.Sig==0)return sign;
        int exponent=Math.Max(1,f.Exp)-16383;ulong sig=f.Sig;if((sig&IntBit)==0){if(f.Exp!=0){exc=1;return (1UL<<(frac+eb))|infinity|(1UL<<(frac-1));}int lz=BitOperations.LeadingZeroCount(sig);sig<<=lz;exponent-=lz;}
        int shift=63-frac+Math.Max(0,1-bias-exponent);ulong kept=shift>=64?0:sig>>shift,tail=shift>=64?sig:sig&((1UL<<shift)-1);
        if(tail!=0){exc|=32;var half=shift<=64?1UL<<(shift-1):0;increment=rc switch{0=>shift<=64&&(tail>half||tail==half&&(kept&1)!=0),1=>f.Negative,2=>!f.Negative,_=>false};if(increment)kept++;}
        if(kept==(1UL<<p)){kept>>=1;exponent++;}if(exponent>bias){exc|=40;return sign|((rc==0||rc==(f.Negative?1:2))?infinity:infinity-1);}
        if(exponent<1-bias){if((exc&32)!=0)exc|=16;return sign|kept;}return sign|((ulong)(exponent+bias)<<frac)|(kept&((1UL<<frac)-1));
    }
    static ExtFloat RoundRatio(BigInteger n,BigInteger d,int shift,bool neg,int p,int emin,int emax,int rc,out int exc,out bool up){
        exc=0;up=false;ushort sign=(ushort)(neg?0x8000:0);if(n.IsZero)return new(0,sign);
        int mag=(int)(n.GetBitLength()-d.GetBitLength());if(mag>=0?n<(d<<mag):(n<<-mag)<d)mag--;int e=mag+shift;
        int quant=Math.Max(e,emin)+1-p,scale=shift-quant;if(scale>=0)n<<=scale;else d<<=-scale;
        var m=BigInteger.DivRem(n,d,out var rem);if(!rem.IsZero){exc=32;up=rc switch{0=>(rem<<1)>d||(rem<<1)==d&&!m.IsEven,1=>neg,2=>!neg,_=>false};if(up)m++;}
        if(m.GetBitLength()>p){m>>=1;quant++;}int len=(int)m.GetBitLength();if(len==0){if(exc!=0)exc|=16;return new(0,sign);}
        e=len-1+quant;if(e>emax){exc|=40;return rc==0||rc==(neg?1:2)?new(IntBit,(ushort)(sign|32767)):new(ulong.MaxValue<<(64-p),(ushort)(sign|(emax+16383)));}
        if(e<emin&&exc!=0)exc|=16;
        if(e< -16382)return new((ulong)m<<(quant+16445),sign);
        return new((ulong)m<<(64-len),(ushort)(sign|(e+16383)));
    }
    // k: ADD, MUL, SUB or DIV. Reversed forms exchange operands before entry.
    // Form an exact ratio first, with one rounding at the guest precision.
    static ExtFloat Calculate(ExtFloat a,ExtFloat b,int k,int p,int emin,int emax,int rc,out int exc,out bool up,bool sse=false){
        exc=0;up=false;static bool Bad(ExtFloat v)=>v.Exp!=0&&(v.Sig&IntBit)==0;
        if(Bad(a)||Bad(b)){exc=1;return Indefinite;}
        bool nanA=a.Exp==32767&&a.Sig!=IntBit,nanB=b.Exp==32767&&b.Sig!=IntBit;
        if(nanA||nanB){if(nanA&&(a.Sig&(IntBit>>1))==0||nanB&&(b.Sig&(IntBit>>1))==0)exc=1;var f=nanA&&(sse||!nanB||a.Sig>=b.Sig)?a:b;return f with{Sig=f.Sig|(IntBit>>1)};}
        if(k==4)b=b with{Se=(ushort)(b.Se^0x8000)};bool neg=a.Negative!=b.Negative;var sign=(ushort)(neg?0x8000:0);bool ia=a.Exp==32767,ib=b.Exp==32767;
        if(k is 0 or 4){if(ia||ib){if(ia&&ib&&neg){exc=1;return Indefinite;}return ia?a:b;}}
        else if(k==1){if(ia&&b.Sig==0||ib&&a.Sig==0){exc=1;return Indefinite;}if(ia||ib)return new(IntBit,(ushort)(sign|32767));}
        else if(k==6){if(ia&&ib||a.Sig==0&&b.Sig==0){exc=1;return Indefinite;}if(ia||b.Sig==0){if(!ia)exc=4;return new(IntBit,(ushort)(sign|32767));}if(ib)return new(0,sign);}
        int ea=Math.Max(1,a.Exp)-16446,eb=Math.Max(1,b.Exp)-16446,sc;BigInteger n,d=1;
        if(k is 0 or 4){sc=Math.Min(ea,eb);BigInteger x=(BigInteger)a.Sig<<(ea-sc),y=(BigInteger)b.Sig<<(eb-sc);n=(a.Negative?-x:x)+(b.Negative?-y:y);neg=n.IsZero?(a.Negative==b.Negative?a.Negative:rc==1):n.Sign<0;n=BigInteger.Abs(n);}
        else if(k==1){n=(BigInteger)a.Sig*b.Sig;sc=ea+eb;}else{n=a.Sig;d=b.Sig;sc=ea-eb;}
        var z=RoundRatio(n,d,sc,neg,p,emin,emax,rc,out exc,out up);if(a.Exp==0&&a.Sig!=0||b.Exp==0&&b.Sig!=0)exc|=2;return z;
    }
    // An older kernel does not understand the distinct SIMD exception tag.
    void SimdFlags(int raised){uint mx=GetMxcsr(),faults=(uint)raised&~(mx>>7)&63;if(faults!=0&&trapAbi is not (SimdTrapAbi or XsaveTrapAbi))throw new Unsupported();PutMxcsr(mx|(uint)raised);if(faults!=0)throw new SimdFault(faults);}
    void ScalarFp(byte op,bool single=false){EnsureVec(true);byte spec=Next();var rm=Mod(spec);int dst=XmmSlot(Ext(spec));uint mx=GetMxcsr();int rc=(int)(mx>>13)&3,den=0;
        int n=single?4:8,p=single?24:53,eb=single?8:11,bias=(1<<(eb-1))-1;ulong sign=1UL<<(n*8-1),frac=(1UL<<(p-1))-1,inf=(ulong)((1<<eb)-1)<<(p-1),quiet=1UL<<(p-2);
        ulong Source()=>rm.Reg<0?M.Read(segment+Addr(rm),n):Field(XmmSlot(rm.Reg));
        ulong ReadNumber(ulong x){x&=Mask(n);if((x&inf)==0&&(x&frac)!=0){if((mx&64)!=0)return x&sign;den|=2;}return x;}
        double Value(ulong x)=>single?BitConverter.UInt32BitsToSingle((uint)x):BitConverter.UInt64BitsToDouble(x);
        void Write(ulong z,bool asSingle)=>Put(dst,asSingle?(Field(dst)&0xffffffff00000000UL)|(uint)z:z);
        if(op is 0x2e or 0x2f){ulong a=ReadNumber(Field(dst)),b=ReadNumber(Source());bool NaN(ulong x)=>(x&~sign)>inf;bool nan=NaN(a)||NaN(b);bool invalid=nan&&(op==0x2f||NaN(a)&&(a&quiet)==0||NaN(b)&&(b&quiet)==0);double x=Value(a),y=Value(b);SimdFlags(den|(invalid?1:0));flags=(flags&~(CF|PF|AF|ZF|SF|OF))|(nan?CF|PF|ZF:x<y?CF:x==y?ZF:0);return;}
        if(op is 0x5d or 0x5f){ulong a=ReadNumber(Field(dst)),b=ReadNumber(Source());bool unordered=(a&~sign)>inf||(b&~sign)>inf;SimdFlags(den|(unordered?1:0));Write(!unordered&&(op==0x5d?Value(a)<Value(b):Value(a)>Value(b))?a:b,single);return;}
        if(op==0x2a){var f=ExtFloat.Integer((long)Sign(Get(rm),width));ulong z=Narrow(f,p,eb,rc,out int ex,out _);SimdFlags(ex);Write(z,single);return;}
        if(op==0x5a){var f=ExtFloat.Ieee(ReadNumber(Source()),p,eb);ulong z=Narrow(f,single?53:24,single?11:8,rc,out int ex,out _);if(!single&&(mx&0x8000)!=0&&(z&0x7f800000)==0&&(z&0x7fffff)!=0){ex|=48;z&=0x80000000;}SimdFlags(den|ex);Write(z,!single);return;}
        if(op is 0x2c or 0x2d){double x=Value(ReadNumber(Source()));double y=(op==0x2c?3:rc) switch{0=>Math.Round(x,MidpointRounding.ToEven),1=>Math.Floor(x),2=>Math.Ceiling(x),_=>Math.Truncate(x)};double limit=Math.ScaleB(1.0,width*8-1);bool valid=double.IsFinite(y)&&y>=-limit&&y<limit;ulong v=valid?(ulong)(long)y:1UL<<(width*8-1);SimdFlags(den|(valid?(x==y?0:32):1));Set(new(Ext(spec),0),v);return;}
        if(op is 0x58 or 0x59 or 0x5c or 0x5e){var a=ExtFloat.Ieee(ReadNumber(Field(dst)),p,eb);var b=ExtFloat.Ieee(ReadNumber(Source()),p,eb);var f=Calculate(a,b,op switch{0x58=>0,0x59=>1,0x5c=>4,_=>6},p,1-bias,bias,rc,out int ex,out _,sse:true);ulong z=Narrow(f,p,eb,rc,out int extra,out _);if((mx&0x8000)!=0&&(z&inf)==0&&(z&frac)!=0){ex|=48;z&=sign;}SimdFlags(ex|extra|den);Write(z,single);return;}
        throw new Unsupported();}
    void X87Data(byte op,byte spec){EnsureVec(true);int k=spec>>3&7;bool reg=spec>=0xc0;WaitX87();
        if(reg){int i=spec&7;
            if(op is 0xd8 or 0xdc or 0xde && k is 0 or 1 or >=4 and <=7){int dst=op==0xd8?0:i,src=op==0xd8?i:0;if(!ReadSt(dst,out var a)||!ReadSt(src,out var b))return;
                if(k>=4&&(op==0xd8?(k&1)!=0:(k&1)==0))(a,b)=(b,a);
                int precision=((Cw>>8)&3) switch{0=>24,2=>53,3=>64,_=>throw new Unsupported()};var f=Calculate(a,b,k>=4?k&~1:k,precision,-16382,16383,(Cw>>10)&3,out var ex,out bool up);Track87(op,spec,null);if(Raise87(ex)){Fsw=(ushort)((Fsw&~0x200)|(up?0x200:0));StoreSt(dst,f);if(op==0xde)Pop87();}return;}
            if(op==0xd9&&spec is 0xe8 or 0xee){Track87(op,spec,null);Push87(ExtFloat.Integer(spec==0xe8?1:0));return;}
            if(op==0xd9&&k==0){if(ReadSt(i,out var f)){Track87(op,spec,null);Push87(f);}return;}
            if(op==0xd9&&k==1){if(ReadSt(0,out var f)&&ReadSt(i,out var g)){Track87(op,spec,null);StoreSt(0,g);StoreSt(i,f);}return;}
            if(op==0xd9&&spec is 0xe0 or 0xe1){if(ReadSt(0,out var f)){Track87(op,spec,null);StoreSt(0,f with{Se=(ushort)(spec==0xe0?f.Se^0x8000:f.Exp)});}return;}
            if(op==0xdd&&k is 2 or 3){if(ReadSt(0,out var f)){Track87(op,spec,null);StoreSt(i,f);if(k==3)Pop87();}return;}
            throw new Unsupported();}
        var rm=Mod(spec);
        if(k==0&&op is 0xdb or 0xdf || k==5&&op==0xdf){int n=k==5?8:op==0xdb?4:2;ulong a=FpuAddress(rm,n,Access.Read);var f=ExtFloat.Integer((long)Sign(M.Read(a,n),n));Track87(op,spec,a);Push87(f);return;}
        if(op is 0xd9 or 0xdd&&k is 0 or 2 or 3){int n=op==0xd9?4:8,p=n==4?24:53,eb=n==4?8:11;ulong a=FpuAddress(rm,n,k==0?Access.Read:Access.Write);
            if(k==0){ulong bits=M.Read(a,n);var f=ExtFloat.Ieee(bits,p,eb);int rawExp=(int)(bits>>(p-1))&((1<<eb)-1);int ex=rawExp==0&&f.Sig!=0?2:f.Exp==32767&&f.Sig!=IntBit&&(f.Sig&(IntBit>>1))==0?1:0;Track87(op,spec,a);if(!Raise87(ex))return;if(ex==1)f=f with{Sig=f.Sig|(IntBit>>1)};Push87(f);return;}
            M.Translate(a,Access.Write);if((a&4095)+(uint)n>4096)M.Translate((a|4095UL)+1,Access.Write);Track87(op,spec,a);if(!ReadSt(0,out var st))return;ulong v=Narrow(st,p,eb,(Cw>>10)&3,out int raised,out bool increment);if(!Raise87(raised))return;
            Fsw=(ushort)((Fsw&~0x200)|(increment?0x200:0));M.Write(a,n,v);if(k==3)Pop87();return;}
        throw new Unsupported();}
}
