// SPDX-License-Identifier: GPL-2.0-or-later
// Handwritten hot subset. All other words enter the managed, independently generated reference semantics.
using System.Numerics;
using System.Runtime.CompilerServices;
namespace Chrix.G2;
internal sealed partial class Engine
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static ulong Sx(ulong v,int bits)=>(ulong)((long)(v<<(64-bits))>>(64-bits));
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static ulong Mask(bool sf)=>sf?ulong.MaxValue:uint.MaxValue;
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static ulong Shift(ulong v,int kind,int amount,bool sf)=>kind switch{
        0=>v<<amount,1=>sf?v>>amount:(uint)v>>amount,2=>sf?(ulong)((long)v>>amount):(uint)((int)v>>amount),_=>sf?BitOperations.RotateRight(v,amount):BitOperations.RotateRight((uint)v,amount)};
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void Flags(ulong v,bool sf,bool carry,bool overflow){ulong sign=sf?1UL<<63:1UL<<31;S.Put4(Semantics.Regs+264,((v&sign)!=0?0x80000000U:0)|(v==0?0x40000000U:0)|(carry?0x20000000U:0)|(overflow?0x10000000U:0));}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]bool Cond(int cond){uint f=(uint)S.U32(Semantics.Regs+264);bool n=(f&0x80000000)!=0,z=(f&0x40000000)!=0,c=(f&0x20000000)!=0,v=(f&0x10000000)!=0;
        bool yes=(cond>>1) switch{0=>z,1=>c,2=>n,3=>v,4=>c&&!z,5=>n==v,6=>n==v&&!z,_=>true};return (cond&1)==0||cond==15?yes:!yes;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void Arith(uint w,ulong a,ulong b,bool sd){bool sf=w>>31!=0,sub=(w&0x40000000)!=0,fl=(w&0x20000000)!=0;ulong m=Mask(sf);a&=m;b&=m;ulong v=(sub?a-b:a+b)&m;
        if(fl)Flags(v,sf,sub?a>=b:v<a,((sub?a^b:~(a^b))&(a^v)&(sf?1UL<<63:1UL<<31))!=0);W((int)w&31,v,sd&&!fl);}
    struct Masks {internal uint Key;internal ulong W,T;}
    readonly Masks[] masks=new Masks[1024];
    static ulong Ones(int n)=>n==64?ulong.MaxValue:(1UL<<n)-1;
    bool BitImmediate(uint w,bool sf,int rd,int rn,bool logical){int n=(int)(w>>22)&1,r=(int)(w>>16)&63,s=(int)(w>>10)&63,op=(int)(w>>29)&3;
        if(logical?(!sf&&n!=0):((sf?1:0)!=n||op==3||!sf&&(s>=32||r>=32)))return false;
        uint key=w>>10;ref Masks m=ref masks[(key^(key>>8))&1023];if(m.Key!=key){int len=BitOperations.Log2((uint)((n<<6)|(~s&63)));if(len<1)return false;int width=1<<len,levels=width-1,rs=r&levels,ss=s&levels;if(logical&&ss==levels)return false;
            ulong x=Ones(ss+1),y=Ones(((ss-rs)&levels)+1);x=((x>>rs)|(x<<(width-rs)))&Ones(width);for(int j=width;j<64;j*=2){x|=x<<j;y|=y<<j;}m=new Masks{Key=key,W=x,T=y};}
        ulong a=R(rn),v;if(logical){v=(op switch{0 or 3=>a&m.W,1=>a|m.W,_=>a^m.W})&Mask(sf);if(op==3)Flags(v,sf,false,false);W(rd,v,op!=3);}
        else{ulong old=op==1?R(rd):0;ulong bot=(old&~m.W)|(Shift(a,3,r,sf)&m.W);ulong top=op==0?0UL-((a>>s)&1):old;W(rd,((top&~m.T)|(bot&m.T))&Mask(sf));}return true;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static ulong Extend(ulong val,int type)=>type switch{0=>(byte)val,1=>(ushort)val,2=>(uint)val,4=>(ulong)(sbyte)val,5=>(ulong)(short)val,6=>(ulong)(int)val,_=>val};
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void VLoad(int rt,int n,ulong a){ulong lo=M.Read(a,Math.Min(8,n)),hi=n==16?M.Read(a+8,8):0;uint o=(uint)(Semantics.Regs+288+rt*16);S.Put8(o,lo);S.Put8(o+8,hi);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void VStore(int rt,int n,ulong a){uint o=(uint)(Semantics.Regs+288+rt*16);if(n==16){M.Translate(a,Access.Write);M.Translate(a+15,Access.Write);}M.Write(a,Math.Min(n,8),S.U64(o));if(n==16)M.Write(a+8,8,S.U64(o+8));}
    bool Fast(uint w){
        bool sf=w>>31!=0;int rd=(int)w&31,rn=(int)(w>>5)&31,rm=(int)(w>>16)&31;ulong pc=S.Pc;
        if((w&0x7c000000)==0x14000000){if(sf)W(30,pc+4);S.Pc=pc+Sx((ulong)(w&0x03ffffff)<<2,28);return true;}
        if((w&0x7e000000)==0x34000000){bool nz=(w&(1<<24))!=0;S.Pc=pc+(((R(rd)&Mask(sf))!=0)==nz?Sx((ulong)(w>>5&0x7ffff)<<2,21):4);return true;}
        if((w&0x7e000000)==0x36000000){int bit=(int)((w>>26&32)|(w>>19&31));S.Pc=pc+((((R(rd)>>bit)&1)==(w>>24&1))?Sx((ulong)(w>>5&0x3fff)<<2,16):4);return true;}
        if((w&0xff000010)==0x54000000){S.Pc=pc+(Cond(rd&15)?Sx((ulong)(w>>5&0x7ffff)<<2,21):4);return true;}
        uint br=w&0xfffffc1f;if(br is 0xd61f0000 or 0xd63f0000 or 0xd65f0000){ulong target=R(rn);if(br==0xd63f0000)W(30,pc+4);S.Pc=target;return true;}
        if((w&0x1f000000)==0x10000000){ulong off=Sx((w>>5&0x7ffff)<<2|(w>>29&3),21);W(rd,sf?(pc&~4095UL)+(off<<12):pc+off);}
        else if((w&0x1f800000)==0x11000000){ulong off=w>>10&4095;if((w&(1<<22))!=0)off<<=12;Arith(w,R(rn,true),off,true);}
        else if((w&0x1f800000) is 0x12000000 or 0x13000000){if(!BitImmediate(w,sf,rd,rn,(w&(1<<24))==0))return false;}
        else if((w&0x1f200000)==0x0b000000){int sh=(int)(w>>22)&3,amt=(int)(w>>10)&63;if(sh==3||(!sf&&amt>=32))return false;Arith(w,R(rn),Shift(R(rm),sh,amt,sf),false);}
        else if((w&0x1fe00000)==0x0b200000){int sh=(int)(w>>10)&7;if(sh>4)return false;Arith(w,R(rn,true),Extend(R(rm),(int)(w>>13)&7)<<sh,true);}
        else if((w&0x1f000000)==0x0a000000){int sh=(int)(w>>22)&3,amt=(int)(w>>10)&63;if(!sf&&amt>=32)return false;ulong a=R(rn),b=Shift(R(rm),sh,amt,sf);if((w&(1<<21))!=0)b=~b;
            int op=(int)(w>>29)&3;ulong v=(op switch{1=>a|b,2=>a^b,_=>a&b})&Mask(sf);if(op==3)Flags(v,sf,false,false);W(rd,v);}
        else if((w&0x3fe00800)==0x1a800000){ulong v;if(Cond((int)(w>>12)&15))v=R(rn);else{v=R(rm);if((w&0x40000000)!=0)v=~v;if((w&0x400)!=0)v++;}W(rd,v&Mask(sf));}
        else if((w&0x7fe00000)==0x1b000000){ulong mul=R(rn)*R(rm),acc=R((int)(w>>10)&31);W(rd,((w&0x8000)==0?acc+mul:acc-mul)&Mask(sf));}
        else if((w&0xffe0fc00)==0x9bc07c00)W(rd,Math.BigMul(R(rn),R(rm),out _));
        else if((w&0xffe0fc00)==0x9b407c00)W(rd,(ulong)Math.BigMul((long)R(rn),(long)R(rm),out _));
        else if((w&0x7fe0f000)==0x1ac02000){W(rd,Shift(R(rn),(int)(w>>10)&3,(int)R(rm)&(sf?63:31),sf)&Mask(sf));}
        else if((w&0x7fe0fc00)==0x1ac00800){ulong den=R(rm)&Mask(sf);W(rd,den==0?0:(R(rn)&Mask(sf))/den);}
        else if((w&0x7fe0fc00)==0x1ac00c00){long a=sf?(long)R(rn):(int)R(rn),b=sf?(long)R(rm):(int)R(rm);W(rd,(b==0?0:(ulong)(a==long.MinValue&&b==-1?a:a/b))&Mask(sf));}
        else if((w&0x3f000000)==0x39000000){int n=1<<(int)(w>>30),op=(int)(w>>22)&3;ulong a=R(rn,true)+(ulong)(w>>10&4095)*(uint)n;
            if(op==0)M.Write(a,n,R(rd));else if(op==1)W(rd,M.Read(a,n));else if(n!=8&&(op==2||n<=2)){ulong v=Sx(M.Read(a,n),n*8);W(rd,op==2?v:(uint)v);}else return false;}
        else if((w&0x3e000000)==0x28000000 && (w>>30) is 0 or 2){int n=sf?8:4,rt2=(int)(w>>10)&31,mode=(int)(w>>23)&3;ulong b=R(rn,true),off=Sx(w>>15&127,7)*(uint)n,a=mode==1?b:b+off;
            if((w&(1<<22))!=0){ulong x=M.Read(a,n),y=M.Read(a+(uint)n,n);if((mode&1)!=0)W(rn,b+off,true);W(rd,x);W(rt2,y);}
            else{M.Translate(a,Access.Write);M.Translate(a+(uint)(2*n-1),Access.Write);M.Write(a,n,R(rd));M.Write(a+(uint)n,n,R(rt2));if((mode&1)!=0)W(rn,b+off,true);}}
        else if((w&0x3f000000)==0x38000000 && ((w&(1<<21))==0||(w&0xc00)==0x800)){
            int scale=(int)(w>>30),n=1<<scale,op=(int)(w>>22)&3,mode=(int)(w>>10)&3;bool reg=(w&(1<<21))!=0;
            if(reg&&((w>>13&2)==0)||op>=2&&n==8||op==3&&n>2)return false;ulong off=reg?Extend(R(rm),(int)(w>>13)&7)<<((w&0x1000)==0?0:scale):Sx(w>>12&511,9);
            ulong b=R(rn,true),a=!reg&&mode==1?b:b+off;bool wb=!reg&&(mode&1)!=0;
            if(op==0){M.Write(a,n,R(rd));if(wb)W(rn,b+off,true);}else{ulong val=M.Read(a,n);if(wb)W(rn,b+off,true);if(op>=2)val=Sx(val,8*n);W(rd,op==3?(uint)val:val);}}
        else if((w&0x3f000000)==0x3d000000){int scale=(int)(w>>30),op=(int)(w>>22)&3;if(op>=2&&scale!=0)return false;int n=op>=2?16:1<<scale;ulong a=R(rn,true)+(w>>10&4095)*(uint)n;if((op&1)==1)VLoad(rd,n,a);else VStore(rd,n,a);}
        else return false;
        S.Pc=pc+4;return true;
    }
}
