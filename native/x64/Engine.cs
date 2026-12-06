// SPDX-License-Identifier: GPL-2.0-or-later
// Bring-up interpreter, UP only. Never execute guest bytes on the host CPU. Unknown encodings
// trap at the original RIP. Each fetch checks EXEC, each operand checks its own permission.
using System.Buffers.Binary;
using System.Diagnostics;
using System.Numerics;
using Chrix.G2;
namespace Chrix.X64;

internal sealed class Cpu(Physical ram)
{
    internal readonly Mmu M=new(ram);internal readonly byte[] Packet=new byte[800];
    readonly ulong[] r=new ulong[16];ulong rip,cur,fs,gs,segment;uint flags;byte rex;int width;bool hasRex;
    internal ulong Left,Count,Steps,Address,Instruction;internal uint Direction;
    const uint CF=1,PF=4,AF=16,ZF=64,SF=128,OF=2048;
    sealed class Unsupported:Exception;
    ulong Field(int i)=>BinaryPrimitives.ReadUInt64LittleEndian(Packet.AsSpan(i));
    void Put(int i,ulong n)=>BinaryPrimitives.WriteUInt64LittleEndian(Packet.AsSpan(i),n);
    void Load(){for(int i=0;i<16;i++)r[i]=Field(i switch{0=>0,4=>248,_=>(9+i)*8});rip=Field(256);flags=BinaryPrimitives.ReadUInt32LittleEndian(Packet.AsSpan(264));fs=Field(280);gs=Field(27*8);}
    void Store(){for(int i=0;i<16;i++)Put(i switch{0=>0,4=>248,_=>(9+i)*8},r[i]);Put(256,rip);BinaryPrimitives.WriteUInt32LittleEndian(Packet.AsSpan(264),flags);}
    byte Next(){if(cur-rip>=15)throw new Unsupported();byte b=(byte)ram.DataRead(M.Translate(cur,Access.Exec),1);cur++;return b;}
    ulong Imm(int n){ulong v=0;for(int i=0;i<n;i++)v|=(ulong)Next()<<(8*i);return v;}
    static ulong Sign(ulong x,int n)=>n switch{1=>(ulong)(long)(sbyte)x,4=>(ulong)(long)(int)x,_=>x};
    static ulong Mask(int n)=>n==8?ulong.MaxValue:(1UL<<(n*8))-1;
    readonly record struct Operand(int Reg,ulong Base,bool Rip=false);
    Operand Mod(int spec){int mod=spec>>6,rm=spec&7,baseReg=rm+((rex&1)<<3);if(mod==3)return new(baseReg,0);
        ulong a=0;bool rel=false;if(rm==4){int sib=Next(),idx=(sib>>3&7)+((rex&2)<<2),bp=sib&7;if(idx!=4)a=r[idx]<<(sib>>6);if(bp==5&&mod==0)a+=Sign(Imm(4),4);else a+=r[bp+((rex&1)<<3)];}
        else if(rm==5&&mod==0){a=Sign(Imm(4),4);rel=true;}else a=r[baseReg];
        if(mod==1)a+=Sign(Imm(1),1);if(mod==2)a+=Sign(Imm(4),4);return new(-1,a,rel);}
    int Ext(int s)=>(s>>3&7)+((rex&4)<<1);
    ulong Addr(Operand o)=>o.Base+(o.Rip?cur:0);
    bool High(Operand o)=>width==1&&!hasRex&&o.Reg is >=4 and <=7;
    ulong Get(Operand o)=>o.Reg<0?M.Read(segment+Addr(o),width):High(o)?(r[o.Reg-4]>>8)&255:r[o.Reg]&Mask(width);
    void Set(Operand o,ulong v){v&=Mask(width);if(o.Reg<0)M.Write(segment+Addr(o),width,v);else if(High(o))r[o.Reg-4]=(r[o.Reg-4]&~0xff00UL)|(v<<8);else r[o.Reg]=width<4?(r[o.Reg]&~Mask(width))|v:v;}
    uint ResultFlags(ulong raw){ulong v=raw&Mask(width),sign=1UL<<(width*8-1);return (v==0?ZF:0)|((v&sign)!=0?SF:0)|((BitOperations.PopCount((uint)(byte)v)&1)==0?PF:0);}
    void Alu(int k,Operand dst,ulong b,bool preserveCarry=false){ulong a=Get(dst),mask=Mask(width),s=1UL<<(8*width-1);b&=mask;ulong value=k switch{0=>a+b,1=>a|b,4=>a&b,5 or 7=>a-b,6=>a^b,_=>throw new Unsupported()};ulong v=value&mask;uint f=ResultFlags(v);
        if(k is 0 or 5 or 7){bool sub=k!=0;if(sub?a<b:v<a)f|=CF;if(((a^b^v)&16)!=0)f|=AF;if(((sub?a^b:~(a^b))&(a^v)&s)!=0)f|=OF;}
        if(k!=7)Set(dst,v);if(preserveCarry)f=(f&~CF)|(flags&CF);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;}
    bool Test(int c){bool s=(flags&SF)!=0,o=(flags&OF)!=0,z=(flags&ZF)!=0,cf=(flags&CF)!=0;bool yes=(c>>1) switch{0=>o,1=>cf,2=>z,3=>cf||z,4=>s,5=>(flags&PF)!=0,6=>s!=o,_=>s!=o||z};return (c&1)==0?yes:!yes;}
    void Push(ulong v){ulong a=r[4]-8;M.Write(a,8,v);r[4]=a;}
    void Shift(int k,Operand dst,int n){if(k is not (4 or 5 or 7))throw new Unsupported();ulong v=Get(dst);int bits=width*8;n&=bits==64?63:31;if(n==0)return;ulong sign=1UL<<(bits-1),mask=Mask(width),signed=(v&sign)!=0?v|~mask:v;
        ulong z=(k==4?v<<n:k==5?v>>n:(ulong)((long)signed>>n))&mask;uint f=ResultFlags(z);if(n<=bits&&((k==4?v>>(bits-n):v>>(n-1))&1)!=0)f|=CF;
        if(n==1&&(k==4?((z&sign)!=0)!=((f&CF)!=0):k==5&&(v&sign)!=0))f|=OF;Set(dst,z);flags=(flags&~(CF|PF|ZF|SF|(n==1?OF:0)))|f;}
    Kind One(){cur=rip;rex=0;hasRex=false;segment=0;byte op=Next();if(op==0xf3){if(Next()!=0x0f||Next()!=0x1e||Next()!=0xfa)throw new Unsupported();/* ENDBR64 has no state transition on our guest CPU, which does not advertise guest IBT. Host CET is untouched. */rip=cur;return Kind.Budget;}
        if(op is 0x64 or 0x65){segment=op==0x64?fs:gs;op=Next();}bool shortWord=op==0x66;if(shortWord)op=Next();if(op is >=0x40 and <=0x4f){hasRex=true;rex=(byte)(op-0x40);op=Next();}width=(rex&8)!=0?8:shortWord?2:4;
        if(shortWord&&op is not (0x0f or 0x89 or 0x8b or 0x85))throw new Unsupported();
        if(op is >=0xb8 and <=0xbf)Set(new((op&7)+((rex&1)<<3),0),Imm(width));
        else if(op is >=0x50 and <=0x57)Push(r[(op&7)+((rex&1)<<3)]);
        else if(op is >=0x58 and <=0x5f){ulong v=M.Read(r[4],8);r[4]+=8;r[(op&7)+((rex&1)<<3)]=v;}
        else if(op is 0x68 or 0x6a){int n=op==0x68?4:1;Push(Sign(Imm(n),n));}
        else if(op is 0xe8 or 0xe9 or 0xeb||op is >=0x70 and <=0x7f){int n=op is 0xe8 or 0xe9?4:1;ulong d=Sign(Imm(n),n);if(op==0xe8)Push(cur);if(op>=0xe8||Test(op&15))cur+=d;}
        else if(op==0xc3){ulong v=M.Read(r[4],8);r[4]+=8;cur=v;}
        else if(op==0x90&&rex==0){}
        else if(op==0x0f){byte second=Next();if(second==5){rip=cur;r[1]=cur;r[11]=flags; // SYSCALL clobbers rcx,r11; kernel writes RAX at offset 0.
                Put(8*8,r[0]);Put(8,r[6]);Put(16,r[2]);Put(24,r[10]);Put(32,r[8]);Put(40,r[9]);r[0]=r[7];return Kind.Syscall;}
            if(second is >=0x80 and <=0x8f&&!shortWord){ulong d=Sign(Imm(4),4);if(Test(second&15))cur+=d;}
            else if(second==0x1f){byte spec=Next();if((spec&56)!=0)throw new Unsupported();_=Mod(spec);}
            else if(second==0x31&&!shortWord){r[0]=(uint)Count;r[2]=Count>>32;} // virtual instruction clock; not a host timing oracle
            else if(second is 0xb6 or 0xb7 or 0xbe or 0xbf){byte spec=Next();var rm=Mod(spec);int dst=width;width=(second&1)==0?1:2;ulong val=Get(rm);if((second&8)!=0 && (val&(1UL<<(width*8-1)))!=0)val|=~Mask(width);width=dst;Set(new(Ext(spec),0),val);}
            else if(second is >=0x90 and <=0x9f){byte spec=Next();var rm=Mod(spec);width=1;Set(rm,Test(second&15)?1UL:0);}
            else if(second is >=0x40 and <=0x4f){byte spec=Next();var rm=Mod(spec);ulong val=Get(rm);if(Test(second&15))Set(new(Ext(spec),0),val);else if(width==4)r[Ext(spec)]=(uint)r[Ext(spec)];}
            else throw new Unsupported();}
        else if(op is 0xc0 or 0xc1 or 0xd0 or 0xd1 or 0xd2 or 0xd3){byte spec=Next();var rm=Mod(spec);if((op&1)==0)width=1;int n=op<0xd0?Next():op<0xd2?1:(byte)r[1];Shift(spec>>3&7,rm,n);}
        else if(op is 0xf6 or 0xf7){byte spec=Next();if((spec&56)!=0)throw new Unsupported();var rm=Mod(spec);if(op==0xf6)width=1;ulong imm=width==8?Sign(Imm(4),4):Imm(width);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|ResultFlags(Get(rm)&imm);}
        else if(op is 0x80 or 0x88 or 0x8a){width=1;byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);if(op==0x80){ulong imm=Next();Alu(spec>>3&7,rm,imm);}else if(op==0x88)Set(rm,Get(rg));else Set(rg,Get(rm));}
        else if(op==0x3d){ulong v=Sign(Imm(4),4);Alu(7,new(0,0),v);}
        else if(op is 0xa8 or 0xa9){if(op==0xa8)width=1;ulong imm=width==8?Sign(Imm(4),4):Imm(width);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|ResultFlags(r[0]&imm);}
        else if(op is 0x89 or 0x8b or 0x8d or 0xc7 or 0x81 or 0x83 or 0x85 or 0xff || (op&0xc4)==0&&(op&3) is 1 or 3){
            byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);int k=spec>>3&7;
            switch(op){case 0x89:Set(rm,Get(rg));break;case 0x8b:Set(rg,Get(rm));break;case 0x8d:if(rm.Reg>=0)throw new Unsupported();Set(rg,Addr(rm));break;
            case 0xc7:if(k!=0)throw new Unsupported();ulong imm=Sign(Imm(4),4);Set(rm,imm);break;
            case 0x81:case 0x83:int n=op==0x83?1:4;ulong b=Sign(Imm(n),n);Alu(k,rm,b);break;
            case 0xff:if(k is 0 or 1)Alu(k==0?0:5,rm,1,true);else if(k is 2 or 4 or 6){width=8;ulong target=Get(rm);if(k==2)Push(cur);if(k==6)Push(target);else cur=target;}else throw new Unsupported();break;
            case 0x85:flags=(flags&~(CF|PF|AF|ZF|SF|OF))|ResultFlags(Get(rm)&Get(rg));break;
            default:if((op&2)==0)Alu(op>>3,rm,Get(rg));else Alu(op>>3,rg,Get(rm));break;}}
        else throw new Unsupported();rip=cur;return Kind.Budget;}
    internal Kind Run(ulong budget,ulong count,bool irq,ulong deadline){Load();Left=budget;Count=count;Address=Instruction=0;Direction=0;M.BeginSlice();try{
        if(irq)return Kind.Interrupt;while(Left!=0){if((Left==budget||(Left&63)==0)&&(ulong)Stopwatch.GetTimestamp()>=deadline)return Kind.Interrupt;var ev=One();Count++;Steps++;Left--;if(ev!=Kind.Budget)return ev;}return Kind.Budget;
        }catch(PageFault f){Address=f.Va;Direction=(uint)f.Access;return Kind.Fault;}catch(Unsupported){Address=rip;return Kind.Illegal;}finally{Store();M.EndSlice();}}
}
