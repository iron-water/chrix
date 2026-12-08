// SPDX-License-Identifier: GPL-2.0-or-later
using System.Reflection;
using System.Reflection.Emit;
namespace Chrix.X64;
internal sealed partial class Cpu
{
    internal bool EnableIl;internal ulong IlSteps;int liveIlCount,totalIlCount;long compileTicks;
    internal bool DiagnoseStats{get;set;}long firstIlTicks,ilRunTicks,blkRunTicks,oneTicks;
    internal string StatsLine(){double ms(long t)=>t*1000.0/System.Diagnostics.Stopwatch.Frequency;
        return $"steps={Steps} block={BlockSteps} il={IlSteps} liveIl={liveIlCount} totalIl={totalIlCount} emitMs={ms(compileTicks):F1} jitFirstMs={ms(firstIlTicks):F1} ilMs={ms(ilRunTicks):F1} blkMs={ms(blkRunTicks):F1} oneMs={ms(oneTicks):F1} walks={M.WalkCount} fills={M.FillCount} codeReloads={M.CodeReloads}";}
    const BindingFlags AllFlags=BindingFlags.Instance|BindingFlags.NonPublic|BindingFlags.Public;
    static readonly FieldInfo
        fR=typeof(Cpu).GetField(nameof(r),AllFlags)!,
        fRip=typeof(Cpu).GetField(nameof(rip),AllFlags)!,
        fBlockPc=typeof(Cpu).GetField(nameof(blockPc),AllFlags)!,
        fFs=typeof(Cpu).GetField(nameof(fs),AllFlags)!,
        fGs=typeof(Cpu).GetField(nameof(gs),AllFlags)!;
    static readonly MethodInfo
        mCoherent=typeof(Cpu).GetMethod(nameof(Coherent),AllFlags)!,
        mTest=typeof(Cpu).GetMethod(nameof(Test),AllFlags)!,
        mBlkRead1=typeof(Cpu).GetMethod(nameof(BlkRead1),AllFlags)!,
        mBlkRead2=typeof(Cpu).GetMethod(nameof(BlkRead2),AllFlags)!,
        mBlkRead4=typeof(Cpu).GetMethod(nameof(BlkRead4),AllFlags)!,
        mBlkRead8=typeof(Cpu).GetMethod(nameof(BlkRead8),AllFlags)!,
        mBlkWrite1=typeof(Cpu).GetMethod(nameof(BlkWrite1),AllFlags)!,
        mBlkWrite2=typeof(Cpu).GetMethod(nameof(BlkWrite2),AllFlags)!,
        mBlkWrite4=typeof(Cpu).GetMethod(nameof(BlkWrite4),AllFlags)!,
        mBlkWrite8=typeof(Cpu).GetMethod(nameof(BlkWrite8),AllFlags)!,
        mFastCmp8=typeof(Cpu).GetMethod(nameof(FastCmp8),AllFlags)!,
        mFastCmp32=typeof(Cpu).GetMethod(nameof(FastCmp32),AllFlags)!,
        mFastCmp64=typeof(Cpu).GetMethod(nameof(FastCmp64),AllFlags)!,
        mFastTest8=typeof(Cpu).GetMethod(nameof(FastTest8),AllFlags)!,
        mFastTest32=typeof(Cpu).GetMethod(nameof(FastTest32),AllFlags)!,
        mFastTest64=typeof(Cpu).GetMethod(nameof(FastTest64),AllFlags)!,
        mFastAlu8=typeof(Cpu).GetMethod(nameof(FastAlu8),AllFlags)!,
        mFastAlu32=typeof(Cpu).GetMethod(nameof(FastAlu32),AllFlags)!,
        mFastAlu64=typeof(Cpu).GetMethod(nameof(FastAlu64),AllFlags)!,
        mFastIncDec=typeof(Cpu).GetMethod(nameof(FastIncDec),AllFlags)!,
        mFastNeg=typeof(Cpu).GetMethod(nameof(FastNeg),AllFlags)!,
        mFastShift=typeof(Cpu).GetMethod(nameof(FastShift),AllFlags)!,
        mFastImul=typeof(Cpu).GetMethod(nameof(FastImul),AllFlags)!;

    static bool CanFault(Op op)=>op is Op.Load or Op.Store or Op.StoreImm or Op.Push or Op.PushImm or Op.Pop or Op.Leave
        or Op.AluLoad or Op.CmpMemReg or Op.CmpMemImm or Op.TestMemReg or Op.TestMemImm or Op.CallRel or Op.CallInd or Op.JmpInd or Op.Ret;
    static bool MayFault(in Micro o)=>CanFault(o.Op)||(o.Op is Op.Movzx or Op.Movsx or Op.Cmov or Op.ImulReg or Op.ImulImm && (o.ScaleSeg&0x10)!=0);
    static bool ReadsFlags(in Micro o)=>o.Op is Op.Jcc or Op.Cmov or Op.Setcc
        ||(o.Op is Op.AluReg or Op.AluImm or Op.AluLoad && o.Sub is 2 or 3);
    static bool DefinesAllFlags(in Micro o)=>o.Op is Op.Neg or Op.TestReg or Op.TestImm
        ||(o.Op is Op.AluReg or Op.AluImm && o.Sub is 0 or 1 or 4 or 5 or 6 or 7);

    // Lower validated micro-ops to position-independent safe managed IL (shared across ASLR VAs
    // mapping the same physical code page). No unsafe pointers, no host-machine-code emission;
    // every memory op goes through checked BlkRead/BlkWrite and every memory write checks SMC.
    Func<Cpu,int,int> CompileBlock(Block b){
        long t0=System.Diagnostics.Stopwatch.GetTimestamp();
        var ops=b.Ops!;bool loop=b.SelfLoop;
        var dm=new DynamicMethod("Chrix_amd64_block",typeof(int),[typeof(Cpu),typeof(int)],typeof(Cpu),false);
        var il=dm.GetILGenerator();
        var regsLoc=il.DeclareLocal(typeof(ulong[]));
        var pcLoc=il.DeclareLocal(typeof(ulong));
        var tmpLoc=il.DeclareLocal(typeof(ulong));
        var tmp2Loc=il.DeclareLocal(typeof(ulong));
        LocalBuilder? doneLoc=loop?il.DeclareLocal(typeof(int)):null;
        LocalBuilder? remLoc=loop?il.DeclareLocal(typeof(int)):null;
        Label loopTop=loop?il.DefineLabel():default;

        void self()=>il.Emit(OpCodes.Ldarg_0);
        void integer(int x)=>il.Emit(OpCodes.Ldc_I4,x);
        void imm(ulong x)=>il.Emit(OpCodes.Ldc_I8,unchecked((long)x));
        void slot(int regIdx){il.Emit(OpCodes.Ldloc,regsLoc);integer(regIdx);}
        void reg(int regIdx){slot(regIdx);il.Emit(OpCodes.Ldelem_I8);}
        void truncate(int w){if(w==4){il.Emit(OpCodes.Conv_U4);il.Emit(OpCodes.Conv_U8);}}
        void emitPcPlus(ulong delta){il.Emit(OpCodes.Ldloc,pcLoc);if(delta!=0){imm(delta);il.Emit(OpCodes.Add);}}
        void emitMeta(int i,ushort off){
            if(!loop){integer((i<<12)|off);return;}
            il.Emit(OpCodes.Ldloc,doneLoc!);
            if(i!=0){integer(i);il.Emit(OpCodes.Add);}
            integer(12);il.Emit(OpCodes.Shl);integer(off);il.Emit(OpCodes.Or);
        }
        void emitEa(in Micro o){
            bool has=false;
            if(o.Base>=0){reg(o.Base);has=true;}
            else if(o.Base==-2){il.Emit(OpCodes.Ldloc,pcLoc);has=true;}
            if(o.Index>=0){reg(o.Index);int sc=o.ScaleSeg&3;if(sc!=0){integer(sc);il.Emit(OpCodes.Shl);}if(has)il.Emit(OpCodes.Add);else has=true;}
            int seg=(o.ScaleSeg>>2)&3;
            if(seg==1){self();il.Emit(OpCodes.Ldfld,fFs);if(has)il.Emit(OpCodes.Add);else has=true;}
            else if(seg==2){self();il.Emit(OpCodes.Ldfld,fGs);if(has)il.Emit(OpCodes.Add);else has=true;}
            if(o.Val!=0||!has){imm(o.Val);if(has)il.Emit(OpCodes.Add);}
        }
        MethodInfo readMethod(int w)=>w switch{1=>mBlkRead1,2=>mBlkRead2,4=>mBlkRead4,_=>mBlkRead8};
        MethodInfo writeMethod(int w)=>w switch{1=>mBlkWrite1,2=>mBlkWrite2,4=>mBlkWrite4,_=>mBlkWrite8};
        MethodInfo cmpMethod(int w)=>w switch{1=>mFastCmp8,4=>mFastCmp32,_=>mFastCmp64};
        MethodInfo testMethod(int w)=>w switch{1=>mFastTest8,4=>mFastTest32,_=>mFastTest64};
        void emitRead(in Micro o,int w,int i){self();emitEa(o);emitMeta(i,o.Off);il.Emit(OpCodes.Call,readMethod(w));}
        void emitRetCount(int add){
            if(!loop){integer(add);il.Emit(OpCodes.Ret);return;}
            il.Emit(OpCodes.Ldloc,doneLoc!);if(add!=0){integer(add);il.Emit(OpCodes.Add);}il.Emit(OpCodes.Ret);
        }
        void emitSmcCheck(int i,ushort next){
            var ok=il.DefineLabel();
            self();il.Emit(OpCodes.Call,mCoherent);il.Emit(OpCodes.Brtrue,ok);
            self();emitPcPlus(next);il.Emit(OpCodes.Stfld,fRip);
            emitRetCount(i+1);
            il.MarkLabel(ok);
        }
        void storeSubFromTmp(int dst,int w){
            ulong mask=w==1?0xffUL:0xffffUL;
            slot(dst);reg(dst);imm(~mask);il.Emit(OpCodes.And);
            il.Emit(OpCodes.Ldloc,tmpLoc);imm(mask);il.Emit(OpCodes.And);
            il.Emit(OpCodes.Or);il.Emit(OpCodes.Stelem_I8);
        }
        bool Dead(int i){
            for(int j=i+1;j<ops.Length;j++){
                ref readonly var o=ref ops[j];
                if(MayFault(o)||ReadsFlags(o)||o.Op is Op.Jmp)return false;
                if(DefinesAllFlags(o))return true;
            }
            return false;
        }

        self();il.Emit(OpCodes.Ldfld,fR);il.Emit(OpCodes.Stloc,regsLoc);
        self();il.Emit(OpCodes.Ldfld,fBlockPc);il.Emit(OpCodes.Stloc,pcLoc);
        if(loop){
            integer(0);il.Emit(OpCodes.Stloc,doneLoc!);
            il.Emit(OpCodes.Ldarg_1);il.Emit(OpCodes.Stloc,remLoc!);
            il.MarkLabel(loopTop);
        }

        bool terminated=false;
        for(int i=0;i<ops.Length;i++){
            ref readonly var o=ref ops[i];int d=o.Dst,w=o.Width;
            switch(o.Op){
                case Op.Nop:break;
                case Op.Mov:
                    if(w<4){reg(o.Src);il.Emit(OpCodes.Stloc,tmpLoc);storeSubFromTmp(d,w);}
                    else{slot(d);reg(o.Src);truncate(w);il.Emit(OpCodes.Stelem_I8);}
                    break;
                case Op.Imm:
                    if(w<4){ulong mask=w==1?0xffUL:0xffffUL;slot(d);reg(d);imm(~mask);il.Emit(OpCodes.And);imm(o.Val&mask);il.Emit(OpCodes.Or);il.Emit(OpCodes.Stelem_I8);}
                    else{slot(d);imm(o.Val);truncate(w);il.Emit(OpCodes.Stelem_I8);}
                    break;
                case Op.Lea:
                    slot(d);emitEa(o);truncate(w);il.Emit(OpCodes.Stelem_I8);
                    break;
                case Op.Load:
                    emitRead(o,w,i);il.Emit(OpCodes.Stloc,tmpLoc);
                    if(w<4)storeSubFromTmp(d,w);
                    else{slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);truncate(w);il.Emit(OpCodes.Stelem_I8);}
                    break;
                case Op.Movzx:
                    if((o.ScaleSeg&0x10)!=0){emitRead(o,o.Sub,i);il.Emit(OpCodes.Stloc,tmpLoc);slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);}
                    else{slot(d);reg(o.Src);imm(o.Sub==1?0xffUL:0xffffUL);il.Emit(OpCodes.And);il.Emit(OpCodes.Stelem_I8);}
                    break;
                case Op.Movsx:
                    if((o.ScaleSeg&0x10)!=0){emitRead(o,o.Sub,i);il.Emit(OpCodes.Stloc,tmpLoc);slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);}
                    else{slot(d);reg(o.Src);}
                    il.Emit(o.Sub==1?OpCodes.Conv_I1:o.Sub==2?OpCodes.Conv_I2:OpCodes.Conv_I4);
                    il.Emit(OpCodes.Conv_I8);truncate(w);il.Emit(OpCodes.Stelem_I8);
                    break;
                case Op.Store:
                    self();emitEa(o);reg(o.Src);emitMeta(i,o.Off);il.Emit(OpCodes.Call,writeMethod(w));
                    emitSmcCheck(i,o.Next);
                    break;
                case Op.StoreImm:
                    self();emitEa(o);imm(o.Imm2);emitMeta(i,o.Off);il.Emit(OpCodes.Call,writeMethod(w));
                    emitSmcCheck(i,o.Next);
                    break;
                case Op.Push:
                    reg(4);imm(8);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Stloc,tmpLoc);
                    self();il.Emit(OpCodes.Ldloc,tmpLoc);reg(o.Src);emitMeta(i,o.Off);il.Emit(OpCodes.Call,mBlkWrite8);
                    slot(4);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);
                    emitSmcCheck(i,o.Next);
                    break;
                case Op.PushImm:
                    reg(4);imm(8);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Stloc,tmpLoc);
                    self();il.Emit(OpCodes.Ldloc,tmpLoc);imm(o.Val);emitMeta(i,o.Off);il.Emit(OpCodes.Call,mBlkWrite8);
                    slot(4);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);
                    emitSmcCheck(i,o.Next);
                    break;
                case Op.Pop:
                    self();reg(4);emitMeta(i,o.Off);il.Emit(OpCodes.Call,mBlkRead8);il.Emit(OpCodes.Stloc,tmpLoc);
                    slot(4);reg(4);imm(8);il.Emit(OpCodes.Add);il.Emit(OpCodes.Stelem_I8);
                    slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);
                    break;
                case Op.Leave:
                    reg(5);il.Emit(OpCodes.Stloc,tmp2Loc);
                    self();il.Emit(OpCodes.Ldloc,tmp2Loc);emitMeta(i,o.Off);il.Emit(OpCodes.Call,mBlkRead8);il.Emit(OpCodes.Stloc,tmpLoc);
                    slot(4);il.Emit(OpCodes.Ldloc,tmp2Loc);imm(8);il.Emit(OpCodes.Add);il.Emit(OpCodes.Stelem_I8);
                    slot(5);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);
                    break;
                case Op.AluReg:case Op.AluImm:
                    if(o.Sub==7){
                        if(!Dead(i)){self();reg(d);if(o.Op==Op.AluImm)imm(o.Val);else reg(o.Src);il.Emit(OpCodes.Call,cmpMethod(w));}
                    }else if(w==1){
                        self();integer(o.Sub);reg(d);if(o.Op==Op.AluImm)imm(o.Val);else reg(o.Src);
                        il.Emit(OpCodes.Call,mFastAlu8);il.Emit(OpCodes.Stloc,tmpLoc);storeSubFromTmp(d,1);
                    }else if(o.Sub is 0 or 1 or 4 or 5 or 6 && Dead(i)){
                        slot(d);reg(d);if(o.Op==Op.AluImm)imm(o.Val);else reg(o.Src);
                        il.Emit(o.Sub switch{0=>OpCodes.Add,1=>OpCodes.Or,4=>OpCodes.And,5=>OpCodes.Sub,_=>OpCodes.Xor});
                        truncate(w);il.Emit(OpCodes.Stelem_I8);
                    }else{
                        self();integer(o.Sub);reg(d);if(o.Op==Op.AluImm)imm(o.Val);else reg(o.Src);
                        il.Emit(OpCodes.Call,w==4?mFastAlu32:mFastAlu64);il.Emit(OpCodes.Stloc,tmpLoc);
                        slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);
                    }
                    break;
                case Op.AluLoad:
                    emitRead(o,w,i);il.Emit(OpCodes.Stloc,tmpLoc);
                    if(o.Sub==7){
                        if(!Dead(i)){self();reg(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Call,cmpMethod(w));}
                    }else if(w==1){
                        self();integer(o.Sub);reg(d);il.Emit(OpCodes.Ldloc,tmpLoc);
                        il.Emit(OpCodes.Call,mFastAlu8);il.Emit(OpCodes.Stloc,tmpLoc);storeSubFromTmp(d,1);
                    }else if(o.Sub is 0 or 1 or 4 or 5 or 6 && Dead(i)){
                        slot(d);reg(d);il.Emit(OpCodes.Ldloc,tmpLoc);
                        il.Emit(o.Sub switch{0=>OpCodes.Add,1=>OpCodes.Or,4=>OpCodes.And,5=>OpCodes.Sub,_=>OpCodes.Xor});
                        truncate(w);il.Emit(OpCodes.Stelem_I8);
                    }else{
                        self();integer(o.Sub);reg(d);il.Emit(OpCodes.Ldloc,tmpLoc);
                        il.Emit(OpCodes.Call,w==4?mFastAlu32:mFastAlu64);il.Emit(OpCodes.Stloc,tmpLoc);
                        slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);
                    }
                    break;
                case Op.CmpMemReg:
                    emitRead(o,w,i);il.Emit(OpCodes.Stloc,tmpLoc);
                    if(!Dead(i)){self();il.Emit(OpCodes.Ldloc,tmpLoc);reg(o.Src);il.Emit(OpCodes.Call,cmpMethod(w));}
                    break;
                case Op.CmpMemImm:
                    emitRead(o,w,i);il.Emit(OpCodes.Stloc,tmpLoc);
                    if(!Dead(i)){self();il.Emit(OpCodes.Ldloc,tmpLoc);imm(o.Imm2);il.Emit(OpCodes.Call,cmpMethod(w));}
                    break;
                case Op.TestReg:
                    if(!Dead(i)){self();reg(d);reg(o.Src);il.Emit(OpCodes.Call,testMethod(w));}
                    break;
                case Op.TestImm:
                    if(!Dead(i)){self();reg(d);imm(o.Val);il.Emit(OpCodes.Call,testMethod(w));}
                    break;
                case Op.TestMemReg:
                    emitRead(o,w,i);il.Emit(OpCodes.Stloc,tmpLoc);
                    if(!Dead(i)){self();il.Emit(OpCodes.Ldloc,tmpLoc);reg(o.Src);il.Emit(OpCodes.Call,testMethod(w));}
                    break;
                case Op.TestMemImm:
                    emitRead(o,w,i);il.Emit(OpCodes.Stloc,tmpLoc);
                    if(!Dead(i)){self();il.Emit(OpCodes.Ldloc,tmpLoc);imm(o.Imm2);il.Emit(OpCodes.Call,testMethod(w));}
                    break;
                case Op.Shift:{
                    int cnt=(int)o.Val&(w==8?63:31);
                    if(cnt==0){if(w==4){slot(d);reg(d);truncate(4);il.Emit(OpCodes.Stelem_I8);}}
                    else if(o.Sub is 4 or 5 or 7 && Dead(i)){
                        slot(d);reg(d);
                        if(w==4){
                            if(o.Sub==4){integer(cnt);il.Emit(OpCodes.Shl);truncate(4);}
                            else if(o.Sub==5){il.Emit(OpCodes.Conv_U4);integer(cnt);il.Emit(OpCodes.Shr_Un);il.Emit(OpCodes.Conv_U8);}
                            else{il.Emit(OpCodes.Conv_I4);integer(cnt);il.Emit(OpCodes.Shr);il.Emit(OpCodes.Conv_U4);il.Emit(OpCodes.Conv_U8);}
                        }else{
                            integer(cnt);il.Emit(o.Sub==4?OpCodes.Shl:o.Sub==5?OpCodes.Shr_Un:OpCodes.Shr);
                        }
                        il.Emit(OpCodes.Stelem_I8);
                    }else{
                        self();integer(o.Sub);integer(w);reg(d);integer((int)o.Val);il.Emit(OpCodes.Call,mFastShift);il.Emit(OpCodes.Stloc,tmpLoc);
                        slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);
                    }
                    break;}
                case Op.ShiftCl:
                    self();integer(o.Sub);integer(w);reg(d);reg(1);il.Emit(OpCodes.Conv_U1);il.Emit(OpCodes.Call,mFastShift);il.Emit(OpCodes.Stloc,tmpLoc);
                    slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);
                    break;
                case Op.Not:
                    slot(d);reg(d);il.Emit(OpCodes.Not);truncate(w);il.Emit(OpCodes.Stelem_I8);
                    break;
                case Op.Neg:
                    if(Dead(i)){slot(d);reg(d);il.Emit(OpCodes.Neg);truncate(w);il.Emit(OpCodes.Stelem_I8);}
                    else{self();integer(w);reg(d);il.Emit(OpCodes.Call,mFastNeg);il.Emit(OpCodes.Stloc,tmpLoc);slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);}
                    break;
                case Op.Inc:case Op.Dec:
                    if(Dead(i)){slot(d);reg(d);imm(1);il.Emit(o.Op==Op.Inc?OpCodes.Add:OpCodes.Sub);truncate(w);il.Emit(OpCodes.Stelem_I8);}
                    else{self();integer(o.Op==Op.Inc?0:5);integer(w);reg(d);il.Emit(OpCodes.Call,mFastIncDec);il.Emit(OpCodes.Stloc,tmpLoc);slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);}
                    break;
                case Op.ImulReg:
                    if((o.ScaleSeg&0x10)!=0){emitRead(o,w,i);il.Emit(OpCodes.Stloc,tmpLoc);}
                    if(Dead(i)){slot(d);reg(d);if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);il.Emit(OpCodes.Mul);truncate(w);il.Emit(OpCodes.Stelem_I8);}
                    else{self();integer(w);reg(d);if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);il.Emit(OpCodes.Call,mFastImul);il.Emit(OpCodes.Stloc,tmpLoc);slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);}
                    break;
                case Op.ImulImm:
                    if((o.ScaleSeg&0x10)!=0){emitRead(o,w,i);il.Emit(OpCodes.Stloc,tmpLoc);}
                    if(Dead(i)){slot(d);if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);imm(o.Imm2);il.Emit(OpCodes.Mul);truncate(w);il.Emit(OpCodes.Stelem_I8);}
                    else{self();integer(w);if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);imm(o.Imm2);il.Emit(OpCodes.Call,mFastImul);il.Emit(OpCodes.Stloc,tmpLoc);slot(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);}
                    break;
                case Op.Cmov:{
                    if((o.ScaleSeg&0x10)!=0){emitRead(o,w,i);il.Emit(OpCodes.Stloc,tmpLoc);}
                    var skip=il.DefineLabel();var done=il.DefineLabel();
                    self();integer(o.Sub);il.Emit(OpCodes.Call,mTest);il.Emit(OpCodes.Brfalse,skip);
                    slot(d);if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);truncate(w);il.Emit(OpCodes.Stelem_I8);
                    il.Emit(OpCodes.Br,done);
                    il.MarkLabel(skip);
                    if(w==4){slot(d);reg(d);truncate(4);il.Emit(OpCodes.Stelem_I8);}
                    il.MarkLabel(done);
                    break;}
                case Op.Setcc:
                    self();integer(o.Sub);il.Emit(OpCodes.Call,mTest);il.Emit(OpCodes.Conv_U8);il.Emit(OpCodes.Stloc,tmpLoc);
                    storeSubFromTmp(d,1);
                    break;
                case Op.Jmp:
                    terminated=true;
                    if(loop){
                        il.Emit(OpCodes.Ldloc,doneLoc!);integer(ops.Length);il.Emit(OpCodes.Add);il.Emit(OpCodes.Stloc,doneLoc!);
                        il.Emit(OpCodes.Ldloc,remLoc!);il.Emit(OpCodes.Ldc_I4_1);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Dup);il.Emit(OpCodes.Stloc,remLoc!);
                        il.Emit(OpCodes.Brtrue,loopTop);
                        self();emitPcPlus(b.TargetDelta);il.Emit(OpCodes.Stfld,fRip);il.Emit(OpCodes.Ldloc,doneLoc!);il.Emit(OpCodes.Ret);
                    }else{
                        self();emitPcPlus(b.TargetDelta);il.Emit(OpCodes.Stfld,fRip);integer(ops.Length);il.Emit(OpCodes.Ret);
                    }
                    break;
                case Op.Jcc:{
                    terminated=true;
                    var fall=il.DefineLabel();
                    if(loop){
                        il.Emit(OpCodes.Ldloc,doneLoc!);integer(ops.Length);il.Emit(OpCodes.Add);il.Emit(OpCodes.Stloc,doneLoc!);
                        self();integer(o.Sub);il.Emit(OpCodes.Call,mTest);il.Emit(OpCodes.Brfalse,fall);
                        il.Emit(OpCodes.Ldloc,remLoc!);il.Emit(OpCodes.Ldc_I4_1);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Dup);il.Emit(OpCodes.Stloc,remLoc!);
                        il.Emit(OpCodes.Brtrue,loopTop);
                        self();emitPcPlus(b.TargetDelta);il.Emit(OpCodes.Stfld,fRip);il.Emit(OpCodes.Ldloc,doneLoc!);il.Emit(OpCodes.Ret);
                        il.MarkLabel(fall);
                        self();emitPcPlus(b.FallDelta);il.Emit(OpCodes.Stfld,fRip);il.Emit(OpCodes.Ldloc,doneLoc!);il.Emit(OpCodes.Ret);
                    }else{
                        var put=il.DefineLabel();
                        self();self();integer(o.Sub);il.Emit(OpCodes.Call,mTest);il.Emit(OpCodes.Brfalse,fall);
                        emitPcPlus(b.TargetDelta);il.Emit(OpCodes.Br,put);
                        il.MarkLabel(fall);emitPcPlus(b.FallDelta);
                        il.MarkLabel(put);il.Emit(OpCodes.Stfld,fRip);integer(ops.Length);il.Emit(OpCodes.Ret);
                    }
                    break;}
                case Op.CallRel:
                    terminated=true;
                    reg(4);imm(8);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Stloc,tmpLoc);
                    self();il.Emit(OpCodes.Ldloc,tmpLoc);emitPcPlus(o.Next);emitMeta(i,o.Off);il.Emit(OpCodes.Call,mBlkWrite8);
                    slot(4);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);
                    self();emitPcPlus(b.TargetDelta);il.Emit(OpCodes.Stfld,fRip);
                    emitRetCount(i+1);
                    break;
                case Op.CallInd:
                    terminated=true;
                    if((o.ScaleSeg&0x10)!=0)emitRead(o,8,i);else reg(o.Src);
                    il.Emit(OpCodes.Stloc,tmp2Loc);
                    reg(4);imm(8);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Stloc,tmpLoc);
                    self();il.Emit(OpCodes.Ldloc,tmpLoc);emitPcPlus(o.Next);emitMeta(i,o.Off);il.Emit(OpCodes.Call,mBlkWrite8);
                    slot(4);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);
                    self();il.Emit(OpCodes.Ldloc,tmp2Loc);il.Emit(OpCodes.Stfld,fRip);
                    emitRetCount(i+1);
                    break;
                case Op.JmpInd:
                    terminated=true;
                    if((o.ScaleSeg&0x10)!=0)emitRead(o,8,i);else reg(o.Src);
                    il.Emit(OpCodes.Stloc,tmpLoc);
                    self();il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stfld,fRip);
                    emitRetCount(i+1);
                    break;
                case Op.Ret:
                    terminated=true;
                    self();reg(4);emitMeta(i,o.Off);il.Emit(OpCodes.Call,mBlkRead8);il.Emit(OpCodes.Stloc,tmpLoc);
                    slot(4);reg(4);imm(8);il.Emit(OpCodes.Add);il.Emit(OpCodes.Stelem_I8);
                    self();il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stfld,fRip);
                    emitRetCount(i+1);
                    break;
                default:throw new InvalidDataException("unexpected x64 block op");
            }
        }
        if(!terminated){self();emitPcPlus(b.FallDelta);il.Emit(OpCodes.Stfld,fRip);emitRetCount(ops.Length);}
        liveIlCount++;totalIlCount++;var fn=dm.CreateDelegate<Func<Cpu,int,int>>();compileTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-t0;return fn;
    }
}
