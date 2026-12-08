// SPDX-License-Identifier: GPL-2.0-or-later
// Browser backend, not the reference kwemu library and not a remote Windows worker.
const c=@import("a64/common.zig");const op=@import("dispatch.zig");const branch=@import("a64/branch.zig");
const core=@import("cpu/core.zig");const Cpu=@import("emu/kwemu.zig").Cpu;
var retired:u64=0;
pub export fn chrix_web_abi() u32{return 0x43574201;}
pub export fn chrix_web_smp() u32{return @intFromBool(core.smp);}
pub export fn chrix_web_retired() u64{return if(core.smp)@atomicLoad(u64,&retired,.monotonic) else retired;}
pub export fn kw_abi_version() u32{return 4;}
pub export fn kw_isa_supported() u64{return c.implemented;}
pub export fn kw_cpu_init(cpu:*Cpu) void{cpu.*=.{};cpu.priv.a64.isa=c.implemented;}
pub export fn kw_set_isa(cpu:*Cpu,mask:u64) u64{cpu.priv.a64.isa=c.consistentIsa(mask&c.implemented);return cpu.priv.a64.isa;}
pub export fn kw_clear_reservation(cpu:*Cpu) void{cpu.priv.hart.resv=core.no_resv;}
pub export fn kw_set_pgd(cpu:*Cpu,pgd:u64) void{cpu.pgd=pgd;cpu.invalidate();kw_clear_reservation(cpu);}
pub export fn kw_flush_tlb_all(cpu:*Cpu) void{cpu.invalidate();}
pub export fn kw_flush_tlb_range(cpu:*Cpu,start:u64,end:u64) void{_=start;_=end;cpu.invalidate();}
pub export fn kw_host_reset(cpu:*Cpu) void{cpu.invalidate();kw_clear_reservation(cpu);}
pub export fn kw_debug_last_stop(cpu:*Cpu,pc:*u64) u32{pc.*=cpu.last_pc;return 2;}
fn event(cpu:*Cpu,k:core.Kind,a:u32,addr:u64,insn:u64) u32{cpu.ev=.{.kind=@intFromEnum(k),.access=a,.addr=addr,.insn=insn};return cpu.ev.kind;}
pub export fn kw_run(cpu:*Cpu,regs:*c.Regs) u32{
    const budget=cpu.budget;var left=budget;const s=c.St{.r=regs,.m=cpu,.h=&cpu.priv.hart};var poll:u32=0;
    defer{cpu.budget=left;cpu.icount+%=budget-left;if(core.smp){_= @atomicRmw(u64,&retired,.Add,budget-left,.monotonic);}else{retired+%=budget-left;}cpu.last_pc=regs.pc;}
    while(true){
        if(poll==0){if(cpu.irq_pending)|irq|{if(irq.*!=0)return event(cpu,.interrupt,0,0,0);}poll=64;}
        if(left==0)return event(cpu,.budget,0,0,0);
        if(regs.pc&3!=0)return event(cpu,.misaligned,0,regs.pc,0);
        const e=op.step(s) catch return event(cpu,.fault,cpu.fault_access,cpu.fault_addr,0);
        switch(e){
            .next=>{left-=1;poll-=1;},.jump=>{left-=1;poll=0;},
            .trap=>switch(s.h.trap){
                .counter=>{branch.finishCounter(s,cpu.icount+%(budget-left));left-=1;poll-=1;},
                .syscall=>{regs.pc+%=4;left-=1;return event(cpu,.syscall,0,0,0);},
                .breakpoint,.illegal=>return event(cpu,s.h.trap,0,regs.pc,s.h.trap_val),
                .misaligned=>return event(cpu,.misaligned,0,s.h.trap_val,0),
                else=>return event(cpu,.illegal,0,regs.pc,s.h.trap_val),
            },
        }
    }
}
