// SPDX-License-Identifier: GPL-2.0-or-later
// Chrix browser MMU for G2's pinned ARM64 semantics. Guest VAs are never
// linear-memory pointers: check Linux user PTEs and the physical aperture first.
const core = @import("../cpu/core.zig");
const state = @import("../a64/state.zig");
const Op = @import("../a64/ops.zig").Op;
pub const Event = extern struct { kind:u32=0, access:u32=0, addr:u64=0, insn:u64=0 };
const Entry = extern struct { vpn:u64=0, frame:u64=0, gen:u64=0 };
const Bank=[512]Entry;
const Decoded = extern struct { pc:u64=~@as(u64,0), word:u32=0, op:Op=.{.h=.generic} };
pub const Cpu = extern struct {
    phys_base:u64=0, pgd:u64=0, irq_pending:?*const volatile u32=null, budget:u64=0, icount:u64=0,
    ev:Event=.{}, jit_busy:u32=0, flush_all:u32=0,
    priv:extern struct {a64:state.Priv=.{},hart:core.Hart=.{},smc:u32=0}=.{},
    generation:u64=1, last_pc:u64=0, fault_addr:u64=0, fault_access:u32=0, tlb:[3]Bank=@splat(@splat(.{})),
    decoded:[8192]Decoded=@splat(.{}),

    pub fn invalidate(self:*Cpu) void {self.generation +%= 1;if(self.generation==0){self.tlb=@splat(@splat(.{}));self.generation=1;}}
    fn fault(self:*Cpu,va:u64,a:core.Access) core.Error {self.fault_addr=va;self.fault_access=@intFromEnum(a);return error.PageFault;}
    fn frame(self:*Cpu,pa:u64,va:u64,a:core.Access) core.Error!u64 {
        const limit=@as(u64,@wasmMemorySize(0))<<16;
        if(pa&4095!=0 or self.phys_base>limit or pa>limit-self.phys_base or limit-self.phys_base-pa<4096)return self.fault(va,a);
        return self.phys_base+pa;
    }
    fn translate(self:*Cpu,va:u64,a:core.Access) core.Error!u64 {
        const vpn=va>>12;const ent=&self.tlb[@intFromEnum(a)][vpn&511];
        if(ent.gen==self.generation and ent.vpn==vpn)return ent.frame+(va&4095);
        if(va>>48!=0)return self.fault(va,a);
        var pa=self.pgd;var shift:u6=39;
        while(true){
            const f=try self.frame(pa,va,a);const p:*align(1) allowzero const u64=@ptrFromInt(f+((va>>shift)&511)*8);const e=p.*;
            if(e&1==0)return self.fault(va,a);pa=((e>>10)&0xfffffffffff)<<12;
            if(e&14!=0){const need:u64=switch(a){.read=>0x52,.write=>0xd4,.exec=>0x58};
                if(shift!=12 or e&need!=need or e&6==4)return self.fault(va,a);
                const mapped=try self.frame(pa,va,a);ent.*=.{.vpn=vpn,.gen=self.generation,.frame=mapped};return mapped+(va&4095);}
            if(shift==12)return self.fault(va,a);shift-=9;
        }
    }
    pub fn probe(self:*Cpu,va:u64,a:core.Access) core.Error!void {_=try self.translate(va,a);}
    pub fn fetch(self:*Cpu,va:u64) core.Error!u32 {const p:*align(1) allowzero const volatile u32=@ptrFromInt(try self.translate(va,.exec));return p.*;}
    inline fn fast(self:*Cpu,va:u64,n:usize,comptime access:core.Access) ?u64 {
        const vpn=va>>12;const e=&self.tlb[@intFromEnum(access)][vpn&511];
        return if(e.gen==self.generation and e.vpn==vpn and (va&4095)+n<=4096) e.frame+(va&4095) else null;
    }
    pub inline fn readFast(self:*Cpu,va:u64,n:usize) ?u64 {return self.fast(va,n,.read);}
    pub inline fn writeFast(self:*Cpu,va:u64,n:usize) ?u64 {return self.fast(va,n,.write);}
    pub inline fn hostRead(comptime T:type,checked:u64) T {const p:*align(1) allowzero const T=@ptrFromInt(checked);return p.*;}
    pub inline fn hostWrite(comptime T:type,checked:u64,v:T) void {const p:*align(1) allowzero T=@ptrFromInt(checked);p.*=v;}
    pub fn storeChk(self:*Cpu,comptime T:type,va:u64,v:T) core.Error!bool {try self.store(T,va,v);return false;} // next fetch always rereads bytes
    pub fn load(self:*Cpu,comptime T:type,va:u64) core.Error!T {
        const addr=try self.translate(va,.read);if((va&4095)+@sizeOf(T)<=4096){const p:*align(1) allowzero const T=@ptrFromInt(addr);return p.*;}
        var bytes:[@sizeOf(T)]u8=undefined;for(&bytes,0..) |*b,i|{const p:*allowzero const u8=@ptrFromInt(try self.translate(va+%i,.read));b.*=p.*;}return @bitCast(bytes);
    }
    pub fn store(self:*Cpu,comptime T:type,va:u64,value:T) core.Error!void {
        const addr=try self.translate(va,.write);if((va&4095)+@sizeOf(T)<=4096){const p:*align(1) allowzero T=@ptrFromInt(addr);p.*=value;return;}
        const boundary=(va|4095)+%1;const second=try self.translate(boundary,.write);const n=boundary-va;
        const bytes:[@sizeOf(T)]u8=@bitCast(value);for(bytes,0..) |b,i|{const p:*allowzero u8=@ptrFromInt(if(i<n)addr+i else second+(i-n));p.*=b;}
    }
    pub fn rmwPtr(self:*Cpu,comptime T:type,va:u64) core.Error!*align(1) T {
        if((va&4095)+@sizeOf(T)>4096 or va&(@sizeOf(T)-1)!=0)return self.fault(va,.write);
        const addr=try self.translate(va,.write);if(addr==0)return self.fault(va,.write);return @ptrFromInt(addr);
    }
    pub fn readPtr(self:*Cpu,comptime T:type,va:u64) core.Error!*align(1) const T {
        if((va&4095)+@sizeOf(T)>4096 or va&(@sizeOf(T)-1)!=0)return self.fault(va,.read);
        const addr=try self.translate(va,.read);if(addr==0)return self.fault(va,.read);return @ptrFromInt(addr);
    }
};
comptime {if(@offsetOf(Cpu,"ev")!=40 or @offsetOf(Cpu,"priv")!=72 or @sizeOf(Event)!=24 or @sizeOf(Cpu)>9*1024*1024)@compileError("not the pinned Linux ABI 4 CPU layout");}
