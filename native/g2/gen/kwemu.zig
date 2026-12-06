// SPDX-License-Identifier: GPL-2.0-or-later
// Substitute only the memory interface of the pinned ISA description. No native CPU or MMU is linked.
const core=@import("../cpu/core.zig");
const state=@import("../a64/state.zig");
extern "managed" fn ReadGuest(va:u64,size:u32) u64;
extern "managed" fn WriteGuest(va:u64,size:u32,v:u64) void;
extern "managed" fn ProbeGuest(va:u64,access:u32) void;
extern "managed" fn BeginRmw(va:u64,size:u32) u32;
pub const Cpu=extern struct {
    priv:extern struct {a64:state.Priv},
    pub fn load(_: *Cpu, comptime T:type, va:u64) core.Error!T { return @truncate(ReadGuest(va,@sizeOf(T))); }
    pub fn store(_: *Cpu, comptime T:type, va:u64, value:T) core.Error!void { WriteGuest(va,@sizeOf(T),value); }
    pub fn probe(_: *Cpu, va:u64, access:core.Access) core.Error!void {ProbeGuest(va,@intFromEnum(access));}
    pub fn rmwPtr(_: *Cpu, comptime T:type, va:u64) core.Error!*align(1) T {return @ptrFromInt(BeginRmw(va,@sizeOf(T)));}
};
