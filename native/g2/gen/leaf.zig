// SPDX-License-Identifier: GPL-2.0-or-later
// Build-time semantics source only. The Windows executable contains compiled C#, not this intermediate.
const c = @import("a64/common.zig");
const decode = @import("a64/decode.zig");
pub export fn Semantic(word:u32, regs:u32, hart:u32, cpu:u32) u32 {
    const s:c.St=.{.r=@ptrFromInt(regs),.h=@ptrFromInt(hart),.m=@ptrFromInt(cpu)};
    const e=decode.exec(s,word) catch unreachable;
    return @intFromEnum(e);
}
