// SPDX-License-Identifier: GPL-2.0-or-later
const Cpu=@import("../emu/kwemu.zig").Cpu;
extern "managed" fn InvalidateCode(va:u64) void;
pub fn icIvau(_: *Cpu, va:u64) void {InvalidateCode(va);}
