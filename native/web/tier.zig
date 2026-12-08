// SPDX-License-Identifier: GPL-2.0-or-later
const Cpu=@import("../emu/kwemu.zig").Cpu;
// Coherence is by fresh instruction fetch and exact PC/word comparison, not by an IC hint.
pub fn icIvau(_: *Cpu, _:u64) void {}
