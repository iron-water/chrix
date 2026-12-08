// SPDX-License-Identifier: GPL-2.0-or-later
// Cache the *meaning* of a word, never permission to execute it. Each dispatch
// consumes a fresh checked instruction fetch. A store by this CPU, another CPU,
// the kernel or a writable alias cannot leave an old decoded instruction live.
const c = @import("a64/common.zig");
const raw = @import("a64/decode.zig");
const ops = @import("a64/ops.zig");
const sem = @import("a64/opexec.zig");

pub fn step(s: c.St) c.Error!c.Exit {
    const pc = s.r.pc;
    const insn = try s.m.fetch(pc);
    const slot = &s.m.decoded[((pc >> 2) ^ (pc >> 15)) & (s.m.decoded.len - 1)];
    if (slot.pc != pc or slot.word != insn) {
        slot.* = .{ .pc = pc, .word = insn, .op = ops.decode(insn, pc).op };
    }
    if (slot.op.h == .generic) return raw.exec(s, insn);

    // In the pinned instruction semantics the PC slot serves as XZR only
    // during one non-generic op. All exits restore the architectural PC.
    s.r.pc = 0;
    const fields = @as(*const u64, @ptrCast(&slot.op)).*;
    const result = switch (slot.op.h) {
        .generic, .goto, .b_f, .bl_f, .bcond_x, .cbz_x, .tbz_x => unreachable, // block builder only
        inline else => |kind| sem.doOp(kind, fields, @ptrCast(&slot.op), @ptrCast(&s.r.x), s.m, pc +% 4),
    };
    return switch (result) {
        .cont, .stop => blk: { s.r.pc = pc +% 4; break :blk .next; },
        .done => .jump,
        .fault => blk: { s.r.pc = pc; break :blk error.PageFault; },
        .side, .counter, .trap => unreachable,
    };
}
