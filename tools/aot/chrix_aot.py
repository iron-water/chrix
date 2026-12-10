#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Chrix W1.3 Offline Whole-Function x86-64 -> C17 -> Clang -O3 Win64 DLL AOT Compiler.

Takes one or more x86-64 ELF binaries (e.g. libc.so.6, ld-linux-x86-64.so.2, node, pair-d)
and an optional hot-page SHA-256 profile, decodes complete functions into safe freestanding C
using checked Sv48 soft-MMU helpers (aot_runtime.h), compiles shards in parallel with Clang -O3
(--target=x86_64-pc-windows-msvc), and links a self-contained Windows DLL (chrix-aot.dll).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_H = Path(__file__).resolve().parent / "aot_runtime.h"
DEFAULT_WSL_ROOTFS = "/home/sushi/.cache/chrix-native-dec08a/rootfs"


# ---------- ELF64 Reader ----------

@dataclass
class ExecSeg:
    vaddr: int
    offset: int
    filesz: int
    memsz: int
    data: bytes


@dataclass
class ElfFunc:
    start: int   # offset relative to ELF load base (vaddr - min_vaddr)
    end: int     # exclusive offset relative to ELF load base
    name: str


def parse_elf(path: Path) -> Tuple[int, List[ExecSeg], Dict[int, bytes], List[ElfFunc]]:
    raw = path.read_bytes()
    if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise ValueError(f"{path}: not ELF64 LE")
    e_phoff, e_shoff = struct.unpack_from("<QQ", raw, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", raw, 54)

    segs: List[ExecSeg] = []
    min_vaddr = None
    for i in range(e_phnum):
        p_type, p_flags, p_off, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", raw, e_phoff + i * e_phentsize
        )
        if p_type == 1:  # PT_LOAD
            base_aligned = p_vaddr & ~4095
            if min_vaddr is None or base_aligned < min_vaddr:
                min_vaddr = base_aligned
            if (p_flags & 1) and p_filesz > 0:  # PF_X
                segs.append(ExecSeg(p_vaddr, p_off, p_filesz, p_memsz, raw[p_off : p_off + p_filesz]))
    if min_vaddr is None or not segs:
        raise ValueError(f"{path}: no executable PT_LOAD segments")

    # Build 4 KiB page map (page_rel_vaddr -> exact 4096 bytes as Linux maps the ELF file)
    pages: Dict[int, bytes] = {}
    for seg in segs:
        file_page_start = seg.offset & ~4095
        va_page_start = seg.vaddr & ~4095
        end_va = seg.vaddr + seg.filesz
        va = va_page_start
        fo = file_page_start
        while va < end_va:
            chunk = raw[fo : min(len(raw), fo + 4096)]
            if len(chunk) < 4096:
                chunk = chunk + bytes(4096 - len(chunk))
            # Zero out bytes past seg.vaddr + seg.filesz ONLY if this page is past filesz (BSS tail)
            if va + 4096 > end_va and va < end_va:
                # Linux mmap maps file bytes up to page boundary for file-backed ELF pages,
                # except for the writable BSS page; RX segments are pure file-backed up to next page.
                pass
            pages[va - min_vaddr] = chunk
            va += 4096
            fo += 4096

    # Parse sections for .symtab, .dynsym, .text, .plt*
    secs = []
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        secs.append(sh)
    shstr_off, shstr_sz = secs[e_shstrndx][4], secs[e_shstrndx][5]
    shstr = raw[shstr_off : shstr_off + shstr_sz]

    def sec_name(idx: int) -> str:
        end = shstr.find(b"\0", idx)
        return shstr[idx : end if end >= 0 else None].decode("ascii", "replace")

    exec_ranges: List[Tuple[int, int]] = []
    for sh in secs:
        flags, addr, size = sh[2], sh[3], sh[5]
        if (flags & 6) == 6 and size > 0:  # SHF_ALLOC | SHF_EXECINSTR
            exec_ranges.append((addr - min_vaddr, addr + size - min_vaddr))

    def in_exec(rel_va: int) -> bool:
        for lo, hi in exec_ranges:
            if lo <= rel_va < hi:
                return True
        return False

    func_map: Dict[int, Tuple[int, str]] = {}
    for sh in secs:
        sh_type, sh_off, sh_size, sh_link, sh_entsize = sh[1], sh[4], sh[5], sh[6], sh[9]
        if sh_type not in (2, 11) or sh_entsize < 24:  # SHT_SYMTAB or SHT_DYNSYM
            continue
        str_off, str_sz = secs[sh_link][4], secs[sh_link][5]
        strtab = raw[str_off : str_off + str_sz]
        n = sh_size // sh_entsize
        for i in range(n):
            st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", raw, sh_off + i * sh_entsize
            )
            if (st_info & 0xF) != 2 or st_shndx == 0 or st_value < min_vaddr:
                continue
            rel = st_value - min_vaddr
            if not in_exec(rel):
                continue
            end_s = strtab.find(b"\0", st_name)
            nm = strtab[st_name : end_s if end_s >= 0 else None].decode("ascii", "replace")
            prev = func_map.get(rel)
            if prev is None or st_size > prev[0]:
                func_map[rel] = (st_size, nm)

    # Also add .plt / .plt.sec entries (16-byte stubs)
    for sh in secs:
        nm = sec_name(sh[0])
        if nm in (".plt", ".plt.sec", ".plt.got") and sh[5] > 0:
            base = sh[3] - min_vaddr
            step = sh[9] if sh[9] in (8, 16) else 16
            for off in range(0, sh[5], step):
                func_map.setdefault(base + off, (step, f"plt_{base + off:x}"))

    # Build sorted non-overlapping function ranges covering exec sections (including gaps in stripped ELFs)
    starts = sorted(func_map.keys())
    funcs: List[ElfFunc] = []
    for idx, st in enumerate(starts):
        sz, nm = func_map[st]
        nxt = starts[idx + 1] if idx + 1 < len(starts) else st + max(sz, 16)
        hi_lim = nxt
        for lo, hi in exec_ranges:
            if lo <= st < hi:
                hi_lim = min(hi, nxt)
                break
        end = st + sz if (sz > 0 and st + sz <= hi_lim) else hi_lim
        if end > st:
            funcs.append(ElfFunc(st, end, nm))

    # Fill uncovered gaps in exec ranges (e.g. stripped ld-linux-x86-64.so.2 internal functions)
    covered = sorted((f.start, f.end) for f in funcs)
    for lo, hi in exec_ranges:
        cur = lo
        for cs, ce in covered:
            if ce <= cur:
                continue
            if cs >= hi:
                break
            if cs > cur:
                p = cur
                while p < cs:
                    chunk_end = min(cs, ((p // 4096) + 1) * 4096)
                    funcs.append(ElfFunc(p, chunk_end, f"gap_{p:x}"))
                    p = chunk_end
            cur = max(cur, ce)
        while cur < hi:
            chunk_end = min(hi, ((cur // 4096) + 1) * 4096)
            funcs.append(ElfFunc(cur, chunk_end, f"gap_{cur:x}"))
            cur = chunk_end
    funcs.sort(key=lambda f: f.start)

    # Split oversized functions/gaps into <= 2048-byte chunks (fewer artificial exits, fast compile)
    MAX_FUNC_BYTES = 2048
    split_funcs: List[ElfFunc] = []
    for f in funcs:
        cur = f.start
        part = 0
        while cur < f.end:
            nxt = min(f.end, cur + MAX_FUNC_BYTES)
            split_funcs.append(ElfFunc(cur, nxt, f"{f.name}" if part == 0 else f"{f.name}_p{part}"))
            cur = nxt
            part += 1
    return min_vaddr, segs, pages, split_funcs


# ---------- x86-64 Instruction Decoder (Aligned 1:1 with native/x64/Engine.cs) ----------

@dataclass
class Insn:
    off: int       # offset relative to module base
    end: int       # next instruction offset relative to module base
    op: str
    w: int = 8
    dst: int = -1
    src: int = -1
    sub: int = 0
    base: int = -1
    index: int = -1
    scale: int = 0
    seg: int = 0   # 0=none, 1=fs, 2=gs
    is_mem: bool = False
    rip_rel: bool = False
    disp: int = 0
    imm: int = 0
    target: int = -1  # direct branch target offset relative to module base
    locked: bool = False
    hi_mask: int = 0


def sign_ext(v: int, n: int) -> int:
    bits = n * 8
    mask = (1 << bits) - 1
    v &= mask
    if v & (1 << (bits - 1)):
        return v - (1 << bits)
    return v


def decode_one(mem: bytes, base_off: int, pos: int, limit: int) -> Insn:
    """Decode one x86-64 instruction at mem[pos..limit]. Unsupported forms return op='FALLBACK'."""
    start = pos
    mod_off = base_off + start

    def fb(end_p: Optional[int] = None) -> Insn:
        return Insn(mod_off, base_off + (end_p if end_p is not None else min(limit, start + 1)), "FALLBACK")

    def take() -> Optional[int]:
        nonlocal pos
        if pos >= limit or pos - start >= 15:
            return None
        b = mem[pos]
        pos += 1
        return b

    def imm_u(n: int) -> Optional[int]:
        nonlocal pos
        if pos + n > limit or (pos - start) + n > 15:
            return None
        v = int.from_bytes(mem[pos : pos + n], "little")
        pos += n
        return v

    rex = 0
    has_rex = False
    p66 = False
    f2 = False
    f3 = False
    locked = False
    seg = 0
    addr32 = False
    repeat66 = False

    b = take()
    if b is None:
        return fb()
    while True:
        if 0x40 <= b <= 0x4F:
            has_rex = True
            rex = b - 0x40
            b = take()
            if b is None:
                return fb()
            continue
        if b == 0xF0:
            locked = True
        elif b == 0xF3:
            f3 = True
            f2 = False
        elif b == 0xF2:
            f2 = True
            f3 = False
        elif b == 0x67:
            addr32 = True
        elif b == 0x66:
            repeat66 = repeat66 or p66
            p66 = True
        elif b == 0x64:
            seg = 1
        elif b == 0x65:
            seg = 2
        elif b in (0x26, 0x2E, 0x36, 0x3E):
            seg = b  # sentinel for rare segment / notrack
        else:
            break
        has_rex = False
        rex = 0
        b = take()
        if b is None:
            return fb()

    op = b
    # Multi-byte alignment NOPs (66 2e 0f 1f ..., 2e 0f 1f ..., 66 66 66 90) appear before hot loops in node/libc
    if not locked and not f2 and not f3 and not addr32:
        if op == 0x90 and (rex & 1) == 0 and (seg == 0 or seg in (0x26, 0x2E, 0x36, 0x3E)):
            return Insn(mod_off, base_off + pos, "NOP")
        if op == 0x0F and (seg == 0 or seg in (0x26, 0x2E, 0x36, 0x3E)) and pos < limit and mem[pos] == 0x1F:
            pos += 1  # consume 0x1F
            spec = take()
            if spec is not None and (spec & 56) == 0:
                # Parse ModRM/SIB/disp inline for multi-byte NOP
                mod = spec >> 6
                rm = spec & 7
                ok_ea = True
                if mod != 3:
                    if rm == 4:
                        sib = take()
                        if sib is None:
                            ok_ea = False
                        elif (sib & 7) == 5 and mod == 0:
                            if imm_u(4) is None:
                                ok_ea = False
                    elif rm == 5 and mod == 0:
                        if imm_u(4) is None:
                            ok_ea = False
                    if ok_ea:
                        if mod == 1 and imm_u(1) is None:
                            ok_ea = False
                        elif mod == 2 and imm_u(4) is None:
                            ok_ea = False
                if ok_ea:
                    return Insn(mod_off, base_off + pos, "NOP")
            return fb()
    notrack = (seg == 0x3E and op == 0xFF and not p66 and not f3 and not f2 and not locked)
    if notrack:
        seg = 0
    if seg > 2 or addr32 or repeat66:
        return fb()
    if not locked and not f2 and not f3 and p66 and ((op == 0x8D and (rex & 8)) or op == 0xE8):
        p66 = False

    w = 8 if (rex & 8) else (2 if p66 else 4)
    ext_b = (rex & 1) << 3

    def is_hi(reg: int) -> bool:
        return (not has_rex) and (4 <= reg <= 7)

    def parse_ea(spec: int):
        mod = spec >> 6
        rm = spec & 7
        if mod == 3:
            return (rm + ((rex & 1) << 3), -1, -1, 0, 0, False, False)
        base_r = -1
        idx_r = -1
        sc = 0
        disp = 0
        rip_rel = False
        if rm == 4:
            sib = take()
            if sib is None:
                return None
            idx = ((sib >> 3) & 7) + ((rex & 2) << 2)
            bp = sib & 7
            sc = sib >> 6
            if idx != 4:
                idx_r = idx
            if bp == 5 and mod == 0:
                d = imm_u(4)
                if d is None:
                    return None
                disp = sign_ext(d, 4)
            else:
                base_r = bp + ((rex & 1) << 3)
        elif rm == 5 and mod == 0:
            d = imm_u(4)
            if d is None:
                return None
            disp = sign_ext(d, 4)
            rip_rel = True
        else:
            base_r = rm + ((rex & 1) << 3)
        if mod == 1:
            d = imm_u(1)
            if d is None:
                return None
            disp = (disp + sign_ext(d, 1)) & 0xFFFFFFFFFFFFFFFF
            if disp >= (1 << 63):
                disp -= 1 << 64
        elif mod == 2:
            d = imm_u(4)
            if d is None:
                return None
            disp = (disp + sign_ext(d, 4)) & 0xFFFFFFFFFFFFFFFF
            if disp >= (1 << 63):
                disp -= 1 << 64
        return (-1, base_r, idx_r, sc, disp, True, rip_rel)

    def make(name: str, **kw) -> Insn:
        return Insn(mod_off, base_off + pos, name, **kw)

    # F2 / F3 prefixed forms
    if f3:
        if locked or p66:
            if p66 and op == 0x0F:
                s2 = take()
                if s2 == 0xB8:
                    spec = take()
                    if spec is None: return fb()
                    ea = parse_ea(spec)
                    if ea is None: return fb()
                    rm, eb, ei, es, ed, im, rr = ea
                    rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                    return make("POPCNT", w=2, dst=rg, src=rm, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            return fb()
        if op == 0x90 and (rex & 1) == 0:
            return make("NOP")
        if op == 0xC3:
            return make("RET", imm=0)
        if op == 0x0F:
            s2 = take()
            if s2 is None: return fb()
            if s2 == 0x1E:
                spec = take()
                if spec is None: return fb()
                if (spec == 0xFA and not has_rex) or ((spec & 0xF8) == 0xC8):
                    return make("NOP")
                return fb()
            if s2 == 0xB8:  # POPCNT
                spec = take()
                if spec is None: return fb()
                ea = parse_ea(spec)
                if ea is None: return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                return make("POPCNT", w=w, dst=rg, src=rm, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 in (0x6F, 0x7F, 0x10, 0x11, 0x7E):
                spec = take()
                if spec is None: return fb()
                ea = parse_ea(spec)
                if ea is None: return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                st_f = s2 in (0x7F, 0x11)
                sk = {0x6F: 0, 0x7F: 1, 0x7E: 4, 0x10: 8, 0x11: 9}[s2]
                mw = 16 if s2 in (0x6F, 0x7F) else (8 if s2 == 0x7E else 4)
                return make("SIMD_MOV", w=mw, dst=rm if st_f else rg, src=rg if st_f else rm, sub=sk,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 in (0x58, 0x59, 0x5C, 0x5E, 0x51, 0x2A, 0x2C):
                spec = take()
                if spec is None: return fb()
                ea = parse_ea(spec)
                if ea is None: return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                fp_map = {0x58: 0, 0x5C: 1, 0x59: 2, 0x5E: 3, 0x51: 4, 0x2A: 5, 0x2C: 6}
                fw = (8 if (rex & 8) else 4) if s2 in (0x2A, 0x2C) else 4
                return make("SCALAR_FP", w=fw, dst=rg, src=rm, sub=fp_map[s2],  # 0..6 = f32 SS
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0x70:  # PSHUFHW
                spec = take()
                if spec is None: return fb()
                ea = parse_ea(spec)
                if ea is None: return fb()
                iv = imm_u(1)
                if iv is None: return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                return make("SIMD_SHUF", w=16, dst=rg, src=rm, sub=2, imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        return fb()

    if f2:
        if locked:
            return fb()
        if op == 0x0F:
            s2 = take()
            if s2 is None: return fb()
            if s2 in (0x10, 0x11) and not p66:
                spec = take()
                if spec is None: return fb()
                ea = parse_ea(spec)
                if ea is None: return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                st_f = s2 == 0x11
                return make("SIMD_MOV", w=8, dst=rm if st_f else rg, src=rg if st_f else rm, sub=7 if st_f else 6,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 in (0x58, 0x59, 0x5C, 0x5E, 0x51, 0x2A, 0x2C) and not p66:
                spec = take()
                if spec is None: return fb()
                ea = parse_ea(spec)
                if ea is None: return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                fp_map = {0x58: 10, 0x5C: 11, 0x59: 12, 0x5E: 13, 0x51: 14, 0x2A: 15, 0x2C: 16}
                fw = (8 if (rex & 8) else 4) if s2 in (0x2A, 0x2C) else 8
                return make("SCALAR_FP", w=fw, dst=rg, src=rm, sub=fp_map[s2],  # 10..16 = f64 SD
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0x70 and not p66:  # PSHUFLW
                spec = take()
                if spec is None: return fb()
                ea = parse_ea(spec)
                if ea is None: return fb()
                iv = imm_u(1)
                if iv is None: return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                return make("SIMD_SHUF", w=16, dst=rg, src=rm, sub=1, imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0x38:
                s3 = take()
                if s3 in (0xF0, 0xF1):  # CRC32
                    spec = take()
                    if spec is None: return fb()
                    ea = parse_ea(spec)
                    if ea is None: return fb()
                    rm, eb, ei, es, ed, im, rr = ea
                    rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                    cw = 1 if s3 == 0xF0 else (2 if p66 else (8 if (rex & 8) else 4))
                    if cw == 1 and not im and is_hi(rm):
                        return fb()
                    return make("CRC32", w=cw, dst=rg, src=rm, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        return fb()

    # LOCK prefix
    if locked:
        if op == 0x0F:
            s2 = take()
            if s2 in (0xB0, 0xB1, 0xC0, 0xC1):
                spec = take()
                if spec is None or spec >= 0xC0: return fb()
                ea = parse_ea(spec)
                if ea is None: return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                cw = 1 if (s2 & 1) == 0 else w
                if cw == 1 and is_hi(rg): return fb()
                return make("CMPXCHG" if s2 <= 0xB1 else "XADD", w=cw, dst=-1, src=rg,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, locked=True)
        return fb()

    # Single-byte & common x86-64 instructions
    if op == 0x90 and (rex & 1) == 0:
        return make("NOP")
    if 0x50 <= op <= 0x57 and not p66:
        return make("PUSH", w=8, src=(op & 7) + ext_b)
    if 0x58 <= op <= 0x5F and not p66:
        return make("POP", w=8, dst=(op & 7) + ext_b)
    if op in (0x68, 0x6A) and not p66:
        n = 4 if op == 0x68 else 1
        iv = imm_u(n)
        if iv is None: return fb()
        return make("PUSH_IMM", w=8, imm=sign_ext(iv, n))
    if op == 0xC9 and not p66:
        return make("LEAVE", w=8)
    if op in (0xC3, 0xC2) and not p66:
        iv = imm_u(2) if op == 0xC2 else 0
        if iv is None: return fb()
        return make("RET", w=8, imm=iv)
    if op == 0x98:
        return make("SIGNEXT", w=w, sub=0)
    if op == 0x99:
        return make("SIGNEXT", w=w, sub=1)
    if op in (0xE8, 0xE9, 0xEB) or (0x70 <= op <= 0x7F):
        if p66 and op != 0xE8:
            return fb()
        n = 4 if op in (0xE8, 0xE9) else 1
        d = imm_u(n)
        if d is None: return fb()
        tgt = base_off + pos + sign_ext(d, n)
        if op == 0xE8:
            return make("CALL_REL", w=8, target=tgt)
        if op in (0xE9, 0xEB):
            return make("JMP", w=8, target=tgt)
        return make("JCC", w=8, sub=op & 15, target=tgt)
    if 0xB0 <= op <= 0xB7:
        reg = (op & 7) + ext_b
        if is_hi(reg): return fb()
        iv = imm_u(1)
        if iv is None: return fb()
        return make("IMM", w=1, dst=reg, imm=iv)
    if 0xB8 <= op <= 0xBF:
        iv = imm_u(w)
        if iv is None: return fb()
        return make("IMM", w=w, dst=(op & 7) + ext_b, imm=iv)
    if op <= 0x3D and (op & 7) in (4, 5):
        b8 = (op & 1) == 0
        aw = 1 if b8 else w
        ib = 1 if b8 else min(4, aw)
        iv = imm_u(ib)
        if iv is None: return fb()
        return make("ALU_IMM", w=aw, dst=0, sub=op >> 3, imm=iv if b8 else sign_ext(iv, ib))
    if op in (0xA8, 0xA9):
        tw = 1 if op == 0xA8 else w
        ib = 1 if op == 0xA8 else min(4, tw)
        iv = imm_u(ib)
        if iv is None: return fb()
        return make("TEST_IMM", w=tw, dst=0, imm=iv if op == 0xA8 else sign_ext(iv, ib))

    # 0x0F two-byte opcodes
    if op == 0x0F:
        s2 = take()
        if s2 is None: return fb()
        if s2 == 0x05 and not p66:
            return make("SYSCALL")
        if 0x80 <= s2 <= 0x8F and not p66:
            d = imm_u(4)
            if d is None: return fb()
            return make("JCC", w=8, sub=s2 & 15, target=base_off + pos + sign_ext(d, 4))
        if s2 == 0x1F:
            spec = take()
            if spec is None or (spec & 56) != 0: return fb()
            if parse_ea(spec) is None: return fb()
            return make("NOP")
        if s2 == 0x18 and not p66:
            spec = take()
            if spec is None or spec >= 0xC0 or (spec & 0x20) != 0: return fb()
            if parse_ea(spec) is None: return fb()
            return make("NOP")
        if 0xC8 <= s2 <= 0xCF and w != 2:
            return make("BSWAP", w=w, dst=(s2 & 7) + ext_b)
        if s2 in (0xB0, 0xB1, 0xC0, 0xC1):
            spec = take()
            if spec is None: return fb()
            ea = parse_ea(spec)
            if ea is None: return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            cw = 1 if (s2 & 1) == 0 else w
            if cw == 1 and (is_hi(rg) or (not im and is_hi(rm))): return fb()
            return make("CMPXCHG" if s2 <= 0xB1 else "XADD", w=cw, dst=rm, src=rg,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if (0x40 <= s2 <= 0x4F) or (0x90 <= s2 <= 0x9F) or s2 in (0xB6, 0xB7, 0xBE, 0xBF, 0xAF, 0xBC, 0xBD, 0xA3, 0xAB, 0xB3, 0xBB, 0xBA):
            spec = take()
            if spec is None: return fb()
            ea = parse_ea(spec)
            if ea is None: return fb()
            rm, eb, ei, es, ed, im, rr = ea
            sub2 = (spec >> 3) & 7
            rg = sub2 + ((rex & 4) << 1)
            if s2 == 0xBA:
                if sub2 < 4: return fb()
                bimm = imm_u(1)
                if bimm is None: return fb()
                return make("BT_REG" if not im else "BT_MEM", w=w, dst=rm, sub=sub2 | 0x80,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed, imm=bimm)
            if s2 in (0xA3, 0xAB, 0xB3, 0xBB):
                bk = {0xA3: 4, 0xAB: 5, 0xB3: 6, 0xBB: 7}[s2]
                return make("BT_REG" if not im else "BT_MEM", w=w, dst=rm, src=rg, sub=bk,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 in (0xBC, 0xBD):
                return make("BSF_BSR", w=w, dst=rg, src=rm, sub=1 if s2 == 0xBD else 0,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if 0x90 <= s2 <= 0x9F:
                if p66 or im or is_hi(rm): return fb()
                return make("SETCC", w=1, dst=rm, sub=s2 & 15)
            if 0x40 <= s2 <= 0x4F:
                return make("CMOV", w=w, dst=rg, src=rm, sub=s2 & 15,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0xAF:
                return make("IMUL_REG", w=w, dst=rg, src=rm,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            sw = 1 if (s2 & 1) == 0 else 2
            if sw == 1 and not im and is_hi(rm):
                if (s2 & 8) == 0:
                    return make("MOVZX", w=w, dst=rg, src=rm - 4, sub=0x81)
                return fb()
            return make("MOVZX" if (s2 & 8) == 0 else "MOVSX", w=w, dst=rg, src=rm, sub=sw,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        # SSE2 frequent subset (used heavily in libc memcpy/strlen/memchr & V8)
        if s2 in (0x10, 0x11, 0x28, 0x29) or (p66 and s2 in (0x6F, 0x7F)):
            spec = take()
            if spec is None: return fb()
            ea = parse_ea(spec)
            if ea is None: return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            st_f = s2 in (0x11, 0x29, 0x7F)
            sk = 0 if s2 == 0x10 else (1 if s2 == 0x11 else (3 if st_f else 2))
            return make("SIMD_MOV", w=16, dst=rm if st_f else rg, src=rg if st_f else rm, sub=sk,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if p66 and s2 in (0x6E, 0x7E, 0xD6):
            spec = take()
            if spec is None: return fb()
            ea = parse_ea(spec)
            if ea is None: return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            mw = 8 if (rex & 8) else 4
            if s2 == 0xD6:
                return make("SIMD_MOV", w=8, dst=rm, src=rg, sub=5, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0x6E:
                return make("SIMD_MOV", w=mw, dst=rg, src=rm, sub=10, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            return make("SIMD_MOV", w=mw, dst=rm, src=rg, sub=11, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if s2 in (0x54, 0x55, 0x56, 0x57) or (p66 and s2 in (0xDB, 0xDF, 0xEB, 0xEF, 0x74, 0x75, 0x76, 0x64, 0x65, 0x66, 0xFC, 0xFD, 0xFE, 0xD4, 0xF8, 0xF9, 0xFA, 0xFB, 0xDA, 0xDE, 0xEA, 0xEE)):
            spec = take()
            if spec is None: return fb()
            ea = parse_ea(spec)
            if ea is None: return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            sk_map = {0x54:0,0xDB:0,0x55:1,0xDF:1,0x56:2,0xEB:2,0x57:3,0xEF:3,0x74:4,0x75:5,0x76:6,
                      0x64:8,0x65:9,0x66:10,0xFC:12,0xFD:13,0xFE:14,0xD4:15,0xF8:16,0xF9:17,0xFA:18,0xFB:19,
                      0xDA:20,0xDE:21,0xEA:22,0xEE:23}
            return make("SIMD_OP", w=16, dst=rg, src=rm, sub=sk_map[s2],
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if p66 and s2 == 0x70:  # PSHUFD
            spec = take()
            if spec is None: return fb()
            ea = parse_ea(spec)
            if ea is None: return fb()
            iv = imm_u(1)
            if iv is None: return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            return make("SIMD_SHUF", w=16, dst=rg, src=rm, sub=0, imm=iv,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if s2 in (0x14, 0x15):  # UNPCKLPS/HPS (no 66) or UNPCKLPD/HPD (66)
            spec = take()
            if spec is None: return fb()
            ea = parse_ea(spec)
            if ea is None: return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            sk = (24 if s2 == 0x14 else 25) if not p66 else (26 if s2 == 0x14 else 27)
            return make("SIMD_OP", w=16, dst=rg, src=rm, sub=sk,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if p66 and s2 == 0xD7:  # PMOVMSKB
            spec = take()
            if spec is None or spec < 0xC0: return fb()
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            rm = (spec & 7) + ((rex & 1) << 3)
            return make("PMOVMSKB", w=4, dst=rg, src=rm)
        if s2 in (0x2E, 0x2F):  # UCOMISD/COMISD/UCOMISS/COMISS
            spec = take()
            if spec is None: return fb()
            ea = parse_ea(spec)
            if ea is None: return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            sk = (0 if p66 else 2) + (1 if s2 == 0x2F else 0)
            return make("UCOMI", w=8 if p66 else 4, dst=rg, src=rm, sub=sk,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        return fb()

    # ModR/M instructions
    if op not in (0x63, 0x69, 0x6B, 0x8D, 0x86, 0x87, 0x89, 0x8B, 0x88, 0x8A, 0xC6, 0xC7,
                  0x80, 0x81, 0x83, 0x84, 0x85, 0xF6, 0xF7, 0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3,
                  0xFE, 0xFF) and not (op < 0x3C and (op & 7) < 4):
        return fb()

    spec = take()
    if spec is None: return fb()
    ea = parse_ea(spec)
    if ea is None: return fb()
    rm, eb, ei, es, ed, im, rr = ea
    sub = (spec >> 3) & 7
    rg = sub + ((rex & 4) << 1)

    if op == 0x63:
        return make("MOVSX", w=w, dst=rg, src=rm, sub=4, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
    if op in (0x69, 0x6B):
        ib = 1 if op == 0x6B else min(4, w)
        iv = imm_u(ib)
        if iv is None: return fb()
        return make("IMUL_IMM", w=w, dst=rg, src=rm, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed, imm=sign_ext(iv, ib))
    if op == 0x8D:
        if not im: return fb()
        return make("LEA", w=w, dst=rg, base=eb, index=ei, scale=es, seg=0, is_mem=True, rip_rel=rr, disp=ed)
    if op in (0x86, 0x87):
        xw = 1 if op == 0x86 else w
        if xw == 1 and (is_hi(rg) or (not im and is_hi(rm))): return fb()
        if not im:
            return make("XCHG_REG", w=xw, dst=rm, src=rg)
        return make("XCHG_MEM", w=xw, src=rg, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op in (0x89, 0x8B):
        if not im:
            return make("MOV", w=w, dst=rm if op == 0x89 else rg, src=rg if op == 0x89 else rm)
        return make("STORE" if op == 0x89 else "LOAD", w=w, dst=-1 if op == 0x89 else rg, src=rg if op == 0x89 else -1,
                    base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op in (0x88, 0x8A):
        if not im:
            if is_hi(rg) or is_hi(rm): return fb()
            return make("MOV", w=1, dst=rm if op == 0x88 else rg, src=rg if op == 0x88 else rm)
        if op == 0x88:
            hi = is_hi(rg)
            return make("STORE", w=1, src=rg - 4 if hi else rg, sub=1 if hi else 0,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
        if is_hi(rg): return fb()
        return make("LOAD", w=1, dst=rg, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op in (0xC6, 0xC7):
        if sub != 0: return fb()
        iw = 1 if op == 0xC6 else w
        ib = 1 if op == 0xC6 else min(4, iw)
        iv = imm_u(ib)
        if iv is None: return fb()
        val = iv if op == 0xC6 else sign_ext(iv, ib)
        if not im:
            if iw == 1 and is_hi(rm): return fb()
            return make("IMM", w=iw, dst=rm, imm=val)
        return make("STORE_IMM", w=iw, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, imm=val)
    if op < 0x3C and (op & 7) < 4:
        b8 = (op & 1) == 0
        aw = 1 if b8 else w
        if b8 and (is_hi(rg) or (not im and is_hi(rm))): return fb()
        rev = (op & 2) != 0
        k = op >> 3
        if not im:
            return make("ALU_REG", w=aw, dst=rg if rev else rm, src=rm if rev else rg, sub=k)
        if rev:
            return make("ALU_LOAD", w=aw, dst=rg, sub=k, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
        if k == 7:
            return make("CMP_MEM_REG", w=aw, src=rg, sub=7, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
        return make("ALU_MEM_REG", w=aw, src=rg, sub=k, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op == 0x80:
        iv = imm_u(1)
        if iv is None: return fb()
        if not im:
            if is_hi(rm): return fb()
            return make("ALU_IMM", w=1, dst=rm, sub=sub, imm=iv)
        return make("CMP_MEM_IMM" if sub == 7 else "ALU_MEM_IMM", w=1, sub=sub,
                    base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, imm=iv)
    if op in (0x81, 0x83):
        ib = 1 if op == 0x83 else min(4, w)
        iv = imm_u(ib)
        if iv is None: return fb()
        val = sign_ext(iv, ib)
        if not im:
            return make("ALU_IMM", w=w, dst=rm, sub=sub, imm=val)
        return make("CMP_MEM_IMM" if sub == 7 else "ALU_MEM_IMM", w=w, sub=sub,
                    base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, imm=val)
    if op in (0x84, 0x85):
        tw = 1 if op == 0x84 else w
        if not im:
            hm = ((1 if is_hi(rm) else 0) | (2 if is_hi(rg) else 0)) if tw == 1 else 0
            return make("TEST_REG", w=tw, dst=rm - 4 if (hm & 1) else rm, src=rg - 4 if (hm & 2) else rg, hi_mask=hm)
        hg = tw == 1 and is_hi(rg)
        return make("TEST_MEM_REG", w=tw, src=rg - 4 if hg else rg, hi_mask=2 if hg else 0,
                    base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op in (0xF6, 0xF7):
        tw = 1 if op == 0xF6 else w
        if sub == 0:
            ib = 1 if op == 0xF6 else min(4, tw)
            iv = imm_u(ib)
            if iv is None: return fb()
            val = iv if op == 0xF6 else sign_ext(iv, ib)
            if not im:
                if tw == 1 and is_hi(rm): return fb()
                return make("TEST_IMM", w=tw, dst=rm, imm=val)
            return make("TEST_MEM_IMM", w=tw, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, imm=val)
        if not im and sub in (2, 3) and not (tw == 1 and is_hi(rm)):
            return make("NOT" if sub == 2 else "NEG", w=tw, dst=rm)
        if 4 <= sub <= 7 and not (tw == 1 and not im and is_hi(rm)):
            return make("MULDIV", w=tw, src=rm, sub=sub, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        return fb()
    if op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3) and not im and sub in (0, 1, 4, 5, 7):
        sw = 1 if (op & 1) == 0 else w
        if sw == 1 and is_hi(rm): return fb()
        k = 1
        if op in (0xC0, 0xC1):
            k = imm_u(1)
            if k is None: return fb()
        return make("SHIFT_CL" if op in (0xD2, 0xD3) else "SHIFT", w=sw, dst=rm, sub=sub, imm=k)
    if op == 0xFE and sub < 2:
        if not im:
            if is_hi(rm): return fb()
            return make("INC" if sub == 0 else "DEC", w=1, dst=rm)
        return make("INCDEC_MEM", w=1, sub=sub, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op == 0xFF:
        if sub < 2:
            if not im:
                return make("INC" if sub == 0 else "DEC", w=w, dst=rm)
            return make("INCDEC_MEM", w=w, sub=sub, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
        if sub == 6 and not p66:
            if not im:
                return make("PUSH", w=8, src=rm)
            return make("PUSH_MEM", w=8, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
        if sub in (2, 4) and not p66:
            return make("CALL_IND" if sub == 2 else "JMP_IND", w=8, src=rm,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
    return fb()


# ---------- Whole-Function CFG Lifter & C17 Emitter ----------

READS_FLAGS = {"JCC", "CMOV", "SETCC"}
DEFINES_ALL_FLAGS = {"ALU_REG", "ALU_IMM", "ALU_LOAD", "ALU_MEM_REG", "ALU_MEM_IMM",
                     "CMP_MEM_REG", "CMP_MEM_IMM", "TEST_REG", "TEST_IMM", "TEST_MEM_REG", "TEST_MEM_IMM",
                     "NEG", "POPCNT", "UCOMI", "CMPXCHG", "XADD"}
TERMINATORS = {"JMP", "JCC", "CALL_REL", "CALL_IND", "JMP_IND", "RET", "SYSCALL", "FALLBACK"}


def u64_hex(v: int) -> str:
    return f"0x{v & 0xFFFFFFFFFFFFFFFF:x}ULL"


def s64_hex(v: int) -> str:
    v &= 0xFFFFFFFFFFFFFFFF
    return f"0x{v:x}ULL"


def emit_ea(ins: Insn) -> str:
    parts: List[str] = []
    if ins.rip_rel:
        parts.append(f"(base_va + {u64_hex(ins.end + ins.disp)})")
    else:
        if ins.base >= 0:
            parts.append(f"r{ins.base}")
        if ins.index >= 0:
            parts.append(f"(r{ins.index} << {ins.scale})" if ins.scale else f"r{ins.index}")
        if ins.disp != 0 or not parts:
            parts.append(u64_hex(ins.disp))
    if ins.seg == 1:
        parts.append("fs")
    elif ins.seg == 2:
        parts.append("gs")
    return "(" + " + ".join(parts) + ")"


def emit_put_reg(dst: int, w: int, expr: str) -> str:
    if w == 8:
        return f"r{dst} = ({expr});"
    if w == 4:
        return f"r{dst} = (uint64_t)(uint32_t)({expr});"
    if w == 2:
        return f"r{dst} = (r{dst} & ~0xffffULL) | (uint16_t)({expr});"
    return f"r{dst} = (r{dst} & ~0xffULL) | (uint8_t)({expr});"


def lift_function(
    fn_idx: int,
    fn_start: int,
    fn_end: int,
    pages: Dict[int, bytes],
    page_to_global_idx: Dict[int, int],
) -> Optional[Tuple[str, List[Tuple[int, int, int, int]]]]:
    """Lift one function [fn_start, fn_end) into C code and list of (off, entry_id, span_lo, span_hi)."""
    # Assemble contiguous byte slice from verified ELF pages
    p_lo = fn_start & ~4095
    p_hi = (fn_end - 1) & ~4095
    if (p_hi - p_lo) > 64 * 4096:
        # Cap giant functions into 64 KiB windows so Clang -O3 compiles fast
        fn_end = fn_start + 64 * 4096
        p_hi = (fn_end - 1) & ~4095
    buf = bytearray()
    span_idxs: List[int] = []
    for p in range(p_lo, p_hi + 1, 4096):
        if p not in pages or p not in page_to_global_idx:
            return None
        buf.extend(pages[p])
        span_idxs.append(page_to_global_idx[p])
    # Verify span indices are contiguous (they always are within one module sorted by VA)
    if span_idxs != list(range(span_idxs[0], span_idxs[0] + len(span_idxs))):
        return None
    span_lo, span_hi = span_idxs[0], span_idxs[-1]
    mem = bytes(buf)

    # Linear sweep within [fn_start, fn_end)
    insns: Dict[int, Insn] = {}
    order: List[int] = []
    cur = fn_start
    rel_end = fn_end - p_lo
    while cur < fn_end:
        ins = decode_one(mem, p_lo, cur - p_lo, rel_end)
        insns[cur] = ins
        order.append(cur)
        cur = ins.end
        if len(order) > 16384:
            break

    if not order:
        return None

    # Count how many non-FALLBACK instructions exist; skip trivial all-fallback functions
    useful = sum(1 for o in order if insns[o].op != "FALLBACK")
    if useful == 0:
        return None

    # Identify all internal jump targets and external entry points (fn_start, post-CALL, post-SYSCALL, post-FALLBACK)
    labels: Set[int] = {fn_start}
    entry_offs: Set[int] = {fn_start}
    for o in order:
        ins = insns[o]
        if ins.op in ("JCC", "JMP") and ins.target in insns:
            labels.add(ins.target)
            if ins.op == "JCC" and ins.end in insns:
                labels.add(ins.end)
        elif ins.op in ("CALL_REL", "CALL_IND", "SYSCALL", "FALLBACK") and ins.end in insns:
            labels.add(ins.end)
            entry_offs.add(ins.end)
        elif ins.op in ("JMP_IND", "RET") and ins.end in insns:
            # Potential jump table target or cold split entry
            labels.add(ins.end)
            entry_offs.add(ins.end)

    # Build basic blocks
    bb_starts = sorted(labels)
    bb_idx_map = {off: i for i, off in enumerate(bb_starts)}
    bbs: List[List[Insn]] = []
    for bi, bstart in enumerate(bb_starts):
        next_b = bb_starts[bi + 1] if bi + 1 < len(bb_starts) else fn_end
        block: List[Insn] = []
        o = bstart
        while o < next_b and o in insns:
            ins = insns[o]
            block.append(ins)
            o = ins.end
            if ins.op in TERMINATORS:
                break
        bbs.append(block)

    # Local dead-flag analysis within each basic block (100% conservative at block exits!)
    # If an instruction writes all arithmetic flags and a later instruction in the SAME basic block
    # overwrites all arithmetic flags before any flag-reader or potential fault/exit, flags are dead!
    dead_flags: Set[int] = set()
    for block in bbs:
        live = True  # conservative: live at block end
        for ins in reversed(block):
            op = ins.op
            reads = (op in READS_FLAGS) or (op in ("ALU_REG", "ALU_IMM", "ALU_LOAD", "ALU_MEM_REG", "ALU_MEM_IMM") and ins.sub in (2, 3))
            may_exit = ins.is_mem or op in TERMINATORS or op == "MULDIV"
            defines_all = (op in DEFINES_ALL_FLAGS) and not (op in ("ALU_REG", "ALU_IMM", "ALU_LOAD", "ALU_MEM_REG", "ALU_MEM_IMM") and ins.sub in (2, 3))
            if not live and defines_all and not ins.is_mem and op in ("ALU_REG", "ALU_IMM", "NEG", "INC", "DEC"):
                if op not in ("INC", "DEC") or not live:
                    dead_flags.add(ins.off)
            if reads or may_exit:
                live = True
            elif defines_all:
                live = False

    # Match fused CMP/TEST + JCC at end of basic block (only when flags after JCC aren't needed? Wait:
    # CMP/TEST still update flags in case target/fall reads flags! Only skip writing fl if we know flags are dead on BOTH successors;
    # or even better: compute live-in per BB via standard backward dataflow!)
    succs: List[List[int]] = []
    for bi, block in enumerate(bbs):
        if not block:
            succs.append([])
            continue
        last = block[-1]
        s: List[int] = []
        if last.op == "JMP":
            if last.target in bb_idx_map:
                s.append(bb_idx_map[last.target])
        elif last.op == "JCC":
            if last.target in bb_idx_map:
                s.append(bb_idx_map[last.target])
            if last.end in bb_idx_map:
                s.append(bb_idx_map[last.end])
        elif last.op not in TERMINATORS:
            if last.end in bb_idx_map:
                s.append(bb_idx_map[last.end])
        succs.append(s)

    # Backward dataflow for RFLAGS liveness across basic blocks inside the function!
    # Exits out of the function (succ missing or CALL/RET/SYSCALL/FALLBACK/JMP_IND) treat RFLAGS as LIVE!
    bb_live_in = [True] * len(bbs)
    bb_live_out = [True] * len(bbs)

    def bb_flag_summary(block: List[Insn]) -> Tuple[bool, bool]:
        """Returns (reads_before_kill, kills_all_before_exit)."""
        for ins in block:
            op = ins.op
            reads = (op in READS_FLAGS) or (op in ("ALU_REG", "ALU_IMM", "ALU_LOAD", "ALU_MEM_REG", "ALU_MEM_IMM") and ins.sub in (2, 3))
            if reads:
                return (True, False)
            if ins.is_mem or op in ("CALL_REL", "CALL_IND", "JMP_IND", "RET", "SYSCALL", "FALLBACK", "MULDIV"):
                return (True, False)  # fault/exit observes architectural rflags
            if op in DEFINES_ALL_FLAGS:
                return (False, True)
        return (False, False)

    bb_gen = [False] * len(bbs)
    bb_kill = [False] * len(bbs)
    bb_has_ext_exit = [False] * len(bbs)
    for bi, block in enumerate(bbs):
        g, k = bb_flag_summary(block)
        bb_gen[bi] = g
        bb_kill[bi] = k
        if not block:
            bb_has_ext_exit[bi] = True
        else:
            last = block[-1]
            if last.op in ("CALL_REL", "CALL_IND", "JMP_IND", "RET", "SYSCALL", "FALLBACK"):
                bb_has_ext_exit[bi] = True
            elif last.op == "JMP" and last.target not in bb_idx_map:
                bb_has_ext_exit[bi] = True
            elif last.op == "JCC" and (last.target not in bb_idx_map or last.end not in bb_idx_map):
                bb_has_ext_exit[bi] = True
            elif last.op not in TERMINATORS and last.end not in bb_idx_map:
                bb_has_ext_exit[bi] = True

    changed = True
    while changed:
        changed = False
        for bi in range(len(bbs) - 1, -1, -1):
            lo_out = bb_has_ext_exit[bi] or any(bb_live_in[s] for s in succs[bi])
            lo_in = bb_gen[bi] or (lo_out and not bb_kill[bi])
            if lo_out != bb_live_out[bi] or lo_in != bb_live_in[bi]:
                bb_live_out[bi] = lo_out
                bb_live_in[bi] = lo_in
                changed = True

    # Recompute exact dead_flags & fused CMP/TEST + JCC using inter-block liveness!
    dead_flags.clear()
    fused_jcc: Dict[int, Tuple[str, Insn, Insn]] = {}  # keyed by jcc.off
    for bi, block in enumerate(bbs):
        live = bb_live_out[bi]
        # Check CMP/TEST + JCC fusion when flags are dead AFTER the JCC!
        skip_idx = -1
        if not live and len(block) >= 2 and block[-1].op == "JCC":
            prev = block[-2]
            jcc = block[-1]
            c = jcc.sub
            if prev.w in (4, 8) and prev.op in ("ALU_REG", "ALU_IMM", "ALU_LOAD") and prev.sub == 7 and c in (2,3,4,5,6,7,12,13,14,15):
                fused_jcc[jcc.off] = ("CMP", prev, jcc)
                skip_idx = len(block) - 2
            elif prev.w in (4, 8) and prev.op in ("TEST_REG", "TEST_IMM") and c in (4,5,8,9,14,15):
                fused_jcc[jcc.off] = ("TEST", prev, jcc)
                skip_idx = len(block) - 2

        for idx in range(len(block) - 1, -1, -1):
            ins = block[idx]
            if idx == skip_idx:
                live = False
                continue
            op = ins.op
            reads = (op in READS_FLAGS) or (op in ("ALU_REG", "ALU_IMM", "ALU_LOAD", "ALU_MEM_REG", "ALU_MEM_IMM") and ins.sub in (2, 3))
            may_exit = ins.is_mem or op in TERMINATORS or op == "MULDIV"
            defines_all = (op in DEFINES_ALL_FLAGS) and not (op in ("ALU_REG", "ALU_IMM", "ALU_LOAD", "ALU_MEM_REG", "ALU_MEM_IMM") and ins.sub in (2, 3))
            if not live and not may_exit and op in ("ALU_REG", "ALU_IMM", "NEG", "INC", "DEC", "SHIFT"):
                if op in ("ALU_REG", "ALU_IMM") and ins.sub in (0, 1, 4, 5, 6):
                    dead_flags.add(ins.off)
                elif op in ("INC", "DEC", "NEG"):
                    dead_flags.add(ins.off)
                elif op == "SHIFT" and ins.w >= 4 and ins.sub in (4, 5, 7):
                    dead_flags.add(ins.off)
            if reads or may_exit:
                live = True
            elif defines_all:
                live = False

    # Export EVERY basic-block label as an entry point so post-fallback / jump-table
    # transitions immediately re-enter AOT without C# ping-pong.
    valid_entries = sorted(o for o in (entry_offs | labels) if o in bb_idx_map and bbs[bb_idx_map[o]] and bbs[bb_idx_map[o]][0].op != "FALLBACK")
    if not valid_entries:
        return None
    entry_id_map = {off: eid for eid, off in enumerate(valid_entries)}

    # Emit function body first, then build minimal live-register-only prologue/epilogue!
    # Cuts typical locals from 26 -> 4-6 so Clang emits zero stack spills / callee-save pushes.
    fname = f"aot_fn_{fn_idx}"
    lines: List[str] = []

    def emit_read(w: int, ea_expr: str, var: str, fault_off: int, step_in_bb: int) -> None:
        lines.append(f"    if (__builtin_expect(!aot_read{w}(st, ctx, {ea_expr}, &{var}), 0)) EXIT_AT(base_va + {u64_hex(fault_off)}, {step_in_bb}u, AOT_EXIT_FAULT);")

    def emit_write(w: int, ea_expr: str, val_expr: str, fault_off: int, next_off: int, step_in_bb: int, post_stmt: str = "", smc_rip_expr: Optional[str] = None) -> None:
        lines.append(f"    wr_st = aot_write{w}(st, ctx, {ea_expr}, {val_expr});")
        lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{")
        lines.append(f"        if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(fault_off)}, {step_in_bb}u, AOT_EXIT_FAULT);")
        if post_stmt:
            lines.append(f"        {post_stmt}")
        srip = smc_rip_expr if smc_rip_expr is not None else f"base_va + {u64_hex(next_off)}"
        lines.append(f"        EXIT_AT({srip}, {step_in_bb + 1}u, AOT_EXIT_SMC);")
        lines.append("    }")
        if post_stmt:
            lines.append(f"    {post_stmt}")

    def emit_alu_expr(sub: int, w: int, lhs: str, rhs: str, dead: bool) -> str:
        ut = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
        if dead:
            if sub == 0: return f"(({ut})({lhs}) + ({ut})({rhs}))"
            if sub == 1: return f"(({ut})({lhs}) | ({ut})({rhs}))"
            if sub == 4: return f"(({ut})({lhs}) & ({ut})({rhs}))"
            if sub == 5: return f"(({ut})({lhs}) - ({ut})({rhs}))"
            if sub == 6: return f"(({ut})({lhs}) ^ ({ut})({rhs}))"
        fn_s = {1: "8", 2: "16", 4: "32", 8: "64"}[w]
        if sub == 0: return f"aot_add{fn_s}_f(({ut})({lhs}), ({ut})({rhs}), &fl)"
        if sub == 1: return f"aot_logic{fn_s}_f((({ut})({lhs}) | ({ut})({rhs})), &fl)"
        if sub == 4: return f"aot_logic{fn_s}_f((({ut})({lhs}) & ({ut})({rhs})), &fl)"
        if sub in (5, 7): return f"aot_sub{fn_s}_f(({ut})({lhs}), ({ut})({rhs}), &fl)"
        if sub == 6: return f"aot_logic{fn_s}_f((({ut})({lhs}) ^ ({ut})({rhs})), &fl)"
        if sub == 2 and w in (4, 8): return f"aot_adc{fn_s}_f(({ut})({lhs}), ({ut})({rhs}), &fl)"
        if sub == 3 and w in (4, 8): return f"aot_sbb{fn_s}_f(({ut})({lhs}), ({ut})({rhs}), &fl)"
        return ""

    def emit_cmp_cond(c: int, w: int, lhs: str, rhs: str) -> str:
        ut = "uint32_t" if w == 4 else "uint64_t"
        st_t = "int32_t" if w == 4 else "int64_t"
        m = {
            2: f"({ut})({lhs}) < ({ut})({rhs})",
            3: f"({ut})({lhs}) >= ({ut})({rhs})",
            4: f"({ut})({lhs}) == ({ut})({rhs})",
            5: f"({ut})({lhs}) != ({ut})({rhs})",
            6: f"({ut})({lhs}) <= ({ut})({rhs})",
            7: f"({ut})({lhs}) > ({ut})({rhs})",
            12: f"({st_t})({lhs}) < ({st_t})({rhs})",
            13: f"({st_t})({lhs}) >= ({st_t})({rhs})",
            14: f"({st_t})({lhs}) <= ({st_t})({rhs})",
            15: f"({st_t})({lhs}) > ({st_t})({rhs})",
        }
        return m[c]

    def emit_test_cond(c: int, w: int, lhs: str, rhs: str) -> str:
        ut = "uint32_t" if w == 4 else "uint64_t"
        st_t = "int32_t" if w == 4 else "int64_t"
        expr = f"(({ut})({lhs}) & ({ut})({rhs}))"
        m = {
            4: f"({expr} == 0)",
            5: f"({expr} != 0)",
            8: f"(({st_t}){expr} < 0)",
            9: f"(({st_t}){expr} >= 0)",
            14: f"(({st_t}){expr} <= 0)",
            15: f"(({st_t}){expr} > 0)",
        }
        return m[c]

    for bi, block in enumerate(bbs):
        if not block:
            continue
        lines.append(f"L_{block[0].off:x}:")
        n_ins = len(block)
        # Check if last is a fused JCC
        has_fused = (n_ins >= 2 and block[-1].op == "JCC" and block[-1].off in fused_jcc)
        for idx, ins in enumerate(block):
            if has_fused and idx == n_ins - 2:
                continue  # emitted together with JCC
            op = ins.op
            w = ins.w
            dead = ins.off in dead_flags

            if op == "NOP":
                continue
            elif op == "MOV":
                lines.append("    " + emit_put_reg(ins.dst, w, f"r{ins.src}"))
            elif op == "IMM":
                lines.append("    " + emit_put_reg(ins.dst, w, u64_hex(ins.imm)))
            elif op == "LEA":
                lines.append("    " + emit_put_reg(ins.dst, w, emit_ea(ins)))
            elif op == "LOAD":
                emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                lines.append("    " + emit_put_reg(ins.dst, w, "tmp"))
            elif op == "STORE":
                val = f"(r{ins.src} >> 8)" if ins.sub else f"r{ins.src}"
                emit_write(w, emit_ea(ins), val, ins.off, ins.end, idx)
            elif op == "STORE_IMM":
                emit_write(w, emit_ea(ins), u64_hex(ins.imm), ins.off, ins.end, idx)
            elif op == "MOVZX":
                if ins.is_mem:
                    emit_read(ins.sub, emit_ea(ins), "tmp", ins.off, idx)
                    lines.append("    " + emit_put_reg(ins.dst, w, "tmp"))
                elif ins.sub == 0x81:
                    lines.append("    " + emit_put_reg(ins.dst, w, f"(uint8_t)(r{ins.src} >> 8)"))
                else:
                    ut = "uint8_t" if ins.sub == 1 else "uint16_t"
                    lines.append("    " + emit_put_reg(ins.dst, w, f"({ut})r{ins.src}"))
            elif op == "MOVSX":
                if ins.is_mem:
                    emit_read(ins.sub, emit_ea(ins), "tmp", ins.off, idx)
                    src_e = "tmp"
                else:
                    src_e = f"r{ins.src}"
                st_t = {1: "int8_t", 2: "int16_t", 4: "int32_t"}[ins.sub]
                lines.append("    " + emit_put_reg(ins.dst, w, f"(uint64_t)(int64_t)({st_t})({src_e})"))
            elif op == "PUSH":
                lines.append("    ea = r4 - 8ULL;")
                emit_write(8, "ea", f"r{ins.src}", ins.off, ins.end, idx, "r4 = ea;")
            elif op == "PUSH_IMM":
                lines.append("    ea = r4 - 8ULL;")
                emit_write(8, "ea", u64_hex(ins.imm), ins.off, ins.end, idx, "r4 = ea;")
            elif op == "PUSH_MEM":
                emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                lines.append("    ea = r4 - 8ULL;")
                emit_write(8, "ea", "tmp", ins.off, ins.end, idx, "r4 = ea;")
            elif op == "POP":
                emit_read(8, "r4", "tmp", ins.off, idx)
                lines.append(f"    r4 += 8ULL; r{ins.dst} = tmp;")
            elif op == "LEAVE":
                emit_read(8, "r5", "tmp", ins.off, idx)
                lines.append("    r4 = r5 + 8ULL; r5 = tmp;")
            elif op in ("ALU_REG", "ALU_IMM"):
                rhs = f"r{ins.src}" if op == "ALU_REG" else u64_hex(ins.imm)
                if ins.sub in (2, 3) and w < 4:
                    lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK);")
                    break
                expr = emit_alu_expr(ins.sub, w, f"r{ins.dst}", rhs, dead)
                if ins.sub == 7:
                    if not dead:
                        lines.append(f"    (void)({expr});")
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, expr))
            elif op == "ALU_LOAD":
                if ins.sub in (2, 3) and w < 4:
                    lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK);")
                    break
                emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                expr = emit_alu_expr(ins.sub, w, f"r{ins.dst}", "tmp", False)
                if ins.sub == 7:
                    lines.append(f"    (void)({expr});")
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, expr))
            elif op in ("CMP_MEM_REG", "CMP_MEM_IMM"):
                rhs = f"r{ins.src}" if op == "CMP_MEM_REG" else u64_hex(ins.imm)
                emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                lines.append(f"    (void)({emit_alu_expr(7, w, 'tmp', rhs, False)});")
            elif op in ("ALU_MEM_REG", "ALU_MEM_IMM"):
                if ins.sub in (2, 3) and w < 4:
                    lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK);")
                    break
                rhs = f"r{ins.src}" if op == "ALU_MEM_REG" else u64_hex(ins.imm)
                lines.append(f"    ea = {emit_ea(ins)};")
                lines.append(f"    if (__builtin_expect(!aot_probe_write(st, ea, {w}), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT);")
                emit_read(w, "ea", "tmp", ins.off, idx)
                expr = emit_alu_expr(ins.sub, w, "tmp", rhs, False)
                lines.append(f"    tmp2 = (uint64_t)({expr});")
                emit_write(w, "ea", "tmp2", ins.off, ins.end, idx)
            elif op in ("TEST_REG", "TEST_IMM"):
                lhs = f"(r{ins.dst} >> 8)" if (ins.hi_mask & 1) else f"r{ins.dst}"
                rhs = (f"(r{ins.src} >> 8)" if (ins.hi_mask & 2) else f"r{ins.src}") if op == "TEST_REG" else u64_hex(ins.imm)
                lines.append(f"    (void)({emit_alu_expr(4, w, lhs, rhs, False)});")
            elif op in ("TEST_MEM_REG", "TEST_MEM_IMM"):
                rhs = (f"(r{ins.src} >> 8)" if (ins.hi_mask & 2) else f"r{ins.src}") if op == "TEST_MEM_REG" else u64_hex(ins.imm)
                emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                lines.append(f"    (void)({emit_alu_expr(4, w, 'tmp', rhs, False)});")
            elif op in ("INC", "DEC"):
                if dead:
                    ut = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
                    s = "-" if op == "DEC" else "+"
                    lines.append("    " + emit_put_reg(ins.dst, w, f"({ut})(r{ins.dst} {s} 1u)"))
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, f"aot_incdec_f({1 if op == 'DEC' else 0}, {w}, r{ins.dst}, &fl)"))
            elif op == "INCDEC_MEM":
                lines.append(f"    ea = {emit_ea(ins)};")
                lines.append(f"    if (__builtin_expect(!aot_probe_write(st, ea, {w}), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT);")
                emit_read(w, "ea", "tmp", ins.off, idx)
                lines.append(f"    tmp2 = aot_incdec_f({1 if ins.sub else 0}, {w}, tmp, &fl);")
                emit_write(w, "ea", "tmp2", ins.off, ins.end, idx)
            elif op == "NOT":
                lines.append("    " + emit_put_reg(ins.dst, w, f"~r{ins.dst}"))
            elif op == "NEG":
                if dead:
                    ut = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
                    lines.append("    " + emit_put_reg(ins.dst, w, f"({ut})(0u - ({ut})r{ins.dst})"))
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, emit_alu_expr(5, w, "0ULL", f"r{ins.dst}", False)))
            elif op in ("SHIFT", "SHIFT_CL"):
                cnt_e = f"(int)(r1 & 255u)" if op == "SHIFT_CL" else str(ins.imm & (63 if w == 8 else 31))
                if op == "SHIFT" and dead and w in (4, 8) and ins.sub in (4, 5, 7):
                    c = ins.imm & (63 if w == 8 else 31)
                    if c == 0:
                        if w == 4:
                            lines.append(f"    r{ins.dst} = (uint32_t)r{ins.dst};")
                    elif w == 8:
                        se = f"(r{ins.dst} << {c})" if ins.sub == 4 else (f"(r{ins.dst} >> {c})" if ins.sub == 5 else f"(uint64_t)((int64_t)r{ins.dst} >> {c})")
                        lines.append(f"    r{ins.dst} = {se};")
                    else:
                        se = f"((uint32_t)r{ins.dst} << {c})" if ins.sub == 4 else (f"((uint32_t)r{ins.dst} >> {c})" if ins.sub == 5 else f"(uint32_t)((int32_t)r{ins.dst} >> {c})")
                        lines.append(f"    r{ins.dst} = {se};")
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, f"aot_shift_f({ins.sub}, {w}, r{ins.dst}, {cnt_e}, &fl)"))
            elif op == "IMUL_REG":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    rhs = "tmp"
                else:
                    rhs = f"r{ins.src}"
                lines.append("    " + emit_put_reg(ins.dst, w, f"aot_imul_f({w}, r{ins.dst}, {rhs}, &fl)"))
            elif op == "IMUL_IMM":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    lhs = "tmp"
                else:
                    lhs = f"r{ins.src}"
                lines.append("    " + emit_put_reg(ins.dst, w, f"aot_imul_f({w}, {lhs}, {u64_hex(ins.imm)}, &fl)"))
            elif op == "MULDIV":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    opv = "tmp"
                else:
                    opv = f"r{ins.src}"
                lines.append(f"    if (__builtin_expect(aot_muldiv({ins.sub}, {w}, &r0, &r2, {opv}, &fl), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_DE);")
            elif op == "CMOV":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    sv = "tmp"
                else:
                    sv = f"r{ins.src}"
                if w == 4:
                    lines.append(f"    r{ins.dst} = aot_cond(fl, {ins.sub}) ? (uint64_t)(uint32_t)({sv}) : (uint64_t)(uint32_t)r{ins.dst};")
                else:
                    lines.append(f"    if (aot_cond(fl, {ins.sub})) {{ {emit_put_reg(ins.dst, w, sv)} }}")
            elif op == "SETCC":
                lines.append(f"    r{ins.dst} = (r{ins.dst} & ~0xffULL) | (uint64_t)(aot_cond(fl, {ins.sub}) ? 1u : 0u);")
            elif op == "BSWAP":
                if w == 8:
                    lines.append(f"    r{ins.dst} = __builtin_bswap64(r{ins.dst});")
                else:
                    lines.append(f"    r{ins.dst} = (uint64_t)__builtin_bswap32((uint32_t)r{ins.dst});")
            elif op == "SIGNEXT":
                if ins.sub == 0:
                    if w == 2: lines.append("    r0 = (r0 & ~0xffffULL) | (uint16_t)(int16_t)(int8_t)r0;")
                    elif w == 4: lines.append("    r0 = (uint64_t)(uint32_t)(int32_t)(int16_t)r0;")
                    else: lines.append("    r0 = (uint64_t)(int64_t)(int32_t)r0;")
                else:
                    if w == 2: lines.append("    r2 = (r2 & ~0xffffULL) | (uint16_t)(((int16_t)r0) >> 15);")
                    elif w == 4: lines.append("    r2 = (uint64_t)(uint32_t)(((int32_t)r0) >> 31);")
                    else: lines.append("    r2 = (uint64_t)(((int64_t)r0) >> 63);")
            elif op == "BSF_BSR":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    sv = "tmp"
                else:
                    sv = f"r{ins.src}"
                mask = "0xffffULL" if w == 2 else ("0xffffffffULL" if w == 4 else "~0ULL")
                lines.append(f"    tmp2 = ({sv}) & {mask};")
                lines.append("    if (tmp2 == 0) { fl |= RFL_ZF; } else { fl &= ~RFL_ZF;")
                bit_e = "(uint64_t)(63 - __builtin_clzll(tmp2))" if ins.sub else "(uint64_t)__builtin_ctzll(tmp2)"
                lines.append("        " + emit_put_reg(ins.dst, w, bit_e) + " }")
            elif op == "POPCNT":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    sv = "tmp"
                else:
                    sv = f"r{ins.src}"
                mask = "0xffffULL" if w == 2 else ("0xffffffffULL" if w == 4 else "~0ULL")
                lines.append(f"    tmp2 = ({sv}) & {mask};")
                lines.append(f"    fl = (fl & ~RFL_ARITH) | (tmp2 == 0 ? RFL_ZF : 0u);")
                lines.append("    " + emit_put_reg(ins.dst, w, "(uint64_t)__builtin_popcountll(tmp2)"))
            elif op == "XCHG_REG":
                lines.append(f"    tmp = r{ins.dst}; tmp2 = r{ins.src};")
                lines.append("    " + emit_put_reg(ins.dst, w, "tmp2"))
                lines.append("    " + emit_put_reg(ins.src, w, "tmp"))
            elif op == "XCHG_MEM":
                lines.append(f"    ea = {emit_ea(ins)};")
                lines.append(f"    wr_st = aot_xchg_mem(st, ea, {w}, &r{ins.src});")
                lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
            elif op == "CMPXCHG":
                if ins.is_mem:
                    lines.append(f"    ea = {emit_ea(ins)};")
                    lines.append(f"    wr_st = aot_cmpxchg_mem(st, ea, {w}, &r0, r{ins.src}, &fl);")
                    lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
                else:
                    mask = {1:"0xffULL",2:"0xffffULL",4:"0xffffffffULL",8:"~0ULL"}[w]
                    lines.append(f"    tmp = r{ins.dst} & {mask}; (void)({emit_alu_expr(7, w, 'r0', 'tmp', False)});")
                    lines.append(f"    if ((r0 & {mask}) == tmp) {{ {emit_put_reg(ins.dst, w, f'r{ins.src}')} }} else {{ {emit_put_reg(0, w, 'tmp')} }}")
            elif op == "XADD":
                if ins.is_mem:
                    lines.append(f"    ea = {emit_ea(ins)};")
                    lines.append(f"    wr_st = aot_xadd_mem(st, ea, {w}, &r{ins.src}, &fl);")
                    lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
                else:
                    lines.append(f"    tmp = r{ins.dst}; tmp2 = (uint64_t)({emit_alu_expr(0, w, f'r{ins.dst}', f'r{ins.src}', False)});")
                    lines.append("    " + emit_put_reg(ins.dst, w, "tmp2"))
                    if ins.dst != ins.src:
                        lines.append("    " + emit_put_reg(ins.src, w, "tmp"))
            elif op == "BT_REG":
                k = ins.sub & 7
                bits = w * 8
                idx_e = f"({ins.imm}u & {bits - 1}u)" if (ins.sub & 0x80) else f"((uint32_t)r{ins.src} & {bits - 1}u)"
                lines.append(f"    {{ uint32_t _b = {idx_e}; uint64_t _m = 1ULL << _b; fl = (fl & ~RFL_CF) | (uint32_t)((r{ins.dst} >> _b) & 1u);")
                if k == 5: lines.append("      " + emit_put_reg(ins.dst, w, f"r{ins.dst} | _m") + " }")
                elif k == 6: lines.append("      " + emit_put_reg(ins.dst, w, f"r{ins.dst} & ~_m") + " }")
                elif k == 7: lines.append("      " + emit_put_reg(ins.dst, w, f"r{ins.dst} ^ _m") + " }")
                else: lines.append("    }")
            elif op == "CRC32":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    sv = "tmp"
                else:
                    sv = f"r{ins.src}"
                if w == 1: lines.append(f"    r{ins.dst} = (uint64_t)_mm_crc32_u8((uint32_t)r{ins.dst}, (uint8_t){sv});")
                elif w == 2: lines.append(f"    r{ins.dst} = (uint64_t)_mm_crc32_u16((uint32_t)r{ins.dst}, (uint16_t){sv});")
                elif w == 4: lines.append(f"    r{ins.dst} = (uint64_t)_mm_crc32_u32((uint32_t)r{ins.dst}, (uint32_t){sv});")
                else: lines.append(f"    r{ins.dst} = _mm_crc32_u64(r{ins.dst}, {sv});")
            elif op == "SIMD_MOV":
                sk = ins.sub
                # 0=movups/dqu load, 1=movups/dqu store, 2=movaps/dqa load(16B align), 3=movaps/dqa store(16B align),
                # 4=movq ld(f3 0f 7e), 5=movq st(66 0f d6), 6=movsd ld, 7=movsd st, 8=movss ld, 9=movss st, 10=movd/q gpr->xmm, 11=movd/q xmm->gpr
                if sk in (0, 2):
                    if ins.is_mem:
                        lines.append(f"    ea = {emit_ea(ins)};")
                        if sk == 2:
                            lines.append(f"    if (__builtin_expect((ea & 15u) != 0, 0)) {{ st->fault_va=ea; st->fault_access=0; st->misaligned=1; EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_ALIGN); }}")
                        lines.append(f"    if (__builtin_expect(!aot_read16(st, ctx, ea, &tmp, &tmp2), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT);")
                        lines.append(f"    st->xmm[{ins.dst}][0] = tmp; st->xmm[{ins.dst}][1] = tmp2; st->xmm_dirty = 1u;")
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = st->xmm[{ins.src}][0]; st->xmm[{ins.dst}][1] = st->xmm[{ins.src}][1]; st->xmm_dirty = 1u;")
                elif sk in (1, 3):
                    if ins.is_mem:
                        lines.append(f"    ea = {emit_ea(ins)};")
                        if sk == 3:
                            lines.append(f"    if (__builtin_expect((ea & 15u) != 0, 0)) {{ st->fault_va=ea; st->fault_access=1; st->misaligned=1; EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_ALIGN); }}")
                        lines.append(f"    wr_st = aot_write16(st, ctx, ea, st->xmm[{ins.src}][0], st->xmm[{ins.src}][1]);")
                        lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = st->xmm[{ins.src}][0]; st->xmm[{ins.dst}][1] = st->xmm[{ins.src}][1]; st->xmm_dirty = 1u;")
                elif sk in (4, 6):
                    if ins.is_mem:
                        emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                        lines.append(f"    st->xmm[{ins.dst}][0] = tmp; st->xmm[{ins.dst}][1] = 0ULL; st->xmm_dirty = 1u;")
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = st->xmm[{ins.src}][0];" + (f" st->xmm[{ins.dst}][1] = 0ULL;" if sk == 4 else "") + " st->xmm_dirty = 1u;")
                elif sk in (5, 7):
                    if ins.is_mem:
                        emit_write(8, emit_ea(ins), f"st->xmm[{ins.src}][0]", ins.off, ins.end, idx)
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = st->xmm[{ins.src}][0];" + (f" st->xmm[{ins.dst}][1] = 0ULL;" if sk == 5 else "") + " st->xmm_dirty = 1u;")
                elif sk == 8:
                    if ins.is_mem:
                        emit_read(4, emit_ea(ins), "tmp", ins.off, idx)
                        lines.append(f"    st->xmm[{ins.dst}][0] = (uint32_t)tmp; st->xmm[{ins.dst}][1] = 0ULL; st->xmm_dirty = 1u;")
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = (st->xmm[{ins.dst}][0] & 0xffffffff00000000ULL) | (uint32_t)st->xmm[{ins.src}][0]; st->xmm_dirty = 1u;")
                elif sk == 9:
                    if ins.is_mem:
                        emit_write(4, emit_ea(ins), f"(uint32_t)st->xmm[{ins.src}][0]", ins.off, ins.end, idx)
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = (st->xmm[{ins.dst}][0] & 0xffffffff00000000ULL) | (uint32_t)st->xmm[{ins.src}][0]; st->xmm_dirty = 1u;")
                elif sk == 10:
                    if ins.is_mem:
                        emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "tmp"
                    else:
                        sv = f"r{ins.src}" if w == 8 else f"(uint32_t)r{ins.src}"
                    lines.append(f"    st->xmm[{ins.dst}][0] = {sv}; st->xmm[{ins.dst}][1] = 0ULL; st->xmm_dirty = 1u;")
                elif sk == 11:
                    if ins.is_mem:
                        emit_write(w, emit_ea(ins), f"st->xmm[{ins.src}][0]", ins.off, ins.end, idx)
                    else:
                        lines.append("    " + emit_put_reg(ins.dst, w, f"st->xmm[{ins.src}][0]"))
            elif op == "SIMD_OP":
                if ins.is_mem:
                    lines.append(f"    ea = {emit_ea(ins)};")
                    lines.append(f"    if (__builtin_expect((ea & 15u) != 0, 0)) {{ st->fault_va=ea; st->fault_access=0; st->misaligned=1; EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_ALIGN); }}")
                    lines.append(f"    if (__builtin_expect(!aot_read16(st, ctx, ea, &tmp, &tmp2), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT);")
                    b_expr = "_mm_set_epi64x((long long)tmp2, (long long)tmp)"
                else:
                    b_expr = f"_mm_loadu_si128((const __m128i *)&st->xmm[{ins.src}][0])"
                intr = {
                    0:"_mm_and_si128", 1:"_mm_andnot_si128", 2:"_mm_or_si128", 3:"_mm_xor_si128",
                    4:"_mm_cmpeq_epi8", 5:"_mm_cmpeq_epi16", 6:"_mm_cmpeq_epi32",
                    8:"_mm_cmpgt_epi8", 9:"_mm_cmpgt_epi16", 10:"_mm_cmpgt_epi32",
                    12:"_mm_add_epi8", 13:"_mm_add_epi16", 14:"_mm_add_epi32", 15:"_mm_add_epi64",
                    16:"_mm_sub_epi8", 17:"_mm_sub_epi16", 18:"_mm_sub_epi32", 19:"_mm_sub_epi64",
                    20:"_mm_min_epu8", 21:"_mm_max_epu8", 22:"_mm_min_epi16", 23:"_mm_max_epi16",
                    24:"_mm_unpacklo_epi32", 25:"_mm_unpackhi_epi32", 26:"_mm_unpacklo_epi64", 27:"_mm_unpackhi_epi64",
                }[ins.sub]
                lines.append(f"    {{ __m128i _a = _mm_loadu_si128((const __m128i *)&st->xmm[{ins.dst}][0]); __m128i _b = {b_expr}; __m128i _r = {intr}(_a, _b); _mm_storeu_si128((__m128i *)&st->xmm[{ins.dst}][0], _r); st->xmm_dirty = 1u; }}")
            elif op == "SIMD_SHUF":
                if ins.is_mem:
                    lines.append(f"    ea = {emit_ea(ins)};")
                    lines.append(f"    if (__builtin_expect((ea & 15u) != 0, 0)) {{ st->fault_va=ea; st->fault_access=0; st->misaligned=1; EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_ALIGN); }}")
                    lines.append(f"    if (__builtin_expect(!aot_read16(st, ctx, ea, &tmp, &tmp2), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT);")
                    s_expr = "_mm_set_epi64x((long long)tmp2, (long long)tmp)"
                else:
                    s_expr = f"_mm_loadu_si128((const __m128i *)&st->xmm[{ins.src}][0])"
                sfn = {0: "_mm_shuffle_epi32", 1: "_mm_shufflelo_epi16", 2: "_mm_shufflehi_epi16"}[ins.sub]
                lines.append(f"    {{ __m128i _r = {sfn}({s_expr}, {ins.imm & 255}); _mm_storeu_si128((__m128i *)&st->xmm[{ins.dst}][0], _r); st->xmm_dirty = 1u; }}")
            elif op == "SCALAR_FP":
                lines.append(f"    if (__builtin_expect((st->mxcsr & 0xffc0u) != 0x1f80u, 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK);")
                is_f64 = ins.sub >= 10
                kind = ins.sub - 10 if is_f64 else ins.sub
                if kind <= 4:
                    if ins.is_mem:
                        emit_read(8 if is_f64 else 4, emit_ea(ins), "tmp", ins.off, idx)
                        b_vec = "_mm_castsi128_pd(_mm_cvtsi64_si128((long long)tmp))" if is_f64 else "_mm_castsi128_ps(_mm_cvtsi32_si128((int)tmp))"
                    else:
                        b_vec = f"_mm_loadu_pd((const double *)&st->xmm[{ins.src}][0])" if is_f64 else f"_mm_loadu_ps((const float *)&st->xmm[{ins.src}][0])"
                    a_vec = f"_mm_loadu_pd((const double *)&st->xmm[{ins.dst}][0])" if is_f64 else f"_mm_loadu_ps((const float *)&st->xmm[{ins.dst}][0])"
                    if is_f64:
                        fn = ["_mm_add_sd", "_mm_sub_sd", "_mm_mul_sd", "_mm_div_sd", "_mm_sqrt_sd"][kind]
                        lines.append(f"    {{ __m128d _r = {fn}({a_vec}, {b_vec}); _mm_storeu_pd((double *)&st->xmm[{ins.dst}][0], _r); st->xmm_dirty = 1u; }}")
                    else:
                        if kind == 4:
                            lines.append(f"    {{ __m128 _r = _mm_move_ss({a_vec}, _mm_sqrt_ss({b_vec})); _mm_storeu_ps((float *)&st->xmm[{ins.dst}][0], _r); st->xmm_dirty = 1u; }}")
                        else:
                            fn = ["_mm_add_ss", "_mm_sub_ss", "_mm_mul_ss", "_mm_div_ss"][kind]
                            lines.append(f"    {{ __m128 _r = {fn}({a_vec}, {b_vec}); _mm_storeu_ps((float *)&st->xmm[{ins.dst}][0], _r); st->xmm_dirty = 1u; }}")
                elif kind == 5:
                    if ins.is_mem:
                        emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                        iv = "tmp"
                    else:
                        iv = f"r{ins.src}"
                    if is_f64:
                        a_vec = f"_mm_loadu_pd((const double *)&st->xmm[{ins.dst}][0])"
                        cfn = f"_mm_cvtsi64_sd({a_vec}, (long long){iv})" if w == 8 else f"_mm_cvtsi32_sd({a_vec}, (int)(uint32_t){iv})"
                        lines.append(f"    {{ __m128d _r = {cfn}; _mm_storeu_pd((double *)&st->xmm[{ins.dst}][0], _r); st->xmm_dirty = 1u; }}")
                    else:
                        a_vec = f"_mm_loadu_ps((const float *)&st->xmm[{ins.dst}][0])"
                        cfn = f"_mm_cvtsi64_ss({a_vec}, (long long){iv})" if w == 8 else f"_mm_cvtsi32_ss({a_vec}, (int)(uint32_t){iv})"
                        lines.append(f"    {{ __m128 _r = {cfn}; _mm_storeu_ps((float *)&st->xmm[{ins.dst}][0], _r); st->xmm_dirty = 1u; }}")
                else:
                    if ins.is_mem:
                        emit_read(8 if is_f64 else 4, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "_mm_castsi128_pd(_mm_cvtsi64_si128((long long)tmp))" if is_f64 else "_mm_castsi128_ps(_mm_cvtsi32_si128((int)tmp))"
                    else:
                        sv = f"_mm_loadu_pd((const double *)&st->xmm[{ins.src}][0])" if is_f64 else f"_mm_loadu_ps((const float *)&st->xmm[{ins.src}][0])"
                    if is_f64:
                        res_e = f"(uint64_t)_mm_cvttsd_si64({sv})" if w == 8 else f"(uint64_t)(uint32_t)_mm_cvttsd_si32({sv})"
                    else:
                        res_e = f"(uint64_t)_mm_cvttss_si64({sv})" if w == 8 else f"(uint64_t)(uint32_t)_mm_cvttss_si32({sv})"
                    lines.append("    " + emit_put_reg(ins.dst, w, res_e))
            elif op == "PMOVMSKB":
                lines.append(f"    r{ins.dst} = (uint64_t)(uint32_t)_mm_movemask_epi8(_mm_loadu_si128((const __m128i *)&st->xmm[{ins.src}][0]));")
            elif op == "UCOMI":
                is_f64 = ins.sub < 2
                quiet = (ins.sub & 1) == 0
                if ins.is_mem:
                    emit_read(8 if is_f64 else 4, emit_ea(ins), "tmp", ins.off, idx)
                    b_bits = "tmp"
                else:
                    b_bits = f"st->xmm[{ins.src}][0]"
                if is_f64:
                    lines.append(f"    {{ double _fa, _fb; uint64_t _ba = st->xmm[{ins.dst}][0], _bb = {b_bits}; __builtin_memcpy(&_fa,&_ba,8); __builtin_memcpy(&_fb,&_bb,8); int _xm=0; aot_ucomi_f64(_fa,_fb,{1 if quiet else 0},&fl,&st->mxcsr,&_xm); if (__builtin_expect(_xm,0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK); }}")
                else:
                    lines.append(f"    {{ float _fa, _fb; uint32_t _ba = (uint32_t)st->xmm[{ins.dst}][0], _bb = (uint32_t){b_bits}; __builtin_memcpy(&_fa,&_ba,4); __builtin_memcpy(&_fb,&_bb,4); int _xm=0; aot_ucomi_f32(_fa,_fb,{1 if quiet else 0},&fl,&st->mxcsr,&_xm); if (__builtin_expect(_xm,0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK); }}")
            elif op == "JMP":
                if ins.target in bb_idx_map:
                    lines.append(f"    steps += {idx + 1}u;")
                    if ins.target <= block[0].off:
                        lines.append(f"    if (__builtin_expect(steps >= max_steps, 0)) EXIT_AT(base_va + {u64_hex(ins.target)}, 0u, AOT_EXIT_BUDGET);")
                    lines.append(f"    goto L_{ins.target:x};")
                else:
                    lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.target)}, {idx + 1}u, AOT_CONT);")
            elif op == "JCC":
                if has_fused:
                    fkind, prev, _ = fused_jcc[ins.off]
                    if fkind == "CMP":
                        if prev.op == "ALU_LOAD":
                            emit_read(prev.w, emit_ea(prev), "tmp", prev.off, idx - 1)
                            cond_e = emit_cmp_cond(ins.sub, prev.w, f"r{prev.dst}", "tmp")
                        else:
                            rhs = f"r{prev.src}" if prev.op == "ALU_REG" else u64_hex(prev.imm)
                            cond_e = emit_cmp_cond(ins.sub, prev.w, f"r{prev.dst}", rhs)
                    else:
                        rhs = f"r{prev.src}" if prev.op == "TEST_REG" else u64_hex(prev.imm)
                        cond_e = emit_test_cond(ins.sub, prev.w, f"r{prev.dst}", rhs)
                else:
                    cond_e = f"aot_cond(fl, {ins.sub})"
                lines.append(f"    if ({cond_e}) {{")
                if ins.target in bb_idx_map:
                    lines.append(f"        steps += {idx + 1}u;")
                    if ins.target <= block[0].off:
                        lines.append(f"        if (__builtin_expect(steps >= max_steps, 0)) EXIT_AT(base_va + {u64_hex(ins.target)}, 0u, AOT_EXIT_BUDGET);")
                    lines.append(f"        goto L_{ins.target:x};")
                else:
                    lines.append(f"        EXIT_AT(base_va + {u64_hex(ins.target)}, {idx + 1}u, AOT_CONT);")
                lines.append("    }")
                if ins.end in bb_idx_map:
                    lines.append(f"    steps += {idx + 1}u;")
                    lines.append(f"    goto L_{ins.end:x};")
                else:
                    lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_CONT);")
            elif op == "CALL_REL":
                lines.append("    ea = r4 - 8ULL;")
                emit_write(8, "ea", f"(base_va + {u64_hex(ins.end)})", ins.off, ins.end, idx, "r4 = ea;", f"base_va + {u64_hex(ins.target)}")
                lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.target)}, {idx + 1}u, AOT_CONT);")
            elif op == "CALL_IND":
                if ins.is_mem:
                    emit_read(8, emit_ea(ins), "tmp2", ins.off, idx)
                else:
                    lines.append(f"    tmp2 = r{ins.src};")
                lines.append("    ea = r4 - 8ULL;")
                emit_write(8, "ea", f"(base_va + {u64_hex(ins.end)})", ins.off, ins.end, idx, "r4 = ea;", "tmp2")
                lines.append(f"    EXIT_AT(tmp2, {idx + 1}u, AOT_CONT);")
            elif op == "JMP_IND":
                if ins.is_mem:
                    emit_read(8, emit_ea(ins), "tmp2", ins.off, idx)
                else:
                    lines.append(f"    tmp2 = r{ins.src};")
                lines.append(f"    EXIT_AT(tmp2, {idx + 1}u, AOT_CONT);")
            elif op == "RET":
                emit_read(8, "r4", "tmp2", ins.off, idx)
                lines.append(f"    r4 += {8 + ins.imm}ULL;")
                lines.append(f"    EXIT_AT(tmp2, {idx + 1}u, AOT_CONT);")
            elif op == "SYSCALL":
                lines.append(f"    r1 = base_va + {u64_hex(ins.end)}; r11 = fl;")
                lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SYSCALL);")
            else:  # FALLBACK or BT_MEM etc.
                lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK);")
                break
        else:
            # Fell through end of non-terminated basic block
            last = block[-1]
            if last.op not in TERMINATORS:
                if last.end in bb_idx_map:
                    lines.append(f"    steps += {n_ins}u; goto L_{last.end:x};")
                else:
                    lines.append(f"    EXIT_AT(base_va + {u64_hex(last.end)}, {n_ins}u, AOT_CONT);")

    body_text = "\n".join(lines)
    used_regs = sorted({int(m) for m in re.findall(r"\br(1[0-5]|[0-9])\b", body_text)})
    written_regs = sorted({int(m) for grp in re.findall(r"(?:\b|&)r(1[0-5]|[0-9])\s*(?:=(?!=)|\+=|-=)|&r(1[0-5]|[0-9])\b", body_text) for m in grp if m})
    uses_fl = bool(re.search(r"\bfl\b", body_text))
    writes_fl = bool(re.search(r"&fl\b|\bfl\s*(?:=(?!=)|\|=|&=)", body_text))
    uses_fs = bool(re.search(r"\bfs\b", body_text))
    uses_gs = bool(re.search(r"\bgs\b", body_text))
    uses_max_steps = "max_steps" in body_text

    pro: List[str] = []
    pro.append(f"static int {fname}(AotState * restrict st, AotCtx * restrict ctx, uint64_t base_va, uint32_t entry_id) {{")
    if used_regs:
        pro.append("    uint64_t " + ",".join(f"r{k}=st->r[{k}]" for k in used_regs) + ";")
    if uses_fl:
        pro.append("    uint32_t fl = st->rflags;")
    if uses_fs:
        pro.append("    const uint64_t fs = st->fs;")
    if uses_gs:
        pro.append("    const uint64_t gs = st->gs;")
    if uses_max_steps:
        pro.append("    uint64_t max_steps = (st->budget > st->poll_at) ? (st->budget - st->poll_at) : 1ULL;")
        pro.append("    if (max_steps > 65536ULL) max_steps = 65536ULL;")
    pro.append("    uint64_t steps = 0, tmp = 0, tmp2 = 0, ea = 0, exit_rip = 0;")
    pro.append("    int wr_st = 0, exit_rc = AOT_CONT;")
    pro.append("    (void)ctx; (void)tmp; (void)tmp2; (void)ea; (void)wr_st;")
    pro.append("#define EXIT_AT(nrip, extra, code) do { exit_rip=(nrip); steps+=(extra); exit_rc=(code); goto L_exit; } while(0)")
    if len(entry_id_map) == 1:
        only_off = next(iter(entry_id_map.keys()))
        pro.append(f"    (void)entry_id; goto L_{only_off:x};")
    else:
        pro.append("    switch (entry_id) {")
        for off, eid in entry_id_map.items():
            pro.append(f"        case {eid}u: goto L_{off:x};")
        pro.append("        default: return AOT_EXIT_FALLBACK;")
        pro.append("    }")

    epi: List[str] = ["L_exit:"]
    if written_regs:
        epi.append("    " + "".join(f"st->r[{k}]=r{k};" for k in written_regs))
    if writes_fl:
        epi.append("    st->rflags=fl;")
    epi.append("    st->rip=exit_rip; st->steps_done+=steps; st->aot_hits+=steps;")
    epi.append("    st->budget = (st->budget > steps) ? (st->budget - steps) : 0ULL;")
    epi.append("    return exit_rc;")
    epi.append("#undef EXIT_AT")
    epi.append("}")
    entries_out = [(off, entry_id_map[off], span_lo, span_hi) for off in valid_entries]
    return ("\n".join(pro + lines + epi), entries_out)


# ---------- Multi-Shard Build Pipeline (Clang 22 -O3 -> lld-link Win64 DLL) ----------

def win_to_wsl(p: Path) -> str:
    r = p.resolve()
    s = r.as_posix()
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


def compile_dll_wsl(work_dir: Path, c_files: List[Path], out_dll: Path, jobs: int, rootfs: str) -> None:
    """Compile C17 shards in parallel using Clang 22 -O3 inside the local LLVM 22 builder and link Win64 DLL."""
    wsl_work = win_to_wsl(work_dir)
    c_names = [f.name for f in c_files]
    inner_sh = work_dir / "compile_inner.sh"
    inner_sh.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "cd /tmp/chrix-aot-build\n"
        'CFLAGS="--target=x86_64-pc-windows-msvc -O2 -msse4.2 -maes -mpclmul -mavx2 -mbmi2 -ffreestanding -fno-builtin -mno-stack-arg-probe -fno-exceptions -fno-asynchronous-unwind-tables -Wno-unused-label"\n'
        f'printf "%s\\n" {" ".join(c_names)} | xargs -P {jobs} -I{{}} bash -c "clang $CFLAGS -c {{}} -o {{}}.obj"\n'
        f'lld-link /DLL /NOENTRY /CETCOMPAT /OPT:REF /OUT:chrix-aot.dll {" ".join(n + ".obj" for n in c_names)}\n',
        encoding="utf-8",
        newline="\n",
    )
    outer_sh = work_dir / "compile_outer.sh"
    outer_sh.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"r={rootfs}\n"
        'mkdir -p "$r/tmp/chrix-aot-build"\n'
        f'mount --bind "{wsl_work}" "$r/tmp/chrix-aot-build"\n'
        'exec chroot "$r" /usr/bin/env PATH=/usr/lib/llvm-22/bin:/usr/bin:/bin bash /tmp/chrix-aot-build/compile_inner.sh\n',
        encoding="utf-8",
        newline="\n",
    )
    subprocess.run(["wsl", "--", "sudo", "-n", "unshare", "--mount", "--propagation", "private", "bash", win_to_wsl(outer_sh)], check=True)
    built = work_dir / "chrix-aot.dll"
    if built.resolve() != out_dll.resolve():
        out_dll.parent.mkdir(parents=True, exist_ok=True)
        out_dll.write_bytes(built.read_bytes())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--elf", action="append", required=True, help="Input x86-64 ELF binary (repeatable)")
    ap.add_argument("--hotpages", type=Path, help="Optional hot-page log or JSON with SHA-256 hex strings to filter large ELFs")
    ap.add_argument("--max-hot-pages", type=int, default=2000, help="Max hot pages to include from hotpages filter")
    ap.add_argument("--always-full", action="append", default=["libc.so.6", "ld-linux-x86-64.so.2"],
                    help="ELF basenames to always compile completely even when --hotpages is set")
    ap.add_argument("--shards", type=int, default=16, help="Number of parallel C compilation shards")
    ap.add_argument("--jobs", type=int, default=12, help="Parallel Clang jobs")
    ap.add_argument("--work", type=Path, required=True, help="Build scratch directory")
    ap.add_argument("--out", type=Path, required=True, help="Output chrix-aot.dll path")
    ap.add_argument("--rootfs", default=DEFAULT_WSL_ROOTFS, help="WSL LLVM-22 rootfs path")
    args = ap.parse_args()

    t0 = time.monotonic()
    hot_set: Optional[Set[str]] = None
    if args.hotpages:
        hot_list: List[str] = []
        txt = args.hotpages.read_text(encoding="utf-8", errors="replace")
        for line in txt.splitlines():
            if line.startswith("[x64-hotpage] "):
                parts = line.split()
                if len(parts) >= 2 and len(parts[1]) == 64:
                    hot_list.append(parts[1].lower())
        hot_set = set(hot_list[: args.max_hot_pages])
        print(f"[aot] loaded {len(hot_set)} hot-page SHA-256 filters from {args.hotpages}", flush=True)

    args.work.mkdir(parents=True, exist_ok=True)
    (args.work / "aot_runtime.h").write_text(RUNTIME_H.read_text(encoding="utf-8"), encoding="utf-8")

    all_pages: List[Tuple[bytes, int, int]] = []  # (sha256_bytes, mod_id, page_vaddr_off)
    page_entries: List[List[Tuple[int, int, int, int, str]]] = []  # per global page idx: (func_off, entry_id, span_lo, span_hi, fname)
    seen_sha: Set[bytes] = set()
    func_codes: List[Tuple[str, str]] = []  # (fname, C code)
    mod_summaries = []

    fn_counter = 0
    for mod_id, elf_str in enumerate(args.elf):
        elf_path = Path(elf_str).resolve()
        min_va, segs, pages, funcs = parse_elf(elf_path)
        full_mode = (hot_set is None) or (elf_path.name in args.always_full)

        # Select pages for this module
        selected_pages: List[int] = []
        page_sha: Dict[int, bytes] = {}
        for p_va in sorted(pages.keys()):
            dig = hashlib.sha256(pages[p_va]).digest()
            page_sha[p_va] = dig
            if full_mode or dig.hex() in hot_set:
                selected_pages.append(p_va)

        # Also include immediately adjacent pages spanned by any selected hot function
        # (match against frozen initial hot set so we never cascade across cold neighbors)
        orig_sel = set(selected_pages)
        sel_set = set(selected_pages)
        selected_funcs: List[ElfFunc] = []
        for f in funcs:
            p_lo = f.start & ~4095
            p_hi = (f.end - 1) & ~4095
            if full_mode or any(p in orig_sel for p in range(p_lo, p_hi + 1, 4096)):
                selected_funcs.append(f)
                for p in range(p_lo, p_hi + 1, 4096):
                    if p in pages:
                        sel_set.add(p)

        # Register module pages in contiguous sorted order
        mod_page_to_gidx: Dict[int, int] = {}
        for p_va in sorted(sel_set):
            dig = page_sha[p_va]
            if dig in seen_sha:
                continue  # identical 4 KiB page already registered
            seen_sha.add(dig)
            gidx = len(all_pages)
            mod_page_to_gidx[p_va] = gidx
            all_pages.append((dig, mod_id, p_va))
            page_entries.append([])

        lifted_count = 0
        entry_count = 0
        for f in selected_funcs:
            res = lift_function(fn_counter, f.start, f.end, pages, mod_page_to_gidx)
            if res is None:
                continue
            code, entries = res
            fname = f"aot_fn_{fn_counter}"
            fn_counter += 1
            func_codes.append((fname, code))
            lifted_count += 1
            for off, eid, slo, shi in entries:
                p_va = off & ~4095
                gidx = mod_page_to_gidx.get(p_va)
                if gidx is not None:
                    page_entries[gidx].append((off, eid, slo, shi, fname))
                    entry_count += 1

        mod_summaries.append({
            "module": elf_path.name,
            "sha256": hashlib.sha256(elf_path.read_bytes()).hexdigest(),
            "pagesCompiled": len(mod_page_to_gidx),
            "totalExecPages": len(pages),
            "functionsCompiled": lifted_count,
            "entryPoints": entry_count,
        })
        print(f"[aot] {elf_path.name}: {len(mod_page_to_gidx)}/{len(pages)} pages, {lifted_count} funcs, {entry_count} entries", flush=True)

    # Deduplicate entries per page & sort by func_off
    flat_entries: List[Tuple[int, int, int, int, str]] = []
    page_entry_spans: List[Tuple[int, int]] = []
    for gidx in range(len(all_pages)):
        by_off: Dict[int, Tuple[int, int, int, int, str]] = {}
        for item in page_entries[gidx]:
            by_off.setdefault(item[0], item)
        sorted_items = [by_off[k] for k in sorted(by_off.keys())]
        start_i = len(flat_entries)
        flat_entries.extend(sorted_items)
        page_entry_spans.append((start_i, len(sorted_items)))

    # Write sharded C files (exporting function pointers with external linkage across shards)
    num_shards = max(1, min(args.shards, len(func_codes)))
    c_files: List[Path] = []
    all_decls: List[str] = []
    shards_data: List[List[Tuple[str, str]]] = [[] for _ in range(num_shards)]
    for i, item in enumerate(func_codes):
        shards_data[i % num_shards].append(item)
        all_decls.append(f"int {item[0]}(AotState * restrict st, AotCtx * restrict ctx, uint64_t base_va, uint32_t entry_id);")

    for si, items in enumerate(shards_data):
        if not items:
            continue
        cf = args.work / f"aot_shard_{si:02d}.c"
        parts = ['#include "aot_runtime.h"\n']
        for fname, code in items:
            # Make function externally visible to aot_tables.c (not static)
            parts.append(code.replace(f"static int {fname}(", f"int {fname}(", 1))
        cf.write_text("\n\n".join(parts) + "\n", encoding="utf-8")
        c_files.append(cf)

    # Build open-addressed power-of-2 hash table for page SHA-256 lookup
    n_pages = len(all_pages)
    ht_size = 1
    while ht_size < max(16, n_pages * 2):
        ht_size <<= 1
    ht_mask = ht_size - 1
    buckets = [0] * ht_size
    for gidx, (dig, _, _) in enumerate(all_pages):
        h = struct.unpack_from("<I", dig, 0)[0]
        slot = h & ht_mask
        while buckets[slot] != 0:
            slot = (slot + 1) & ht_mask
        buckets[slot] = gidx + 1

    # Emit tables + exported runtime TU
    tbl = args.work / "aot_tables.c"
    tlines: List[str] = ['#define CHRIX_AOT_DEFINE_RUNTIME', '#include "aot_runtime.h"', ""]
    tlines.extend(all_decls)
    tlines.append("")
    tlines.append("const AotEntryDesc g_aot_entries[] = {")
    for off, eid, slo, shi, fname in flat_entries:
        tlines.append(f"    {{{off}u, {slo}u, {shi}u, {eid}u, {fname}}},")
    if not flat_entries:
        tlines.append("    {0u, 0u, 0u, 0u, NULL},")
    tlines.append("};")
    tlines.append(f"const uint32_t g_aot_entry_count = {len(flat_entries)}u;")
    tlines.append("")
    tlines.append("const AotPageDesc g_aot_pages[] = {")
    for gidx, (dig, mod_id, p_va) in enumerate(all_pages):
        es, ec = page_entry_spans[gidx]
        bhex = ",".join(f"0x{b:02x}" for b in dig)
        tlines.append(f"    {{{{{bhex}}}, {mod_id}u, {p_va}u, {es}u, {ec}u}},")
    if not all_pages:
        tlines.append("    {{0}, 0u, 0u, 0u, 0u},")
    tlines.append("};")
    tlines.append(f"const uint32_t g_aot_page_count = {n_pages}u;")
    tlines.append("const uint32_t g_aot_page_hash_buckets[] = {")
    for i in range(0, len(buckets), 16):
        tlines.append("    " + ",".join(f"{v}u" for v in buckets[i : i + 16]) + ",")
    tlines.append("};")
    tlines.append(f"const uint32_t g_aot_page_hash_mask = {ht_mask}u;")
    tlines.append(f"const uint32_t g_aot_module_count = {len(args.elf)}u;")
    build_id = hashlib.sha256(
        json.dumps(mod_summaries, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]
    tlines.append(f'const char g_aot_build_id[] = "{build_id}";')
    tbl.write_text("\n".join(tlines) + "\n", encoding="utf-8")
    c_files.append(tbl)

    t_gen = time.monotonic() - t0
    print(f"[aot] lifted {len(func_codes)} functions across {n_pages} pages ({len(flat_entries)} entries) in {t_gen:.2f}s; compiling {len(c_files)} shards with Clang 22 -O2...", flush=True)
    compile_dll_wsl(args.work, c_files, args.out, args.jobs, args.rootfs)
    t_total = time.monotonic() - t0
    dll_sha = hashlib.sha256(args.out.read_bytes()).hexdigest()
    manifest = {
        "abiVersion": 1,
        "buildId": build_id,
        "dll": args.out.name,
        "dllSha256": dll_sha,
        "dllBytes": args.out.stat().st_size,
        "pages": n_pages,
        "functions": len(func_codes),
        "entries": len(flat_entries),
        "compileSec": round(t_total, 2),
        "modules": mod_summaries,
    }
    args.out.with_suffix(".json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[aot] BUILT {args.out} ({manifest['dllBytes'] / 1048576:.2f} MiB, sha256={dll_sha[:16]}...) in {t_total:.2f}s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
