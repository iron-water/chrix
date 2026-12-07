/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Original CPUID.1:EDX.MMX only, not the later SSE integer extensions to mm registers.
 * BINARY/SHIFT emit both register and memory sources, in MMX and the 66-prefixed XMM bank. */
BINARY(packsswb) BINARY(packssdw) BINARY(packuswb)
BINARY(paddb) BINARY(paddw) BINARY(paddd) BINARY(paddsb) BINARY(paddsw) BINARY(paddusb) BINARY(paddusw)
BINARY(psubb) BINARY(psubw) BINARY(psubd) BINARY(psubsb) BINARY(psubsw) BINARY(psubusb) BINARY(psubusw)
BINARY(pand) BINARY(pandn) BINARY(por) BINARY(pxor)
BINARY(pcmpeqb) BINARY(pcmpeqw) BINARY(pcmpeqd) BINARY(pcmpgtb) BINARY(pcmpgtw) BINARY(pcmpgtd)
BINARY(pmaddwd) BINARY(pmulhw) BINARY(pmullw)
BINARY(punpcklbw) BINARY(punpcklwd) BINARY(punpckldq) BINARY(punpckhbw) BINARY(punpckhwd) BINARY(punpckhdq)
SHIFT(psllw) SHIFT(pslld) SHIFT(psllq) SHIFT(psrlw) SHIFT(psrld) SHIFT(psrlq) SHIFT(psraw) SHIFT(psrad)
ONE(clear_mmx, emms)
ONE(fromgpr32, movd %r10d,%mm4)
ONE(togpr32, movd %mm4,%r10d)
ONE(fromgpr64, movq %r10,%mm6)
ONE(togpr64, movq %mm6,%r10)
ONE(load32, movd (%r8),%mm2)
ONE(store32, movd %mm7,(%r8))
ONE(load64, movq (%r8),%mm4)
ONE(store64, movq %mm4,(%r8))
ONE(movreg, movq %mm7,%mm0)
ONE(movreg_store_encoding, {store} movq %mm2,%mm7)
ONE(selfxor, pxor %mm7,%mm7)
ONE(selfadd, paddd %mm0,%mm0)
ONE(selfeq, pcmpeqb %mm1,%mm1)
ONE(selfgt, pcmpgtw %mm3,%mm3)
ONE(sib, movq -32(%r8,%r9,2),%mm1)
ONE(addr32load, movq (%r8d),%mm2)
ONE(rex_ignored, .byte 0x45,0x0f,0xef,0xd5) /* REX.R/B do not create mm8..15 */
ONE(basebp, movq (%rbp),%mm3)
ONE(base13, movq (%r13),%mm3)
ONE(ignored_ss, .byte 0x36,0x41,0x0f,0x6f,0x10) /* ss: movq (%r8),%mm2 */
ONE(ignored_ds, .byte 0x3e,0x0f,0x6f,0x55,0x00) /* ds: movq 0(%rbp),%mm2 */
ONE(ignored_cs, .byte 0x2e,0x41,0x0f,0x6f,0x10) /* cs: movq (%r8),%mm2 */
ONE(using_fs, movq %fs:(%r8),%mm2)
ONE(using_gsbp, movq %gs:(%rbp),%mm2)

/* Wider packed-integer kernel: additions beyond the original MMX feature. These
 * have their own native evidence file; they do not authorize setting CPUID.SSE2. */
EXT(paddq) EXT(psubq) EXT(pmuludq) EXT(pmulhuw) EXT(pavgb) EXT(pavgw)
EXT(pminub) EXT(pmaxub) EXT(pminsw) EXT(pmaxsw) EXT(psadbw)
EXT(punpcklqdq) EXT(punpckhqdq)

/* x87 control instructions that can inspect, mask or clear pending exceptions
 * before a transition to MMX. A separate suite, not a claim of CPUID.FPU. */
X87(initfp,fninit) X87(clearfp,fnclex) X87(waitfp,fwait)
X87(loadcw,fldcw (%r8)) X87(storecw,fnstcw (%r8))
X87(storesw,fnstsw (%r8)) X87(sw_ax,fnstsw %ax)
