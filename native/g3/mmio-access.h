/* SPDX-License-Identifier: GPL-2.0-only */
extern u32 chrix_mmio_access(unsigned long,u32,u32,u32);
#undef readb
#undef readw
#undef readl
#undef ioread32
#undef writeb
#undef writew
#undef writel
#define readb(a) ((u8)chrix_mmio_access((unsigned long)(a),1,0,0))
#define readw(a) ((u16)chrix_mmio_access((unsigned long)(a),2,0,0))
#define readl(a) chrix_mmio_access((unsigned long)(a),4,0,0)
#define ioread32(a) readl(a)
#define writeb(v,a) ((void)chrix_mmio_access((unsigned long)(a),1,1,(u8)(v)))
#define writew(v,a) ((void)chrix_mmio_access((unsigned long)(a),2,1,(u16)(v)))
#define writel(v,a) ((void)chrix_mmio_access((unsigned long)(a),4,1,(u32)(v)))
