// SPDX-License-Identifier: GPL-2.0-only
/* Hosted MMIO accessors only. The guest uses the Linux virtio_mmio and device drivers. */
#include <linux/init.h>
#include <linux/platform_device.h>
#include <linux/dma-mapping.h>
#include <asm/irq.h>
#include <asm/wasm.h>
#define BASE 0xe0000000UL
#define SLOTS 6
typedef u64 (__attribute__((ms_abi)) *host_mmio_fn)(u32,u32,u32,u32,u32);
host_mmio_fn chrix_mmio_hook;
extern unsigned int chrix_atomic_notify(volatile unsigned int *, unsigned int);
static u32 invoke(u32 slot,u32 off,u32 width,u32 wr,u32 value)
{
    u64 r=chrix_mmio_hook(slot,off,width,wr,value);
    u32 irqs=(u32)(r>>32)&0x003f0000U;
    if(irqs){
        __atomic_fetch_or(&wasm_host_irqs,irqs,__ATOMIC_RELEASE);
        chrix_atomic_notify(&wasm_host_irqs,~0U);
    }
    return r;
}
u32 chrix_mmio_access(unsigned long addr,u32 width,u32 wr,u32 value)
{
    if(addr<BASE||addr>=BASE+SLOTS*4096UL||!chrix_mmio_hook)return 0;
    return invoke((addr-BASE)>>12,addr&4095,width,wr,value);
}
void chrix_device_poll(void){if(chrix_mmio_hook)invoke(0xffffffff,0,0,0,0);}
/* This is not a guest MMIO address; only the settled native UP idle loop calls it.
 * Old workers return zero on unknown slots, which must never mean fence success. */
int chrix_park_block_barrier(void)
{
    u32 v=chrix_mmio_hook?invoke(0xfffffffeU,0,0,0,0):0;
    if ((v & ~0xffU) != 0x43484200U) return -EOPNOTSUPP;
    switch (v & 0xffU) {case 0:return 0;case EBUSY:return -EBUSY;default:return -EIO;}
}
static int __init chrix_virtio_register(void)
{
    int i;for(i=0;i<SLOTS;i++){
        struct resource r[2]={DEFINE_RES_MEM(BASE+i*4096UL,512),DEFINE_RES_IRQ(16+i)};
        struct platform_device_info info={.name="virtio-mmio",.id=i,.res=r,.num_res=2,.dma_mask=DMA_BIT_MASK(64)};
        if(chrix_mmio_access(BASE+i*4096UL+8,4,0,0)){
            struct platform_device *d=platform_device_register_full(&info);if(IS_ERR(d))return PTR_ERR(d);
        }
    }return 0;
}
arch_initcall(chrix_virtio_register);
