// SPDX-License-Identifier: GPL-2.0-only
#include <linux/init.h>
#include <linux/initrd.h>
#include <linux/memblock.h>
#include <linux/sched/task.h>
#include <linux/random.h>
#include <linux/fs.h>
#include <crypto/sha2.h>
#include <linux/start_kernel.h>
#include <asm/entry.h>
#include <asm/wasm.h>
#include "chrix_host.h"

extern char chrix_image_start[];
struct task_struct *chrix_current;
static struct task_struct *last;
static const struct g1_host_ops *host;
unsigned long chrix_ram_base;
unsigned long chrix_reserved;
/* Image sections keep their PE permissions; only the adjoining host RAM belongs to the buddy allocator. */
void free_initmem(void) { }

__init G1_WIN void chrix_start(const struct g1_host_ops *ops)
{
    host = ops; chrix_current = &init_task;
    chrix_ram_base = (unsigned long)chrix_image_start;
    memory_start = 0; memory_end = ops->ram_size; chrix_reserved=ops->image_reserved;
    start_kernel();
}
unsigned long wasm_memory_size(void) { return memory_end >> 16; }
unsigned long wasm_memory_grow(unsigned long pages) { return -1UL; }
u64 wasm_cpu_clock_get_monotonic(void) { return host->clock(1); }
u64 wasm_clock_get_realtime(void) { return host->clock(0); }
void __noreturn wasm_halt(int code) { host->halt(code); __builtin_unreachable(); }
void __noreturn wasm_panic(const char *msg) { host->write(msg, strlen(msg)); host->write("\n",1); wasm_halt(253); }
ssize_t wasm_console_write(const u8 *buf,size_t count) { host->write(buf,count); return count; }
ssize_t wasm_console_read(u8 *buf,size_t count) { return host->read(buf,count); }
void wasm_idle(long long ns) { host->idle(ns); }
void wasm_yield(void) { host->idle(0); }
u32 wasm_driver_console_size(void) { return (24U << 16) | 80; }
void wasm_dump_stacktrace(char *buf,unsigned long size) { if(size) buf[0]=0; }
int wasm_snapshot_point(int r,const char *p,const unsigned long *m,unsigned long n) { return -EOPNOTSUPP; }
void __init wasm_setup_cmdline(void) { strscpy(boot_command_line,host->cmdline,COMMAND_LINE_SIZE); }
void __init wasm_load_initrd(void)
{
    if (!host->cpio_size) return;
    void *p=memblock_alloc(host->cpio_size,PAGE_SIZE);
    if(!p) panic("chrix: initramfs too large");
    memcpy(p,host->cpio,host->cpio_size);
    initrd_start=(unsigned long)p; initrd_end=initrd_start+host->cpio_size; initrd_below_start_ok=1;
}
void __init setup_boot_rng(void) { u8 seed[32]; host->entropy(seed,sizeof(seed)); add_bootloader_randomness(seed,sizeof(seed)); memzero_explicit(seed,sizeof(seed)); }
int chrix_reseed(void *p,unsigned int n){host->entropy(p,n);return 0;}
static void __attribute__((ms_abi)) chrix_new_task(void *unused) { __ret_from_fork(last); wasm_panic("chrix: ret_from_fork returned"); }
struct task_struct *wasm_arch_switch(struct task_struct *prev,struct task_struct *next,int fresh,int dead)
{
    last=prev; chrix_current=next;
    host->switch_to_task(prev,next,fresh,dead,chrix_new_task);
    return last;
}

static int __init g1_sentinel(void)
{
    u8 buf[64],hash[SHA256_DIGEST_SIZE]; loff_t pos=0;
    struct file *f; ssize_t n;
    wait_for_initramfs(); f=filp_open("/chrix-sentinel",O_RDONLY,0);
    if(IS_ERR(f))return 0; /* The unmodified upstream test archive has no Chrix sentinel. */
    n=kernel_read(f,buf,sizeof(buf),&pos);filp_close(f,NULL);
    if(n<=0||n>=sizeof(buf))panic("chrix: invalid sentinel");
    sha256(buf,n,hash);pr_notice("chrix: initramfs sentinel bytes=%zd sha256=%*phN\n",n,(int)sizeof(hash),hash);return 0;
}
late_initcall_sync(g1_sentinel);

/* kwblk's private G1 transport. Synchronous one-vCPU completions, no host paths in these requests. */
struct kwblk_info {u64 size;u32 flags,block_size;} __packed;
struct kwblk_req {u32 dev,op;u64 sector,bytes;u32 nr_segs;s32 status;struct {u64 addr,len;} segs[128];} __packed;
int wasm_driver_block_info(u32 dev,struct kwblk_info *info){
    if(dev>=2||!host->disk_sizes[dev])return -ENODEV;
    info->size=host->disk_sizes[dev];info->flags=dev==0?1:2;info->block_size=512;return 0;
}
int wasm_driver_block_submit(struct kwblk_req *req){
    u64 off,total=0;unsigned i;
    if(req->dev>=2||req->nr_segs>128)return -EINVAL;
    /* A cache flush has no addressed sector (Linux may supply (sector_t)-1). */
    if(req->op==2)return host->block(req->dev,2,0,NULL,0);
    if(req->op>1)return -EOPNOTSUPP;
    if(req->sector>U64_MAX/512)return -EINVAL;
    off=req->sector*512;
    if(off>host->disk_sizes[req->dev]||req->bytes>host->disk_sizes[req->dev]-off)return -EIO;
    for(i=0;i<req->nr_segs;i++){
        u64 n=req->segs[i].len; if(n>req->bytes-total||n>U32_MAX){pr_err("chrix: segment length %llu total %llu expected %llu\n",n,total,req->bytes);return -EINVAL;}total+=n;
    }
    if(total!=req->bytes){pr_err("chrix: block segments %u total %llu expected %llu\n",req->nr_segs,total,req->bytes);return -EINVAL;}
    for(i=0;i<req->nr_segs;i++){
        u32 n=req->segs[i].len;int rc=host->block(req->dev,req->op,off,(void *)(unsigned long)req->segs[i].addr,n);
        if(rc)return rc;off+=n;
    }
    return 0;
}
struct kwblk_req *wasm_driver_block_reap(void){return NULL;}
