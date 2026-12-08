/* SPDX-License-Identifier: GPL-2.0-or-later
 * Appended only to a build-directory copy of the pinned G1 Win32 shim. No reverse P/Invoke.
 */
struct kw_event_wire {uint32_t kind,access;uint64_t address,word;};
struct kw_public {uint64_t base,pgd;const volatile uint32_t *irq;uint64_t budget,icount;struct kw_event_wire ev;};
struct g2_packet {uint32_t version,size;uint64_t pgd,serial,budget,count,features,pend,base,first,end,zero,deadline_qpc;struct kw_event_wire ev;uint8_t regs[800];};
/* Thread-local, NOT Fiber-local: the ordinary managed caller stack and all Linux
 * Fibers belonging to this vCPU intentionally rendezvous through the same packet.
 * A different Windows thread must never see its parked stack or register packet. */
static __declspec(thread) struct g2_packet box;
static __declspec(thread) struct kw_public *kcpu;
static __declspec(thread) uint8_t *kregs;
static __declspec(thread) void *parked;
static uintptr_t zero_pa;static __declspec(thread) int completed;static const volatile int64_t *next_timer_ns;
__declspec(dllexport) unsigned g2_version(void){return 1;}
static void g2_yield(struct kw_public *cpu,uint8_t *regs,uint64_t serial,uint64_t isa){
    if(tid!=GetCurrentThreadId()||parked||GetCurrentFiber()==caller)fatal("invalid CPU handoff");
    box.version=1;box.size=sizeof(box);box.pgd=cpu->pgd;box.serial=serial;box.budget=cpu->budget;box.count=cpu->icount;
    box.features=isa;box.pend=cpu->irq?*cpu->irq:0;box.base=cpu->base;box.first=ram_lo-cpu->base;box.end=ram_hi-cpu->base;box.zero=zero_pa;
    int64_t t=*next_timer_ns;box.deadline_qpc=t<0?UINT64_MAX:(t/1000000000ULL)*frequency.QuadPart+(t%1000000000ULL)*frequency.QuadPart/1000000000ULL;
    memcpy(box.regs,regs,sizeof(box.regs));kcpu=cpu;kregs=regs;parked=GetCurrentFiber();
    SwitchToFiber(caller);
    if(parked||GetCurrentThreadId()!=tid)fatal("resumed invalid kernel stack");
}
static int bind_cpu(HMODULE img,const struct image_desc *d){
    /* Only two build-time manifest fields, never a user-controlled runtime symbol lookup. */
    const uintptr_t *ext=(const uintptr_t *)(d+1);MEMORY_BASIC_INFORMATION m={0};
    if(ext[0]!=0x3247505543505543ULL || !VirtualQuery((void*)ext[1],&m,sizeof(m))||m.AllocationBase!=img||(m.Protect!=PAGE_READWRITE && m.Protect!=PAGE_WRITECOPY)||ext[2]>=d->end-d->base||ext[2]%4096)return 0;
    if(ext[3]<d->base||ext[3]>d->end-sizeof(int64_t)||!VirtualQuery((void*)ext[3],&m,sizeof(m))||m.AllocationBase!=img||
       (m.Protect!=PAGE_READWRITE && m.Protect!=PAGE_WRITECOPY))return 0;
    *(void (**) (struct kw_public*,uint8_t*,uint64_t,uint64_t))ext[1]=g2_yield;zero_pa=ext[2];next_timer_ns=(const volatile int64_t*)ext[3];return 1;
}
__declspec(dllexport) void *g2_packet(void){return &box;}
/* Status 256 = an actual kernel Fiber is parked at kw_run. Halt values are G1's 0..255. */
__declspec(dllexport) int g2_resume(uint32_t event,uint32_t access,uint64_t addr,uint64_t insn,uint64_t left,uint64_t count){
    if(!parked||completed||GetCurrentThreadId()!=tid||GetCurrentFiber()!=caller||event>6||access>2||left>box.budget||count-box.count!=box.budget-left)return 252;
    kcpu->ev=(struct kw_event_wire){event,access,addr,insn};kcpu->budget=left;kcpu->icount=count;memcpy(kregs,box.regs,sizeof(box.regs));
    void *f=parked;parked=NULL;SwitchToFiber(f);
    if(tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller)return 255;
    if(parked)return 256;
    completed=1;fprintf(stderr,"[chrix] returned to original stack; reason=%d switches=%llu\n",reason,switches);fflush(stderr);
    return ConvertFiberToThread()?reason:255;
}
