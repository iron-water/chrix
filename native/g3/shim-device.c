/* SPDX-License-Identifier: GPL-2.0-or-later
 * Included in a private build of the G2 shim. Native Linux calls a native leaf here, never C#.
 * Return code 257 unwinds the ordinary P/Invoke on its original thread/stack. A managed device
 * turn completes before the same UP kernel Fiber resumes (no concurrent DMA into CPU caches).
 */
struct g3_io_box {uint32_t version,size,slot,off,width,write,value,tag;uint64_t base,first,end;};
static __declspec(thread) struct g3_io_box io_box;
static __declspec(thread) void *io_fiber;
static __declspec(thread) uint64_t io_answer;
static __declspec(thread) uint32_t io_tag;
static uint32_t machine;
__declspec(dllexport) int g3_select_machine(uint32_t id){if(machine||(id!=62&&id!=183))return 0;machine=id;return 1;}
static uint64_t g3_access(uint32_t slot,uint32_t off,uint32_t width,uint32_t wr,uint32_t val){
    if(parked||io_fiber||GetCurrentThreadId()!=tid||GetCurrentFiber()==caller)fatal("invalid device rendezvous");
    io_box=(struct g3_io_box){1,sizeof(io_box),slot,off,width,wr,val,++io_tag,ops.heap_origin,ram_lo-ops.heap_origin,ram_hi-ops.heap_origin};
    io_fiber=GetCurrentFiber();SwitchToFiber(caller);
    if(io_fiber||GetCurrentThreadId()!=tid)fatal("device return stack");return io_answer;
}
static int bind_devices(HMODULE img,const struct image_desc *d){
    const uintptr_t *x=(const uintptr_t*)(d+1)+4;MEMORY_BASIC_INFORMATION m;
    if(x[2]!=(0x100000000ULL|machine)||!machine||x[0]!=0x334d4d494f435258ULL||!VirtualQuery((void*)x[1],&m,sizeof(m))||m.AllocationBase!=img||
       (m.Protect!=PAGE_READWRITE&&m.Protect!=PAGE_WRITECOPY))return 0;
    *(uint64_t (**)(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t))x[1]=g3_access;return 1;
}
__declspec(dllexport) void *g3_io_packet(void){return &io_box;}
__declspec(dllexport) int g3_io_resume(uint32_t tag,uint32_t result,uint32_t irqs){
    if(!io_fiber||parked||completed||GetCurrentThreadId()!=tid||GetCurrentFiber()!=caller||tag!=io_tag||(irqs&~0x003f0000U))return 252;
    io_answer=((uint64_t)irqs<<32)|result;void *f=io_fiber;io_fiber=NULL;SwitchToFiber(f);
    if(GetCurrentThreadId()!=tid||GetCurrentFiber()!=caller)return 255;
    if(parked)return 256;if(io_fiber)return 257;completed=1;
    fprintf(stderr,"[chrix] returned to original stack; reason=%d switches=%llu\n",reason,switches);fflush(stderr);
    return ConvertFiberToThread()?reason:255;
}
