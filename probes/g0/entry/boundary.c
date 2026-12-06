#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <windows.h>
/* This is the upstream A64 value layout, not a host pointer or a public Chrix v1 ABI. */
typedef struct __declspec(align(16)) {
    uint64_t x[31], sp, pc;
    uint32_t nzcv, fpcr, fpsr, pad;
    uint64_t tls, v[32][2];
} regs;
typedef struct { uint32_t version, size, isa, features; } header;
_Static_assert(sizeof(regs)==800 && __alignof(regs)==16 && offsetof(regs,v)==288, "A64 wire layout");
_Static_assert(sizeof(header)==16, "request header");
extern int g0_canaries(const uint64_t *, uint64_t *);
extern uint64_t g0_bridge(const uint64_t *);
static LONG entries;
#define API __declspec(dllexport)
API void g0_layout(uint32_t *out) {
    const uint32_t fields[]={sizeof(regs),__alignof(regs),offsetof(regs,x),offsetof(regs,sp),offsetof(regs,pc),
        offsetof(regs,nzcv),offsetof(regs,fpcr),offsetof(regs,fpsr),offsetof(regs,pad),offsetof(regs,tls),offsetof(regs,v),sizeof(header)};
    memcpy(out,fields,sizeof(fields));
}
API uint32_t g0_entries(void) { return (uint32_t)InterlockedCompareExchange(&entries,0,0); }
API int g0_enter(const header *h, void *storage, uint64_t *answer) {
    if (!h || h->version!=1) return 1;
    if (h->size!=sizeof(regs)) return 2;
    if (h->isa!=0xA64 || h->features) return 3;
    if (!storage || ((uintptr_t)storage & 15) || !answer) return 4;
    MEMORY_BASIC_INFORMATION m={0}; DWORD64 image=0; DWORD64 pc=(DWORD64)(uintptr_t)&g0_bridge;
    if (!VirtualQuery((const void *)(uintptr_t)pc,&m,sizeof(m)) || m.Type!=MEM_IMAGE || m.Protect!=PAGE_EXECUTE_READ ||
        !RtlLookupFunctionEntry(pc,&image,NULL)) return 6; /* OS-loaded RX image and real x64 unwind metadata */
    regs *r=(regs *)storage;
    InterlockedIncrement(&entries);
    if (!g0_canaries(r->x,answer)) return 5;
    /* Simulate a return value and task-local state in the known fixed slot. */
    r->x[0]=*answer; r->pc+=4; r->tls^=UINT64_C(0x100000000); r->v[31][1]=~r->v[31][1];
    return 0;
}
