typedef unsigned long long u64;
__attribute__((sysv_abi)) u64 g0_kernel_entry(u64,u64,u64,u64,u64,u64,u64,u64);
/* Compiled for Win64: the compiler emits register preservation, stack args and SEH unwind data. */
__declspec(noinline) u64 g0_bridge(const u64 *x) {
    return g0_kernel_entry(x[0],x[1],x[2],x[3],x[4],x[5],x[6],x[7]);
}
